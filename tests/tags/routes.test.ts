/**
 * /dashboard/api/tags: admin gate, same-origin, kill switch, preview maths and token (expiry, tamper, other user),
 * confirmCount, one operation at a time, cancel, report, rename / delete rules, audit entries, 2000-host preview time,
 * and the store's retention safety (0 never purges).
 */
import express from 'express';
import request from 'supertest';
import { registerDashboard } from '../../src/dashboard/index.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';
import { AUTO, CUSTOM, host, hostId, kit, type Kit } from './helpers.js';
import { describeEvent } from '../../src/dashboard/event-log.js';
import { TagOpsStore } from '../../src/tags/store.js';

const ADMIN = { 'X-Authentik-Username': 'alice', 'X-Authentik-Groups': 'edr-users|edr-admins' };
const ADMIN2 = { 'X-Authentik-Username': 'carol', 'X-Authentik-Groups': 'edr-users|edr-admins' };
const USER = { 'X-Authentik-Username': 'bob', 'X-Authentik-Groups': 'edr-users' };
const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };

async function setup(hosts = [host(1, [AUTO[0]]), host(2, [CUSTOM[0]]), host(3, [], { specifics: { isManaged: false } }), host(4, [], { type: 259 })], over: { cfg?: Parameters<typeof kit>[1]['cfg']; rateLimit?: { max: number; windowMs: number } } = {}) {
  const k = await kit(hosts, { cfg: over.cfg });
  const app = express();
  const spy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
  const h = registerDashboard(app, {
    port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
    tags: { store: k.ops, engine: k.engine, index: k.inv, console: k.fake, config: k.cfg, now: () => k.clock.t, rateLimit: over.rateLimit },
  });
  await h.ready;
  spy.mockRestore();
  return { app, k, h, stop: async () => { await h.stop(); await k.close(); } };
}

const preview = (app: express.Application, body: unknown, who = ADMIN) => request(app).post('/dashboard/api/tags/operations/preview').set(who).send(body as object);

describe('/dashboard/api/tags', () => {
  const env = { ...process.env };
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { process.env = env; });
  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => jest.restoreAllMocks());

  it('write-status is open to users (no personal data); everything else is admin only and same-origin', async () => {
    const { app, stop } = await setup();
    try {
      const ws = await request(app).get('/dashboard/api/tags/write-status').set(USER);
      expect(ws.status).toBe(200);
      expect(ws.body).toMatchObject({ enabled: true, isAdmin: false, consoleSession: true, running: null, limits: { maxHosts: 2000, batchSize: 3, maxTags: 100, usedTags: 7, nameMax: 40, descriptionMax: 100 } });
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] }, USER)).status).toBe(403);
      expect((await request(app).get('/dashboard/api/tags/operations').set(USER)).status).toBe(403);
      expect((await request(app).patch(`/dashboard/api/tags/${CUSTOM[0]}`).set(USER).send({ name: 'x' })).status).toBe(403);
      expect((await request(app).delete(`/dashboard/api/tags/${CUSTOM[0]}`).set(USER)).status).toBe(403);
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] }).set('Origin', 'https://evil.example')).status).toBe(403);
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] }).set('Sec-Fetch-Site', 'cross-site')).status).toBe(403);
      expect((await request(app).get('/dashboard/api/tags/operations').set(ADMIN)).status).toBe(200);
    } finally { await stop(); }
  });

  it('kill switch: every write route answers 403 tags_write_disabled; write-status says so', async () => {
    const { app, stop } = await setup(undefined, { cfg: { writeEnabled: false } });
    try {
      expect((await request(app).get('/dashboard/api/tags/write-status').set(ADMIN)).body.enabled).toBe(false);
      for (const r of [
        preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] }),
        request(app).post('/dashboard/api/tags/operations').set(ADMIN).send({ previewToken: 'x.y', confirmCount: 1 }),
        request(app).patch(`/dashboard/api/tags/${CUSTOM[0]}`).set(ADMIN).send({ name: 'x' }),
        request(app).delete(`/dashboard/api/tags/${CUSTOM[0]}`).set(ADMIN),
      ]) {
        const res = await r;
        expect(res.status).toBe(403);
        expect(res.body.code).toBe('tags_write_disabled');
      }
    } finally { await stop(); }
  });

  it('preview: per host before -> after, totals, skipped by reason, capacity, policy notice; refuses automatic tags', async () => {
    const { app, stop } = await setup();
    try {
      const r = await preview(app, { hosts: { ids: [hostId(1), hostId(2), hostId(3), hostId(4), 'b'.repeat(24)] }, add: [CUSTOM[0]], addNew: [{ name: 'Brand New' }] });
      expect(r.status).toBe(200);
      expect(r.body).toMatchObject({
        kind: 'add', confirmCount: 2, policyNotice: true,
        totals: { selected: 5, targets: 2, willChange: 2, skipped: 3 },
        skipped: { total: 3, byReason: { unmanaged: 1, wrong_type: 1, not_in_index: 1, appliance: 0, other_company: 0 } },
        newTags: [{ name: 'Brand New', description: null }],
        capacity: { maxTags: 100, usedTags: 7, newTags: 1, remainingAfter: 92 },
      });
      const t0 = r.body.totals.perTag.find((p: { tag: { id: string } }) => p.tag.id === CUSTOM[0]);
      expect(t0).toMatchObject({ action: 'add', willGain: 1, alreadyHas: 1 });
      const h1 = r.body.sample.find((s: { protectedEntityId: string }) => s.protectedEntityId === hostId(1));
      expect(h1.before.map((t: { id: string }) => t.id)).toEqual([AUTO[0]]);
      expect(h1.after.map((t: { id: string | null; name: string }) => t.id ?? t.name)).toEqual([AUTO[0], CUSTOM[0], 'Brand New']);
      expect(r.body.previewToken).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
      const all = await request(app).get(`/dashboard/api/tags/operations/preview/${r.body.previewToken}/hosts?per_page=10`).set(ADMIN);
      expect(all.body.meta.total).toBe(5);
      expect(all.body.data.slice(-3).map((x: { skipped: string }) => x.skipped)).toEqual(['unmanaged', 'wrong_type', 'not_in_index']);
      const auto = await preview(app, { hosts: { ids: [hostId(1)] }, remove: [AUTO[0]] });
      expect(auto.status).toBe(422);
      expect(auto.body.code).toBe('automatic_tag_readonly');
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, addNew: [{ name: 'custom 1' }] })).body.code).toBe('tag_name_taken');
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: ['f'.repeat(24)] })).body.code).toBe('unknown_tag');
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[0]], remove: [CUSTOM[0]] })).body.code).toBe('invalid_request');
      expect((await preview(app, { hosts: { ids: [hostId(3)] }, add: [CUSTOM[0]] })).body.code).toBe('nothing_selected');
      expect((await preview(app, { hosts: { ids: [hostId(1)] }, addNew: [{ name: 'x'.repeat(41) }] })).status).toBe(400);
    } finally { await stop(); }
  });

  it('preview by Hosts filter (frozen), and the host cap', async () => {
    const { app, stop } = await setup(undefined, { cfg: { maxHosts: 1 } });
    try {
      const r = await preview(app, { hosts: { filter: { tag: [CUSTOM[0]] } }, add: [CUSTOM[1]] });
      expect(r.status).toBe(200);
      expect(r.body.totals.selected).toBe(1);
      const big = await preview(app, { hosts: { filter: {} }, add: [CUSTOM[1]] });
      expect(big.status).toBe(422);
      expect(big.body).toMatchObject({ code: 'too_many_hosts', max: 1 });
      expect((await preview(app, { hosts: { ids: [hostId(1), hostId(2)] }, add: [CUSTOM[1]] })).body.code).toBe('too_many_hosts');
      expect((await preview(app, { hosts: { filter: { waiting: 'true' } }, add: [CUSTOM[1]] })).status).toBe(400);
    } finally { await stop(); }
  });

  it('token: another user, tampering, confirmCount, expiry, single use; one operation at a time; audit + cancel', async () => {
    const { app, k, h, stop } = await setup();
    try {
      const p = await preview(app, { hosts: { ids: [hostId(1), hostId(2)] }, add: [CUSTOM[1]] });
      const tok = p.body.previewToken as string;
      // the engine (kicked by the start) waits without a console session: the operation stays queued here
      k.fake.opts.session = false;
      const start = (body: unknown, who = ADMIN) => request(app).post('/dashboard/api/tags/operations').set(who).send(body as object);
      expect((await start({ previewToken: tok, confirmCount: 2 }, ADMIN2)).body.code).toBe('preview_not_yours');
      const [body, mac] = tok.split('.');
      const claims = JSON.parse(Buffer.from(body, 'base64url').toString());
      const forged = Buffer.from(JSON.stringify({ ...claims, c: 1 })).toString('base64url') + '.' + mac;
      expect((await start({ previewToken: forged, confirmCount: 1 })).body.code).toBe('invalid_preview');
      expect((await start({ previewToken: 'garbage', confirmCount: 2 })).body.code).toBe('invalid_preview');
      const mm = await start({ previewToken: tok, confirmCount: 3 });
      expect(mm.status).toBe(422);
      expect(mm.body.code).toBe('confirm_mismatch');
      const ok = await start({ previewToken: tok, confirmCount: 2 });
      expect(ok.status).toBe(202);
      expect(ok.body.operation).toMatchObject({ state: 'queued', requestedBy: 'alice', kind: 'add', policyNotice: true });
      expect((await start({ previewToken: tok, confirmCount: 2 })).status).toBe(410);
      // a second operation while one is queued
      const p2 = await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[2]] });
      const busy = await start({ previewToken: p2.body.previewToken, confirmCount: 1 });
      expect(busy.status).toBe(409);
      expect(busy.body.code).toBe('operation_running');
      expect((await request(app).get('/dashboard/api/tags/write-status').set(USER)).body.running).not.toHaveProperty('requestedBy');
      // DELETE refused while an operation is active
      expect((await request(app).delete(`/dashboard/api/tags/${CUSTOM[4]}`).set(ADMIN)).body.code).toBe('operation_running');
      // cancel the queued one: at once
      const id = ok.body.operation.id;
      const c = await request(app).post(`/dashboard/api/tags/operations/${id}/cancel`).set(ADMIN);
      expect(c.status).toBe(202);
      expect(c.body.operation.state).toBe('cancelled');
      expect((await request(app).post(`/dashboard/api/tags/operations/${id}/cancel`).set(ADMIN)).body.code).toBe('operation_finished');
      const events = (await h.store.listAudit(50, 0)).rows.filter(e => e.requestId.startsWith('tags:'));
      expect(events.map(e => e.type).sort()).toEqual(['tags_operation_cancel', 'tags_operation_started', 'tags_operation_state']);
      for (const e of events) expect(describeEvent(e, null)).toMatch(/\[TAGS /);
      expect(events.find(e => e.type === 'tags_operation_started')!.actorUsername).toBe('alice');
      // expiry: preview, then 11 minutes pass
      const p3 = await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[2]] });
      k.clock.t += 11 * 60_000;
      expect((await start({ previewToken: p3.body.previewToken, confirmCount: 1 })).body.code).toBe('preview_expired');
      expect((await request(app).get(`/dashboard/api/tags/operations/preview/${p3.body.previewToken}/hosts`).set(ADMIN)).status).toBe(410);
    } finally { await stop(); }
  });

  it('runs to done; detail, hosts filter, CSV report (formula-safe), revert preview', async () => {
    const { app, k, stop } = await setup();
    try {
      const p = await preview(app, { hosts: { ids: [hostId(1), hostId(2)] }, add: [CUSTOM[1]] });
      const s = await request(app).post('/dashboard/api/tags/operations').set(ADMIN).send({ previewToken: p.body.previewToken, confirmCount: 2 });
      await k.engine.idle();
      await k.drain();
      const id = s.body.operation.id;
      const d = await request(app).get(`/dashboard/api/tags/operations/${id}`).set(ADMIN);
      expect(d.body.operation).toMatchObject({ state: 'done', counts: { ok: 2 }, canaryVerified: true });
      const hs = await request(app).get(`/dashboard/api/tags/operations/${id}/hosts?result=ok`).set(ADMIN);
      expect(hs.body.data).toHaveLength(2);
      expect(hs.body.data[0]).toMatchObject({ result: 'ok', batch: 0, observed: expect.any(Array) });
      expect((await request(app).get(`/dashboard/api/tags/operations/${id}/hosts?result=nope`).set(ADMIN)).status).toBe(400);
      const csv = await request(app).get(`/dashboard/api/tags/operations/${id}/report.csv`).set(ADMIN);
      expect(csv.headers['content-type']).toMatch(/text\/csv/);
      expect(csv.text.split('\r\n')[0]).toBe('protected_entity_id,name,batch,result,skip_reason,error_class,adds,removes,before,expected,observed');
      expect(csv.text).toContain('"Custom 2"');
      const rv = await request(app).post(`/dashboard/api/tags/operations/${id}/revert/preview`).set(ADMIN);
      expect(rv.status).toBe(200);
      expect(rv.body).toMatchObject({ kind: 'revert', confirmCount: 2 });
      expect(rv.body.totals.perTag[0]).toMatchObject({ action: 'remove', willLose: 2 });
      const list = await request(app).get('/dashboard/api/tags/operations').set(ADMIN);
      expect(list.body.data.map((o: { id: string }) => o.id)).toEqual([id]);
      expect((await request(app).get('/dashboard/api/tags/operations/not-an-id').set(ADMIN)).status).toBe(404);
    } finally { await stop(); }
  });

  it('rename: custom only, name unique (local + console), validated; delete: custom only, zero hosts on the index and the console', async () => {
    const { app, k, h, stop } = await setup();
    try {
      const patch = (id: string, body: unknown) => request(app).patch(`/dashboard/api/tags/${id}`).set(ADMIN).send(body as object);
      expect((await patch(AUTO[0], { name: 'X' })).body.code).toBe('automatic_tag_readonly');
      expect((await patch('f'.repeat(24), { name: 'X' })).status).toBe(404);
      expect((await patch(CUSTOM[0], { name: 'CUSTOM 2' })).body.code).toBe('tag_name_taken');
      expect((await patch(CUSTOM[0], { name: '' })).status).toBe(400);
      expect((await patch(CUSTOM[0], { description: 'x'.repeat(101) })).status).toBe(400);
      jest.spyOn(k.fake, 'checkTagNameUnique').mockResolvedValueOnce(false);
      expect((await patch(CUSTOM[0], { name: 'Taken Elsewhere' })).body.code).toBe('tag_name_taken');
      const ok = await patch(CUSTOM[0], { name: 'Renamed', description: 'about it' });
      expect(ok.status).toBe(200);
      expect(ok.body.tag).toEqual({ id: CUSTOM[0], name: 'Renamed', description: 'about it', type: 0 });
      expect(k.fake.tags.get(CUSTOM[0])!.name).toBe('Renamed');
      expect((await k.inv.getTag(CUSTOM[0]))!.name).toBe('Renamed');
      // delete: CUSTOM[0] is on host 2 (index) -> 409 index; CUSTOM[3] only on the console -> 409 console; CUSTOM[4] unused -> ok
      const del = (id: string) => request(app).delete(`/dashboard/api/tags/${id}`).set(ADMIN);
      const inUse = await del(CUSTOM[0]);
      expect(inUse.status).toBe(409);
      expect(inUse.body).toMatchObject({ code: 'tag_in_use', hosts: 1, source: 'index' });
      k.fake.hosts.get(hostId(1))!.specifics.gzTagIds = [CUSTOM[3]];
      expect((await del(CUSTOM[3])).body).toMatchObject({ code: 'tag_in_use', source: 'console', hosts: 1 });
      expect((await del(AUTO[1])).body.code).toBe('automatic_tag_readonly');
      const gone = await del(CUSTOM[4]);
      expect(gone.body).toEqual({ deleted: true, id: CUSTOM[4] });
      expect(k.fake.tags.has(CUSTOM[4])).toBe(false);
      expect(await k.inv.getTag(CUSTOM[4])).toBeNull();
      const types = (await h.store.listAudit(50, 0)).rows.map(e => e.type);
      expect(types).toEqual(expect.arrayContaining(['tags_tag_edited', 'tags_tag_deleted']));
      const kinds = (await request(app).get('/dashboard/api/tags/operations').set(ADMIN)).body.data.map((o: { kind: string }) => o.kind).sort();
      expect(kinds).toEqual(['delete', 'rename']);
      // no console session: 503, nothing written
      k.fake.opts.session = false;
      expect((await patch(CUSTOM[1], { name: 'Nope' })).body.code).toBe('console_unavailable');
    } finally { await stop(); }
  });

  it('write routes are rate limited per user', async () => {
    const { app, stop } = await setup(undefined, { rateLimit: { max: 2, windowMs: 60_000 } });
    try {
      for (let i = 0; i < 2; i++) expect((await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] })).status).toBe(200);
      const r = await preview(app, { hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] });
      expect(r.status).toBe(429);
      expect(r.body.code).toBe('rate_limited');
    } finally { await stop(); }
  });

  it('a 2000-host preview stays quick', async () => {
    const hosts = Array.from({ length: 2000 }, (_, i) => host(i + 1, i % 3 ? [CUSTOM[0], AUTO[0]] : [AUTO[1]]));
    const { app, stop } = await setup(hosts);
    try {
      const t0 = Date.now();
      const r = await preview(app, { hosts: { ids: hosts.map(h => h._id) }, add: [CUSTOM[1]], remove: [CUSTOM[0]] });
      const ms = Date.now() - t0;
      expect(r.status).toBe(200);
      expect(r.body).toMatchObject({ kind: 'mixed', confirmCount: 2000 });
      expect(r.body.sample).toHaveLength(50);
      expect(ms).toBeLessThan(5000);
    } finally { await stop(); }
  }, 30_000);
});

describe('tag operations store', () => {
  it('retention: 0 (or a cutoff less than a day ago, or NaN) never purges; an old finished operation is purged', async () => {
    const s = new TagOpsStore(':memory:');
    const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const now = Date.parse('2026-11-19T10:00:00Z');
      const at = new Date(now - 400 * 86_400_000).toISOString();
      await s.recordInstant({ id: '00000000-0000-0000-0000-000000000001', kind: 'rename', state: 'done', requestedBy: 'a', at, parameters: { add: [], remove: [], addNew: [], selection: { type: 'ids', count: 0 } } });
      await s.recordInstant({ id: '00000000-0000-0000-0000-000000000002', kind: 'rename', state: 'done', requestedBy: 'a', at: new Date(now - 3600_000).toISOString(), parameters: { add: [], remove: [], addNew: [], selection: { type: 'ids', count: 0 } } });
      expect(await s.purgeFinishedBefore(now, now)).toBe(0);
      expect(await s.purgeFinishedBefore(now - 0 * 86_400_000, now)).toBe(0);
      expect(await s.purgeFinishedBefore(NaN, now)).toBe(0);
      expect(await s.purgeFinishedBefore(now - 3600_000, now)).toBe(0);
      expect(err).toHaveBeenCalled();
      expect((await s.listOperations(10, 0)).total).toBe(2);
      expect(await s.purgeFinishedBefore(now - 365 * 86_400_000, now)).toBe(1);
      expect((await s.listOperations(10, 0)).total).toBe(1);
    } finally { await s.close(); }
  });

  it('retention 0 = the engine never calls the purge', async () => {
    const k: Kit = await kit([host(1)], { cfg: { retentionDays: 0 } });
    try {
      const purge = jest.spyOn(k.ops, 'purgeFinishedBefore');
      await k.engine.runOnce();
      expect(purge).not.toHaveBeenCalled();
    } finally { await k.close(); }
  });
});
