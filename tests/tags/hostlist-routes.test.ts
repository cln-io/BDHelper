/**
 * POST /dashboard/api/tags/host-list/validate: admin only, same-origin, kill switch, shared rate limit, limits, the
 * audit event and console line without host names, no console call, and the hand-over into the existing preview
 * (hosts.ids) with its typed-count start. Invented hosts only.
 */
import express from 'express';
import request from 'supertest';
import { registerDashboard } from '../../src/dashboard/index.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';
import { describeEvent } from '../../src/dashboard/event-log.js';
import { CUSTOM, host, hostId, kit } from './helpers.js';

const ADMIN = { 'X-Authentik-Username': 'alice', 'X-Authentik-Groups': 'edr-users|edr-admins' };
const USER = { 'X-Authentik-Username': 'bob', 'X-Authentik-Groups': 'edr-users' };
const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };
const HOSTS = [
  host(1, [], { name: 'FIN-LAPTOP-01', specifics: { fqdn: 'fin-laptop-01.corp.example', ip: '10.1.0.1' } }),
  host(2, [], { name: 'FIN-LAPTOP-02' }),
  host(3, [], { name: 'TWIN' }), host(4, [], { name: 'twin' }),
  host(5, [], { name: 'NO-AGENT', specifics: { isManaged: false } }),
];

async function setup(over: { cfg?: Parameters<typeof kit>[1]['cfg']; rateLimit?: { max: number; windowMs: number } } = {}) {
  const k = await kit(HOSTS, { cfg: over.cfg });
  const app = express();
  const h = registerDashboard(app, {
    port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
    tags: { store: k.ops, engine: k.engine, index: k.inv, console: k.fake, config: k.cfg, now: () => k.clock.t, rateLimit: over.rateLimit },
  });
  await h.ready;
  return { app, k, h, stop: async () => { await h.stop(); await k.close(); } };
}

const validate = (app: express.Application, body: unknown, who = ADMIN) => request(app).post('/dashboard/api/tags/host-list/validate').set(who).send(body as object);
const PASTE = ['# from the asset list', '"fin-laptop-01.corp.example"', 'FIN-LAPTOP-02;twin', 'fin-laptop-02', 'no-agent', 'ghost-99', ''];

describe('/dashboard/api/tags/host-list/validate', () => {
  const env = { ...process.env };
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { process.env = env; });
  let logs: string[];
  beforeEach(() => {
    logs = [];
    const keep = (...a: unknown[]) => { logs.push(a.map(String).join(' ')); };
    jest.spyOn(console, 'log').mockImplementation(keep);
    jest.spyOn(console, 'warn').mockImplementation(keep);
    jest.spyOn(console, 'error').mockImplementation(keep);
  });
  afterEach(() => jest.restoreAllMocks());

  it('resolves the list on the index only; audit and console line carry counts, never names', async () => {
    const { app, k, h, stop } = await setup();
    const reads = jest.spyOn(k.fake, 'readEntities');
    try {
      const r = await validate(app, { lines: PASTE });
      expect(r.status).toBe(200);
      expect(r.body.summary).toEqual({ lines: 7, ignoredLines: 2, entries: 6, matched: 2, notFound: 1, ambiguous: 1, duplicates: 1, notEligible: 1, invalid: 0, hosts: 2 });
      expect(r.body.hostIds).toEqual([hostId(1), hostId(2)]);
      expect(r.body.results.map((x: { line: number; status: string }) => [x.line, x.status])).toEqual([
        [2, 'matched'], [3, 'matched'], [3, 'ambiguous'], [4, 'duplicate'], [5, 'not_eligible'], [6, 'not_found'],
      ]);
      expect(r.body.results[0]).toMatchObject({ input: 'fin-laptop-01.corp.example', via: 'fqdn', host: { name: 'FIN-LAPTOP-01', ip: '10.1.0.1' } });
      expect(r.body.results[4]).toMatchObject({ reason: 'unmanaged' });
      expect(r.body).toMatchObject({ tooMany: false, limits: { maxHosts: 2000, maxEntries: 5000 }, index: { stale: null } });
      expect(r.headers['cache-control']).toBe('no-store');
      expect(reads).not.toHaveBeenCalled();
      // audit: one event, counts only
      const ev = (await h.store.listAudit(50, 0)).rows.filter(e => e.type === 'tags_hostlist_validated');
      expect(ev).toHaveLength(1);
      expect(ev[0].requestId).toMatch(/^tags:hostlist:[0-9a-f-]{36}$/);
      expect(ev[0].actorUsername).toBe('alice');
      expect(ev[0].detail).toEqual({ lines: 7, entries: 6, matched: 2, notFound: 1, ambiguous: 1, duplicates: 1, notEligible: 1, invalid: 0, tooMany: false, via: 'dashboard' });
      const all = JSON.stringify(ev[0]) + logs.join('\n') + describeEvent(ev[0]);
      for (const name of ['fin-laptop', 'FIN-LAPTOP', 'twin', 'TWIN', 'no-agent', 'ghost-99', '10.1.0.1']) expect(all).not.toContain(name);
      expect(logs.some(l => /^\[tags\] host list validated by alice: 6 entries, 2 matched, 1 not found, 1 ambiguous, 1 duplicate, 1 not eligible, 0 invalid$/.test(l))).toBe(true);
      expect(describeEvent(ev[0])).toMatch(/host list\] validated by alice: 6 entries, 2 matched/);
    } finally { await stop(); }
  });

  it('the matched ids go into the existing preview and start (typed count), nothing else changes', async () => {
    const { app, k, stop } = await setup();
    try {
      const v = await validate(app, { text: PASTE.join('\r\n') });
      const ids = [...v.body.hostIds, v.body.results[2].candidates[0].protectedEntityId];
      const p = await request(app).post('/dashboard/api/tags/operations/preview').set(ADMIN).send({ hosts: { ids }, add: [CUSTOM[1]] });
      expect(p.status).toBe(200);
      expect(p.body).toMatchObject({ confirmCount: 3, totals: { selected: 3, targets: 3 } });
      expect((await request(app).post('/dashboard/api/tags/operations').set(ADMIN).send({ previewToken: p.body.previewToken, confirmCount: 2 })).body.code).toBe('confirm_mismatch');
      const s = await request(app).post('/dashboard/api/tags/operations').set(ADMIN).send({ previewToken: p.body.previewToken, confirmCount: 3 });
      expect(s.status).toBe(202);
      await k.drain();
      for (const id of ids) expect(k.fake.hosts.get(id)!.specifics.gzTagIds).toContain(CUSTOM[1]);
      expect(k.fake.hosts.get(hostId(5))!.specifics.gzTagIds ?? []).not.toContain(CUSTOM[1]);
    } finally { await stop(); }
  });

  it('admins only, same-origin, kill switch; every refusal logged with [tags] and its code', async () => {
    const { app, stop } = await setup();
    try {
      expect((await validate(app, { lines: ['x'] }, USER)).status).toBe(403);
      expect((await validate(app, { lines: ['x'] }).set('Origin', 'https://evil.example')).status).toBe(403);
      expect((await validate(app, { lines: ['x'] }).set('Sec-Fetch-Site', 'cross-site')).status).toBe(403);
    } finally { await stop(); }
    const off = await setup({ cfg: { writeEnabled: false } });
    try {
      const r = await validate(off.app, { lines: ['x'] });
      expect(r.status).toBe(403);
      expect(r.body.code).toBe('tags_write_disabled');
      expect(logs.some(l => l.startsWith('[tags] POST /dashboard/api/tags/host-list/validate -> 403 tags_write_disabled'))).toBe(true);
    } finally { await off.stop(); }
  });

  it('limits: body shape, characters, entries (2 x TAGS_MAX_HOSTS_PER_OPERATION, at least 5,000), empty list; tooMany past the operation cap', async () => {
    const { app, stop } = await setup({ cfg: { maxHosts: 1 } });
    try {
      expect((await validate(app, { lines: 'fin-laptop-01' })).body.code).toBe('invalid_request');
      expect((await validate(app, [])).status).toBe(400);
      const big = await validate(app, { lines: Array.from({ length: 5001 }, (_, i) => `h-${i}`) });
      expect(big.status).toBe(413);
      expect(big.body).toMatchObject({ code: 'host_list_too_large', maxEntries: 5000, entries: 5001 });
      expect((await validate(app, { lines: Array.from({ length: 100 }, () => 'y'.repeat(2100)) })).body.code).toBe('host_list_too_large');
      expect((await validate(app, { text: '# nothing\n\n' })).body.code).toBe('nothing_selected');
      const two = await validate(app, { lines: ['fin-laptop-01', 'fin-laptop-02'] });
      expect(two.body).toMatchObject({ tooMany: true, limits: { maxHosts: 1 }, summary: { hosts: 2 } });
      expect(logs.some(l => l.includes('[tags] POST /dashboard/api/tags/host-list/validate -> 413 host_list_too_large'))).toBe(true);
      expect(logs.some(l => l.includes('(more than 1 hosts)'))).toBe(true);
    } finally { await stop(); }
  });

  it('shares the per-user rate limit of the tag write routes', async () => {
    const { app, stop } = await setup({ rateLimit: { max: 2, windowMs: 60_000 } });
    try {
      expect((await validate(app, { lines: ['twin'] })).status).toBe(200);
      expect((await request(app).post('/dashboard/api/tags/operations/preview').set(ADMIN).send({ hosts: { ids: [hostId(1)] }, add: [CUSTOM[1]] })).status).toBe(200);
      const r = await validate(app, { lines: ['twin'] });
      expect(r.status).toBe(429);
      expect(r.body.code).toBe('rate_limited');
    } finally { await stop(); }
  });
});
