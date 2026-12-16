/**
 * /api/inventory routes (envelope, lookup, status, admin sync) and index-first
 * DeviceResolver.resolve() with the live fallback.
 */
import express from 'express';
import request from 'supertest';
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync, type InventorySource } from '../../src/inventory/sync.js';
import { registerInventoryRoutes } from '../../src/inventory/routes.js';
import { Inventory, createIndexLookup } from '../../src/inventory/index.js';
import { DeviceResolver } from '../../src/server/device-resolver.js';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue.js';
import { JobDatabase } from '../../src/queue/job-queue.js';
import { pe } from './helpers.js';

const NOW = '2026-03-01T00:00:00.000Z';

const noopSource: InventorySource = {
  listPage: async () => ({ data: [], total: 0 }),
  entityInfo: async () => null,
};

async function seededApp() {
  const store = new InventoryStore(':memory:');
  const sync = new InventorySync(store, noopSource, { config: { pageDelayMs: 0 }, log: () => undefined });
  const web = pe('WEB01', { ip: '10.5.5.5', endpointUsers: { userNames: ['CORP\\alice'] } });
  const rows = [web, pe('WEB01-STAGING', { isOnline: false }), pe('DB01', { operatingSystemVersion: 'Ubuntu 22.04' }), pe('DUP'), pe('dup')];
  await store.upsertRecords(rows, new Date().toISOString());
  // mark the sweep as good so the index is fresh
  await store.claim('endpoints', 't', new Date().toISOString(), NOW);
  await store.release('endpoints', 't', { ok: true, at: new Date().toISOString() });
  const app = express();
  app.use(express.json());
  registerInventoryRoutes(app, { store, sync });
  return { app, store, sync, web };
}

describe('/api/inventory routes', () => {
  it('GET /hosts returns the {meta, filters, data} envelope with matchedBy', async () => {
    const { app, store } = await seededApp();
    const res = await request(app).get('/api/inventory/hosts?q=web&per_page=10');
    expect(res.status).toBe(200);
    expect(res.body.filters).toEqual({
      q: 'web', online: null, os: null, page: 1, per_page: 10,
      sort: null, dir: null, state: null, seen_within: null, not_seen_for: null, details: null, group: null, user: null, remote: null, agent: null, name: null, fqdn: null, ip: null, waiting: false, tag: [], untagged: false,
    });
    expect(res.body.facets).toBeUndefined(); // only on request
    expect(res.body.meta).toMatchObject({ count: 2, per_page: 10 });
    expect(res.body.index.stale).toBe(false);
    expect(res.body.data.map((h: any) => [h.name, h.matchedBy])).toEqual([['WEB01', 'prefix'], ['WEB01-STAGING', 'prefix']]);
    expect(res.body.data[0]).toMatchObject({ lastUser: 'CORP\\alice', osFamily: 'windows', remoteAccessCapable: true });
    expect(res.body.data[0].raw).toBeUndefined();

    const users = await request(app).get('/api/inventory/hosts?q=alice');
    expect(users.body.data.map((h: any) => [h.name, h.matchedBy])).toEqual([['WEB01', 'user']]);
    const linux = await request(app).get('/api/inventory/hosts?os=linux&online=true');
    expect(linux.body.data.map((h: any) => h.name)).toEqual(['DB01']);
    expect((await request(app).get('/api/inventory/hosts?os=beos')).status).toBe(400);
    expect((await request(app).get('/api/inventory/hosts?online=maybe')).status).toBe(400);
    await store.close();
  });

  it('GET /hosts/:ref resolves name, FQDN, IP and ids; 409 on duplicates; 404 with candidates', async () => {
    const { app, store, web } = await seededApp();
    for (const ref of ['web01', 'WEB01.corp.example', '10.5.5.5', web._id, web.specifics.endpointId]) {
      const res = await request(app).get(`/api/inventory/hosts/${encodeURIComponent(ref)}`);
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ name: 'WEB01', protectedEntityId: web._id });
      expect(res.body.raw).toMatchObject({ _id: web._id });
    }
    expect((await request(app).get('/api/inventory/hosts/10.5.5.5')).body.matchedBy).toBe('ip');
    expect((await request(app).get(`/api/inventory/hosts/${web.specifics.endpointId}`)).body.matchedBy).toBe('endpointId');
    expect((await request(app).get('/api/inventory/hosts/web01-st')).body).toMatchObject({ name: 'WEB01-STAGING', matchedBy: 'prefix' });
    const dup = await request(app).get('/api/inventory/hosts/dup');
    expect(dup.status).toBe(409);
    expect(dup.body.candidates).toHaveLength(2);
    const miss = await request(app).get('/api/inventory/hosts/we');
    expect(miss.status).toBe(404);
    expect(miss.body.candidates.map((h: any) => h.name)).toEqual(['WEB01', 'WEB01-STAGING']);
    await store.close();
  });

  it('GET /hosts/:ref carries consoleUrl: the host page in the console from the protected entity id (null without BITDEFENDER_BASE_URL)', async () => {
    const { app, store, web } = await seededApp();
    const saved = { base: process.env.BITDEFENDER_BASE_URL, tpl: process.env.CONSOLE_HOST_URL };
    try {
      delete process.env.CONSOLE_HOST_URL;
      delete process.env.BITDEFENDER_BASE_URL;
      expect((await request(app).get('/api/inventory/hosts/web01')).body.consoleUrl).toBeNull();
      process.env.BITDEFENDER_BASE_URL = 'https://console.example.test/x';
      // Opened by endpoint id: the link still uses the protected entity id
      const res = await request(app).get(`/api/inventory/hosts/${web.specifics.endpointId}`);
      expect(res.body.consoleUrl).toBe(`https://console.example.test/#!/network/endpoint/${web._id}`);
    } finally {
      if (saved.base === undefined) delete process.env.BITDEFENDER_BASE_URL; else process.env.BITDEFENDER_BASE_URL = saved.base;
      if (saved.tpl === undefined) delete process.env.CONSOLE_HOST_URL; else process.env.CONSOLE_HOST_URL = saved.tpl;
      await store.close();
    }
  });

  it('GET /status reports counts, coverage and lanes', async () => {
    const { app, store } = await seededApp();
    const res = await request(app).get('/api/inventory/status');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      enabled: true, stale: false,
      counts: { total: 5, online: 4, offline: 1, byOsFamily: { windows: 4, linux: 1 }, withDetails: 0, detailsCoveragePct: 0 },
      lanes: { endpoints: { running: false, lastError: null }, details: { lastOkAt: null } },
    });
    await store.close();
  });

  it('POST /sync is admin-only and validates the lane', async () => {
    const { app, store, sync } = await seededApp();
    const kick = jest.spyOn(sync, 'kick').mockReturnValue({ accepted: true, alreadyRunning: false });
    const user = { 'X-Authentik-Username': 'bob', 'X-Authentik-Groups': 'edr-users' };
    expect((await request(app).post('/api/inventory/sync').set(user).send({ lane: 'endpoints' })).status).toBe(403);
    const admin = { 'X-Authentik-Username': 'root', 'X-Authentik-Groups': 'edr-admins' };
    expect((await request(app).post('/api/inventory/sync').set(admin).send({ lane: 'nope' })).status).toBe(400);
    const ok = await request(app).post('/api/inventory/sync').set(admin).send({ lane: 'details' });
    expect(ok.status).toBe(202);
    expect(ok.body).toMatchObject({ lane: 'details', accepted: true });
    expect(kick).toHaveBeenCalledWith('details');
    kick.mockReturnValue({ accepted: false, alreadyRunning: true });
    expect((await request(app).post('/api/inventory/sync').set(admin).send({})).status).toBe(409);
    await store.close();
  });
});

describe('DeviceResolver index-first', () => {
  /** Console fake: readRecordsNirvana name search over `liveRows`, getEntityInfo by protected entity id. */
  function fakeClient(liveRows: any[]) {
    const makeModelRequest = jest.fn(async (_svc: string, _action: string, method: string, data: any) => {
      if (method === 'getRoot') return { result: { _id: 'root' } };
      if (method === 'readRecordsNirvana') {
        const term = String(data.filter?.[0]?.value || '').toLowerCase();
        const rows = liveRows.filter(r => r.name.toLowerCase().startsWith(term));
        return { result: { data: rows, total: rows.length } };
      }
      if (method === 'getEntityInfo') {
        const row = liveRows.find(r => r._id === data.protectedEntityId);
        return { result: row ? { protectedEntity: row } : null };
      }
      return { result: null };
    });
    return { client: { makeModelRequest } as any, makeModelRequest };
  }

  async function freshInventory(resolver: DeviceResolver, rows: any[]) {
    const inv = new Inventory(resolver, undefined, { dbPath: ':memory:', source: noopSource, autoStart: false });
    await inv.store.upsertRecords(rows, new Date().toISOString());
    await inv.store.claim('endpoints', 't', new Date().toISOString(), NOW);
    await inv.store.release('endpoints', 't', { ok: true, at: new Date().toISOString() });
    return inv;
  }

  const methods = (m: jest.Mock) => m.mock.calls.map(c => c[2]);

  it('read-only lookups are answered from the fresh index without a console call', async () => {
    const web = pe('WEB01', { ip: '10.7.7.7' });
    const { client, makeModelRequest } = fakeClient([]);
    const resolver = new DeviceResolver(client);
    const inv = await freshInventory(resolver, [web, pe('WEB01-STAGING')]);
    await expect(resolver.resolve('web01.corp.example')).resolves.toMatchObject({ name: 'WEB01', matchedBy: 'exact', source: 'index' });
    await expect(resolver.resolve(web._id)).resolves.toMatchObject({ matchedBy: 'protectedEntityId', source: 'index' });
    await expect(resolver.resolve(web.specifics.endpointId)).resolves.toMatchObject({ matchedBy: 'endpointId', source: 'index' });
    await expect(resolver.resolve('10.7.7.7')).resolves.toMatchObject({ name: 'WEB01', matchedBy: 'ip', source: 'index' });
    await expect(resolver.resolve('web01-st')).resolves.toMatchObject({ name: 'WEB01-STAGING', matchedBy: 'prefix', source: 'index' });
    expect(makeModelRequest).not.toHaveBeenCalled();
    await inv.stop();
  });

  it('exactOnly confirms the index hit live and takes isOnline from the live record', async () => {
    const indexed = pe('WEB01', { isOnline: false });
    const live = { ...indexed, specifics: { ...indexed.specifics, isOnline: true } };
    const { client, makeModelRequest } = fakeClient([live]);
    const resolver = new DeviceResolver(client);
    const inv = await freshInventory(resolver, [indexed]);
    const r = await resolver.resolve('web01', { exactOnly: true });
    expect(r).toMatchObject({ protectedEntityId: indexed._id, endpointId: indexed.specifics.endpointId, matchedBy: 'exact', source: 'index+live', isOnline: true });
    expect(methods(makeModelRequest)).toEqual(['getEntityInfo']);
    await inv.stop();
  });

  it('exactOnly with a renamed / re-imaged host falls back to the live search', async () => {
    const old = pe('REUSED', { id: 'c'.repeat(24) });
    // The old entity is now called something else; a new entity carries the hostname
    const oldLive = { ...old, name: 'DECOMMISSIONED-1', specifics: { ...old.specifics, fqdn: 'decommissioned-1.corp.example' } };
    const fresh = pe('REUSED', { id: 'd'.repeat(24) });
    const { client, makeModelRequest } = fakeClient([oldLive, fresh]);
    const resolver = new DeviceResolver(client);
    const inv = await freshInventory(resolver, [old]);
    const r = await resolver.resolve('reused', { exactOnly: true });
    expect(r).toMatchObject({ protectedEntityId: fresh._id, endpointId: fresh.specifics.endpointId, source: 'live' });
    expect(methods(makeModelRequest)).toEqual(expect.arrayContaining(['getEntityInfo', 'readRecordsNirvana']));
    // An RPC error during the confirmation also falls back
    makeModelRequest.mockClear();
    makeModelRequest.mockImplementationOnce(async () => { throw Object.assign(new Error('boom'), { name: 'RPCException' }); });
    await expect(resolver.resolve(fresh._id, { exactOnly: true })).resolves.toMatchObject({ protectedEntityId: fresh._id });
    await inv.stop();
  });

  it('exactOnly never takes an index IP / prefix match; duplicates go live', async () => {
    const { client, makeModelRequest } = fakeClient([]);
    const resolver = new DeviceResolver(client);
    const inv = await freshInventory(resolver, [pe('WEB01', { ip: '10.7.7.8' }), pe('TWIN'), pe('twin')]);
    await expect(resolver.resolve('10.7.7.8', { exactOnly: true })).rejects.toMatchObject({ status: 404 });
    expect(methods(makeModelRequest)).not.toContain('getEntityInfo');
    makeModelRequest.mockClear();
    await expect(resolver.resolve('twin')).rejects.toMatchObject({ status: 404 });
    expect(methods(makeModelRequest)).toContain('readRecordsNirvana');
    await inv.stop();
  });

  it('a stale index answers nothing; a broken index falls back to live', async () => {
    const store = new InventoryStore(':memory:');
    const h = pe('STALEHOST');
    await store.upsertRecords([h], new Date().toISOString());
    const confirm = jest.fn();
    const lookup = createIndexLookup(store, async () => false, confirm);
    await expect(lookup.resolve('stalehost')).resolves.toBeNull();
    await expect(lookup.resolve(h._id)).resolves.toBeNull();
    await expect(lookup.resolve('stalehost', { exactOnly: true })).resolves.toBeNull();
    expect(confirm).not.toHaveBeenCalled();

    const live = pe('LIVEONLY');
    const { client } = fakeClient([live]);
    const resolver = new DeviceResolver(client);
    resolver.useIndex({ resolve: async () => { throw new Error('db gone'); } });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    await expect(resolver.resolve('liveonly')).resolves.toMatchObject({ protectedEntityId: live._id, source: 'live' });
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
    await store.close();
  });

  it('queue execute path: isOnline comes from the live lookup, not the index', async () => {
    const db = new JobDatabase(':memory:');
    await db.ready;
    const indexed = pe('DESK1', { isOnline: true });
    const live = { ...indexed, specifics: { ...indexed.specifics, isOnline: false } };
    const { client } = fakeClient([live]);
    const resolver = new DeviceResolver(client);
    const inv = await freshInventory(resolver, [indexed]);
    const orchestrator = { executeOperations: jest.fn() } as any;
    const queue = new FileRetrievalQueue(resolver, orchestrator, { db, storage: null });
    const job = { id: 'j1', deviceId: 'desk1', endpointId: undefined, payload: { filePath: 'C:\\x' } } as any;
    (queue as any).saveResolution = jest.fn(async () => undefined);
    await expect((queue as any).execute(job)).rejects.toThrow(/offline/);
    expect(orchestrator.executeOperations).not.toHaveBeenCalled();
    await db.release();
    await inv.stop();
  });
});

describe('dashboard status payload', () => {
  it('carries the inventory summary (null when the source fails or is absent)', async () => {
    const store = new DashboardStore(':memory:');
    const port = { submit: async () => ({ jobId: 'j' }), get: async () => null, cancel: async () => true, content: async () => null };
    const mk = (inventory?: () => Promise<unknown>) => {
      const app = express();
      app.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => [], status: inventory ? { inventory } : {} }));
      return app;
    };
    const ok = await request(mk(async () => ({ stale: false, counts: { total: 3 } }))).get('/dashboard/api/status');
    expect(ok.body.inventory).toEqual({ stale: false, counts: { total: 3 } });
    const broken = await request(mk(async () => { throw new Error('x'); })).get('/dashboard/api/status');
    expect(broken.status).toBe(200);
    expect(broken.body.inventory).toBeNull();
    expect((await request(mk()).get('/dashboard/api/status')).body.inventory).toBeNull();
    await store.close();
  });
});
