/**
 * GET /api/inventory/hosts sort / filter parameters: validation (400 with a clear message, logged
 * like every error response), the echo in `filters`, facets, the waiting-requests filter, and the
 * unchanged results of the callers that pass none of them (request form suggestions, exact match).
 */
import express from 'express';
import request from 'supertest';
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync, type InventorySource } from '../../src/inventory/sync.js';
import { registerInventoryRoutes, durationParam } from '../../src/inventory/routes.js';
import { errorResponseLogger } from '../../src/server/error-log.js';
import { pe } from './helpers.js';

const noopSource: InventorySource = { listPage: async () => ({ data: [], total: 0 }), entityInfo: async () => null };
const ago = (ms: number) => new Date(Date.now() - ms).toISOString(); // zoned: independent of the presence zone

async function seeded(watch: string[] | null = null) {
  const store = new InventoryStore(':memory:', { presence: { enabled: false } });
  const sync = new InventorySync(store, noopSource, { config: { pageDelayMs: 0 }, log: () => undefined });
  if (watch) sync.setWatchedHosts(async () => watch);
  const hosts = [
    pe('PC-10', { ip: '10.0.0.10', isOnline: true, lastSync: ago(3_600_000), endpointUsers: { userNames: ['CORP\\jdoe'] } }),
    pe('PC-9', { ip: '10.0.0.9', isOnline: false, hasRemoteAccess: false, lastSync: ago(10 * 86_400_000), operatingSystemVersion: 'Ubuntu 22.04' }),
    pe('PC-2', { ip: '10.0.0.2', isOnline: undefined, hasRemoteAccess: undefined, lastSync: ago(40 * 86_400_000) }),
    pe('pc-1', { ip: undefined, isOnline: true, lastSync: undefined }),
  ];
  await store.upsertRecords(hosts, new Date().toISOString());
  await store.saveDetails(hosts[0]._id, { users: ['CORP\\jdoe'], groupPath: 'Servers', data: { agentVersion: '7.9' } }, new Date().toISOString());
  await store.markDetailsFailed(hosts[2]._id, 'HTTP 503', new Date().toISOString());
  const lines: string[] = [];
  const app = express();
  app.use(errorResponseLogger({ warn: l => lines.push(l), error: l => lines.push(l), record: null, quiet: fn => fn() }));
  registerInventoryRoutes(app, { store, sync });
  return { app, store, hosts, lines };
}

const names = (res: request.Response): string[] => res.body.data.map((h: { name: string }) => h.name);

describe('GET /api/inventory/hosts sort + filters', () => {
  it('sorts by every key in both directions (IP numerically, nulls last)', async () => {
    const { app, store } = await seeded();
    try {
      expect(names(await request(app).get('/api/inventory/hosts?sort=ip'))).toEqual(['PC-2', 'PC-9', 'PC-10', 'pc-1']);
      expect(names(await request(app).get('/api/inventory/hosts?sort=ip&dir=desc'))).toEqual(['PC-10', 'PC-9', 'PC-2', 'pc-1']);
      expect(names(await request(app).get('/api/inventory/hosts?sort=last_seen&dir=desc'))).toEqual(['PC-10', 'PC-9', 'PC-2', 'pc-1']);
      expect(names(await request(app).get('/api/inventory/hosts?sort=NAME&dir=DESC'))).toEqual(['PC-9', 'PC-2', 'PC-10', 'pc-1']); // text order of the name
      for (const key of ['name', 'fqdn', 'ip', 'os', 'group', 'user', 'online', 'last_seen', 'agent', 'remote']) {
        for (const dir of ['asc', 'desc']) {
          const res = await request(app).get(`/api/inventory/hosts?sort=${key}&dir=${dir}`);
          expect(res.status).toBe(200);
          expect(res.body.data).toHaveLength(4);
          expect(res.body.filters).toMatchObject({ sort: key, dir });
        }
      }
      expect((await request(app).get('/api/inventory/hosts?sort=ip')).body.filters).toMatchObject({ sort: 'ip', dir: 'asc' });
    } finally {
      await store.close();
    }
  });

  it('filters alone and combined, echoes them, and answers facets on request', async () => {
    const { app, store } = await seeded();
    try {
      expect(names(await request(app).get('/api/inventory/hosts?state=unknown'))).toEqual(['PC-2']);
      expect(names(await request(app).get('/api/inventory/hosts?state=online&sort=name'))).toEqual(['pc-1', 'PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?seen_within=24h'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?not_seen_for=30d'))).toEqual(['PC-2']);
      expect(names(await request(app).get('/api/inventory/hosts?not_seen_for=7d&seen_within=30d'))).toEqual(['PC-9']);
      expect(names(await request(app).get('/api/inventory/hosts?details=failed'))).toEqual(['PC-2']);
      expect(names(await request(app).get('/api/inventory/hosts?details=ok'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?group=serv'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?user=jd'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?os=windows&state=offline'))).toEqual([]);
      expect(names(await request(app).get('/api/inventory/hosts?remote=no'))).toEqual(['PC-9']);
      expect(names(await request(app).get('/api/inventory/hosts?remote=YES&sort=name'))).toEqual(['pc-1', 'PC-10']); // PC-2: no value, neither
      expect(names(await request(app).get('/api/inventory/hosts?agent=7.9'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?agent=7'))).toEqual([]); // exact
      const ra = await request(app).get('/api/inventory/hosts?remote=yes&agent=7.9&facets=1');
      expect(ra.body.filters).toMatchObject({ remote: 'yes', agent: '7.9' });
      expect(ra.body.facets.remote).toEqual({ yes: 1, no: 0, unknown: 0 });
      expect(ra.body.facets.agent).toEqual([{ version: '7.9', count: 1 }]);
      expect((await request(app).get('/api/inventory/hosts')).body.filters).toMatchObject({ remote: null, agent: null, name: null, fqdn: null, ip: null });
      expect(names(await request(app).get('/api/inventory/hosts?name=c-1&sort=name'))).toEqual(['pc-1', 'PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?ip=10.0.0.1'))).toEqual(['PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts?name=%25'))).toEqual([]);
      const nf = await request(app).get('/api/inventory/hosts?name=PC&ip=10.0.0.&fqdn=example&q=pc-9&facets=true');
      expect(names(nf)).toEqual(['PC-9']);
      expect(nf.body.filters).toMatchObject({ name: 'PC', ip: '10.0.0.', fqdn: 'example', q: 'pc-9' });
      expect(nf.body.facets.state).toEqual({ online: 0, offline: 1, unknown: 0 });
      const res = await request(app).get('/api/inventory/hosts?state=online&os=windows&seen_within=7D&facets=true&sort=last_seen&dir=desc');
      expect(res.status).toBe(200);
      expect(names(res)).toEqual(['PC-10']);
      expect(res.body.meta).toMatchObject({ count: 1 });
      expect(res.body.filters).toMatchObject({ state: 'online', os: 'windows', seen_within: '7d', not_seen_for: null, sort: 'last_seen', dir: 'desc', waiting: false });
      expect(res.body.facets).toEqual({ tags: [], untagged: 1,
        state: { online: 1, offline: 0, unknown: 0 }, os: { windows: 1, linux: 0, mac: 0, other: 0 },
        remote: { yes: 1, no: 0, unknown: 0 }, agent: [{ version: '7.9', count: 1 }],
      });
      expect(res.body.data[0]).toMatchObject({ agentVersion: '7.9', groupPath: 'Servers' });
    } finally {
      await store.close();
    }
  });

  it('waiting=true lists the hosts the request queue waits for; 400 without a queue', async () => {
    const withQueue = await seeded();
    const sync = new InventorySync(withQueue.store, noopSource, { config: { pageDelayMs: 0 }, log: () => undefined });
    sync.setWatchedHosts(async () => [withQueue.hosts[1]._id, withQueue.hosts[3].specifics.endpointId as string, 'unknown-host']);
    const app = express();
    registerInventoryRoutes(app, { store: withQueue.store, sync });
    try {
      const res = await request(app).get('/api/inventory/hosts?waiting=true&sort=name');
      expect(names(res)).toEqual(['pc-1', 'PC-9']);
      expect(res.body.filters.waiting).toBe(true);
      const none = await request(withQueue.app).get('/api/inventory/hosts?waiting=true');
      expect(none.status).toBe(400);
      expect(none.body.error).toMatch(/waiting is not available/);
    } finally {
      await withQueue.store.close();
    }
  });

  it('rejects invalid values with 400 and a clear message, logged like every error response', async () => {
    const { app, store, lines } = await seeded();
    try {
      const bad: Array<[string, RegExp]> = [
        ['sort=ram', /sort must be one of name, fqdn, ip, os, group, user, online, last_seen, agent, remote/],
        ['sort=name;DROP TABLE endpoints', /sort must be one of/],
        ['sort=name&sort=ip', /sort must be one of/],
        ['dir=up', /dir must be one of asc, desc/],
        ['state=maybe', /state must be one of online, offline, unknown/],
        ['seen_within=7', /seen_within must be a duration like 24h or 7d/],
        ['seen_within=0h', /seen_within must be a duration/],
        ['not_seen_for=4000d', /not_seen_for must be a duration/],
        ['not_seen_for=1w', /not_seen_for must be a duration/],
        ['details=yes', /details must be one of ok, failed, pending/],
        ['waiting=false', /waiting must be one of true, 1/],
        ['facets=maybe', /facets must be one of true, false, 1, 0/], ['facets=online', /facets must be one of/],
        [`group=${'g'.repeat(257)}`, /group must be at most 256 characters/],
        ['user=a&user=b', /user must be given once/],
        ['os=beos', /os must be one of windows, linux, mac, other/],
        ['remote=maybe', /remote must be one of yes, no/], ['remote=true', /remote must be one of yes, no/],
        ['remote=yes&remote=no', /remote must be one of yes, no/],
        [`agent=${'7'.repeat(257)}`, /agent must be at most 256 characters/],
        ['agent=7.9&agent=7.10', /agent must be given once/],
        [`name=${'n'.repeat(257)}`, /name must be at most 256 characters/], ['name=a&name=b', /name must be given once/],
        [`fqdn=${'f'.repeat(257)}`, /fqdn must be at most 256 characters/], ['fqdn=a&fqdn=b', /fqdn must be given once/],
        [`ip=${'1'.repeat(257)}`, /ip must be at most 256 characters/], ['ip=1&ip=2', /ip must be given once/],
      ];
      for (const [qs, msg] of bad) {
        const res = await request(app).get(`/api/inventory/hosts?${qs}`);
        expect([qs, res.status]).toEqual([qs, 400]);
        expect(res.body.error).toMatch(msg);
      }
      // One console line per error response (identical ones within a minute are summed up)
      for (const msg of [/sort must be one of/, /dir must be one of/, /seen_within must be a duration/, /details must be one of/, /user must be given once/]) {
        expect(lines.some(l => /400/.test(l) && msg.test(l))).toBe(true);
      }
      // The rows are still there: nothing in a parameter reaches the SQL text
      expect((await request(app).get('/api/inventory/hosts')).body.meta).toMatchObject({ count: 4 });
    } finally {
      await store.close();
    }
  });

  it('callers without the new parameters get the same rows in the same order', async () => {
    const { app, store } = await seeded();
    try {
      // request form suggestions (per_page=25&q=...) and the exact-match lookup: relevance, then online first, then name
      expect(names(await request(app).get('/api/inventory/hosts?per_page=25&q=pc'))).toEqual(['pc-1', 'PC-10', 'PC-9', 'PC-2']);
      expect(names(await request(app).get('/api/inventory/hosts?per_page=25&q=pc-1'))).toEqual(['pc-1', 'PC-10']);
      expect(names(await request(app).get('/api/inventory/hosts'))).toEqual(['pc-1', 'PC-10', 'PC-9', 'PC-2']);
      expect(names(await request(app).get('/api/inventory/hosts?online=false'))).toEqual(['PC-9']);
    } finally {
      await store.close();
    }
  });

  it('parses durations', () => {
    expect(durationParam('24h', 'x')).toBe(86_400_000);
    expect(durationParam('7d', 'x')).toBe(7 * 86_400_000);
    expect(durationParam(' 1H ', 'x')).toBe(3_600_000);
    expect(durationParam('3650d', 'x')).toBe(3650 * 86_400_000);
    expect(durationParam(undefined, 'x')).toBeNull();
    expect(durationParam('', 'x')).toBeNull();
    expect(() => durationParam('3651d', 'x')).toThrow(/x must be a duration/);
    expect(() => durationParam(['1d'], 'x')).toThrow(/x must be a duration/);
  });
});
