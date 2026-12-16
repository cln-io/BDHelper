/**
 * MCP tag questions over a real in-memory inventory (no console): list_tags (catalogue with host counts, type and
 * name filters, paging, freshness, dashboard links) and list_hosts { tag, group } (name / id resolution,
 * tag_not_found / ambiguous_tag, combination with state, tag names on rows). Read only. Every id and name is invented.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { InventoryStore, type TagInput } from '../../src/inventory/store';
import type { McpDeps } from '../../src/mcp/deps';
import { pe } from '../inventory/helpers';

let keys: Keys;
let token: string;
let lines: string[];
const spies: jest.SpyInstance[] = [];

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa);
});
afterAll(() => { keys.server.close(); });
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

async function call(deps: Omit<McpDeps, 'config'>, name: string, args: Record<string, unknown> = {}) {
  const { app } = makeApp(baseEnv(keys), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

const T = (n: number): string => `7b${String(n).padStart(22, '0')}`;
const SEEN = '2026-12-09T08:00:00.000Z';
const tag = (n: number, name: string, type: number | null = 0, description: string | null = null): TagInput =>
  ({ id: T(n), name, type, description, created: null, lastModified: null });

async function fleet(opts: { catalogue?: boolean } = {}) {
  const store = new InventoryStore(':memory:', { presence: { enabled: false } });
  const a = pe('WS-0001', { gzTagIds: [T(1), T(2)], isOnline: true });
  const b = pe('WS-0002', { gzTagIds: [T(1)], isOnline: false });
  const c = pe('LT-0003', { gzTagIds: [T(1), T(9)], isOnline: true });
  const d = pe('SRV-0004', { isOnline: true });
  await store.upsertRecords([a, b, c, d], SEEN);
  await store.saveDetails(a._id, { users: [], groupPath: 'Finance Desktops', data: {} }, SEEN);
  await store.saveDetails(c._id, { users: [], groupPath: 'Finance Laptops', data: {} }, SEEN);
  await store.saveDetails(d._id, { users: [], groupPath: 'Servers', data: {} }, SEEN);
  if (opts.catalogue !== false) {
    await store.saveTagCatalogue([
      tag(1, 'Finance', 0, 'Finance department'), tag(2, 'Laptops', 1), tag(3, 'Unused tag', 0),
      tag(4, 'Kiosk', 0), tag(5, 'kiosk', 1),
    ], SEEN, true);
    await store.claim('tags', 'test', SEEN, SEEN);
    await store.release('tags', 'test', { ok: true, at: '2026-12-09T08:10:00.000Z' });
  }
  await store.claim('endpoints', 'test', SEEN, SEEN);
  await store.release('endpoints', 'test', { ok: true, at: '2026-12-09T08:05:00.000Z' });
  const deps: Omit<McpDeps, 'config'> = { inventory: { store, status: async () => ({ stale: false, lastSyncAt: '2026-12-09T08:05:00.000Z' }) } };
  return { store, deps, ids: { a: a._id, b: b._id, c: c._id, d: d._id } };
}

describe('list_tags', () => {
  test('catalogue with host counts, most used first; type and name filters; freshness; links to the filtered host list', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_tags', {});
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({
      total: 5, returned: 5, truncated: false, page: 1, limit: 25,
      summary: { catalogueTags: 5, hostsTotal: 4, hostsTagged: 3, hostsUntagged: 1, unknownTagIds: 1 },
      catalogueRefreshedAt: '2026-12-09T08:10:00.000Z', hostTagsAsOf: '2026-12-09T08:05:00.000Z',
    });
    expect(r.json.items[0]).toEqual({
      name: 'Finance', id: T(1), type: 'Custom', hosts: 3, online: 2, offline: 1, description: 'Finance department',
      dashboardUrl: `https://bdhelper.example.test/dashboard/hosts?tag=${T(1)}`,
    });
    expect(r.json.items[1]).toMatchObject({ name: 'Laptops', type: 'Automatic', hosts: 1 });
    expect(r.json.items.slice(2).map((t: any) => t.hosts)).toEqual([0, 0, 0]);

    const auto = await call(deps, 'list_tags', { type: 'automatic' });
    expect(auto.json.items.map((t: any) => t.name)).toEqual(['Laptops', 'kiosk']);
    const named = await call(deps, 'list_tags', { query: 'FIN' });
    expect(named.json.items.map((t: any) => t.name)).toEqual(['Finance']);
  });

  test('paging: next names the call; limit clamped to 100', async () => {
    const { deps } = await fleet();
    const p1 = await call(deps, 'list_tags', { limit: 2 });
    expect(p1.json).toMatchObject({ total: 5, returned: 2, truncated: true, next: 'list_tags with the same arguments and page 2' });
    const p3 = await call(deps, 'list_tags', { limit: 2, page: 3 });
    expect(p3.json).toMatchObject({ returned: 1, truncated: false });
    expect(p3.json.next).toBeUndefined();
    const big = await call(deps, 'list_tags', { limit: 500 });
    expect(big.json.limit).toBe(100);
  });

  test('empty catalogue: a note and null freshness, no error', async () => {
    const { deps } = await fleet({ catalogue: false });
    const r = await call(deps, 'list_tags', {});
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ total: 0, catalogueRefreshedAt: null, summary: { catalogueTags: 0, unknownTagIds: 3 } });
    expect(r.json.note).toContain('catalogue is empty');
  });

  test('without an inventory: unavailable', async () => {
    const r = await call({}, 'list_tags', {});
    expect(r.json).toMatchObject({ error: 'unavailable' });
  });
});

describe('list_hosts { tag, group }', () => {
  test('tag by exact name (case-insensitive): every host with it, total, resolved tag, freshness, tag names on rows', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: 'finance' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({
      total: 3, returned: 3,
      tag: { id: T(1), name: 'Finance', type: 'Custom', dashboardUrl: `https://bdhelper.example.test/dashboard/hosts?tag=${T(1)}` },
      catalogueRefreshedAt: '2026-12-09T08:10:00.000Z', hostTagsAsOf: '2026-12-09T08:05:00.000Z',
    });
    expect(r.json.items.map((h: any) => h.host).sort()).toEqual(['LT-0003', 'WS-0001', 'WS-0002']);
    const ws1 = r.json.items.find((h: any) => h.host === 'WS-0001');
    expect(ws1.tags).toEqual(['Finance', 'Laptops']);
    // An id the catalogue lacks is shown as the id
    expect(r.json.items.find((h: any) => h.host === 'LT-0003').tags).toEqual(['Finance', T(9)]);
  });

  test('how many online hosts have the tag: state + limit 1 → total', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: 'Finance', state: 'online', limit: 1 });
    expect(r.json).toMatchObject({ total: 2, returned: 1, truncated: true });
  });

  test('tag by id, also an id the catalogue lacks', async () => {
    const { deps } = await fleet();
    const byId = await call(deps, 'list_hosts', { tag: T(2) });
    expect(byId.json).toMatchObject({ total: 1, tag: { name: 'Laptops', type: 'Automatic' } });
    const unknown = await call(deps, 'list_hosts', { tag: T(9) });
    expect(unknown.json).toMatchObject({ total: 1, tag: { id: T(9), name: null, type: null } });
    expect(unknown.json.items[0].host).toBe('LT-0003');
  });

  test('a blank tag is invalid_argument, never a silently dropped filter', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: '  ', limit: 1 });
    expect(r.json).toMatchObject({ error: 'invalid_argument' });
  });

  test('an id hosts carry wins over a catalogue tag named like that id', async () => {
    const { store, deps } = await fleet();
    await store.saveTagCatalogue([tag(6, T(9), 0)], '2026-12-09T09:00:00.000Z', false);
    const r = await call(deps, 'list_hosts', { tag: T(9) });
    expect(r.json).toMatchObject({ total: 1, tag: { id: T(9), name: null } });
  });

  test('tag with no host: total 0, not an error', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: 'Unused tag' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ total: 0, returned: 0, tag: { name: 'Unused tag' } });
  });

  test('unknown name: tag_not_found with suggestions, logged without the argument', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: 'Fin' });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'tag_not_found', retryable: false, detail: { suggestions: [{ name: 'Finance', id: T(1) }] } });
    const none = await call(deps, 'list_hosts', { tag: 'zzz-nothing' });
    expect(none.json.detail).toMatchObject({ suggestions: [], hint: expect.stringContaining('list_tags') });
    const logged = lines.filter(l => l.startsWith('[mcp] tool list_hosts failed (tag_not_found)'));
    expect(logged.length).toBe(2);
    expect(logged.join('\n')).not.toContain('zzz-nothing');
  });

  test('two tags with one name: ambiguous_tag with candidates; the id then works', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', { tag: 'KIOSK' });
    expect(r.json).toMatchObject({ error: 'ambiguous_tag', detail: { candidates: [{ id: T(4), type: 'Custom' }, { id: T(5), type: 'Automatic' }] } });
    const ok = await call(deps, 'list_hosts', { tag: T(5) });
    expect(ok.json).toMatchObject({ total: 0, tag: { name: 'kiosk' } });
  });

  test('empty catalogue: tag_not_found says so', async () => {
    const { deps } = await fleet({ catalogue: false });
    const r = await call(deps, 'list_hosts', { tag: 'Finance' });
    expect(r.json).toMatchObject({ error: 'tag_not_found' });
    expect(r.json.message).toContain('catalogue is empty');
  });

  test('group: path prefix, case-insensitive; combines with tag and state; a miss carries a hint', async () => {
    const { deps } = await fleet();
    const g = await call(deps, 'list_hosts', { group: 'finance' });
    expect(g.json).toMatchObject({ total: 2, group: 'finance' });
    expect(g.json.items.map((h: any) => h.group).sort()).toEqual(['Finance Desktops', 'Finance Laptops']);
    const both = await call(deps, 'list_hosts', { group: 'Finance', tag: 'Laptops' });
    expect(both.json).toMatchObject({ total: 1 });
    expect(both.json.items[0].host).toBe('WS-0001');
    const miss = await call(deps, 'list_hosts', { group: 'Desktops' });
    expect(miss.json.hint).toContain('start of the host\'s group name');
    expect(miss.json).toMatchObject({ total: 0 });
  });

  test('without tag / group the answer has no tag block (unchanged shape)', async () => {
    const { deps } = await fleet();
    const r = await call(deps, 'list_hosts', {});
    expect(r.json.total).toBe(4);
    expect(r.json.tag).toBeUndefined();
    expect(r.json.catalogueRefreshedAt).toBeUndefined();
  });
});
