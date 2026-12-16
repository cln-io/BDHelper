/**
 * Public API hostname index source: item/details mapping (documented payload shapes), the
 * recursive listing with its perPage retry and flat fallback, the lanes over a fake
 * transport (complete sweep prunes, fallback sweep never does, details carry online state
 * that the next sweep keeps), source selection and the index lookup without a console.
 */
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync } from '../../src/inventory/sync.js';
import { createIndexLookup, Inventory, selectInventorySource } from '../../src/inventory/index.js';
import { PublicApiClient, type ApiHttpRequest, type ApiHttpResponse } from '../../src/inventory/public-api-client.js';
import { loggedUserNames, publicApiDetailsToInput, publicApiItemToRow, PublicApiInventorySource } from '../../src/inventory/public-api-source.js';
import type { DeviceResolver } from '../../src/server/device-resolver.js';
import {
  ENDPOINT_LIST_ITEM, fleet, http, INVENTORY_ITEM_NESTED, MANAGED_ENDPOINT_DETAILS, page, rpcError, rpcOf, rpcOk,
} from './public-api-fixtures.js';

const CFG = { baseUrl: 'https://console.corp.example', apiKey: 'test-api-key-123', tlsInsecure: false, timeoutMs: 1000 };

/** A Public API that serves `items` from getNetworkInventoryItems / getEndpointsList and details by id. */
class FakeApi {
  items = fleet(5);
  flatItems = fleet(2, 'ROOT');
  recursive: 'ok' | 'reject-perpage' | 'fail' | 'fail-page-2' = 'ok';
  defaultPerPage = 3;
  details = new Map<string, unknown>();
  seen: ApiHttpRequest[] = [];

  transport = async (req: ApiHttpRequest): Promise<ApiHttpResponse> => {
    this.seen.push(req);
    const { method, params } = rpcOf(req);
    const pageNo = Number(params.page) || 1;
    if (method === 'getNetworkInventoryItems') {
      if (this.recursive === 'fail') return http(500);
      if (this.recursive === 'fail-page-2' && pageNo === 2) return http(500);
      if (this.recursive === 'reject-perpage' && params.perPage !== undefined) return rpcError(-32602, 'Invalid params: perPage');
      const per = typeof params.perPage === 'number' ? params.perPage : this.defaultPerPage;
      return rpcOk(page(this.items.slice((pageNo - 1) * per, pageNo * per), pageNo, per, this.items.length));
    }
    if (method === 'getEndpointsList') {
      const per = Number(params.perPage);
      return rpcOk(page(this.flatItems.slice((pageNo - 1) * per, pageNo * per), pageNo, per, this.flatItems.length));
    }
    if (method === 'getManagedEndpointDetails') {
      const d = this.details.get(String(params.endpointId));
      return d ? rpcOk(d) : rpcError(-32602, 'Invalid params: endpointId');
    }
    return rpcError(-32601, 'Method not found');
  };
}

function setup(cfg: Record<string, unknown> = {}) {
  const api = new FakeApi();
  const client = new PublicApiClient(CFG, { transport: req => api.transport(req), env: {}, minIntervalMs: 0, sleep: async () => undefined, log: () => undefined });
  const source = new PublicApiInventorySource(client, { log: () => undefined });
  const store = new InventoryStore(':memory:');
  const sync = new InventorySync(store, source, { config: { pageSize: 2, pageDelayMs: 0, maxPages: 50, detailsPerSync: 10, ...cfg }, log: () => undefined });
  return { api, client, source, store, sync };
}

describe('Public API mapping', () => {
  it('maps a getEndpointsList item (flattened shape)', () => {
    const row = publicApiItemToRow(ENDPOINT_LIST_ITEM)!;
    expect(row).toMatchObject({
      protectedEntityId: ENDPOINT_LIST_ITEM.id, endpointId: ENDPOINT_LIST_ITEM.id, name: 'WKS-0001', fqdn: 'wks-0001.corp.example',
      ip: '10.20.30.40', os: 'Windows 11 Enterprise', osFamily: 'windows', isManaged: 1, isOnline: null, users: [], preserveLiveState: true,
    });
    expect(JSON.parse(row.raw)).toEqual(ENDPOINT_LIST_ITEM);
  });

  it('maps a recursive inventory item with nested details; skips containers without a name', () => {
    expect(publicApiItemToRow(INVENTORY_ITEM_NESTED)).toMatchObject({ name: 'SRV-DB-01', fqdn: 'srv-db-01.corp.example', ip: '10.20.31.5', osFamily: 'linux', isManaged: 1 });
    expect(publicApiItemToRow({ id: 'c1', type: 4 } as never)).toBeNull();
    expect(publicApiItemToRow({ id: 'x', label: 'Only a label' })).toMatchObject({ name: 'Only a label' });
  });

  it('maps getManagedEndpointDetails to details + live state + users', () => {
    const d = publicApiDetailsToInput(MANAGED_ENDPOINT_DETAILS);
    expect(d.users).toEqual(['CORP\\jdoe', 'jane.smith@corp.example']);
    expect(d.groupPath).toBe('Finance');
    expect(d.live).toEqual({ isOnline: true, lastSync: '2026-11-05T09:12:33', os: 'Windows 11 Enterprise 23H2', ip: '10.20.30.41' });
    expect(d.data).toMatchObject({ source: 'getManagedEndpointDetails', agentVersion: '7.9.12.345', policy: { name: 'Default policy', applied: true }, state: 1, malwareStatus: { infected: false } });
    expect(publicApiDetailsToInput({ id: 'x', state: 2 }).live?.isOnline).toBe(false);
    expect(loggedUserNames([{ userName: 'a' }, 'b', 'b', 7])).toEqual(['a', 'b']);
  });
});

describe('Public API endpoints lane', () => {
  it('walks the recursive listing, upserts every endpoint and prunes after a complete walk', async () => {
    const { api, store, sync } = setup();
    await expect(sync.sweepEndpoints()).resolves.toMatchObject({ ok: true, pages: 3, upserted: 5, partial: false });
    expect((await store.counts()).total).toBe(5);
    expect(rpcOf(api.seen[0]).params).toMatchObject({ page: 1, perPage: 2 });
    api.items = api.items.slice(0, 3);
    await expect(sync.sweepEndpoints()).resolves.toMatchObject({ ok: true, pruned: 2, partial: false });
    expect((await store.counts()).total).toBe(3);
    const st = await sync.getStatus();
    expect(st.source).toBe('public-api');
    expect(st.lanes.endpoints.stats).toMatchObject({ source: 'public-api', mode: 'recursive', apiCalls: 2 });
  });

  it('retries without perPage when the console rejects it (pagesCount from the reply drives the walk)', async () => {
    const { api, store, sync } = setup();
    api.recursive = 'reject-perpage';
    await expect(sync.sweepEndpoints()).resolves.toMatchObject({ ok: true, partial: false, upserted: 5 });
    expect((await store.counts()).total).toBe(5);
    const methods = api.seen.map(r => `${rpcOf(r).method}:${rpcOf(r).params.perPage ?? '-'}`);
    expect(methods).toEqual(['getNetworkInventoryItems:2', 'getNetworkInventoryItems:-', 'getNetworkInventoryItems:-']);
    expect((await sync.getStatus()).lanes.endpoints.stats).toMatchObject({ perPageRejected: true });
  });

  it('falls back to getEndpointsList on a page-1 failure: upsert-only, never prunes', async () => {
    const { api, store, sync } = setup();
    await sync.sweepEndpoints();
    expect((await store.counts()).total).toBe(5);
    api.recursive = 'fail';
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ok: true, partial: true, pruned: 0, upserted: 2 });
    expect(r.reason).toMatch(/flat getEndpointsList fallback/);
    expect((await store.counts()).total).toBe(7);
    expect((await sync.getStatus()).lanes.endpoints.stats).toMatchObject({ mode: 'flat-fallback' });
    // The next sweep tries the recursive listing again
    api.recursive = 'ok';
    await expect(sync.sweepEndpoints()).resolves.toMatchObject({ partial: false, pruned: 2 });
  });

  it('an item that is still listed but no longer maps (no name) keeps its row', async () => {
    const { api, store, sync } = setup();
    await sync.sweepEndpoints();
    api.items = api.items.map((it, i) => (i === 0 ? { id: it.id, type: 5 } : it));
    await expect(sync.sweepEndpoints()).resolves.toMatchObject({ ok: true, partial: false, pruned: 0, upserted: 4 });
    expect(await store.getFull(api.items[0].id)).toMatchObject({ name: 'HOST-0000' });
  });

  it('a failure after page 1 fails the sweep and prunes nothing', async () => {
    const { api, store, sync } = setup();
    await sync.sweepEndpoints();
    api.recursive = 'fail-page-2';
    api.items = api.items.slice(0, 3);
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ok: false, pruned: 0 });
    expect((await store.counts()).total).toBe(5);
  });

  it('401 on page 1 fails the sweep (no fallback, the key is the problem)', async () => {
    const { api, sync } = setup();
    api.transport = async req => { api.seen.push(req); return http(401); };
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ok: false });
    expect(r.error).toMatch(/HTTP 401/);
    expect(api.seen).toHaveLength(1);
  });
});

describe('Public API details lane', () => {
  it('stores users, group and live state; the next sweep keeps the online flag', async () => {
    const { api, store, sync } = setup();
    api.items = [{ ...ENDPOINT_LIST_ITEM }];
    api.details.set(ENDPOINT_LIST_ITEM.id, MANAGED_ENDPOINT_DETAILS);
    await sync.sweepEndpoints();
    await expect(sync.backfillDetails()).resolves.toMatchObject({ ok: true, fetched: 1, failed: 0 });
    let host = await store.getFull(ENDPOINT_LIST_ITEM.id);
    expect(host).toMatchObject({ isOnline: true, lastSync: '2026-11-05T09:12:33', groupPath: 'Finance', users: ['CORP\\jdoe', 'jane.smith@corp.example'], os: 'Windows 11 Enterprise 23H2' });
    const byUser = await store.search({ q: 'jdoe', limit: 10, offset: 0 });
    expect(byUser.rows.map(r => r.protectedEntityId)).toEqual([ENDPOINT_LIST_ITEM.id]);
    await sync.sweepEndpoints();
    host = await store.getFull(ENDPOINT_LIST_ITEM.id);
    expect(host).toMatchObject({ isOnline: true, lastSync: '2026-11-05T09:12:33', users: ['CORP\\jdoe', 'jane.smith@corp.example'] });
  });

  it('-32602 (not a managed endpoint) marks the row without stopping the batch', async () => {
    const { api, store, sync } = setup();
    api.items = fleet(3);
    api.details.set(api.items[2].id, { ...MANAGED_ENDPOINT_DETAILS, id: api.items[2].id });
    await sync.sweepEndpoints();
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      await expect(sync.backfillDetails()).resolves.toMatchObject({ ok: true, fetched: 1, failed: 2 });
      // the console's own refusal text is in the log (the row only says "returned no endpoint")
      expect(warn.mock.calls.filter(c => /^\[inventory\] Public API getManagedEndpointDetails refused .+ as invalid params: .*Invalid params: endpointId/.test(String(c[0])))).toHaveLength(2);
    } finally {
      warn.mockRestore();
    }
    expect((await store.counts()).withDetails).toBe(1);
  });
});

describe('source selection', () => {
  it('auto = public-api when a key is set, else console; explicit modes win', () => {
    expect(selectInventorySource({})).toMatchObject({ mode: 'auto', kind: 'console', problem: null });
    expect(selectInventorySource({ BITDEFENDER_API_KEY: 'k', BITDEFENDER_API_URL: 'https://api.example' })).toMatchObject({ kind: 'public-api', detail: 'Public API api.example (BITDEFENDER_API_KEY)' });
    expect(selectInventorySource({ ENRICHER_BITDEFENDER_API_KEY: 'k', BITDEFENDER_BASE_URL: 'https://c.example' })).toMatchObject({ kind: 'public-api' });
    expect(selectInventorySource({ INVENTORY_SOURCE: 'console', BITDEFENDER_API_KEY: 'k', BITDEFENDER_API_URL: 'https://api.example' })).toMatchObject({ kind: 'console' });
    expect(selectInventorySource({ INVENTORY_SOURCE: 'public-api' })).toMatchObject({ kind: 'public-api', problem: expect.stringMatching(/BITDEFENDER_API_KEY is not set/) });
    expect(selectInventorySource({ BITDEFENDER_API_KEY: 'k' })).toMatchObject({ kind: 'console', problem: expect.stringMatching(/Public API not used/) });
  });

  const fakeResolver = () => {
    const calls: string[] = [];
    const r = {
      useIndex: jest.fn(),
      searchProtectedEntities: async () => { calls.push('search'); return { data: [], total: 0 }; },
      getEntityInfo: async () => { calls.push('info'); return null; },
      getEndpointDetails: async () => null,
    };
    return { r: r as unknown as DeviceResolver, calls };
  };

  it('Inventory runs the Public API source without console credentials and reports it', async () => {
    const { r } = fakeResolver();
    const api = new FakeApi();
    const inv = new Inventory(r, undefined, {
      isConfigured: () => false, autoStart: false, dbPath: ':memory:',
      env: { BITDEFENDER_API_KEY: 'k', BITDEFENDER_API_URL: 'https://api.example' },
      publicApi: { transport: api.transport, minIntervalMs: 0, env: {}, log: () => undefined },
      config: { pageSize: 2, pageDelayMs: 0 },
    });
    try {
      expect(inv.sourceKind).toBe('public-api');
      expect(inv.runnable).toBe(true);
      await inv.sync.sweepEndpoints();
      const st = await inv.getStatus();
      expect(st).toMatchObject({ source: 'public-api', idle: false, sourceDetail: 'Public API api.example (BITDEFENDER_API_KEY)', counts: { total: 5 } });
    } finally {
      await inv.stop();
    }
  });

  it('console source without console credentials stays idle', async () => {
    const { r } = fakeResolver();
    const inv = new Inventory(r, undefined, { isConfigured: () => false, autoStart: false, dbPath: ':memory:', env: {} });
    try {
      expect(inv.sourceKind).toBe('console');
      expect(inv.runnable).toBe(false);
      expect(await inv.getStatus()).toMatchObject({ source: 'console', idle: true });
    } finally {
      await inv.stop();
    }
  });
});

describe('index lookup with a Public API index', () => {
  it('exactOnly: authoritative without a console (source index), confirmed live with one', async () => {
    const { store, sync } = setup();
    await sync.sweepEndpoints();
    const fresh = async () => true;
    const noConsole = createIndexLookup(store, fresh, undefined, () => true);
    await expect(noConsole.resolve('host-0001', { exactOnly: true })).resolves.toMatchObject({ name: 'HOST-0001', matchedBy: 'exact', source: 'index' });
    // Console source semantics are unchanged: no confirm → no exactOnly answer
    await expect(createIndexLookup(store, fresh).resolve('host-0001', { exactOnly: true })).resolves.toBeNull();
    // With a console the candidate is confirmed live (here: the live record does not match → fall through)
    const confirm = jest.fn(async () => null);
    await expect(createIndexLookup(store, fresh, confirm, () => true).resolve('host-0001', { exactOnly: true })).resolves.toBeNull();
    expect(confirm).toHaveBeenCalledWith('host-0001-id');
  });
});
