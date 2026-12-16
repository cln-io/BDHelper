/**
 * Hostname index lanes with a fake console: complete sweeps prune, failed / partial
 * sweeps never do, the claim prevents a double run, details backfill + status.
 */
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync, compactDetails, type InventorySource } from '../../src/inventory/sync.js';
import type { EntityInfoResult, ProtectedEntityRecord } from '../../src/types/index.js';
import { pe } from './helpers.js';

class FakeConsole implements InventorySource {
  fleet: ProtectedEntityRecord[] = [];
  failOnPage: number | null = null;
  /** total reported on pages >= 2 (simulates a list that changes mid-walk) */
  laterTotal: number | null = null;
  calls: number[] = [];
  infoCalls: string[] = [];
  gate: Promise<void> | null = null;
  infoFails = new Set<string>();

  async listPage(page: number, limit: number) {
    this.calls.push(page);
    if (this.gate) await this.gate;
    if (this.failOnPage === page) throw new Error(`page ${page} exploded`);
    const total = page >= 2 && this.laterTotal !== null ? this.laterTotal : this.fleet.length;
    return { data: this.fleet.slice((page - 1) * limit, page * limit), total };
  }

  async entityInfo(id: string): Promise<EntityInfoResult | null> {
    this.infoCalls.push(id);
    if (this.infoFails.has(id)) throw new Error('rpc down');
    const row = this.fleet.find(r => r._id === id);
    if (!row) return null;
    return {
      protectedEntity: { ...row, specifics: { ...row.specifics, endpointUsers: { userNames: [`user-${row.name}@corp.example`] } } },
      group: { _id: 'g1', name: 'Workstations' },
      endpoint: { _id: row.specifics.endpointId, productVersion: '7.9.1', assignedTasks: new Array(500).fill('x'.repeat(10)) },
    };
  }
}

/** Poll until `cond` holds (no fixed sleeps: CI load must not flip the outcome). */
async function until(cond: () => boolean | Promise<boolean>, ms: number = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error('condition not met in time');
    await new Promise(r => setTimeout(r, 2));
  }
}

function setup(config: Record<string, unknown> = {}, fakeNow?: () => number) {
  const store = new InventoryStore(':memory:');
  const src = new FakeConsole();
  const logs: string[] = [];
  const sync = new InventorySync(store, src, {
    config: { pageSize: 2, pageDelayMs: 0, maxPages: 50, detailsPerSync: 10, ...config },
    log: m => logs.push(m),
    ...(fakeNow ? { now: fakeNow } : {}),
  });
  return { store, src, sync, logs };
}

describe('endpoints lane (full sweep)', () => {
  it('upserts every page and deletes rows the complete sweep did not list', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A'), pe('B'), pe('C'), pe('D'), pe('E')];
    const r1 = await sync.sweepEndpoints();
    expect(r1).toMatchObject({ ran: true, ok: true, pages: 3, upserted: 5, pruned: 0, partial: false });
    expect(src.calls).toEqual([1, 2, 3]);
    expect((await store.counts()).total).toBe(5);

    src.fleet = src.fleet.filter(r => r.name !== 'C');
    const r2 = await sync.sweepEndpoints();
    expect(r2).toMatchObject({ ok: true, pruned: 1, partial: false });
    expect((await store.search({ limit: 50, offset: 0 })).rows.map(h => h.name)).toEqual(['A', 'B', 'D', 'E']);
    const st = await store.getState('endpoints');
    expect(st).toMatchObject({ rowsSeen: 4, pages: 2, lastError: null, claimOwner: null });
    expect(st.lastOkAt).not.toBeNull();
  });

  it('a failed sweep keeps every row, records the error and keeps last_ok_at', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A'), pe('B'), pe('C'), pe('D')];
    await sync.sweepEndpoints();
    const okAt = (await store.getState('endpoints')).lastOkAt;

    src.fleet = [src.fleet[0]]; // console now lists only A, and page 2 fails
    src.fleet.push(pe('Z'), pe('Y'));
    src.failOnPage = 2;
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ran: true, ok: false, partial: true, pruned: 0, error: 'page 2 exploded' });
    expect((await store.counts()).total).toBe(5); // A-D kept, Z from page 1 added
    expect(await store.getState('endpoints')).toMatchObject({ lastOkAt: okAt, lastError: 'page 2 exploded', claimOwner: null });
  });

  it('an empty page 1 or the page cap never prunes', async () => {
    const { store, src, sync } = setup({ maxPages: 2 });
    src.fleet = [pe('A'), pe('B'), pe('C'), pe('D'), pe('E')];
    const capped = await sync.sweepEndpoints();
    expect(capped).toMatchObject({ ok: true, partial: true, pruned: 0 });
    expect(capped.reason).toMatch(/page cap/);
    expect((await store.counts()).total).toBe(4);

    src.fleet = [];
    const empty = await sync.sweepEndpoints();
    expect(empty).toMatchObject({ ok: true, partial: true, pruned: 0 });
    expect((await store.counts()).total).toBe(4);
  });

  it('a list that changes mid-walk prunes only rows also missing from the previous complete sweep', async () => {
    const { store, src, sync } = setup();
    const [a, b, c, d] = [pe('A'), pe('B'), pe('C'), pe('D')];
    src.fleet = [a, b, c, d];
    await sync.sweepEndpoints();
    await new Promise(r => setTimeout(r, 5));
    // D removed from the console; the walk sees a different total on page 2
    src.fleet = [a, b, c];
    src.laterTotal = 2;
    const r = await sync.sweepEndpoints();
    expect(r.partial).toBe(true);
    expect(r.pruned).toBe(0); // D was seen by the previous complete sweep: kept this time
    expect((await store.counts()).total).toBe(4);
    await new Promise(r2 => setTimeout(r2, 5));
    src.laterTotal = null;
    const r3 = await sync.sweepEndpoints();
    expect(r3).toMatchObject({ partial: false, pruned: 1 });
    expect((await store.counts()).total).toBe(3);
  });

  it('rows with a missing / zero total never prune (extent unknown)', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A'), pe('B'), pe('C')];
    await sync.sweepEndpoints();
    const orig = src.listPage.bind(src);
    src.listPage = async (page, limit) => ({ ...(await orig(page, limit)), total: 0 });
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ok: true, partial: true, pruned: 0 });
    expect(r.reason).toMatch(/extent unknown/);
    expect((await store.counts()).total).toBe(3);
  });

  it('a holder whose claim was taken over stops writing and does not prune', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A'), pe('B'), pe('C'), pe('D')];
    await sync.sweepEndpoints();
    const orig = src.listPage.bind(src);
    src.listPage = async (page, limit) => {
      if (page === 2) {
        // another replica steals the (stale) claim while page 2 is in flight
        await store.claim('endpoints', 'other', new Date().toISOString(), new Date(Date.now() + 60_000).toISOString());
      }
      return orig(page, limit);
    };
    src.fleet = [src.fleet[0], src.fleet[1], pe('NEW')];
    const r = await sync.sweepEndpoints();
    expect(r).toMatchObject({ ok: false, pruned: 0 });
    expect(r.error).toMatch(/taken over/);
    expect((await store.counts()).total).toBe(4); // page 2 (NEW) not written, nothing pruned
    expect((await store.getState('endpoints')).claimOwner).toBe('other');
  });

  it('the claim prevents a double run (in-process and across processes)', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A')];
    let open!: () => void;
    src.gate = new Promise<void>(r => { open = r; });
    const first = sync.runLane('endpoints');
    const second = await sync.runLane('endpoints');
    expect(second).toMatchObject({ ran: false, alreadyRunning: true });

    // A second replica on the same file cannot claim while the first holds the lane
    const other = new InventorySync(store, src, { config: { pageDelayMs: 0 }, log: () => undefined });
    await until(() => src.calls.length === 1); // the first holder has claimed and is on page 1
    expect(await other.sweepEndpoints()).toMatchObject({ ran: false, alreadyRunning: true });
    open();
    expect(await first).toMatchObject({ ran: true, ok: true });
    expect(src.calls).toEqual([1]);
    expect(await other.sweepEndpoints()).toMatchObject({ ran: true, ok: true });
  });
});

describe('details lane', () => {
  it('backfills never-fetched rows, keeps a compact subset and builds user tokens', async () => {
    const { store, src, sync } = setup({ detailsPerSync: 2 });
    src.fleet = [pe('A'), pe('B'), pe('C')];
    await sync.sweepEndpoints();
    const r = await sync.backfillDetails();
    expect(r).toMatchObject({ ran: true, ok: true, fetched: 2, failed: 0 });
    const r2 = await sync.backfillDetails();
    expect(r2).toMatchObject({ fetched: 1 });
    expect(src.infoCalls).toHaveLength(3);
    const full = await store.getFull(src.fleet[0]._id);
    expect(full).toMatchObject({ groupPath: 'Workstations', lastUser: 'user-A@corp.example', details: { agentVersion: '7.9.1', group: { name: 'Workstations' } } });
    expect((full?.details as any).endpoint.assignedTasks).toBeUndefined(); // oversized member dropped
    expect(await store.findByUserToken('user-a')).toEqual([src.fleet[0]._id]);
    expect((await sync.getStatus()).counts.detailsCoveragePct).toBe(100);
  });

  it('records failures per row and stops a batch when the console is down', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A'), pe('B'), pe('C')];
    await sync.sweepEndpoints();
    src.fleet.forEach(r => src.infoFails.add(r._id));
    const r = await sync.backfillDetails();
    expect(r).toMatchObject({ ok: false, fetched: 0, failed: 2, error: 'rpc down' });
    expect(await store.getState('details')).toMatchObject({ lastError: 'rpc down' });
    expect((await store.getFull(src.fleet[0]._id))?.detailsError).toBe('rpc down');
  });

  it('each per-host details error the Hosts panel shows is also a console line', async () => {
    const { src, sync, logs } = setup();
    src.fleet = [pe('A'), pe('B')];
    await sync.sweepEndpoints();
    src.fleet.forEach(r => src.infoFails.add(r._id));
    await sync.backfillDetails();
    expect(logs.filter(l => /^\[inventory\] details for [AB] \(.+\) failed: rpc down$/.test(l))).toHaveLength(2);
  });

  it('compactDetails tolerates a sparse result', () => {
    const c = compactDetails({ protectedEntity: pe('X') });
    expect(c).toMatchObject({ users: [], groupPath: null, data: { group: null, agentVersion: null, policy: null, assignedPolicy: null, features: null, hasLiveSearch: null } });
  });

  it('compactDetails keeps the policy facts, the rule-replaced assignment and the module states (HAR shapes)', () => {
    const inherited = { id: 'aaaaaaaaaaaaaaaaaaaaaaa1', name: 'Workstations', type: 4 };
    const c = compactDetails({
      protectedEntity: {
        ...pe('X'),
        activePolicy: { policyId: 'bbbbbbbbbbbbbbbbbbbbbbb1', policyName: 'Example Rule Policy', enforced: false, confirmed: true, inheritedFrom: { id: null, name: null, type: null }, lastModified: '2026-11-01T10:00:00.000Z', ownerId: 'cccccccccccccccccccccccc', ownerUserName: 'admin@example.test' },
        assignedPolicy: { policyId: 'bbbbbbbbbbbbbbbbbbbbbbb2', policyName: 'Example Group Policy', enforced: true, confirmed: true, inheritedFrom: inherited, lastModified: '2026-10-01T10:00:00.000Z' },
      },
      endpoint: {
        _id: 'dddddddddddddddddddddddd',
        specifics: { hasLiveSearch: true },
        features: {
          edr: { enabled: true, installed: true, registrationStatus: 2 },
          sandbox: { enabled: false, installed: true, registrationStatus: 2 },
          firewall: { enabled: false, installed: false, registrationStatus: 0 },
          // Padding past the 2 KB per-member limit of the endpoint copy, as the real object is
          ...Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`module${i}`, { enabled: false, installed: false, registrationStatus: 0 }])),
        },
      },
    } as unknown as EntityInfoResult);
    expect(c.data.policy).toEqual({ id: 'bbbbbbbbbbbbbbbbbbbbbbb1', name: 'Example Rule Policy', enforced: false, inheritedFrom: null, lastModified: '2026-11-01T10:00:00.000Z', confirmed: true });
    expect(c.data.assignedPolicy).toEqual({ id: 'bbbbbbbbbbbbbbbbbbbbbbb2', name: 'Example Group Policy' });
    expect(c.data.features).toMatchObject({ edr: { installed: true, enabled: true }, sandbox: { installed: true, enabled: false }, firewall: { installed: false, enabled: false } });
    expect(Object.keys(c.data.features as object)).toHaveLength(33);
    expect(c.data.hasLiveSearch).toBe(true);
    expect(JSON.stringify(c.data)).not.toContain('admin@example.test');
    // An inherited policy names the group; the same policy assigned and active is not repeated
    const same = compactDetails({ protectedEntity: { ...pe('Y'), activePolicy: { policyId: 'p1', policyName: 'P', inheritedFrom: inherited, enforced: true }, assignedPolicy: { policyId: 'p1', policyName: 'P' } } } as unknown as EntityInfoResult);
    expect(same.data.policy).toMatchObject({ inheritedFrom: 'Workstations', enforced: true });
    expect(same.data.assignedPolicy).toBeNull();
    // An assigned policy without an id is never reported as different; a small features map is not kept twice
    const partial = compactDetails({
      protectedEntity: { ...pe('Z'), activePolicy: { policyId: 'p1', policyName: 'P' }, assignedPolicy: { policyName: 'P' } },
      endpoint: { _id: 'e1', features: { edr: { enabled: true, installed: true, registrationStatus: 2 } } },
    } as unknown as EntityInfoResult);
    expect(partial.data.assignedPolicy).toBeNull();
    expect(partial.data.features).toEqual({ edr: { installed: true, enabled: true } });
    expect((partial.data.endpoint as Record<string, unknown>).features).toBeUndefined();
  });
});

describe('scheduling and status', () => {
  it('first tick sweeps an empty index, then waits for the interval; failures back off and flag stale', async () => {
    let now = Date.parse('2026-03-01T00:00:00Z');
    const { src, sync } = setup({ refreshMin: 15, detailsRefreshMin: 5 }, () => now);
    src.fleet = [pe('A')];
    await sync.tick();
    expect(src.calls).toEqual([1]);
    await sync.tick();
    expect(src.calls).toEqual([1]); // not due yet

    let st = await sync.getStatus();
    expect(st).toMatchObject({ stale: false, counts: { total: 1, online: 1 } });
    expect(Date.parse(st.lanes.endpoints.nextRunAt!)).toBe(now + 15 * 60_000);

    now += 15 * 60_000;
    src.failOnPage = 1;
    await sync.tick();
    st = await sync.getStatus();
    expect(st.lanes.endpoints.lastError).toBe('page 1 exploded');
    expect(Date.parse(st.lanes.endpoints.nextRunAt!)).toBe(now + 30_000);
    now += 30 * 60_000 + 1;
    expect((await sync.getStatus()).stale).toBe(true);
  });

  it('kick is refused synchronously for a second POST and after stop()', async () => {
    const { src, sync } = setup();
    src.fleet = [pe('A')];
    expect(sync.kick('endpoints').accepted).toBe(true);
    expect(sync.kick('endpoints')).toEqual({ accepted: false, alreadyRunning: true });
    await sync.stop(); // waits for the kicked run
    expect(src.calls).toEqual([1]);
    expect(sync.kick('details')).toEqual({ accepted: false, alreadyRunning: false });
  });

  it('start() after stop() does nothing (a startSync() whose store.ready resolved after the shutdown)', async () => {
    const { store, src, sync, logs } = setup({ enabled: true });
    src.fleet = [pe('A')];
    await sync.stop();
    await store.close();
    sync.start(); // was: the loop ran a tick against the closed store ("sync tick failed: Database is closed" after the test)
    await new Promise(r => setTimeout(r, 20));
    await sync.stop();
    expect(src.calls).toEqual([]);
    expect(logs).toEqual([]);
  });

  it('kick runs a lane now and refuses while it runs', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A')];
    let open!: () => void;
    src.gate = new Promise<void>(r => { open = r; });
    expect(sync.kick('endpoints')).toEqual({ accepted: true, alreadyRunning: false });
    await until(() => sync.isRunning('endpoints'));
    expect(sync.kick('endpoints')).toEqual({ accepted: false, alreadyRunning: true });
    open();
    await until(async () => (await store.getState('endpoints')).lastOkAt !== null && !sync.isRunning('endpoints'));
    expect(src.calls).toEqual([1]);
  });
});
