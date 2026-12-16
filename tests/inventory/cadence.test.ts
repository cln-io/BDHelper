/**
 * Inventory cadence: defaults (hourly sweep, 7-day details TTL), the details lane's per-run
 * budget, the presence lane (live online check of watched hosts: state + transitions only,
 * never bucket samples) and the schedule clamp after an interval change.
 */
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync, readInventoryConfig, type InventorySource } from '../../src/inventory/sync.js';
import type { EntityInfoResult, ProtectedEntityRecord } from '../../src/types/index.js';
import { pe } from './helpers.js';

class FakeConsole implements InventorySource {
  fleet: ProtectedEntityRecord[] = [];
  online = new Map<string, boolean>();
  infoCalls: string[] = [];
  infoFails = new Set<string>();
  onInfo: (() => void) | null = null;

  async listPage(page: number, limit: number) {
    return { data: this.fleet.slice((page - 1) * limit, page * limit), total: this.fleet.length };
  }

  async entityInfo(id: string): Promise<EntityInfoResult | null> {
    this.infoCalls.push(id);
    this.onInfo?.();
    if (this.infoFails.has(id)) throw new Error('rpc down');
    const row = this.fleet.find(r => r._id === id);
    if (!row) return null;
    const isOnline = this.online.get(id) ?? row.specifics.isOnline;
    return { protectedEntity: { ...row, specifics: { ...row.specifics, isOnline, lastSync: '2026-03-02T09:00:00' } } };
  }
}

function setup(config: Record<string, unknown> = {}, now?: () => number, watched?: () => Promise<string[]>) {
  const store = new InventoryStore(':memory:', { presence: { enabled: true, timeZone: 'UTC' } });
  const src = new FakeConsole();
  const logs: string[] = [];
  const sync = new InventorySync(store, src, {
    config: { pageSize: 10, pageDelayMs: 0, maxPages: 50, detailsPerSync: 10, ...config },
    log: m => logs.push(m),
    ...(now ? { now } : {}),
    ...(watched ? { watchedHosts: watched } : {}),
  });
  return { store, src, sync, logs };
}

describe('defaults', () => {
  const keys = ['INVENTORY_REFRESH_MIN', 'INVENTORY_DETAILS_TTL_MIN', 'INVENTORY_DETAILS_BUDGET_SEC', 'INVENTORY_PRESENCE_REFRESH_MIN', 'INVENTORY_PRESENCE_MAX_HOSTS'];
  const saved: Record<string, string | undefined> = {};
  beforeEach(() => keys.forEach(k => { saved[k] = process.env[k]; delete process.env[k]; }));
  afterEach(() => keys.forEach(k => { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }));

  it('sweeps every hour, re-fetches details after 7 days, samples watched hosts every 30 min', () => {
    expect(readInventoryConfig()).toMatchObject({
      refreshMin: 60, detailsRefreshMin: 5, detailsPerSync: 50, detailsTtlMin: 10080, detailsBudgetSec: 120,
      presenceRefreshMin: 30, presenceMaxHosts: 50, pageSize: 100,
    });
  });

  it('reads the variables (presence 0 = off, sweep up to a week)', () => {
    Object.assign(process.env, { INVENTORY_REFRESH_MIN: '60', INVENTORY_PRESENCE_REFRESH_MIN: '0', INVENTORY_DETAILS_BUDGET_SEC: '30' });
    expect(readInventoryConfig()).toMatchObject({ refreshMin: 60, presenceRefreshMin: 0, detailsBudgetSec: 30 });
    process.env.INVENTORY_REFRESH_MIN = '99999';
    expect(readInventoryConfig().refreshMin).toBe(10080);
  });
});

describe('details lane budget', () => {
  it('stops starting calls once INVENTORY_DETAILS_BUDGET_SEC is spent; the rest is due next run', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    const { src, sync, logs } = setup({ detailsPerSync: 10, detailsBudgetSec: 5 }, () => now);
    src.fleet = ['A', 'B', 'C', 'D'].map(n => pe(n));
    await sync.sweepEndpoints();
    src.onInfo = () => { now += 3000; }; // each getEntityInfo "takes" 3 s
    const r = await sync.backfillDetails();
    expect(r).toMatchObject({ ok: true, fetched: 2, budgetHit: true });
    expect(logs.some(l => l.includes('time budget 5s spent, 2 left'))).toBe(true);
    const r2 = await sync.backfillDetails();
    expect(r2).toMatchObject({ fetched: 2 });
    // everything fetched and fresh (7-day TTL): no console call at all
    src.infoCalls = [];
    now += 24 * 3600_000;
    expect(await sync.backfillDetails()).toMatchObject({ fetched: 0, failed: 0 });
    expect(src.infoCalls).toEqual([]);
  });
});

describe('presence lane', () => {
  it('is off without a watch list or with INVENTORY_PRESENCE_REFRESH_MIN=0', async () => {
    expect(setup().sync.laneEnabled('presence')).toBe(false);
    expect(setup({ presenceRefreshMin: 0 }, undefined, async () => ['x']).sync.laneEnabled('presence')).toBe(false);
    expect(setup({}, undefined, async () => []).sync.laneEnabled('presence')).toBe(true);
  });

  it('checks only watched hosts (by id, endpoint id or name), updates state + transitions, never buckets', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    let watch: string[] = [];
    const { store, src, sync, logs } = setup({ presenceMaxHosts: 10 }, () => now, async () => watch);
    const [a, b, c] = src.fleet = [pe('A', { isOnline: false }), pe('B', { isOnline: false }), pe('C')];
    await sync.sweepEndpoints();
    expect((await store.presenceCounts()).buckets).toBe(3);

    // nothing waits: no console call, no log line
    expect(await sync.samplePresence()).toMatchObject({ ran: true, ok: true, watched: 0 });
    expect(src.infoCalls).toEqual([]);

    watch = [a._id, b.specifics.endpointId!, 'unknown-host', 'b'];
    src.online.set(a._id, true);
    now += 30 * 60_000;
    const r = await sync.samplePresence();
    expect(r).toMatchObject({ ok: true, watched: 2, sampled: 2, online: 1, failed: 0 });
    expect(src.infoCalls.sort()).toEqual([a._id, b._id].sort());
    expect(logs.some(l => l.startsWith('[inventory] presence sample: watched=2 sampled=2 online=1'))).toBe(true);
    expect(src.infoCalls).not.toContain(c._id);

    const host = (await store.search({ q: 'A', limit: 5, offset: 0 })).rows.find(h => h.protectedEntityId === a._id)!;
    expect(host).toMatchObject({ isOnline: true, lastSync: '2026-03-02T09:00:00' });
    const d = (await store.presenceData([a._id, b._id], 200));
    // A flipped offline -> online: one more transition, state online; still exactly one bucket sample
    expect(d.get(a._id)!.transitions.map(t => t.online)).toEqual([true, false]);
    expect(d.get(a._id)!.state).toMatchObject({ lastState: true, samples: 1 });
    expect(d.get(a._id)!.buckets.reduce((n, x) => n + x.total, 0)).toBe(1);
    expect(d.get(b._id)!.transitions).toHaveLength(1); // no flip
    expect((await store.presenceCounts()).buckets).toBe(3);
    expect((await sync.getStatus()).lanes.presence).toMatchObject({ enabled: true, lastError: null, rowsSeen: 2 });
  });

  it('works through a long watch list least recently observed first', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    const { src, sync } = setup({ presenceMaxHosts: 2 }, () => now, async () => src.fleet.map(r => r._id));
    src.fleet = ['A', 'B', 'C'].map(n => pe(n));
    await sync.sweepEndpoints();
    now += 60_000;
    await sync.samplePresence();
    now += 60_000;
    await sync.samplePresence();
    // 4 checks over 3 hosts: every host was checked at least once
    expect(new Set(src.infoCalls).size).toBe(3);
  });

  it('a sweep page that started before a targeted observation adds its bucket sample but keeps the newer state', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    const { store, src, sync } = setup({}, () => now, async () => [src.fleet[0]._id]);
    const [a] = src.fleet = [pe('A', { isOnline: false })];
    await sync.sweepEndpoints();
    src.online.set(a._id, true);
    now += 10 * 60_000;
    await sync.samplePresence();
    // a page stamped with an older sweep start still says offline
    await store.upsertRecords([pe('A', { id: a._id, isOnline: false })], new Date(now - 5 * 60_000).toISOString());
    const d = (await store.presenceData([a._id], 200)).get(a._id)!;
    expect(d.state).toMatchObject({ lastState: true, samples: 2 });
    expect(d.transitions.map(t => t.online)).toEqual([true, false]);
    expect(d.buckets.reduce((n, x) => n + x.total, 0)).toBe(2);
  });

  it('a console that fails twice in a row ends the run as failed', async () => {
    const { src, sync } = setup({}, undefined, async () => src.fleet.map(r => r._id));
    src.fleet = ['A', 'B', 'C'].map(n => pe(n));
    await sync.sweepEndpoints();
    src.fleet.forEach(r => src.infoFails.add(r._id));
    expect(await sync.samplePresence()).toMatchObject({ ok: false, sampled: 0, failed: 2, error: 'rpc down' });
  });

  it('a per-host presence failure is a console line even when the run as a whole succeeds', async () => {
    const { src, sync, logs } = setup({}, undefined, async () => src.fleet.map(r => r._id));
    src.fleet = ['A', 'B'].map(n => pe(n));
    await sync.sweepEndpoints();
    src.infoFails.add(src.fleet[1]._id);
    expect(await sync.samplePresence()).toMatchObject({ ok: true, sampled: 1, failed: 1 });
    expect(logs).toContain(`[inventory] presence: online check for B (${src.fleet[1]._id}) failed: rpc down`);
  });

  it('a watch list that throws does not start the lane', async () => {
    const { sync, logs } = setup({}, undefined, async () => { throw new Error('queue db locked'); });
    expect(await sync.samplePresence()).toMatchObject({ ran: false });
    expect(logs.some(l => l.includes('watch list unavailable: queue db locked'))).toBe(true);
  });
});

describe('scheduling', () => {
  it('pulls in a schedule persisted under a longer interval', async () => {
    const now = Date.parse('2026-03-02T08:00:00Z');
    const { store, src, sync } = setup({ refreshMin: 60 }, () => now);
    src.fleet = [pe('A')];
    await sync.sweepEndpoints();
    await store.setNextRun('endpoints', new Date(now + 6 * 3600_000).toISOString()); // written by a 6 h config
    expect(await sync.nextDue('endpoints')).toBe(now + 60 * 60_000);
    await store.setNextRun('endpoints', new Date(now + 30_000).toISOString()); // backoff: kept
    expect(await sync.nextDue('endpoints')).toBe(now + 30_000);
  });

  it('tick starts the details lane on a fresh index, right after the first sweep', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    const { store, src, sync } = setup({ refreshMin: 60, detailsRefreshMin: 5 }, () => now);
    src.fleet = [pe('A'), pe('B')];
    expect(await sync.nextDue('details')).toBe(now); // no schedule, never run: due now
    await sync.tick();
    expect(src.infoCalls).toHaveLength(2);
    expect((await store.counts()).withDetails).toBe(2);
    expect(Date.parse((await store.getState('details')).nextRunAt!)).toBe(now + 5 * 60_000);
    now += 60_000;
    await sync.tick();
    expect(src.infoCalls).toHaveLength(2); // not due again yet
  });

  it('tick runs the presence lane on its own interval', async () => {
    let now = Date.parse('2026-03-02T08:00:00Z');
    const { src, sync } = setup({ refreshMin: 360, presenceRefreshMin: 30, detailsPerSync: 0 }, () => now, async () => [src.fleet[0]._id]);
    src.fleet = [pe('A')];
    await sync.tick(); // sweep (never synced) + first presence run
    expect(src.infoCalls).toHaveLength(1);
    now += 29 * 60_000;
    await sync.tick();
    expect(src.infoCalls).toHaveLength(1);
    now += 2 * 60_000;
    await sync.tick();
    expect(src.infoCalls).toHaveLength(2);
  });
});
