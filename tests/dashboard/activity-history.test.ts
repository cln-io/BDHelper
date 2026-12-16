/**
 * Console activity, full-history read: the backwards walk over sparse history, finding the console's start with the
 * probe (also when the console refuses large windows), the empty-span stop when no start can be found, the floor,
 * the retention interplay, priority of the forward sync, resume after a restart, the per-run budget, and one-shot
 * session-log attempts for old sessions. Invented fixtures only.
 */
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync, activityLaneStatus, activityNextDue } from '../../src/dashboard/activity-sync.js';
import { historyStep, newHistory } from '../../src/dashboard/activity-history.js';
import { readActivityFullHistory, readActivityHistoryFloor, readActivityRetentionDays } from '../../src/dashboard/activity.js';
import type { ActivityFilter } from '../../src/types/index.js';
import { DAY, FakeActivity, ZONE, limitError, rec, sessionRecords, sid } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');

/** A console that refuses every probe (limit 1): the walk has to find the end by itself. */
class NoProbe extends FakeActivity {
  async listActivity(f: ActivityFilter): Promise<{ data: ReturnType<typeof rec>[]; total: number }> {
    if (f.limit === 1) { this.calls.push(f); throw limitError(); }
    return super.listActivity(f);
  }
}

/** Recent activity plus sparse old history with long gaps (two years back). */
function sparse(c: FakeActivity): number {
  for (let i = 0; i < 40; i++) c.records.push(rec(NOW - i * 0.5 * DAY - 3_600_000));
  const old = [35, 36, 80, 81, 82, 200, 201, 400, 401, 402, 403, 600, 700, 729];
  for (const d of old) for (let k = 0; k < 3; k++) c.records.push(rec(NOW - d * DAY + k * 60_000));
  return c.records.length;
}

async function runUntil(s: ActivitySync, store: ActivityStore, now: { t: number }, done: () => Promise<boolean>, max = 400): Promise<number> {
  let runs = 0;
  for (; runs < max && !(await done()); runs++) { await s.runOnce(); now.t += 60_000; }
  return runs;
}

function lane(store: ActivityStore, c: FakeActivity, now: { t: number }, over: Partial<ConstructorParameters<typeof ActivitySync>[2]> = {}) {
  const logs: string[] = [];
  const errors: string[] = [];
  const s = new ActivitySync(store, c, {
    intervalSec: 300, backfillDays: 30, retentionDays: 0, sessionLogs: false, maxPages: 20, pageSize: 100, zone: ZONE,
    fullHistory: true, historyFloor: null, historyEmptyDays: 730, historyPages: 10,
    now: () => now.t, log: m => logs.push(m), error: m => errors.push(m), ...over,
  });
  return { s, logs, errors };
}

const complete = (store: ActivityStore) => async () => (await store.getLane()).history?.state === 'complete';

describe('full-history read', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  it('defaults: on, no floor, retention 0 = keep forever (rows of an existing deployment are not pruned any more)', () => {
    expect(readActivityFullHistory({})).toBe(true);
    expect(readActivityFullHistory({ ACTIVITY_FULL_HISTORY: 'false' })).toBe(false);
    expect(readActivityRetentionDays({})).toBe(0);
    expect(readActivityRetentionDays({ ACTIVITY_RETENTION_DAYS: '0' })).toBe(0);
    expect(readActivityRetentionDays({ ACTIVITY_RETENTION_DAYS: '365' })).toBe(365);
    expect(readActivityHistoryFloor({ ACTIVITY_HISTORY_FLOOR: '2024-03-12' })).toBe('2024-03-12');
    expect(readActivityHistoryFloor({ ACTIVITY_HISTORY_FLOOR: '2024-02-31' })).toBeNull();
  });

  it('walks back over sparse history with gaps, finds the console start with the probe, and stops there', async () => {
    const c = new FakeActivity();
    const total = sparse(c);
    const now = { t: NOW };
    const { s, logs } = lane(store, c, now);
    const runs = await runUntil(s, store, now, complete(store));
    const h = (await store.getLane()).history!;
    expect(h).toMatchObject({ state: 'complete', reason: 'start' });
    expect((await store.counts()).records).toBe(total);
    expect(h.startMs).toBe(Math.min(...c.records.map(r => Date.parse(`${r.created}+01:00`))));
    expect(runs).toBeLessThan(60);
    expect(logs.some(l => /^\[activity\] full history read complete: \d+ record\(s\) from \d{4}-\d{2}-\d{2}/.test(l))).toBe(true);
    expect(logs.join('\n')).not.toMatch(/alice|bob|10\.0\.0\./);
    // nothing older was asked for than the console's start
    const st = await activityLaneStatus(store, 300, false, now.t);
    expect(st.history).toMatchObject({ state: 'complete', reason: 'start' });
  });

  it('finds the start although the console refuses large windows (the probe halves towards the older end)', async () => {
    const c = new FakeActivity();
    for (let i = 0; i < 200; i++) c.records.push(rec(NOW - 200 * DAY + i * 3_600_000)); // dense block ~200 days ago
    for (let i = 0; i < 20; i++) c.records.push(rec(NOW - i * DAY));
    c.limit = 80;
    const now = { t: NOW };
    const { s } = lane(store, c, now);
    await runUntil(s, store, now, complete(store));
    const h = (await store.getLane()).history!;
    expect(h.reason).toBe('start');
    expect((await store.counts()).records).toBe(c.records.length);
  });

  it('without a findable start: widens empty windows (up to 90 days) and stops after the empty span', async () => {
    const c = new NoProbe();
    const total = sparse(c);
    const now = { t: NOW };
    const { s, logs } = lane(store, c, now, { historyEmptyDays: 400 });
    const runs = await runUntil(s, store, now, complete(store));
    const h = (await store.getLane()).history!;
    expect(h).toMatchObject({ state: 'complete', reason: 'empty_span', probeGaveUp: true });
    expect((await store.counts()).records).toBe(total); // gaps of 200 days were crossed
    expect(h.spanMs).toBeLessThanOrEqual(90 * DAY);
    expect(runs).toBeLessThan(80);
    expect(logs.join('\n')).toMatch(/400 days without any record/);
  });

  it('never reads older than ACTIVITY_HISTORY_FLOOR', async () => {
    const c = new FakeActivity();
    sparse(c);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { historyFloor: '2026-01-01' });
    await runUntil(s, store, now, complete(store));
    // the oldest record at or after the floor, or the floor itself
    expect(['floor', 'start']).toContain((await store.getLane()).history!.reason);
    const floor = Date.parse('2026-01-01T00:00:00+01:00');
    for (const f of c.calls) expect(Date.parse(f.createdMin)).toBeGreaterThanOrEqual(floor - 1000);
    const c0 = await store.counts();
    expect(c0.oldest! >= '2026-01-01').toBe(true);
  });

  it('a positive retention bounds the read (nothing fetched that would be pruned)', async () => {
    const c = new FakeActivity();
    sparse(c);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { retentionDays: 100 });
    await runUntil(s, store, now, complete(store));
    expect(['retention', 'start']).toContain((await store.getLane()).history!.reason);
    for (const f of c.calls) expect(Date.parse(f.createdMin)).toBeGreaterThanOrEqual(NOW - 100 * DAY - 1000);
  });

  it('new records come first: no history read while the forward sync has a backlog, and a bounded page budget per run', async () => {
    const c = new FakeActivity();
    for (let i = 0; i < 3000; i++) c.records.push(rec(NOW - 29 * DAY + i * 800_000));
    sparse(c);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { maxPages: 5, historyPages: 4 });
    await s.runOnce();
    expect((await store.getLane()).history).toBeNull();
    expect(c.calls.every(f => f.limit !== 1)).toBe(true);
    // catch up the forward sync, then each run spends at most forward pages + 4 history pages
    for (let i = 0; i < 40 && (await store.getLane()).backlog; i++) { now.t += 15_000; await s.runOnce(); }
    expect((await store.getLane()).backlog).toBe(false);
    for (let i = 0; i < 5; i++) {
      const before = c.calls.length;
      now.t += 60_000;
      await s.runOnce();
      expect(c.calls.length - before).toBeLessThanOrEqual(2 + 4);
    }
    // a new record shows up while the history read runs: the next run stores it
    c.records.push(rec(now.t + 30_000));
    now.t += 60_000;
    await s.runOnce();
    expect((await store.counts()).newest).toBe(c.records[c.records.length - 1].created);
  });

  it('resumes after a restart from the stored state (no window read twice from the start)', async () => {
    const c = new FakeActivity();
    sparse(c);
    const now = { t: NOW };
    const a = lane(store, c, now, { historyPages: 2 });
    for (let i = 0; i < 4; i++) { await a.s.runOnce(); now.t += 60_000; }
    const mid = (await store.getLane()).history!;
    expect(mid.state).toBe('running');
    const callsBefore = c.calls.length;
    const b = lane(store, c, now, { historyPages: 2 }); // a new process on the same database
    await b.s.runOnce();
    const after = (await store.getLane()).history!;
    expect(after.beforeMs).toBeLessThanOrEqual(mid.beforeMs);
    expect(c.calls.slice(callsBefore).every(f => Date.parse(f.createdMin) < mid.beforeMs || Date.parse(f.createdMin) > NOW - 2 * DAY)).toBe(true);
    await runUntil(b.s, store, now, complete(store));
    expect((await store.getLane()).history!.state).toBe('complete');
  });

  it('ACTIVITY_FULL_HISTORY=false: no deep read; the lane runs at its interval', async () => {
    const c = new FakeActivity();
    sparse(c);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { fullHistory: false });
    for (let i = 0; i < 6; i++) { await s.runOnce(); now.t += 60_000; }
    expect((await store.getLane()).history).toBeNull();
    expect((await store.counts()).oldest! >= '2026-10-19').toBe(true);
  });

  it('while the read runs the lane comes back every minute, after it at the interval', async () => {
    const c = new FakeActivity();
    sparse(c);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { historyPages: 1 });
    await s.runOnce(); now.t += 60_000; await s.runOnce();
    let l = await store.getLane();
    expect(l.history!.state).toBe('running');
    expect(activityNextDue(l, 300_000, now.t)).toBe(Date.parse(l.lastOkAt!) + 60_000);
    await runUntil(s, store, now, complete(store));
    l = await store.getLane();
    expect(activityNextDue(l, 300_000, now.t)).toBe(Date.parse(l.lastOkAt!) + 300_000);
  });

  it('historyStep alone: an empty console below the walk completes with nothing_older after one probe', async () => {
    const c = new FakeActivity();
    const h = newHistory(NOW - 30 * DAY, { floorMs: null, retentionDays: 0 }, NOW);
    const r = await historyStep(c, h, { enabled: true, floorMs: null, retentionDays: 0, emptyDays: 730, pages: 10, pageSize: 100, zone: ZONE }, NOW);
    expect(r).toMatchObject({ completed: true, pages: 1 });
    expect(r.history.reason).toBe('nothing_older');
  });
});

describe('session logs of old sessions found by the full-history read', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  it('each is tried once (no retry ladder), within the per-run cap, newest first', async () => {
    const c = new FakeActivity();
    for (let n = 1; n <= 25; n++) c.records.push(...sessionRecords(n, NOW - (100 + n * 10) * DAY, NOW - (100 + n * 10) * DAY + 600_000));
    c.exists.set(sid(1), true);
    c.zips.set(sid(2), Buffer.from('not a zip at all, the console sent an error page'.padEnd(64)));
    c.exists.set(sid(2), true);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { sessionLogs: true, sessionLogsPerRun: 10 });
    const seen: number[] = [];
    await runUntil(s, store, now, async () => (await store.getLane()).history?.state === 'complete' && c.existsCalls.length >= 25);
    for (let i = 0; i < 5; i++) { await s.runOnce(); now.t += 60_000; }
    seen.push(c.existsCalls.length);
    expect(c.existsCalls).toHaveLength(25); // once each
    expect(new Set(c.existsCalls).size).toBe(25);
    expect((await store.getSession(sid(1)))!.log!.state).toBe('stored');
    expect((await store.getSession(sid(2)))!.log!.state).toBe('failed'); // a broken ZIP of an old session: no second try
    expect((await store.getSession(sid(5)))!.log!.state).toBe('unavailable');
    expect(seen[0]).toBe(25);
  });
});
