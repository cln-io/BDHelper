/**
 * Adaptive, persistent window size of the activity readers (full-history walk and backfill): a dense day shrinks the
 * window once and it stays small across runs (no re-halving from 24 h every run), sparse days grow it back, a restart
 * keeps the size, no run is spent on refusals alone twice in a row for the same range, refused calls count against
 * the budget and show apart from pages in the log. Invented fixtures only.
 */
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync, activityLaneStatus } from '../../src/dashboard/activity-sync.js';
import { TARGET_WINDOW_ROWS, WINDOW_CEILING_RUNS, newSizer, nextSizer } from '../../src/dashboard/activity.js';
import type { ActivityFilter } from '../../src/types/index.js';
import { DAY, FakeActivity, ZONE, rec } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');
const H = 3_600_000;

/** Records every call's window and whether it was refused. */
class Recording extends FakeActivity {
  log: Array<{ from: number; to: number; refused: boolean; limit: number }> = [];
  async listActivity(f: ActivityFilter) {
    const w = { from: Date.parse(f.createdMin), to: Date.parse(f.createdMax) + 1000, limit: f.limit ?? 100 };
    try {
      const r = await super.listActivity(f);
      this.log.push({ ...w, refused: false });
      return r;
    } catch (e) {
      this.log.push({ ...w, refused: true });
      throw e;
    }
  }
}

describe('nextSizer', () => {
  const MIN = 1000, MAX = 90 * DAY;

  it('refused: half, and that span becomes the ceiling', () => {
    const s = nextSizer(newSizer(DAY), null, MIN, MAX);
    expect(s).toEqual({ spanMs: DAY / 2, ceilingMs: DAY, okStreak: 0, maxOkRows: 0, refusedStreak: 1 });
    // refused again in a row: a quarter, then an eighth
    expect(nextSizer(s, null, MIN, MAX).spanMs).toBe(DAY / 8);
    expect(nextSizer(nextSizer(s, null, MIN, MAX), null, MIN, MAX).spanMs).toBe(DAY / 64);
  });

  it('answered: sized to about TARGET_WINDOW_ROWS at the same density (a quarter to double), empty doubles', () => {
    expect(nextSizer(newSizer(DAY), TARGET_WINDOW_ROWS * 4, MIN, MAX).spanMs).toBe(DAY / 4);
    expect(nextSizer(newSizer(DAY), TARGET_WINDOW_ROWS * 40, MIN, MAX).spanMs).toBe(DAY / 4); // at most a quarter per step
    expect(nextSizer(newSizer(DAY), TARGET_WINDOW_ROWS / 2, MIN, MAX).spanMs).toBe(2 * DAY);
    expect(nextSizer(newSizer(DAY), 0, MIN, MAX).spanMs).toBe(2 * DAY);
    expect(nextSizer(newSizer(60 * DAY), 0, MIN, MAX).spanMs).toBe(MAX);
    expect(nextSizer(newSizer(1000), null, MIN, MAX).spanMs).toBe(1000);
    expect(nextSizer(newSizer(DAY), 500, MIN, MAX).maxOkRows).toBe(500);
  });

  it(`stays below the refused span until ${WINDOW_CEILING_RUNS} windows in a row were answered, then grows past it`, () => {
    let s = nextSizer(newSizer(8 * H), null, MIN, MAX); // refused at 8 h → 4 h, ceiling 8 h
    for (let i = 1; i < WINDOW_CEILING_RUNS; i++) {
      s = nextSizer(s, 10, MIN, MAX);
      expect(s.spanMs).toBeLessThanOrEqual(6 * H);
    }
    s = nextSizer(s, 10, MIN, MAX);
    expect(s.ceilingMs).toBeNull();
    s = nextSizer(s, 10, MIN, MAX);
    expect(s.spanMs).toBeGreaterThan(8 * H);
  });
});

describe('the full-history walk sizes its windows from the console and keeps the size', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  function setup(c: FakeActivity, now: { t: number }, logs: string[] = []) {
    return new ActivitySync(store, c, {
      intervalSec: 300, backfillDays: 10, retentionDays: 0, sessionLogs: false, maxPages: 20, pageSize: 100, zone: ZONE,
      fullHistory: true, historyFloor: null, historyEmptyDays: 730, historyPages: 10,
      now: () => now.t, log: m => logs.push(m), error: () => undefined,
    });
  }

  /** Sparse days, then a dense day (1,500 records in 12 h), then sparse days again (going back in time). */
  function denseHistory(c: FakeActivity): void {
    for (let d = 0; d < 10; d++) c.records.push(rec(NOW - d * DAY - H));
    for (let d = 11; d < 40; d++) for (let k = 0; k < 4; k++) c.records.push(rec(NOW - d * DAY + k * H));
    const dense = NOW - 40 * DAY;
    for (let i = 0; i < 1500; i++) c.records.push(rec(dense + Math.floor(i * (12 * H / 1500))));
    for (let d = 41; d < 120; d++) for (let k = 0; k < 4; k++) c.records.push(rec(NOW - d * DAY + k * H));
    c.limit = 400; // the console's result limit
  }

  it('a dense day: the window shrinks once, stays small across runs, grows back on sparse days; everything read', async () => {
    const c = new Recording();
    denseHistory(c);
    const now = { t: NOW };
    const logs: string[] = [];
    const s = setup(c, now, logs);
    const perRun: Array<{ calls: number; refused: number }> = [];
    for (let i = 0; i < 80 && (await store.getLane()).history?.state !== 'complete'; i++) {
      const before = c.log.length;
      await s.runOnce();
      const calls = c.log.slice(before).filter(x => x.limit !== 1); // the start probe (limit 1) is bounded on its own
      perRun.push({ calls: calls.length, refused: calls.filter(x => x.refused).length });
      now.t += 60_000;
    }
    const h = (await store.getLane()).history!;
    expect(h.state).toBe('complete');
    expect((await store.counts()).records).toBe(c.records.length);
    // the dense day costs a few refusals in all, not a cascade from 24 h in every run
    const refusedTotal = perRun.reduce((a, r) => a + r.refused, 0);
    // entering the dense day from 90-day sparse windows costs a handful of refusals once; later runs keep the small size
    expect(refusedTotal).toBeLessThanOrEqual(10);
    expect(perRun.filter(r => r.refused > 0).length).toBeLessThanOrEqual(3);
    // no two runs in a row spent only on refusals
    for (let i = 1; i < perRun.length; i++) {
      expect(perRun[i - 1].calls > 0 && perRun[i - 1].refused === perRun[i - 1].calls && perRun[i].calls > 0 && perRun[i].refused === perRun[i].calls).toBe(false);
    }
    // after the dense day the window grew back (sparse days are read in large windows again)
    expect(h.sizer!.spanMs).toBeGreaterThan(5 * DAY);
    expect(h.sizer!.maxOkRows).toBeLessThanOrEqual(400);
    // log: calls, pages read and refusals apart; the window size; no row contents
    expect(logs.some(l => /^\[activity\] full history: \d+ call\(s\) \(\d+ page\(s\) read, [1-9]\d* refused as too large\), \d+ older record\(s\), read back to \d{4}-\d{2}-\d{2} \(window [\d.]+ (h|min|s)\)$/.test(l))).toBe(true);
    expect(logs.join('\n')).not.toMatch(/alice|bob|10\.0\.0\./);
  });

  it('a refused window is remembered: the next run starts with the smaller size, not 24 h again', async () => {
    const c = new Recording();
    denseHistory(c);
    const now = { t: NOW };
    const s = setup(c, now);
    let sawRefusal = -1;
    for (let i = 0; i < 80 && (await store.getLane()).history?.state !== 'complete'; i++) {
      const before = c.log.length;
      await s.runOnce();
      now.t += 60_000;
      const run = c.log.slice(before).filter(x => x.limit !== 1);
      if (sawRefusal < 0 && run.some(x => x.refused)) {
        sawRefusal = i;
        const last = run.filter(x => x.refused).pop()!;
        const stored = (await store.getLane()).history!.sizer!.spanMs;
        expect(stored).toBeLessThan(last.to - last.from); // the smaller size is stored
        // next run: its first history window is no larger than the stored size
        const b2 = c.log.length;
        await s.runOnce();
        now.t += 60_000;
        const hist = c.log.slice(b2).filter(x => x.from < NOW - 11 * DAY && x.limit !== 1);
        expect(hist[0].to - hist[0].from).toBeLessThanOrEqual(stored);
      }
    }
    expect(sawRefusal).toBeGreaterThanOrEqual(0);
  });

  it('a restart in the middle keeps the window size', async () => {
    const c = new Recording();
    denseHistory(c);
    const now = { t: NOW };
    const a = setup(c, now);
    for (let i = 0; i < 3; i++) { await a.runOnce(); now.t += 60_000; }
    const mid = (await store.getLane()).history!;
    expect(mid.state).toBe('running');
    const b = setup(c, now); // a new process, same database
    const before = c.log.length;
    await b.runOnce();
    const first = c.log.slice(before).find(x => x.to <= mid.beforeMs + 1000 && x.limit !== 1)!;
    expect(first.to - first.from).toBeLessThanOrEqual(mid.sizer!.spanMs);
    const st = await activityLaneStatus(store, 300, false, now.t);
    expect(st.history!.windowHours).toBeGreaterThan(0);
  });
});

describe('the backfill reader keeps its window size too', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  it('a dense day in the 30-day backfill: few refusals in all, size stored, everything read', async () => {
    const c = new Recording();
    for (let d = 1; d < 30; d++) for (let k = 0; k < 3; k++) c.records.push(rec(NOW - d * DAY + k * H));
    for (let i = 0; i < 2000; i++) c.records.push(rec(NOW - 20 * DAY + Math.floor(i * (8 * H / 2000))));
    c.limit = 500;
    const now = { t: NOW };
    const s = new ActivitySync(store, c, {
      intervalSec: 300, backfillDays: 30, retentionDays: 0, sessionLogs: false, maxPages: 8, pageSize: 100, zone: ZONE, fullHistory: false,
      now: () => now.t, log: () => undefined, error: () => undefined,
    });
    for (let i = 0; i < 60 && ((await store.getLane()).backlog || i === 0); i++) { await s.runOnce(); now.t += 15_000; }
    expect((await store.getLane()).backlog).toBe(false);
    expect((await store.counts()).records).toBe(c.records.length);
    expect(c.log.filter(x => x.refused).length).toBeLessThanOrEqual(5);
    const l = await store.getLane();
    expect(l.forwardSizer).not.toBeNull();
    expect((await activityLaneStatus(store, 300, false, now.t)).windows!.backfillWindowHours).toBeGreaterThan(0);
  });
});
