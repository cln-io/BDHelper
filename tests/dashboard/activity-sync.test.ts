/**
 * Console activity lane: backfill in windows with a page budget and resume, incremental reads with overlap and
 * dedupe, late records, retention, waiting without a session (never a login), backoff, and the session log state
 * machine (false → retry → true → stored; never → unavailable; broken ZIP → failed). Invented fixtures only.
 */
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync, GIVE_UP_MS, activityLaneStatus, activityNextDue, fetchSessionLog } from '../../src/dashboard/activity-sync.js';
import { DAY, FakeActivity, TRANSCRIPT, ZONE, rec, sessionRecords, sid, zip } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');

function lane(store: ActivityStore, c: FakeActivity, now: { t: number }, over: Partial<ConstructorParameters<typeof ActivitySync>[2]> = {}) {
  const logs: string[] = [];
  const errors: string[] = [];
  const s = new ActivitySync(store, c, {
    intervalSec: 300, backfillDays: 30, retentionDays: 365, sessionLogs: true, maxPages: 20, pageSize: 100, zone: ZONE,
    now: () => now.t, log: m => logs.push(m), error: m => errors.push(m), ...over,
  });
  return { s, logs, errors };
}

describe('ActivitySync ingest', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  it('backfills 30 days in windows, spreads a large backlog over runs, and dedupes overlaps', async () => {
    const c = new FakeActivity();
    for (let i = 0; i < 900; i++) c.records.push(rec(NOW - 29 * DAY + i * 45 * 60_000 / 1.5));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { maxPages: 5 });
    const first = await s.runOnce();
    expect(first).toMatchObject({ ran: true, ok: true, backlog: true, pages: 5 });
    let l = await store.getLane();
    expect(l.backlog).toBe(true);
    expect(activityNextDue(l, 300_000, now.t)).toBe(now.t); // a backlog goes on at the next tick
    for (let i = 0; i < 40 && (await store.getLane()).backlog; i++) { now.t += 15_000; await s.runOnce(); }
    l = await store.getLane();
    expect(l.backlog).toBe(false);
    expect((await store.counts()).records).toBe(c.records.filter(r => String(r.created) <= '2026-11-18T11:00:00').length);
    // a further run re-reads the overlap but stores nothing twice
    now.t += 300_000;
    const again = await s.runOnce();
    expect(again).toMatchObject({ ok: true, inserted: 0 });
  });

  it('picks up records that appear late inside the overlap, and new ones', async () => {
    const c = new FakeActivity();
    c.records.push(rec(NOW - 60_000));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 1 });
    await s.runOnce();
    // written 5 minutes "in the past" after the run: still inside the 15 min overlap
    c.records.push(rec(NOW - 5 * 60_000), rec(NOW + 60_000));
    now.t = NOW + 300_000;
    const r = await s.runOnce();
    expect(r.inserted).toBe(2);
    expect((await store.counts()).records).toBe(3);
  });

  it('halves windows the console refuses and logs counts only (no user names or IPs)', async () => {
    const c = new FakeActivity();
    c.limit = 30;
    for (let i = 0; i < 80; i++) c.records.push(rec(NOW - 2 * DAY + i * 60_000));
    const now = { t: NOW };
    const { s, logs, errors } = lane(store, c, now, { backfillDays: 3, maxPages: 100 });
    const r = await s.runOnce();
    expect(r.ok).toBe(true);
    expect((await store.counts()).records).toBe(80);
    expect(logs.join('\n')).toMatch(/window\(s\) halved/);
    expect([...logs, ...errors].join('\n')).not.toMatch(/alice|bob|10\.0\.0\./);
  });

  it('drops rows past the retention', async () => {
    const c = new FakeActivity();
    c.records.push(rec(NOW - 20 * DAY), rec(NOW - DAY));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { retentionDays: 10, backfillDays: 25, maxPages: 50 });
    await s.runOnce();
    expect((await store.counts()).records).toBe(1);
  });

  it('waits without a session: no console call, no failure counted, one log line', async () => {
    const c = new FakeActivity();
    c.session = false;
    const now = { t: NOW };
    const { s, logs } = lane(store, c, now);
    expect(await s.runOnce()).toMatchObject({ ran: false, waiting: true });
    now.t += 60_000;
    await s.runOnce();
    expect(c.calls).toHaveLength(0);
    const l = await store.getLane();
    expect(l.consecutiveFailures).toBe(0);
    expect(l.waitingSince).not.toBeNull();
    expect(logs.filter(x => x.includes('waits for the next login'))).toHaveLength(1);
    expect((await activityLaneStatus(store, 300, true, now.t)).waitingForSession).toBe(true);
    c.session = true;
    now.t += 60_000;
    expect(await s.runOnce()).toMatchObject({ ran: true, ok: true });
    expect((await store.getLane()).waitingSince).toBeNull();
  });

  it('a console error backs off (30 s doubling) and is logged with the [activity] prefix', async () => {
    const c = new FakeActivity();
    c.listError = new Error('connect ECONNREFUSED 10.0.0.9:443');
    const now = { t: NOW };
    const { s, errors } = lane(store, c, now);
    await s.runOnce();
    let l = await store.getLane();
    expect(l.consecutiveFailures).toBe(1);
    expect(Date.parse(l.nextRunAt!)).toBe(NOW + 30_000);
    now.t += 30_000;
    await s.runOnce();
    l = await store.getLane();
    expect(Date.parse(l.nextRunAt!)).toBe(now.t + 60_000);
    expect(errors.every(e => e.startsWith('[activity]'))).toBe(true);
  });
});

describe('session logs', () => {
  let store: ActivityStore;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  it('false → retried with backoff → true → stored (ZIP + transcript)', async () => {
    const c = new FakeActivity();
    c.records.push(...sessionRecords(1, NOW - 3_600_000, NOW - 1_800_000));
    let ready = false;
    c.exists.set(sid(1), () => ready);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 1 });
    expect((await s.runOnce()).logs).toMatchObject({ not_ready: 1 });
    let row = (await store.getSession(sid(1)))!;
    expect(row.log).toMatchObject({ state: 'pending', attempts: 1 });
    expect(row.log!.nextTryMs).toBe(NOW + 5 * 60_000);
    // not due yet: no console call
    now.t += 60_000;
    await s.runOnce();
    expect(c.existsCalls).toHaveLength(1);
    ready = true;
    now.t = NOW + 6 * 60_000;
    expect((await s.runOnce()).logs).toMatchObject({ stored: 1 });
    row = (await store.getSession(sid(1)))!;
    expect(row.log).toMatchObject({ state: 'stored' });
    const blob = await store.sessionLogBlob(sid(1));
    expect(blob!.transcript).toBe(TRANSCRIPT);
    expect(blob!.zip.readUInt32LE(0)).toBe(0x04034b50);
  });

  it('never there → unavailable once the session ended more than 48 h ago', async () => {
    const c = new FakeActivity();
    c.records.push(...sessionRecords(2, NOW - 5 * DAY, NOW - 5 * DAY + 600_000));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 7 });
    expect((await s.runOnce()).logs).toMatchObject({ unavailable: 1 });
    expect((await store.getSession(sid(2)))!.log!.state).toBe('unavailable');
    now.t += 7 * DAY;
    await s.runOnce();
    expect(c.existsCalls).toHaveLength(1);
  });

  it('a recent session that never gets a log ends unavailable after GIVE_UP_MS, with a bounded number of checks', async () => {
    const c = new FakeActivity();
    c.records.push(...sessionRecords(3, NOW - 600_000, NOW - 60_000));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 1 });
    for (let i = 0; i < 400; i++) { await s.runOnce(); now.t += 15 * 60_000; if ((await store.getSession(sid(3)))!.log!.state !== 'pending') break; }
    expect((await store.getSession(sid(3)))!.log!.state).toBe('unavailable');
    expect(now.t - NOW).toBeGreaterThanOrEqual(GIVE_UP_MS - 15 * 60_000);
    expect(c.existsCalls.length).toBeLessThan(20); // 5 min doubling up to 6 h over 48 h: about 15
  });

  it('open sessions are not asked; they are once they end', async () => {
    const c = new FakeActivity();
    c.records.push(...sessionRecords(4, NOW - 600_000, null));
    c.exists.set(sid(4), true);
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 1 });
    await s.runOnce();
    expect(c.existsCalls).toHaveLength(0);
    c.records.push(sessionRecords(4, NOW - 600_000, NOW + 60_000)[1]);
    now.t += 300_000;
    await s.runOnce();
    expect((await store.getSession(sid(4)))!.log!.state).toBe('stored');
  });

  it('a broken ZIP is retried and given up as failed after 3 tries', async () => {
    const c = new FakeActivity();
    c.records.push(...sessionRecords(5, NOW - 3_600_000, NOW - 1_800_000));
    c.exists.set(sid(5), true);
    c.zips.set(sid(5), Buffer.from('<html>session expired</html>'.padEnd(64)));
    const now = { t: NOW };
    for (let i = 0; i < 3; i++) {
      const r = await fetchSessionLog(c, store, { streamId: sid(5), attempts: 0, errors: i, endedMs: NOW - 1_800_000 }, now.t);
      if (i === 0) await store.addPendingSessionLogs(now.t, DAY); // (row exists from markSessionLog anyway)
      expect(r.outcome).toBe(i < 2 ? 'error' : 'failed');
    }
    expect((await store.getSession(sid(5)))?.log?.state ?? 'failed').toBe('failed');
  });

  it('caps console checks per run and does not starve older sessions', async () => {
    const c = new FakeActivity();
    for (let n = 10; n < 40; n++) c.records.push(...sessionRecords(n, NOW - 3 * 3_600_000 + n * 60_000, NOW - 3 * 3_600_000 + n * 60_000 + 30_000));
    const now = { t: NOW };
    const { s } = lane(store, c, now, { backfillDays: 1, sessionLogsPerRun: 10 });
    await s.runOnce();
    expect(c.existsCalls).toHaveLength(10);
    now.t += 15_000;
    await s.runOnce();
    expect(new Set(c.existsCalls).size).toBe(20);
  });
});
