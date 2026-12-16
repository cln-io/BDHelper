/**
 * Console activity retention safety: ACTIVITY_RETENTION_DAYS=0 (the new default) keeps everything across runs; a
 * positive value still prunes; purgeBefore refuses any cutoff that is not at least a day in the past; invalid and
 * negative values mean keep forever; an activity.db written by the previous image (retention default 365, lane
 * table without the newer columns) keeps all its rows when the new code opens it and runs; the full-history walk
 * never deletes. Invented fixtures only.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import sqlite3 from 'sqlite3';
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync } from '../../src/dashboard/activity-sync.js';
import { readActivityRetentionDays, toActivityRow } from '../../src/dashboard/activity.js';
import { DAY, FakeActivity, ZONE, rec, sessionRecords } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');

function lane(store: ActivityStore, c: FakeActivity, now: { t: number }, retentionDays?: number) {
  const errors: string[] = [];
  const s = new ActivitySync(store, c, {
    intervalSec: 300, backfillDays: 30, ...(retentionDays === undefined ? {} : { retentionDays }), sessionLogs: false, zone: ZONE,
    fullHistory: true, historyFloor: null, historyEmptyDays: 730, now: () => now.t, log: () => undefined, error: m => errors.push(m),
  });
  return { s, errors };
}

describe('activity retention safety', () => {
  let store: ActivityStore;
  let spy: jest.SpyInstance;
  beforeEach(async () => { store = new ActivityStore(':memory:'); await store.ready; spy = jest.spyOn(console, 'error').mockImplementation(() => undefined); });
  afterEach(async () => { spy.mockRestore(); await store.close(); });

  it('invalid, empty, zero and negative values all mean keep forever; a positive value is kept', () => {
    for (const v of [undefined, '', '0', '-5', 'abc', ' ', 'NaN']) expect([v, readActivityRetentionDays(v === undefined ? {} : { ACTIVITY_RETENTION_DAYS: v })]).toEqual([v, 0]);
    expect(readActivityRetentionDays({ ACTIVITY_RETENTION_DAYS: '30' })).toBe(30);
  });

  it('retention 0 purges nothing across several runs with rows far older than a year present', async () => {
    const c = new FakeActivity();
    for (const d of [1, 10, 200, 400, 700]) c.records.push(rec(NOW - d * DAY));
    c.records.push(...sessionRecords(1, NOW - 500 * DAY, NOW - 500 * DAY + 60_000));
    const now = { t: NOW };
    const { s } = lane(store, c, now, 0);
    for (let i = 0; i < 30; i++) { await s.runOnce(); now.t += 60_000; }
    const n = (await store.counts()).records;
    expect(n).toBe(c.records.length);
    expect(await store.getSession(c.records[c.records.length - 1].details!.streamId)).not.toBeNull();
    // and the lane's default (no override, env unset) is the same
    const s2 = lane(store, c, now).s;
    for (let i = 0; i < 3; i++) { await s2.runOnce(); now.t += 300_000; }
    expect((await store.counts()).records).toBe(n);
    expect(spy).not.toHaveBeenCalledWith(expect.stringMatching(/refused to prune/));
  });

  it('a positive retention still prunes older rows', async () => {
    const c = new FakeActivity();
    c.records.push(rec(NOW - DAY), rec(NOW - 20 * DAY));
    const now = { t: NOW };
    const { s } = lane(store, c, now, 10);
    for (let i = 0; i < 5; i++) { await s.runOnce(); now.t += 60_000; }
    expect((await store.counts()).records).toBe(1);
    expect((await store.counts()).newest!.slice(0, 10)).toBe(c.records[0].created!.slice(0, 10));
  });

  it('purgeBefore refuses a cutoff in the future, at now, within a day, or not a number: nothing deleted', async () => {
    await store.upsertRecords([rec(NOW - 2 * DAY), rec(NOW - 400 * DAY)].map(r => toActivityRow(r, ZONE)!), new Date(NOW).toISOString());
    for (const cut of [NOW + DAY, NOW, NOW - 3_600_000, NaN, Infinity]) {
      expect(await store.purgeBefore(cut, NOW)).toEqual({ records: 0, sessions: 0, logs: 0 });
    }
    expect((await store.counts()).records).toBe(2);
    expect(spy).toHaveBeenCalledWith(expect.stringMatching(/^\[activity\] refused to prune/));
    expect((await store.purgeBefore(NOW - 30 * DAY, NOW)).records).toBe(1);
  });

  it('the full-history walk never deletes rows', async () => {
    const c = new FakeActivity();
    for (const d of [1, 50, 300]) c.records.push(rec(NOW - d * DAY));
    // rows the console no longer has (e.g. older than its own history): the walk must not drop them
    await store.upsertRecords([rec(NOW - 900 * DAY), rec(NOW - 40 * DAY)].map(r => toActivityRow(r, ZONE)!), new Date(NOW).toISOString());
    const now = { t: NOW };
    const { s } = lane(store, c, now, 0);
    for (let i = 0; i < 40 && (await store.getLane()).history?.state !== 'complete'; i++) { await s.runOnce(); now.t += 60_000; }
    expect((await store.counts()).records).toBe(5);
  });
});

describe('upgrade: an activity.db of the previous image keeps all rows', () => {
  let dir: string;
  beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'activity-upgrade-')); });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  it('opened by the new code (lane columns added) and run with the default retention: nothing pruned', async () => {
    const file = path.join(dir, 'activity.db');
    // The previous image's lane table, before the columns added since (splits, page size, history)
    const old = await new Promise<sqlite3.Database>((res, rej) => { const db = new sqlite3.Database(file, e => (e ? rej(e) : res(db))); });
    await new Promise<void>((res, rej) => old.exec(`CREATE TABLE activity_lane (id INTEGER PRIMARY KEY CHECK (id = 1), claim_owner TEXT, claimed_at TEXT, ticked_at TEXT,
      last_started_at TEXT, last_finished_at TEXT, last_ok_at TEXT, last_error TEXT, last_ms INTEGER, next_run_at TEXT,
      consecutive_failures INTEGER NOT NULL DEFAULT 0, cursor_ms INTEGER, backfill_from_ms INTEGER, backlog INTEGER NOT NULL DEFAULT 0,
      last_ingested INTEGER, last_pages INTEGER, waiting_since TEXT, resume TEXT);
      INSERT INTO activity_lane (id, cursor_ms, backfill_from_ms, last_ok_at) VALUES (1, ${NOW - 60_000}, ${NOW - 30 * DAY}, '${new Date(NOW - 60_000).toISOString()}');`, e => (e ? rej(e) : res())));
    await new Promise<void>(res => old.close(() => res()));
    // rows the previous image held: everything younger than its 365-day retention
    const s1 = new ActivityStore(file);
    await s1.ready;
    const held = [1, 5, 30, 120, 300, 364].map(d => rec(NOW - d * DAY));
    await s1.upsertRecords(held.map(r => toActivityRow(r, ZONE)!), new Date(NOW).toISOString());
    await s1.close();

    const saved = process.env.ACTIVITY_RETENTION_DAYS;
    delete process.env.ACTIVITY_RETENTION_DAYS; // the deployment never set it
    try {
      const store = new ActivityStore(file);
      await store.ready;
      expect((await store.getLane()).history).toBeNull(); // migrated columns read
      const c = new FakeActivity();
      c.records.push(...held);
      const now = { t: NOW };
      const s = new ActivitySync(store, c, { intervalSec: 300, sessionLogs: false, zone: ZONE, fullHistory: true, historyFloor: null, now: () => now.t, log: () => undefined, error: () => undefined });
      for (let i = 0; i < 10; i++) { await s.runOnce(); now.t += 60_000; }
      expect((await store.counts()).records).toBe(held.length);
      await store.close();
    } finally {
      if (saved === undefined) delete process.env.ACTIVITY_RETENTION_DAYS; else process.env.ACTIVITY_RETENTION_DAYS = saved;
    }
  });
});
