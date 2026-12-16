/**
 * Quarantine lane: the incremental read of the default window into the quarantine database (QUARANTINE_DB_PATH):
 * the first pass spread over ticks (bounded pages per run, cursor resumed after a restart, said honestly in the log
 * and the API), regular runs (newest records, status refresh of changeable records), the full re-pass (deletions),
 * the safety bound, the schedule (first run, interval, off, backoff, re-read requests, waiting for a session), and
 * the tab answering from the stored rows in SQL (no console call, overrides, windows inside, restart).
 * Made-up fixtures only.
 */
import express from 'express';
import request from 'supertest';
import { DashboardStore } from '../../src/dashboard/store.js';
import { QuarantineStore, readQuarantineDbPath } from '../../src/dashboard/quarantine-store.js';
import fs from 'fs';
import os from 'os';
import path from 'path';
import sqlite3 from 'sqlite3';
import {
  QuarantineService, quarantineFullPassSec, quarantineMaxPages, quarantineMaxRecords, type ListQuery, type QuarantineConsole,
} from '../../src/dashboard/quarantine.js';
import { QuarantineSync, quarantineLaneStatus, quarantineNextDue, readQuarantineSyncInterval } from '../../src/dashboard/quarantine-sync.js';
import { createQuarantineRouter } from '../../src/dashboard/quarantine-routes.js';
import { buildStatus } from '../../src/dashboard/status.js';
import type { QuarantineFilter, QuarantineRawRecord } from '../../src/types/index.js';

const ID = (n: number) => `bb${String(n).padStart(22, '0')}`;
const T0 = Date.parse('2026-11-17T10:00:00Z'); // default window: 2026-10-19 .. 2026-11-18
const DEF = { from: '2026-10-19', to: '2026-11-18' };

function rec(n: number, date: string, over: Partial<QuarantineRawRecord> = {}): QuarantineRawRecord {
  return {
    _id: ID(n),
    source: {
      endpointId: `e${String(n).padStart(23, '0')}`, fileId: 'x', company: { id: 'c'.repeat(24), name: 'Example Org' },
      filePath: `C:\\Temp\\sample-${n}.exe`,
      protectedEntity: { eps: { id: `p${String(n).padStart(23, '0')}`, type: 260, name: `HOST-${n % 7}` }, name: `HOST-${n % 7}` },
    },
    recordSource: 3, threats: { name: n % 2 ? 'Trojan.Fake.A' : 'Gen.Fake.B', type: 0 }, actionStatus: 0, module: 2,
    quarantinedDate: date.length === 10 ? `${date}T08:00:00` : date, size: 100 + n, canSubmitToSandbox: false,
    ...over,
  };
}

/** `n` records spread over the window, one every `stepMin` minutes back from 2026-11-17T09:00:00. */
function many(n: number, stepMin = 5, start = 0): QuarantineRawRecord[] {
  const top = Date.parse('2026-11-17T09:00:00Z');
  return Array.from({ length: n }, (_, i) => rec(start + i, new Date(top - (start + i) * stepMin * 60_000).toISOString().slice(0, 19)));
}

/** A console quarantine: min/max filters, newest first (date, then id), pages of `limit`; every call is counted. */
class FakeConsole implements QuarantineConsole {
  lists: QuarantineFilter[] = [];
  sessions = 0;
  listError: Error | null = null;
  total: 'exact' | 'none' = 'exact';
  session = true;
  constructor(public records: QuarantineRawRecord[]) {}
  hasSession() { return this.session; }
  async ensureSession() { this.sessions++; }
  async listQuarantine(f: QuarantineFilter) {
    this.lists.push(f);
    if (this.listError) throw this.listError;
    if (!this.session) throw Object.assign(new Error('no console session'), { name: 'ConsoleSessionUnavailableError' });
    const all = this.records
      .filter(r => r.quarantinedDate >= (f.quarantinedDateMin ?? '') && r.quarantinedDate <= (f.quarantinedDateMax ?? '~'))
      .sort((a, b) => (a.quarantinedDate < b.quarantinedDate ? 1 : a.quarantinedDate > b.quarantinedDate ? -1 : a._id < b._id ? -1 : 1));
    const page = f.page ?? 1, limit = f.limit ?? 100;
    return { data: all.slice((page - 1) * limit, page * limit), total: this.total === 'exact' ? all.length : undefined };
  }
  async validateQuarantineRetrieval() { return null; }
  async retrieveQuarantineFile() { return { success: true }; }
  async validateRetrievedFile() { return null; }
  async openQuarantineArchive(): Promise<never> { throw new Error('not used'); }
}

const RECORDS = () => [rec(1, '2026-11-16'), rec(2, '2026-11-10'), rec(3, '2026-11-01'), rec(4, '2026-10-25')];
const Q = (over: Partial<ListQuery> = {}): ListQuery => ({ window: DEF, sort: 'date', dir: 'desc', page: 1, perPage: 25, ...over });

describe('quarantine lane', () => {
  let store: QuarantineStore;
  let c: FakeConsole;
  let t: number;
  let logs: string[];
  let errors: string[];
  const lane = (o: { intervalSec?: number; maxPages?: number; maxRecords?: number; fullPassSec?: number } = {}) => new QuarantineSync(store, c, {
    intervalSec: o.intervalSec ?? 300, maxPages: o.maxPages ?? 20, maxRecords: o.maxRecords ?? 50_000, fullPassSec: o.fullPassSec ?? 21_600,
    now: () => t, owner: 'test', log: m => logs.push(m), error: m => errors.push(m),
  });
  const ids = async () => (await store.quarantineRecordsIn(DEF)).map(r => r._id).sort();

  beforeEach(async () => {
    store = new QuarantineStore(':memory:');
    await store.ready;
    c = new FakeConsole(RECORDS());
    t = T0;
    logs = [];
    errors = [];
  });
  afterEach(() => store.close());

  it('a small window: the first tick reads it whole, then a regular run once per interval reads only the newest', async () => {
    const l = lane();
    await l.tick();
    expect(c.lists).toHaveLength(1);
    expect(c.lists[0]).toMatchObject({ quarantinedDateMin: '2026-10-19T00:00:00', quarantinedDateMax: '2026-11-18T23:59:59', dir: 'DESC' });
    expect(await ids()).toEqual([ID(1), ID(2), ID(3), ID(4)]);
    expect(logs.some(m => m === '[quarantine] background read complete: 4 record(s) quarantined 2026-10-19 to 2026-11-18')).toBe(true);
    const lanes = await store.getQuarantineLane();
    expect(lanes).toMatchObject({ sweepKind: null, windowFrom: DEF.from, windowTo: DEF.to, consoleTotal: 4, capHit: false });
    expect(lanes.firstCompleteAt).toBe(new Date(T0).toISOString());
    t += 120_000;
    await l.tick();
    expect(c.lists).toHaveLength(1); // not due
    t += 181_000;
    await l.tick();
    expect(c.lists).toHaveLength(2);
    // newest stored is 2026-11-16T08:00:00: the regular run reads back to 2 h before it
    expect(c.lists[1]).toMatchObject({ quarantinedDateMin: '2026-11-16T06:00:00', quarantinedDateMax: '2026-11-18T23:59:59' });
    const st = await quarantineLaneStatus(store, 300, t);
    expect(st).toMatchObject({ enabled: true, active: true, running: false, records: 4, consecutiveFailures: 0, lastError: null, complete: true, sweeping: null, expected: 4, truncated: false });
    expect(Date.parse(st.nextRunAt as string)).toBe(t + 300_000);
  });

  it('reads a large window incrementally: a bounded number of pages per tick, said honestly, until it is complete', async () => {
    c.records = many(750);
    const l = lane({ maxPages: 2 });
    await l.tick();
    expect(c.lists).toHaveLength(2);
    expect(await store.countQuarantine()).toBe(199) // the next query ends at the oldest time read, inclusive: that record is read twice, stored once;
    expect(logs.some(m => m.startsWith('[quarantine] first pass: reading the console\'s quarantine of 2026-10-19 to 2026-11-18'))).toBe(true);
    expect(logs).toContain('[quarantine] background read: 199 new, 199 of ~750 stored, more on the next tick');
    let st = await quarantineLaneStatus(store, 300, t);
    expect(st).toMatchObject({ complete: false, sweeping: 'first', records: 199, expected: 750 });
    expect(Date.parse(st.nextRunAt as string)).toBe(t); // a backlog: due at once
    // the next query ends at the oldest time read (keyset), not at a page offset
    const oldest = (await store.quarantineSpan()).oldest;
    t += 15_000;
    await l.tick();
    expect(c.lists[2]).toMatchObject({ page: 1, quarantinedDateMax: oldest });
    expect(await store.countQuarantine()).toBe(397);
    t += 15_000;
    await l.tick();
    t += 15_000;
    await l.tick();
    expect(await store.countQuarantine()).toBe(750);
    expect(logs[logs.length - 1]).toBe('[quarantine] background read complete: 750 record(s) quarantined 2026-10-19 to 2026-11-18');
    st = await quarantineLaneStatus(store, 300, t);
    expect(st).toMatchObject({ complete: true, sweeping: null, records: 750, expected: 750, consoleTotal: 750 });
    // no record appears twice, every record is there
    expect((await ids()).length).toBe(new Set(c.records.map(r => r._id)).size);
    expect(errors).toEqual([]);
  });

  it('resumes the first pass after a restart instead of starting over', async () => {
    c.records = many(500);
    await lane({ maxPages: 2 }).tick();
    const cursor = (await store.getQuarantineLane()).sweepCursor;
    expect(cursor).toBeTruthy();
    t += 20_000;
    const again = lane({ maxPages: 2 }); // a new process over the same database
    await again.tick();
    expect(c.lists[2]).toMatchObject({ quarantinedDateMax: cursor, page: 1 });
    await again.tick();
    expect(await store.countQuarantine()).toBe(500);
    expect((await store.getQuarantineLane()).firstCompleteAt).not.toBeNull();
  });

  it('pages within one second when more than a page of records share it', async () => {
    c.records = Array.from({ length: 250 }, (_, i) => rec(i, '2026-11-15T12:00:00'));
    await lane({ maxPages: 2 }).tick();
    expect(c.lists.map(f => [f.page, f.quarantinedDateMax])).toEqual([[1, '2026-11-18T23:59:59'], [1, '2026-11-15T12:00:00']]);
    await lane({ maxPages: 2 }).tick();
    expect(c.lists.slice(2).map(f => f.page)).toEqual([2, 3]);
    expect(await store.countQuarantine()).toBe(250);
    expect((await store.getQuarantineLane()).firstCompleteAt).not.toBeNull();
  });

  it('records quarantined during the first pass are picked up by the next regular run', async () => {
    c.records = many(300);
    const l = lane({ maxPages: 2 });
    await l.tick();
    c.records.push(rec(9001, '2026-11-17T09:30:00'));
    t += 15_000;
    await l.tick(); // completes the first pass (it reads older records)
    expect((await store.getQuarantineLane()).firstCompleteAt).not.toBeNull();
    expect((await ids())).not.toContain(ID(9001));
    t += 300_000;
    await l.tick();
    expect(await ids()).toContain(ID(9001));
    expect(logs[logs.length - 1]).toMatch(/^\[quarantine\] background read: 1 new, 0 changed, 0 dropped \(1 page\(s\)\); 301 record\(s\) stored$/);
  });

  it('a regular run re-reads the days of records whose status can still change, and drops what such a day no longer lists', async () => {
    c.records = [rec(1, '2026-11-16'), rec(2, '2026-11-02', { actionStatus: 5 }), rec(3, '2026-11-02'), rec(4, '2026-10-25', { actionStatus: 1 })];
    const l = lane();
    await l.tick();
    // the console finished the retrieval of 2 and the delete of 4 (and 3 was restored)
    c.records = [rec(1, '2026-11-16'), rec(2, '2026-11-02', { actionStatus: 7, archiveSpecifics: { fileId: 'f'.repeat(24), url: '/x', expiresAt: '2026-11-18T08:00:00', archiveName: 'bdh-x.zip' } })];
    t += 301_000;
    await l.tick();
    const days = c.lists.slice(2).map(f => f.quarantinedDateMin);
    expect(days).toEqual(['2026-11-02T00:00:00', '2026-10-25T00:00:00']);
    const stored = await store.quarantineRecordsIn(DEF);
    expect(stored.map(r => [r._id, r.actionStatus])).toEqual([[ID(1), 0], [ID(2), 7]]);
    expect(logs[logs.length - 1]).toContain('2 day(s) with pending records re-read');
  });

  it('a full re-pass (QUARANTINE_FULL_PASS_SEC) drops what the console no longer lists; regular runs do not', async () => {
    c.records = many(30);
    const l = lane({ fullPassSec: 3600 });
    await l.tick();
    c.records = c.records.filter((_, i) => i !== 20); // deleted in the console (an old, settled record)
    t += 301_000;
    await l.tick(); // regular: only the newest
    expect(await store.countQuarantine()).toBe(30);
    t += 3600_000;
    await l.tick(); // the full re-pass is due
    expect(c.lists[c.lists.length - 1]).toMatchObject({ quarantinedDateMin: '2026-10-19T00:00:00' });
    expect(await store.countQuarantine()).toBe(29);
    expect(logs[logs.length - 1]).toBe('[quarantine] background read full re-read complete: 29 record(s) quarantined 2026-10-19 to 2026-11-18, 1 no longer in the console dropped');
  });

  it('drops records that left the window', async () => {
    c.records = [rec(1, '2026-11-16'), rec(4, '2026-10-19')];
    const l = lane();
    await l.tick();
    t += 3 * 86_400_000; // the window now starts 2026-10-21
    await l.tick();
    expect(await ids()).toEqual([ID(1)]);
  });

  it('keeps at most QUARANTINE_MAX_RECORDS (the newest), says so in the log, the status and the API', async () => {
    c.records = many(750);
    const l = lane({ maxPages: 20, maxRecords: 300 });
    await l.tick();
    expect(await store.countQuarantine()).toBe(300);
    expect(errors.some(e => e.startsWith('[quarantine] safety bound reached: the console\'s quarantine of 2026-10-19 to 2026-11-18 holds more than QUARANTINE_MAX_RECORDS=300 records (console total 750)'))).toBe(true);
    const newest = c.records.slice(0, 300).map(r => r._id).sort();
    expect(await ids()).toEqual(newest);
    const st = await quarantineLaneStatus(store, 300, t);
    expect(st).toMatchObject({ truncated: true, complete: true, records: 300 });
    const svc = new QuarantineService(c, { now: () => t });
    svc.useSnapshot({ store, staleAfterMs: 300_000 });
    const ans = await svc.list(Q());
    expect(ans.window).toMatchObject({ truncated: true, records: 300, source: 'snapshot', loading: false });
  });

  it('is off at 0 and parses its variables', async () => {
    const l = lane({ intervalSec: 0 });
    expect(l.enabled).toBe(false);
    l.start();
    await l.stop();
    expect(c.lists).toHaveLength(0);
    expect(readQuarantineSyncInterval({})).toBe(300);
    expect(readQuarantineSyncInterval({ QUARANTINE_SYNC_INTERVAL_SEC: '0' })).toBe(0);
    expect(readQuarantineSyncInterval({ QUARANTINE_SYNC_INTERVAL_SEC: '5' })).toBe(30);
    expect(readQuarantineSyncInterval({ QUARANTINE_SYNC_INTERVAL_SEC: 'soon' })).toBe(300);
    expect(quarantineMaxPages({})).toBe(20);
    expect(quarantineMaxPages({ QUARANTINE_MAX_PAGES: '5' })).toBe(5);
    expect(quarantineMaxRecords({})).toBe(50_000);
    expect(quarantineMaxRecords({ QUARANTINE_MAX_RECORDS: '10' })).toBe(50_000);
    expect(quarantineMaxRecords({ QUARANTINE_MAX_RECORDS: '120000' })).toBe(120_000);
    expect(quarantineFullPassSec({})).toBe(21_600);
    expect(quarantineFullPassSec({ QUARANTINE_FULL_PASS_SEC: '0' })).toBe(0);
    expect(quarantineFullPassSec({ QUARANTINE_FULL_PASS_SEC: '60' })).toBe(600);
    expect((await quarantineLaneStatus(store, 0, t)).enabled).toBe(false);
  });

  it('never logs in: without a console session it waits (no console call, no failure), then goes on', async () => {
    c.session = false;
    const l = lane();
    expect(await l.runOnce()).toMatchObject({ ran: false, waiting: true });
    expect(c.lists).toHaveLength(0);
    expect(c.sessions).toBe(0);
    expect(logs.filter(m => m.includes('waits for the next login'))).toHaveLength(1);
    let st = await store.getQuarantineLane();
    expect(st.consecutiveFailures).toBe(0);
    expect(Date.parse(st.nextRunAt as string)).toBe(t + 60_000);
    t += 61_000;
    await l.runOnce();
    expect(logs.filter(m => m.includes('waits for the next login'))).toHaveLength(1); // one line per wait
    c.session = true;
    t += 61_000;
    await l.tick();
    expect(logs.some(m => m.includes('console session available again'))).toBe(true);
    expect(await store.countQuarantine()).toBe(4);
    st = await store.getQuarantineLane();
    expect(st.waitingSince).toBeNull();
    expect(c.sessions).toBe(0); // ensureSession (the shared login) is never used by the lane
  });

  it('backs off after failures (30 s doubling), logs them, keeps the stored list and its progress, and recovers', async () => {
    const l = lane();
    await l.tick();
    c.listError = new Error('console unreachable');
    t += 301_000;
    await l.tick();
    expect(c.lists).toHaveLength(2);
    let st = await store.getQuarantineLane();
    expect(st).toMatchObject({ consecutiveFailures: 1, lastError: 'console unreachable' });
    expect(Date.parse(st.nextRunAt as string)).toBe(t + 30_000);
    expect(errors.some(m => m.startsWith('[quarantine] background read of the console\'s quarantine failed (1 in a row, next try in 30 s'))).toBe(true);
    expect(await store.countQuarantine()).toBe(4); // kept
    t += 20_000;
    await l.tick();
    expect(c.lists).toHaveLength(2); // inside the backoff
    t += 11_000;
    await l.tick();
    st = await store.getQuarantineLane();
    expect(st.consecutiveFailures).toBe(2);
    expect(Date.parse(st.nextRunAt as string)).toBe(t + 60_000);
    // A page asking for a re-read does not bypass the backoff
    await store.requestQuarantineRefresh(new Date(t + 1).toISOString());
    t += 10_000;
    await l.tick();
    expect(c.lists).toHaveLength(3);
    c.listError = null;
    t += 51_000;
    await l.tick();
    st = await store.getQuarantineLane();
    expect(st).toMatchObject({ consecutiveFailures: 0, lastError: null, nextRunAt: null });
  });

  it('a failure in the middle of the first pass keeps its cursor: the retry goes on from there', async () => {
    c.records = many(500);
    const l = lane({ maxPages: 2 });
    await l.tick();
    const cursor = (await store.getQuarantineLane()).sweepCursor;
    c.listError = new Error('timeout');
    t += 15_000;
    await l.tick();
    expect((await store.getQuarantineLane()).sweepCursor).toBe(cursor);
    c.listError = null;
    t += 31_000;
    await l.tick();
    expect(c.lists[c.lists.length - 2]).toMatchObject({ quarantinedDateMax: cursor });
  });

  it('runs early for a page\'s re-read request, and never twice at once (claim)', async () => {
    await lane().tick();
    t += 60_000;
    await store.requestQuarantineRefresh(new Date(t).toISOString());
    const lane2 = await store.getQuarantineLane();
    expect(quarantineNextDue(lane2, await store.quarantineSnapshotMeta(), 300_000, t)).toBe(t);
    // another process holds the lane: this one does not read
    expect(await store.claimQuarantineLane('other', new Date(t).toISOString(), new Date(t - 300_000).toISOString())).toBe(true);
    const l = lane();
    expect(await l.runOnce()).toMatchObject({ ran: false, alreadyRunning: true });
    expect(c.lists).toHaveLength(1);
    await store.releaseQuarantineLane('other', {});
    t += 1;
    await store.requestQuarantineRefresh(new Date(t).toISOString()); // the claim's start counted as the re-read
    await l.tick();
    expect(c.lists).toHaveLength(2);
  });
});

describe('Quarantine tab from the stored list', () => {
  let store: QuarantineStore;
  let c: FakeConsole;
  let t: number;
  let svc: QuarantineService;
  const W = (from: string, to: string) => ({ from, to });

  beforeEach(async () => {
    store = new QuarantineStore(':memory:');
    await store.ready;
    c = new FakeConsole(RECORDS());
    t = T0;
    svc = new QuarantineService(c, { now: () => t });
    svc.useSnapshot({ store, staleAfterMs: 300_000 });
  });
  afterEach(() => store.close());

  const fill = async (maxPages = 20) => { await new QuarantineSync(store, c, { intervalSec: 300, maxPages, now: () => t, log: () => undefined }).runOnce(); };

  it('answers from the stored rows without a console call: page, filters, sort and facets in SQL', async () => {
    await fill();
    const n = c.lists.length;
    const a = await svc.list(Q({ perPage: 2 }));
    expect(c.lists.length).toBe(n);
    expect(a.total).toBe(4);
    expect(a.rows.map(r => r.id)).toEqual([ID(1), ID(2)]);
    expect(a.window).toMatchObject({ source: 'snapshot', complete: true, loading: false, records: 4, stored: 4, expected: 4, consoleTotal: 4, truncated: false });
    expect(a.facets.threats).toEqual(['Gen.Fake.B', 'Trojan.Fake.A']);
    expect((await svc.list(Q({ threat: 'trojan.fake.a' }))).rows.map(r => r.id)).toEqual([ID(1), ID(3)]);
    expect((await svc.list(Q({ q: 'SAMPLE-2.EXE' }))).rows.map(r => r.id)).toEqual([ID(2)]);
    expect((await svc.list(Q({ host: 'host-4' }))).rows.map(r => r.id)).toEqual([ID(4)]);
    expect((await svc.list(Q({ sort: 'size', dir: 'asc' }))).rows.map(r => r.id)).toEqual([ID(1), ID(2), ID(3), ID(4)]);
  });

  it('before the lane has stored or begun anything, the default window is read on demand', async () => {
    const a = await svc.list(Q());
    expect(a.window.source).toBe('console');
    expect(a.total).toBe(4);
    expect(c.lists).toHaveLength(1);
  });

  it('while the first pass reads, the answer says the list is partial (stored, expected, loading)', async () => {
    c.records = many(750);
    await fill(2);
    const a = await svc.list(Q());
    expect(a.window).toMatchObject({ source: 'snapshot', complete: false, loading: true, refreshing: true, stored: 199, records: 199, expected: 750, truncated: false, consoleTotal: null });
    expect(a.total).toBe(199);
    // a window after the cursor's day is whole already
    const recent = await svc.list(Q({ window: W('2026-11-17', '2026-11-18') }));
    expect(recent.window).toMatchObject({ loading: false, complete: true, expected: null });
    await fill(20);
    expect((await svc.list(Q())).window).toMatchObject({ complete: true, loading: false, stored: 750, expected: 750, consoleTotal: 750 });
  });

  it('serves a stale list without a console call and asks the lane for a re-read; refresh=1 asks too (no console call)', async () => {
    await fill();
    const n = c.lists.length;
    t += 2 * 3600_000;
    const s = await svc.list(Q());
    expect(c.lists.length).toBe(n);
    expect(s.rows).toHaveLength(4);
    expect(s.window.fetchedAt).toBe(new Date(T0).toISOString());
    expect(s.window.refreshing).toBe(true);
    expect((await store.getQuarantineLane()).requestedAt).toBe(new Date(t).toISOString());
    await fill();
    t += 10_000;
    const r = await svc.list(Q(), true);
    expect(c.lists.length).toBe(n + 1); // the lane's run only
    expect(r.window.refreshing).toBe(true);
    expect((await store.getQuarantineLane()).requestedAt).toBe(new Date(t).toISOString());
  });

  it('answers a window inside the list by date, and reads other windows on demand', async () => {
    await fill();
    const inner = await svc.list(Q({ window: W('2026-11-05', '2026-11-12') }));
    expect(inner.rows.map(r => r.id)).toEqual([ID(2)]);
    expect(inner.window).toMatchObject({ consoleTotal: null, records: 1, source: 'snapshot' });
    expect(c.lists).toHaveLength(1);
    const older = await svc.list(Q({ window: W('2026-09-01', '2026-11-12') }));
    expect(older.window.source).toBe('console');
    expect(c.lists).toHaveLength(2);
    expect(c.lists[1]).toMatchObject({ quarantinedDateMin: '2026-09-01T00:00:00' });
  });

  it('a newer single-record copy wins over the stored row, a later lane read wins over it', async () => {
    await fill(); // read at T0
    t += 1000;
    await svc.noteChanged({ ...RECORDS()[1], actionStatus: 5 });
    expect((await svc.list(Q())).rows.find(r => r.id === ID(2))?.actionStatus).toBe(5);
    // a later regular run (it re-reads the day of a changeable record) is the console's newer state
    t += 301_000;
    await fill();
    expect((await svc.list(Q())).rows.find(r => r.id === ID(2))?.actionStatus).toBe(0);
  });

  it('a lane page sent before our change does not overwrite it', async () => {
    await fill();
    await store.applyFreshQuarantineRecord({ ...RECORDS()[1], actionStatus: 5 }, T0 + 5000);
    await store.upsertQuarantineRecords([RECORDS()[1]], T0 + 4000); // read before the change, answered after
    expect((await store.quarantineRecordsIn(DEF)).find(r => r._id === ID(2))?.actionStatus).toBe(5);
  });

  it('serves the list stored by an earlier process (restart) without a console call', async () => {
    await fill();
    const fresh = new QuarantineService(c, { now: () => t });
    fresh.useSnapshot({ store, staleAfterMs: 300_000 });
    const s = await fresh.list(Q());
    expect(s.rows).toHaveLength(4);
    expect(c.lists).toHaveLength(1);
  });

  it('GET /dashboard/api/quarantine reports source, progress and refreshing; the Status payload carries the lane', async () => {
    const ENV = ['DASHBOARD_USER_GROUP', 'DASHBOARD_REQUIRE_AUTH'];
    const saved = ENV.map(k => process.env[k]);
    delete process.env.DASHBOARD_USER_GROUP;
    delete process.env.DASHBOARD_REQUIRE_AUTH;
    try {
      c.records = many(750);
      await fill(2);
      const app = express();
      const dash = new DashboardStore(':memory:');
      await dash.ready;
      app.use('/q', createQuarantineRouter({ store: dash, console: c, service: svc, archivePassword: 'infected' }));
      const res = await request(app).get(`/q?from=${DEF.from}&to=${DEF.to}&per_page=10`);
      expect(res.status).toBe(200);
      expect(res.body.window).toMatchObject({ source: 'snapshot', loading: true, complete: false, stored: 199, expected: 750, records: 199, truncated: false, fetchedAt: new Date(T0).toISOString() });
      expect(res.body.meta).toMatchObject({ total: 199, total_pages: 20 });
      expect(res.body.data).toHaveLength(10);
      expect(c.lists).toHaveLength(2);
      const payload = await buildStatus({
        store: dash, port: { get: async () => null } as never, owner: null,
        probe: async () => ({ session: 'ok', checkedAt: new Date(t).toISOString() }),
        sources: { quarantine: () => quarantineLaneStatus(store, 300, t) },
      });
      expect(payload.quarantine).toMatchObject({ enabled: true, records: 199, expected: 750, complete: false, sweeping: 'first', fetchedAt: new Date(T0).toISOString() });
      await dash.close();
    } finally {
      ENV.forEach((k, i) => { if (saved[i] === undefined) delete process.env[k]; else process.env[k] = saved[i]; });
    }
  });
});

describe('quarantine database', () => {
  let dir: string;
  beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-qdb-')); });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  it('reads QUARANTINE_DB_PATH, else ./quarantine.db (:memory: under test)', () => {
    expect(readQuarantineDbPath({ QUARANTINE_DB_PATH: ' /app/data/quarantine.db ' })).toBe('/app/data/quarantine.db');
    expect(readQuarantineDbPath({})).toBe('./quarantine.db');
    expect(readQuarantineDbPath({ NODE_ENV: 'test' })).toBe(':memory:');
    expect(readQuarantineDbPath({ NODE_ENV: 'test', QUARANTINE_DB_PATH: '' })).toBe(':memory:');
  });

  it('keeps the list and the lane progress in its own file across a reopen (a restart)', async () => {
    const file = path.join(dir, 'sub', 'quarantine.db');
    const a = new QuarantineStore(file);
    await a.ready;
    const c = new FakeConsole(RECORDS());
    await new QuarantineSync(a, c, { intervalSec: 300, now: () => T0, log: () => undefined }).runOnce();
    await a.close();
    const b = new QuarantineStore(file);
    await b.ready;
    expect((await b.quarantineSnapshotMeta())?.records).toBe(4);
    expect(await b.getQuarantineLane()).toMatchObject({ lastOkAt: new Date(T0).toISOString(), firstCompleteAt: new Date(T0).toISOString() });
    await b.close();
  });

  it('upgrades a database of an earlier build: lane fields kept, the single-value list dropped once', async () => {
    const file = path.join(dir, 'quarantine.db');
    await new Promise<void>((resolve, reject) => {
      const db = new sqlite3.Database(file);
      db.exec(`CREATE TABLE quarantine_snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), window_from TEXT NOT NULL, window_to TEXT NOT NULL, fetched_at TEXT NOT NULL,
          started_at INTEGER NOT NULL, console_total INTEGER, truncated INTEGER NOT NULL, record_count INTEGER NOT NULL, records TEXT NOT NULL);
        INSERT INTO quarantine_snapshot VALUES (1, '2026-10-19', '2026-11-18', '2026-11-17T09:00:00.000Z', 0, 2000, 1, 2000, '[]');
        CREATE TABLE quarantine_lane (id INTEGER PRIMARY KEY CHECK (id = 1), claim_owner TEXT, claimed_at TEXT, ticked_at TEXT, last_started_at TEXT,
          last_finished_at TEXT, last_ok_at TEXT, last_error TEXT, last_ms INTEGER, next_run_at TEXT, consecutive_failures INTEGER NOT NULL DEFAULT 0, requested_at TEXT);
        INSERT INTO quarantine_lane (id, last_ok_at, consecutive_failures) VALUES (1, '2026-11-17T09:00:00.000Z', 0);`, err => db.close(() => (err ? reject(err) : resolve())));
    });
    const logs: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.join(' ')); });
    try {
      const s = new QuarantineStore(file);
      await s.ready;
      expect(await s.getQuarantineLane()).toMatchObject({ lastOkAt: '2026-11-17T09:00:00.000Z', firstCompleteAt: null, sweepKind: null, capHit: false });
      expect(logs.filter(l => l.includes('the single-value list of earlier builds was replaced'))).toHaveLength(1);
      await s.close();
      const again = new QuarantineStore(file);
      await again.ready;
      await again.close();
      expect(logs.filter(l => l.includes('the single-value list of earlier builds was replaced'))).toHaveLength(1);
    } finally {
      spy.mockRestore();
    }
  });

  it('drops the tables earlier builds created in dashboard.db, once, and nothing else', async () => {
    const file = path.join(dir, 'dashboard.db');
    const first = new DashboardStore(file);
    await first.ready;
    const created = await first.createRequest({
      hostQuery: 'HOST-1', hostname: 'HOST-1', endpointId: 'e1', deviceOnlineAtSubmit: true, filePath: 'C:\\x.txt', reason: null,
      requestedByUsername: 'alice', requestedByName: null, requestedByEmail: null, status: 'queued', queueJobId: null,
    } as never);
    await first.close();
    // what 27a2d3e / a61b626 left behind
    await new Promise<void>((resolve, reject) => {
      const db = new sqlite3.Database(file);
      db.exec(`CREATE TABLE quarantine_snapshot (id INTEGER PRIMARY KEY, records TEXT);
        CREATE TABLE quarantine_lane (id INTEGER PRIMARY KEY, claim_owner TEXT);
        INSERT INTO quarantine_lane (id) VALUES (1);`, err => db.close(() => (err ? reject(err) : resolve())));
    });
    const logs: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.join(' ')); });
    try {
      const second = new DashboardStore(file);
      await second.ready;
      expect(logs.filter(l => l.startsWith('[dashboard] dropped quarantine_snapshot, quarantine_lane from the dashboard database'))).toHaveLength(1);
      expect((await second.getRequest(created.id))?.hostname).toBe('HOST-1');
      await second.close();
      const third = new DashboardStore(file);
      await third.ready;
      await third.close();
      expect(logs.filter(l => l.includes('dropped quarantine_'))).toHaveLength(1); // nothing left to drop
      const tables = await new Promise<string[]>((resolve, reject) => {
        const db = new sqlite3.Database(file);
        db.all("SELECT name FROM sqlite_master WHERE type = 'table'", (err: Error | null, rows: Array<{ name: string }>) => db.close(() => (err ? reject(err) : resolve(rows.map(r => r.name)))));
      });
      expect(tables).toEqual(expect.arrayContaining(['file_requests', 'file_request_events']));
      expect(tables).not.toContain('quarantine_snapshot');
      expect(tables).not.toContain('quarantine_lane');
    } finally {
      spy.mockRestore();
    }
  });

  it('a database that cannot be opened rejects ready, and the tab reads the console on demand', async () => {
    const blocker = path.join(dir, 'not-a-dir');
    fs.writeFileSync(blocker, 'x');
    const bad = new QuarantineStore(path.join(blocker, 'quarantine.db'));
    await expect(bad.ready).rejects.toBeTruthy();
    const c = new FakeConsole(RECORDS());
    const svc = new QuarantineService(c, { now: () => T0 });
    svc.useSnapshot({ store: bad, staleAfterMs: 300_000 });
    const errs: string[] = [];
    const spy = jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errs.push(a.join(' ')); });
    try {
      const s = await svc.list(Q());
      expect(s.rows).toHaveLength(4);
      expect(s.window.source).toBe('console');
      expect(errs.some(e => e.startsWith('[quarantine] stored list unreadable'))).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });
});
