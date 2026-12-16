/**
 * Presence history in its own file (PRESENCE_DB_PATH): default path, open failure (logged, index keeps
 * working, nothing recorded, status says so), the one-time move out of inventory.db (copied, old tables
 * dropped, rerun no-op, interrupted run resumes), end-to-end recording into presence.db, and the
 * state-first write order (a failed history write never fails the sweep).
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import sqlite3 from 'sqlite3';
import { InventoryStore } from '../../src/inventory/store.js';
import { defaultPresenceDbPath, PresenceHistoryStore, type PresenceHistoryBatch } from '../../src/inventory/presence-history.js';
import { isPathValuedVariable } from '../../src/server/secret-env.js';
import { computeHealth } from '../../src/dashboard/status.js';
import { pe } from './helpers.js';

const UTC = { timeZone: 'UTC' };
const hourIso = (h: number): string => new Date(Date.parse('2026-11-02T00:00:00.000Z') + h * 3_600_000).toISOString();

function rawDb(file: string) {
  const db = new sqlite3.Database(file);
  return {
    exec: (sql: string) => new Promise<void>((res, rej) => db.exec(sql, e => (e ? rej(e) : res()))),
    all: (sql: string, p: unknown[] = []) => new Promise<Array<Record<string, unknown>>>((res, rej) => db.all(sql, p, (e: Error | null, r: Array<Record<string, unknown>>) => (e ? rej(e) : res(r)))),
    close: () => new Promise<void>(res => db.close(() => res())),
  };
}

const LEGACY_SCHEMA = `
CREATE TABLE host_presence_hourly (
  protected_entity_id TEXT NOT NULL, dow INTEGER NOT NULL, hour INTEGER NOT NULL,
  online_samples INTEGER NOT NULL DEFAULT 0, total_samples INTEGER NOT NULL DEFAULT 0, last_sample_at TEXT,
  PRIMARY KEY (protected_entity_id, dow, hour)) WITHOUT ROWID;
CREATE TABLE host_presence_transitions (protected_entity_id TEXT NOT NULL, at TEXT NOT NULL, online INTEGER NOT NULL);
CREATE INDEX idx_presence_tr_pe_at ON host_presence_transitions(protected_entity_id, at);`;

/** An inventory.db as builds before the split left it: hosts, their state, and the history tables with rows. */
async function legacyInventory(file: string, hosts: number, bucketsPerHost: number, transitionsPerHost: number): Promise<string[]> {
  const s = new InventoryStore(file, { presence: { ...UTC, enabled: false }, presenceDbPath: ':memory:' });
  const recs = Array.from({ length: hosts }, (_, i) => pe(`LEG-${i}`));
  await s.upsertRecords(recs, hourIso(0));
  await s.close();
  const db = rawDb(file);
  await db.exec(LEGACY_SCHEMA);
  const ids = recs.map(r => r._id);
  await db.exec('BEGIN');
  for (const id of ids) {
    const vals: string[] = [];
    for (let b = 0; b < bucketsPerHost; b++) vals.push(`('${id}', ${Math.floor(b / 24) % 7}, ${b % 24}, ${b % 3}, 3, '${hourIso(b)}')`);
    if (vals.length) await db.exec(`INSERT INTO host_presence_hourly VALUES ${vals.join(',')}`);
    const tr: string[] = [];
    for (let t = 0; t < transitionsPerHost; t++) tr.push(`('${id}', '${hourIso(t)}', ${t % 2})`);
    if (tr.length) await db.exec(`INSERT INTO host_presence_transitions VALUES ${tr.join(',')}`);
    await db.exec(`INSERT INTO host_presence_state VALUES ('${id}', '${hourIso(0)}', '${hourIso(1)}', 1, '${hourIso(1)}', NULL, 2, ${transitionsPerHost})`);
  }
  await db.exec('COMMIT');
  await db.close();
  return ids;
}

async function tables(file: string): Promise<string[]> {
  const db = rawDb(file);
  try {
    return (await db.all("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")).map(r => String(r.name));
  } finally {
    await db.close();
  }
}

describe('presence history store', () => {
  let dir: string;
  let logs: jest.SpyInstance;
  let errors: jest.SpyInstance;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'presence-history-'));
    logs = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    errors = jest.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    logs.mockRestore();
    errors.mockRestore();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('default path: PRESENCE_DB_PATH, else :memory: under NODE_ENV=test, else ./presence.db; a path-valued variable', () => {
    expect(defaultPresenceDbPath({ PRESENCE_DB_PATH: '/app/data/presence.db', NODE_ENV: 'test' })).toBe('/app/data/presence.db');
    expect(defaultPresenceDbPath({ NODE_ENV: 'test' })).toBe(':memory:');
    expect(defaultPresenceDbPath({ NODE_ENV: 'production' })).toBe('./presence.db');
    expect(defaultPresenceDbPath({ PRESENCE_DB_PATH: '  ' })).toBe('./presence.db');
    expect(isPathValuedVariable('PRESENCE_DB_PATH')).toBe(true);
    // InventoryStore under jest: history in memory unless told otherwise
    const s = new InventoryStore(':memory:');
    expect(s.history.dbPath).toBe(':memory:');
    return s.close();
  });

  it('opens its own file in WAL mode and names it in the log', async () => {
    const file = path.join(dir, 'sub', 'presence.db');
    const h = new PresenceHistoryStore(file);
    await h.ready;
    expect(h.available).toBe(true);
    expect(fs.existsSync(file)).toBe(true);
    expect(logs.mock.calls.flat().join('\n')).toContain(`[presence] presence history database: ${file}`);
    await h.close();
    const db = rawDb(file);
    expect((await db.all('PRAGMA journal_mode'))[0].journal_mode).toBe('wal');
    await db.close();
  });

  it('records sweeps into presence.db; inventory.db keeps only the state', async () => {
    const inv = path.join(dir, 'inventory.db');
    const pres = path.join(dir, 'presence.db');
    const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
    const a = pe('E2E-A');
    await s.upsertRecords([a], hourIso(9));
    await s.upsertRecords([{ ...a, specifics: { ...a.specifics, isOnline: false } }], hourIso(10));
    await s.recordObservations([{ protectedEntityId: a._id, online: true }], hourIso(10) .replace('10:00', '10:30'));
    const d = (await s.presenceData([a._id], 200)).get(a._id)!;
    expect(d.buckets.map(b => [b.hour, b.online, b.total])).toEqual([[9, 1, 1], [10, 0, 1]]);
    expect(d.transitions.map(t => t.online)).toEqual([true, false, true]);
    expect(d.state?.lastState).toBe(true);
    expect(await s.presenceCounts()).toEqual({ hosts: 1, buckets: 2, transitions: 3 });
    const st = await s.presenceHistoryStatus();
    expect(st).toMatchObject({ dbPath: pres, available: true, error: null, migration: 'none', counts: { hosts: 1, buckets: 2, transitions: 3 } });
    await s.close();
    expect(await tables(inv)).not.toEqual(expect.arrayContaining(['host_presence_hourly']));
    expect(await tables(inv)).not.toContain('host_presence_transitions');
    expect(await tables(inv)).toContain('host_presence_state');
    const p = rawDb(pres);
    expect((await p.all('SELECT COUNT(*) AS n FROM host_presence_hourly'))[0].n).toBe(2);
    expect((await p.all('SELECT COUNT(*) AS n FROM host_presence_transitions'))[0].n).toBe(3);
    await p.close();
  });

  it('cannot open presence.db: logged with [presence], the index keeps working, nothing recorded, status and health say so', async () => {
    const inv = path.join(dir, 'inventory.db');
    // a directory where the file should be: SQLite cannot open it
    const pres = path.join(dir, 'is-a-dir.db');
    fs.mkdirSync(pres);
    const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
    const a = pe('NOFILE-A');
    expect(await s.upsertRecords([a], hourIso(9))).toBe(1);
    expect((await s.search({ q: 'nofile-a', limit: 5, offset: 0 })).rows.map(r => r.name)).toEqual(['NOFILE-A']);
    const d = (await s.presenceData([a._id], 200)).get(a._id)!;
    expect(d.buckets).toEqual([]);
    expect(d.state?.lastState).toBe(true); // state lives in inventory.db
    const st = await s.presenceHistoryStatus();
    expect(st.available).toBe(false);
    expect(st.error).toBeTruthy();
    expect(errors.mock.calls.flat().join('\n')).toMatch(/\[presence\] cannot open the presence history database .*is-a-dir\.db.*not recorded/);
    const health = computeHealth({ inventory: { enabled: true, stale: false, presenceHistory: st } } as never);
    expect(health.reasons).toContain('Presence history not recorded');
    await s.close();
  });

  it('a failed history write is logged and never fails the sweep (state committed first)', async () => {
    class Broken extends PresenceHistoryStore {
      async write(_batch: PresenceHistoryBatch): Promise<boolean> { throw new Error('disk I/O error'); }
    }
    const history = new Broken(':memory:');
    const s = new InventoryStore(':memory:', { presence: UTC, history });
    const a = pe('BROKEN-A');
    expect(await s.upsertRecords([a], hourIso(9))).toBe(1);
    expect(await s.recordObservations([{ protectedEntityId: a._id, online: false }], hourIso(9).replace('09:00', '09:30'))).toBe(1);
    const d = (await s.presenceData([a._id], 200)).get(a._id)!;
    expect(d.state).toMatchObject({ lastState: false, lastSampleAt: hourIso(9).replace('09:00', '09:30') });
    expect(errors.mock.calls.flat().join('\n')).toMatch(/\[presence\] recording presence history in :memory: failed .*disk I\/O error/);
    await s.close();
    await history.close();
  });

  describe('one-time move out of inventory.db', () => {
    it('copies the rows, drops the old tables, logs the counts; reads give the same data; a rerun is a no-op', async () => {
      const inv = path.join(dir, 'inventory.db');
      const pres = path.join(dir, 'presence.db');
      const ids = await legacyInventory(inv, 30, 50, 7);
      const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await s.historyReady;
      expect(await tables(inv)).not.toContain('host_presence_hourly');
      expect(await tables(inv)).not.toContain('host_presence_transitions');
      expect(await s.presenceCounts()).toEqual({ hosts: 30, buckets: 30 * 50, transitions: 30 * 7 });
      const d = (await s.presenceData([ids[3]], 200)).get(ids[3])!;
      expect(d.buckets).toHaveLength(50);
      expect(d.transitions.map(t => t.at)).toEqual(Array.from({ length: 7 }, (_, t) => hourIso(6 - t)));
      expect(logs.mock.calls.flat().join('\n')).toMatch(/\[presence\] presence history moved from .*inventory\.db to .*presence\.db: 1500 bucket rows, 210 transitions in \d+ ms/);
      const st = await s.presenceHistoryStatus();
      expect(st.migration).toBe('done');
      expect(st.migrated).toMatchObject({ buckets: 1500, transitions: 210 });
      // new samples land on the moved rows
      await s.upsertRecords([pe('LEG-NEW')], hourIso(200));
      await s.close();

      logs.mockClear();
      const again = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await again.historyReady;
      expect((await again.presenceHistoryStatus()).migration).toBe('none');
      expect(await again.presenceCounts()).toEqual({ hosts: 31, buckets: 1501, transitions: 211 });
      expect(logs.mock.calls.flat().join('\n')).not.toContain('presence history moved');
      await again.close();
    });

    it('an interrupted copy resumes: rows already copied are not doubled', async () => {
      const inv = path.join(dir, 'inventory.db');
      const pres = path.join(dir, 'presence.db');
      await legacyInventory(inv, 12, 20, 5);
      // what an interrupted first start left: part of the rows in presence.db, no record of the move
      const h = new PresenceHistoryStore(pres);
      const db = rawDb(inv);
      const someHourly = await db.all('SELECT * FROM host_presence_hourly ORDER BY protected_entity_id, dow, hour LIMIT 77');
      const someTr = await db.all('SELECT rowid AS rid, * FROM host_presence_transitions ORDER BY rowid LIMIT 23');
      await db.close();
      await h.importHourly(someHourly.map(r => ({ peId: String(r.protected_entity_id), dow: Number(r.dow), hour: Number(r.hour), online: Number(r.online_samples), total: Number(r.total_samples), lastSampleAt: String(r.last_sample_at) })));
      await h.importTransitions(someTr.map(r => ({ peId: String(r.protected_entity_id), at: String(r.at), online: Number(r.online) })));
      await h.close();

      const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await s.historyReady;
      expect(await s.presenceCounts()).toEqual({ hosts: 12, buckets: 240, transitions: 60 });
      expect(await tables(inv)).not.toContain('host_presence_hourly');
      await s.close();
    });

    it('crash after a complete copy but before the DROP: the next start copies again without doubling anything', async () => {
      const inv = path.join(dir, 'inventory.db');
      const pres = path.join(dir, 'presence.db');
      const ids = await legacyInventory(inv, 4, 10, 3);
      const h = new PresenceHistoryStore(pres);
      const db = rawDb(inv);
      const hourly = await db.all('SELECT * FROM host_presence_hourly');
      const tr = await db.all('SELECT * FROM host_presence_transitions ORDER BY rowid');
      await db.close();
      await h.importHourly(hourly.map(r => ({ peId: String(r.protected_entity_id), dow: Number(r.dow), hour: Number(r.hour), online: Number(r.online_samples), total: Number(r.total_samples), lastSampleAt: String(r.last_sample_at) })));
      await h.importTransitions(tr.map(r => ({ peId: String(r.protected_entity_id), at: String(r.at), online: Number(r.online) })));
      await h.close();
      const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await s.historyReady;
      expect(await tables(inv)).not.toContain('host_presence_transitions');
      expect(await s.presenceCounts()).toEqual({ hosts: 4, buckets: 40, transitions: 12 });
      expect((await s.presenceData([ids[1]], 200)).get(ids[1])!.transitions.map(t => t.at)).toEqual([hourIso(2), hourIso(1), hourIso(0)]);
      await s.close();
    });

    it('history of a host pruned while an interrupted copy had already copied it is dropped by the move', async () => {
      const inv = path.join(dir, 'inventory.db');
      const pres = path.join(dir, 'presence.db');
      await legacyInventory(inv, 2, 3, 1);
      const h = new PresenceHistoryStore(pres);
      await h.importHourly([{ peId: 'pruned-meanwhile', dow: 1, hour: 1, online: 1, total: 1, lastSampleAt: null }]);
      await h.importTransitions([{ peId: 'pruned-meanwhile', at: hourIso(1), online: 1 }]);
      await h.close();
      const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await s.historyReady;
      expect(await s.presenceCounts()).toEqual({ hosts: 2, buckets: 6, transitions: 2 });
      expect(logs.mock.calls.flat().join('\n')).toMatch(/history of 1 host\(s\) no longer in the index dropped/);
      await s.close();
    });

    it('presence.db unavailable: the old tables stay and stay readable, nothing new is recorded', async () => {
      const inv = path.join(dir, 'inventory.db');
      const pres = path.join(dir, 'blocked.db');
      fs.mkdirSync(pres);
      const ids = await legacyInventory(inv, 3, 5, 2);
      const s = new InventoryStore(inv, { presence: UTC, presenceDbPath: pres });
      await s.historyReady;
      expect(await tables(inv)).toContain('host_presence_hourly');
      expect((await s.presenceData([ids[0]], 200)).get(ids[0])!.buckets).toHaveLength(5);
      await s.upsertRecords([pe('BLOCKED-NEW')], hourIso(300));
      expect(await s.presenceCounts()).toEqual({ hosts: 4, buckets: 15, transitions: 6 });
      expect((await s.presenceHistoryStatus()).migration).toBe('failed');
      await s.close();
    });

    it('pruned hosts lose their history in presence.db too', async () => {
      const s = new InventoryStore(':memory:', { presence: UTC });
      const keep = pe('KEEP');
      const gone = pe('GONE');
      await s.upsertRecords([keep, gone], hourIso(1));
      await s.upsertRecords([keep], hourIso(2));
      expect(await s.deleteNotSeenSince(hourIso(2))).toBe(1);
      expect((await s.presenceData([gone._id], 200)).has(gone._id)).toBe(false);
      expect(await s.presenceCounts()).toEqual({ hosts: 1, buckets: 2, transitions: 1 });
      await s.close();
    });
  });
});
