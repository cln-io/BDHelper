/**
 * Presence HISTORY store: its own SQLite file (PRESENCE_DB_PATH, default DATA_DIR/presence.db; :memory: under
 * NODE_ENV=test), apart from the hostname index (INVENTORY_DB_PATH).
 *
 * Tables
 *  - host_presence_hourly: one row per (host, weekday, hour) with online / total samples (≤ 168 per host).
 *  - host_presence_transitions: state changes (first observation + flips), newest
 *    PRESENCE_TRANSITIONS_PER_HOST per host (trimmed on write).
 *  - presence_meta: key/value; `migrated_from_inventory` notes the one-time move of the two tables
 *    above out of inventory.db (InventoryStore.migratePresenceHistory; informational, for the Status page).
 *
 * The current state per host (host_presence_state: last state, last online/offline, counters) stays in
 * inventory.db: the presence lane's watch list joins it with the endpoints table, and it decides on every
 * sample whether a flip happened (one row per host, rewritten with the endpoint row). Only the history,
 * which grows with time and is written on every sweep page, lives here, so it can be wiped, rotated or
 * backed up without touching the host index. Nothing on the Hosts list / facets / host detail hot paths
 * reads this file; the presence stats read it per host id (no cross-file join, no ATTACH).
 *
 * Opening the file may fail (permissions, full disk, corrupt file): `ready` never rejects; `available`
 * turns false, the error is logged once with a [presence] prefix, writes become no-ops and reads return
 * nothing. The host index and the service keep running; the Status page shows why.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';
import { databasePath } from '../server/data-dir.js';

export function defaultPresenceDbPath(env: NodeJS.ProcessEnv = process.env): string {
  return databasePath('PRESENCE_DB_PATH', env);
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS host_presence_hourly (
  protected_entity_id TEXT NOT NULL,
  dow INTEGER NOT NULL,
  hour INTEGER NOT NULL,
  online_samples INTEGER NOT NULL DEFAULT 0,
  total_samples INTEGER NOT NULL DEFAULT 0,
  last_sample_at TEXT,
  PRIMARY KEY (protected_entity_id, dow, hour)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS host_presence_transitions (
  protected_entity_id TEXT NOT NULL,
  at TEXT NOT NULL,
  online INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_presence_tr_pe_at ON host_presence_transitions(protected_entity_id, at);
CREATE TABLE IF NOT EXISTS presence_meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
`;

/** Rows per multi-row statement (≤ 6 parameters each: far below SQLite's variable limit). */
const CHUNK = 500;

type Row = Record<string, unknown>;

/** One bucket sample: (host, weekday, hour, online 0/1, sample time). */
export type HourlySample = [peId: string, dow: number, hour: number, online: 0 | 1, at: string];
/** One transition: (host, time, online 0/1). */
export type TransitionRow = [peId: string, at: string, online: 0 | 1];

/** History rows one sweep page / observation batch produces (written after the state commit). */
export interface PresenceHistoryBatch {
  hourly: HourlySample[];
  transitions: TransitionRow[];
  /** Hosts above the per-host transition cap: keep only their newest `cap` transitions. */
  trim: string[];
  cap: number;
}

export interface LegacyHourlyRow { peId: string; dow: number; hour: number; online: number; total: number; lastSampleAt: string | null }
export interface LegacyTransitionRow { peId: string; at: string; online: number }

export interface PresenceMigrationRecord { at: string; buckets: number; transitions: number; ms: number }

export interface PresenceHistoryStatus {
  dbPath: string;
  /** false: the file could not be opened; presence history is not recorded. */
  available: boolean;
  error: string | null;
  /** pending = the one-time move out of inventory.db is still running. */
  migration: 'none' | 'pending' | 'done' | 'failed';
  migrationError: string | null;
  /** The finished move (from presence_meta), when one happened. */
  migrated: PresenceMigrationRecord | null;
  counts: { hosts: number; buckets: number; transitions: number } | null;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export class PresenceHistoryStore {
  private db: sqlite3.Database | null = null;
  /** Resolves once the file is open and the schema exists, or once opening failed (never rejects). */
  readonly ready: Promise<void>;
  available = false;
  error: string | null = null;
  /** Writes run one after another (a batch is one transaction on this connection). */
  private chain: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(readonly dbPath: string) {
    this.ready = this.open().then(
      () => {
        this.available = true;
        console.log(`[presence] presence history database: ${dbPath}`);
      },
      e => {
        this.error = errMsg(e);
        this.available = false;
        console.error(`⚠️ [presence] cannot open the presence history database ${dbPath}: ${this.error}; presence history (weekday-hour buckets, transitions) is not recorded, the hostname index keeps working`);
        if (this.db) this.db.close(() => undefined);
        this.db = null;
      },
    );
  }

  private async open(): Promise<void> {
    if (this.dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(this.dbPath));
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = await new Promise<sqlite3.Database>((resolve, reject) => {
      const db = new sqlite3.Database(this.dbPath, err => (err ? reject(err) : resolve(db)));
    });
    await this.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;').catch(() => undefined);
    await this.exec(SCHEMA);
  }

  private exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.db!.exec(sql, err => (err ? reject(err) : resolve())));
  }

  private run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.db!.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.db!.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  /** One transaction at a time on this connection; false (nothing done) when the file is not open. */
  private tx(fn: () => Promise<void>): Promise<boolean> {
    const next = this.chain.then(() => this.ready).then(async () => {
      if (!this.available || this.closed || !this.db) return false;
      await this.run('BEGIN IMMEDIATE');
      try {
        await fn();
        await this.run('COMMIT');
        return true;
      } catch (e) {
        await this.run('ROLLBACK').catch(() => undefined);
        throw e;
      }
    });
    this.chain = next.catch(() => undefined);
    return next;
  }

  // ---------------------------------------------------------------- writes

  /** Bucket samples, transitions and the per-host trim of one sweep page / observation batch, in one transaction. */
  async write(batch: PresenceHistoryBatch): Promise<boolean> {
    await this.ready;
    if (batch.hourly.length === 0 && batch.transitions.length === 0 && batch.trim.length === 0) return true;
    return this.tx(async () => {
      for (let i = 0; i < batch.hourly.length; i += CHUNK) {
        const part = batch.hourly.slice(i, i + CHUNK);
        await this.run(`INSERT INTO host_presence_hourly (protected_entity_id, dow, hour, online_samples, total_samples, last_sample_at)
          VALUES ${part.map(() => '(?, ?, ?, ?, 1, ?)').join(',')}
          ON CONFLICT(protected_entity_id, dow, hour) DO UPDATE SET online_samples = online_samples + excluded.online_samples,
            total_samples = total_samples + 1, last_sample_at = excluded.last_sample_at`, part.flat());
      }
      for (let i = 0; i < batch.transitions.length; i += CHUNK) {
        const part = batch.transitions.slice(i, i + CHUNK);
        await this.run(`INSERT INTO host_presence_transitions (protected_entity_id, at, online)
          VALUES ${part.map(() => '(?, ?, ?)').join(',')}`, part.flat());
      }
      for (const id of batch.trim) {
        await this.run(`DELETE FROM host_presence_transitions WHERE protected_entity_id = ? AND rowid NOT IN
          (SELECT rowid FROM host_presence_transitions WHERE protected_entity_id = ? ORDER BY at DESC, rowid DESC LIMIT ?)`, [id, id, batch.cap]);
      }
    });
  }

  /** Forget hosts the index pruned (their buckets and transitions). */
  async deleteHosts(ids: string[]): Promise<void> {
    await this.ready;
    if (ids.length === 0) return;
    await this.tx(async () => {
      for (let i = 0; i < ids.length; i += CHUNK) {
        const part = ids.slice(i, i + CHUNK);
        const ph = part.map(() => '?').join(',');
        await this.run(`DELETE FROM host_presence_hourly WHERE protected_entity_id IN (${ph})`, part);
        await this.run(`DELETE FROM host_presence_transitions WHERE protected_entity_id IN (${ph})`, part);
      }
    });
  }

  // ---------------------------------------------------------------- one-time move out of inventory.db

  async getMigration(): Promise<PresenceMigrationRecord | null> {
    await this.ready;
    if (!this.available || this.closed) return null;
    const r = (await this.all("SELECT value FROM presence_meta WHERE key = 'migrated_from_inventory'"))[0];
    if (!r || typeof r.value !== 'string') return null;
    try {
      return JSON.parse(r.value) as PresenceMigrationRecord;
    } catch {
      return { at: '', buckets: 0, transitions: 0, ms: 0 };
    }
  }

  /** Copy bucket rows from inventory.db (INSERT OR IGNORE: a resumed copy skips what an interrupted one wrote). */
  async importHourly(rows: LegacyHourlyRow[]): Promise<void> {
    await this.tx(async () => {
      for (let i = 0; i < rows.length; i += CHUNK) {
        const part = rows.slice(i, i + CHUNK);
        await this.run(`INSERT OR IGNORE INTO host_presence_hourly (protected_entity_id, dow, hour, online_samples, total_samples, last_sample_at)
          VALUES ${part.map(() => '(?, ?, ?, ?, ?, ?)').join(',')}`, part.flatMap(r => [r.peId, r.dow, r.hour, r.online, r.total, r.lastSampleAt]));
      }
    });
  }

  /**
   * Copy transitions in the given (old rowid) order, skipping any identical (host, at, online) row already
   * here: a resumed copy adds nothing twice, and no old rowid can collide with a newer row.
   */
  async importTransitions(rows: LegacyTransitionRow[]): Promise<void> {
    await this.tx(async () => {
      for (let i = 0; i < rows.length; i += CHUNK) {
        const part = rows.slice(i, i + CHUNK);
        await this.run(`INSERT INTO host_presence_transitions (protected_entity_id, at, online)
          SELECT v.column1, v.column2, v.column3 FROM (VALUES ${part.map(() => '(?, ?, ?)').join(',')}) AS v
          WHERE NOT EXISTS (SELECT 1 FROM host_presence_transitions t
            WHERE t.protected_entity_id = v.column1 AND t.at = v.column2 AND t.online = v.column3)`, part.flatMap(r => [r.peId, r.at, r.online]));
      }
    });
  }

  /** Every host id with history rows (the move's orphan check). */
  async hostIds(): Promise<string[]> {
    await this.ready;
    if (!this.available || this.closed) return [];
    return (await this.all(`SELECT DISTINCT protected_entity_id FROM host_presence_hourly
      UNION SELECT DISTINCT protected_entity_id FROM host_presence_transitions`)).map(r => String(r.protected_entity_id));
  }

  async markMigrated(rec: PresenceMigrationRecord): Promise<void> {
    await this.tx(async () => {
      await this.run("INSERT OR REPLACE INTO presence_meta (key, value) VALUES ('migrated_from_inventory', ?)", [JSON.stringify(rec)]);
    });
  }

  // ---------------------------------------------------------------- reads

  /** Buckets and the newest `transitionLimit` transitions per host (newest first; `onlineOnly` = online transitions only). */
  async read(peIds: string[], transitionLimit: number, onlineOnly: boolean): Promise<{ buckets: Row[]; transitions: Row[] }> {
    await this.ready;
    if (!this.available || this.closed || peIds.length === 0) return { buckets: [], transitions: [] };
    const buckets: Row[] = [];
    const transitions: Row[] = [];
    for (let i = 0; i < peIds.length; i += CHUNK) {
      const chunk = peIds.slice(i, i + CHUNK);
      const ph = chunk.map(() => '?').join(',');
      const [b, t] = await Promise.all([
        this.all(`SELECT protected_entity_id, dow, hour, online_samples, total_samples, last_sample_at FROM host_presence_hourly
          WHERE protected_entity_id IN (${ph})`, chunk),
        this.all(`SELECT protected_entity_id, at, online FROM (
            SELECT protected_entity_id, at, online, ROW_NUMBER() OVER (PARTITION BY protected_entity_id ORDER BY at DESC, rowid DESC) AS rn
            FROM host_presence_transitions WHERE protected_entity_id IN (${ph})${onlineOnly ? ' AND online = 1' : ''})
          WHERE rn <= ? ORDER BY protected_entity_id, rn`, [...chunk, transitionLimit]),
      ]);
      buckets.push(...b);
      transitions.push(...t);
    }
    return { buckets, transitions };
  }

  /** Row counts (status / tests); null when the file is not open. */
  async counts(): Promise<{ buckets: number; transitions: number } | null> {
    await this.ready;
    if (!this.available || this.closed) return null;
    const r = (await this.all(`SELECT (SELECT COUNT(*) FROM host_presence_hourly) AS buckets,
      (SELECT COUNT(*) FROM host_presence_transitions) AS transitions`))[0];
    return { buckets: Number(r?.buckets ?? 0), transitions: Number(r?.transitions ?? 0) };
  }

  close(): Promise<void> {
    return this.ready.then(() => this.chain).then(() => new Promise<void>(resolve => {
      this.closed = true;
      if (!this.db) return resolve();
      const db = this.db;
      this.db = null;
      db.close(err => {
        if (err) console.error(`[presence] closing the presence history database failed: ${err.message}`);
        resolve();
      });
    }));
  }
}
