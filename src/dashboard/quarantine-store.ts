/**
 * Quarantine lane storage: its own SQLite file (QUARANTINE_DB_PATH, default ./quarantine.db; :memory: under
 * NODE_ENV=test), WAL + busy_timeout like the queue and error log databases.
 *
 *  - quarantine_records: one row per console record of the default window (deduplicated on the console's _id), with
 *    the columns the tab filters and sorts on (lower-cased) and the raw record; indexed, so a page, a count and the
 *    facets over tens of thousands of rows are SQL, never an in-memory copy per request.
 *  - quarantine_record_threats: the threat names of each record (threat filter and facet).
 *  - quarantine_lane: the lane's claim, last runs, backoff, the re-read requests of the pages, and the progress of
 *    the incremental read (the running sweep's cursor, first pass complete, last full pass, console total, safety bound).
 *
 * The lane (src/dashboard/quarantine-sync.ts) and the web side (QuarantineService, the Status card) meet only
 * here, so the lane can run in a process of its own. The list is a cache: losing the file costs one first pass.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';
import {
  STATUS_GROUPS, toItem,
  type DateWindow, type ListQuery, type QuarantineLaneState, type QuarantineSnapshotMeta, type QuarantineSnapshotStore, type SortKey, type SweepKind,
} from './quarantine.js';
import type { QuarantineRawRecord } from '../types/index.js';
import { databasePath } from '../server/data-dir.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS quarantine_records (
  id TEXT PRIMARY KEY,
  quarantined_date TEXT NOT NULL,
  day TEXT NOT NULL,
  host TEXT NOT NULL,
  host_lc TEXT NOT NULL,
  file_lc TEXT NOT NULL,
  path_lc TEXT NOT NULL,
  threat_lc TEXT NOT NULL,
  size_key INTEGER NOT NULL,
  action_status INTEGER NOT NULL,
  status_group TEXT NOT NULL,
  status_label TEXT NOT NULL,
  search TEXT NOT NULL,
  raw TEXT NOT NULL,
  read_ms INTEGER NOT NULL,
  seen_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_records_date ON quarantine_records (quarantined_date DESC, id);
CREATE INDEX IF NOT EXISTS quarantine_records_day ON quarantine_records (day);
CREATE INDEX IF NOT EXISTS quarantine_records_host ON quarantine_records (host_lc, quarantined_date);
CREATE INDEX IF NOT EXISTS quarantine_records_facet_host ON quarantine_records (day, host);
CREATE INDEX IF NOT EXISTS quarantine_records_status ON quarantine_records (status_group, quarantined_date);
CREATE INDEX IF NOT EXISTS quarantine_records_action ON quarantine_records (action_status, day);
CREATE INDEX IF NOT EXISTS quarantine_records_seen ON quarantine_records (seen_ms);
CREATE TABLE IF NOT EXISTS quarantine_record_threats (
  id TEXT NOT NULL,
  day TEXT NOT NULL,
  name TEXT NOT NULL,
  name_lc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_record_threats_id ON quarantine_record_threats (id);
CREATE INDEX IF NOT EXISTS quarantine_record_threats_name ON quarantine_record_threats (name_lc, id);
CREATE INDEX IF NOT EXISTS quarantine_record_threats_day ON quarantine_record_threats (day, name);
CREATE TABLE IF NOT EXISTS quarantine_lane (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  claim_owner TEXT,
  claimed_at TEXT,
  ticked_at TEXT,
  last_started_at TEXT,
  last_finished_at TEXT,
  last_ok_at TEXT,
  last_error TEXT,
  last_ms INTEGER,
  next_run_at TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  requested_at TEXT
);
INSERT OR IGNORE INTO quarantine_lane (id) VALUES (1);
`;

/** Lane columns added for the incremental read (ALTER TABLE on databases of earlier builds). */
const LANE_COLUMNS: Array<[string, string]> = [
  ['sweep_kind', 'TEXT'], ['sweep_started_ms', 'INTEGER'], ['sweep_from', 'TEXT'], ['sweep_to', 'TEXT'], ['sweep_floor', 'TEXT'],
  ['sweep_cursor', 'TEXT'], ['sweep_page', 'INTEGER'], ['sweep_total', 'INTEGER'], ['sweep_remaining', 'INTEGER'],
  ['first_complete_at', 'TEXT'], ['last_full_at', 'TEXT'], ['last_regular_at', 'TEXT'], ['window_from', 'TEXT'], ['window_to', 'TEXT'],
  ['console_total', 'INTEGER'], ['cap_hit', 'INTEGER NOT NULL DEFAULT 0'], ['last_new', 'INTEGER'], ['last_updated', 'INTEGER'],
  ['last_removed', 'INTEGER'], ['last_pages', 'INTEGER'], ['waiting_since', 'TEXT'],
];

const LANE_COLS: Record<string, string> = {
  lastStartedAt: 'last_started_at', lastFinishedAt: 'last_finished_at', lastOkAt: 'last_ok_at', lastError: 'last_error',
  lastMs: 'last_ms', nextRunAt: 'next_run_at', consecutiveFailures: 'consecutive_failures',
  sweepKind: 'sweep_kind', sweepStartedMs: 'sweep_started_ms', sweepFrom: 'sweep_from', sweepTo: 'sweep_to', sweepFloor: 'sweep_floor',
  sweepCursor: 'sweep_cursor', sweepPage: 'sweep_page', sweepTotal: 'sweep_total', sweepRemaining: 'sweep_remaining',
  firstCompleteAt: 'first_complete_at', lastFullAt: 'last_full_at', lastRegularAt: 'last_regular_at', windowFrom: 'window_from', windowTo: 'window_to',
  consoleTotal: 'console_total', capHit: 'cap_hit', lastNew: 'last_new', lastUpdated: 'last_updated', lastRemoved: 'last_removed',
  lastPages: 'last_pages', waitingSince: 'waiting_since',
};

/** Sort keys → column (ties: newest first, then id: a stable order across pages, as queryItems). */
const SORT_COLUMN: Record<SortKey, string> = {
  date: 'quarantined_date', host: 'host_lc', file: 'file_lc', path: 'path_lc', threat: 'threat_lc', size: 'size_key', status: 'status_label',
};

type Row = Record<string, unknown>;
const str = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const num = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

/** QUARANTINE_DB_PATH (trimmed), else DATA_DIR/quarantine.db (:memory: under NODE_ENV=test). */
export function readQuarantineDbPath(env: NodeJS.ProcessEnv = process.env): string {
  return databasePath('QUARANTINE_DB_PATH', env);
}

/** The columns a record is stored with (derived once at write time from the item the tab renders). */
function columnsOf(r: QuarantineRawRecord) {
  const it = toItem(r);
  const hay = [it.fileName, it.filePath, it.endpointName, it.endpointIp, ...it.threats.map(t => t.name)].join('\n').toLowerCase();
  return {
    id: it.id,
    date: it.quarantinedDate,
    day: /^\d{4}-\d{2}-\d{2}/.test(it.quarantinedDate) ? it.quarantinedDate.slice(0, 10) : '',
    host: it.endpointName || '',
    hostLc: (it.endpointName || '').toLowerCase(),
    fileLc: it.fileName.toLowerCase(),
    pathLc: it.filePath.toLowerCase(),
    threatLc: (it.threatName || '').toLowerCase(),
    sizeKey: it.size ?? -1,
    actionStatus: it.actionStatus,
    group: it.statusGroup,
    label: it.statusLabel,
    search: hay,
    threats: it.threats.map(t => t.name),
  };
}

/** The day after a console day ("2026-11-18" → "2026-11-19"). */
function nextDay(d: string): string {
  const t = Date.parse(`${d}T00:00:00Z`);
  return Number.isFinite(t) ? new Date(t + 86_400_000).toISOString().slice(0, 10) : d;
}

/** Status values whose record can still change on its own (a pending delete / restore / save, a retrieval running). */
export const CHANGEABLE_STATUSES = [1, 2, 5, 6, 16];

export class QuarantineStore implements QuarantineSnapshotStore {
  private db: sqlite3.Database | null = null;
  /** Rejects when the file cannot be opened or initialised (the tab then reads the console on demand). */
  readonly ready: Promise<void>;

  constructor(readonly dbPath: string = readQuarantineDbPath()) {
    this.ready = new Promise<void>((resolve, reject) => {
      try {
        if (dbPath !== ':memory:') {
          const dir = path.dirname(path.resolve(dbPath));
          if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        }
        this.db = new sqlite3.Database(dbPath, err => (err ? reject(err) : resolve()));
      } catch (e) {
        reject(e);
      }
    })
      .then(() => this.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;').catch(() => undefined))
      .then(() => this.exec(SCHEMA))
      .then(() => this.migrate());
    this.ready.catch(() => undefined); // callers see the rejection through ready and every method
  }

  private async migrate(): Promise<void> {
    const have = new Set((await this.all('PRAGMA table_info(quarantine_lane)')).map(r => String(r.name)));
    for (const [col, type] of LANE_COLUMNS) {
      if (!have.has(col)) await this.exec(`ALTER TABLE quarantine_lane ADD COLUMN ${col} ${type}`);
    }
    // Builds before the incremental read kept the whole list as one JSON value: the rows replace it (one first pass)
    const old = await this.get("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'quarantine_snapshot'");
    if (old) {
      await this.exec('DROP TABLE quarantine_snapshot');
      console.log(`[quarantine] list database ${this.dbPath}: the single-value list of earlier builds was replaced by one row per record (the lane reads the window again)`);
    }
  }

  private conn(): sqlite3.Database {
    if (!this.db) throw new Error(`quarantine database ${this.dbPath} is not open`);
    return this.db;
  }

  private exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.conn().exec(sql, err => (err ? reject(err) : resolve())));
  }

  private run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.conn().run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.conn().all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  private async get(sql: string, params: unknown[] = []): Promise<Row | undefined> {
    return (await this.all(sql, params))[0];
  }

  /** Several writes in one transaction (one writer at a time on this connection). */
  private txChain: Promise<unknown> = Promise.resolve();
  private tx<T>(fn: () => Promise<T>): Promise<T> {
    const go = async (): Promise<T> => {
      await this.exec('BEGIN IMMEDIATE');
      try {
        const out = await fn();
        await this.exec('COMMIT');
        return out;
      } catch (e) {
        await this.exec('ROLLBACK').catch(() => undefined);
        throw e;
      }
    };
    const p = this.txChain.then(go, go);
    this.txChain = p.catch(() => undefined);
    return p;
  }

  private async writeThreats(id: string, day: string, names: string[]): Promise<void> {
    await this.run('DELETE FROM quarantine_record_threats WHERE id = ?', [id]);
    for (const n of names) await this.run('INSERT INTO quarantine_record_threats (id, day, name, name_lc) VALUES (?, ?, ?, ?)', [id, day, n, n.toLowerCase()]);
  }

  // ---------------------------------------------------------------- records

  /**
   * Store records as one console read returned them (read at readMs): new ids are inserted, known ones marked seen
   * and replaced unless a fresher copy is stored (a single-record read or our own change made after readMs).
   */
  async upsertQuarantineRecords(records: QuarantineRawRecord[], readMs: number): Promise<{ inserted: number; updated: number }> {
    await this.ready;
    const valid = records.filter(r => r && typeof r._id === 'string');
    if (!valid.length) return { inserted: 0, updated: 0 };
    return this.tx(async () => {
      let inserted = 0, updated = 0;
      for (const r of valid) {
        const c = columnsOf(r);
        if (!c.day) continue;
        const raw = JSON.stringify(r);
        const old = await this.get('SELECT raw, read_ms FROM quarantine_records WHERE id = ?', [c.id]);
        if (!old) {
          await this.run(
            `INSERT INTO quarantine_records (id, quarantined_date, day, host, host_lc, file_lc, path_lc, threat_lc, size_key, action_status, status_group,
               status_label, search, raw, read_ms, seen_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [c.id, c.date, c.day, c.host, c.hostLc, c.fileLc, c.pathLc, c.threatLc, c.sizeKey, c.actionStatus, c.group, c.label, c.search, raw, readMs, readMs],
          );
          await this.writeThreats(c.id, c.day, c.threats);
          inserted++;
          continue;
        }
        if (Number(old.read_ms) > readMs) {
          // A fresher copy is stored: the record still exists (seen), its content stays
          await this.run('UPDATE quarantine_records SET seen_ms = MAX(seen_ms, ?) WHERE id = ?', [readMs, c.id]);
          continue;
        }
        if (String(old.raw) === raw) {
          await this.run('UPDATE quarantine_records SET seen_ms = MAX(seen_ms, ?), read_ms = ? WHERE id = ?', [readMs, readMs, c.id]);
          continue;
        }
        await this.writeRow(c, raw, readMs);
        await this.run('UPDATE quarantine_records SET seen_ms = MAX(seen_ms, ?) WHERE id = ?', [readMs, c.id]);
        updated++;
      }
      return { inserted, updated };
    });
  }

  private async writeRow(c: ReturnType<typeof columnsOf>, raw: string, readMs: number): Promise<void> {
    await this.run(
      `UPDATE quarantine_records SET quarantined_date = ?, day = ?, host = ?, host_lc = ?, file_lc = ?, path_lc = ?, threat_lc = ?, size_key = ?,
         action_status = ?, status_group = ?, status_label = ?, search = ?, raw = ?, read_ms = ? WHERE id = ?`,
      [c.date, c.day, c.host, c.hostLc, c.fileLc, c.pathLc, c.threatLc, c.sizeKey, c.actionStatus, c.group, c.label, c.search, raw, readMs, c.id],
    );
    await this.writeThreats(c.id, c.day, c.threats);
  }

  /**
   * A fresh copy of one record (a single-record read, or our own change: a retrieval just sent) replaces the stored
   * row unless the stored one was read later. Only rows already stored: the lane decides what the window holds.
   */
  async applyFreshQuarantineRecord(r: QuarantineRawRecord, atMs: number): Promise<boolean> {
    await this.ready;
    if (!r || typeof r._id !== 'string') return false;
    return this.tx(async () => {
      const old = await this.get('SELECT read_ms FROM quarantine_records WHERE id = ?', [r._id]);
      if (!old || Number(old.read_ms) > atMs) return false;
      const c = columnsOf(r);
      if (!c.day) return false;
      await this.writeRow(c, JSON.stringify(r), atMs);
      return true;
    });
  }

  /** Rows not seen by a read since sinceMs (on one day, or anywhere): what a complete read no longer lists. */
  async deleteUnseenQuarantine(sinceMs: number, day?: string): Promise<number> {
    await this.ready;
    const where = day ? 'seen_ms < ? AND day = ?' : 'seen_ms < ?';
    const params = day ? [sinceMs, day] : [sinceMs];
    return this.tx(async () => {
      await this.run(`DELETE FROM quarantine_record_threats WHERE id IN (SELECT id FROM quarantine_records WHERE ${where})`, params);
      return (await this.run(`DELETE FROM quarantine_records WHERE ${where}`, params)).changes;
    });
  }

  /** Rows quarantined before fromDay (they left the window). */
  async deleteQuarantineBefore(fromDay: string): Promise<number> {
    await this.ready;
    return this.tx(async () => {
      await this.run('DELETE FROM quarantine_record_threats WHERE day < ?', [fromDay]);
      return (await this.run('DELETE FROM quarantine_records WHERE day < ?', [fromDay])).changes;
    });
  }

  /** Keep at most `max` rows (the newest): the safety bound. */
  async trimQuarantine(max: number): Promise<number> {
    await this.ready;
    const n = await this.countQuarantine();
    if (n <= max) return 0;
    return this.tx(async () => {
      const cut = `SELECT id FROM quarantine_records ORDER BY quarantined_date ASC, id DESC LIMIT ${Math.floor(n - max)}`;
      await this.run(`DELETE FROM quarantine_record_threats WHERE id IN (${cut})`);
      return (await this.run(`DELETE FROM quarantine_records WHERE id IN (${cut})`)).changes;
    });
  }

  async countQuarantine(w?: DateWindow): Promise<number> {
    await this.ready;
    const r = w
      ? await this.get('SELECT COUNT(*) AS n FROM quarantine_records WHERE day >= ? AND day <= ?', [w.from, w.to])
      : await this.get('SELECT COUNT(*) AS n FROM quarantine_records');
    return Number(r?.n ?? 0);
  }

  /** Rows seen by a read since sinceMs (the running full pass's progress). */
  async countQuarantineSeenSince(sinceMs: number): Promise<number> {
    await this.ready;
    return Number((await this.get('SELECT COUNT(*) AS n FROM quarantine_records WHERE seen_ms >= ?', [sinceMs]))?.n ?? 0);
  }

  /** Newest and oldest quarantine time stored (console time, no offset). */
  async quarantineSpan(): Promise<{ newest: string | null; oldest: string | null }> {
    await this.ready;
    const r = await this.get('SELECT MAX(quarantined_date) AS newest, MIN(quarantined_date) AS oldest FROM quarantine_records');
    return { newest: str(r?.newest), oldest: str(r?.oldest) };
  }

  /** Days (newest first) holding records whose status can still change on its own, before `beforeDay`. */
  async changeableQuarantineDays(beforeDay: string, limit: number): Promise<string[]> {
    await this.ready;
    const rows = await this.all(
      `SELECT DISTINCT day FROM quarantine_records WHERE action_status IN (${CHANGEABLE_STATUSES.join(',')}) AND day < ? ORDER BY day DESC LIMIT ?`,
      [beforeDay, limit],
    );
    return rows.map(r => String(r.day));
  }

  private where(q: Pick<ListQuery, 'window' | 'q' | 'host' | 'threat' | 'status'>): { sql: string; params: unknown[] } {
    // The window on quarantined_date itself (not day): the date index then serves the filter and the default order
    const parts = ['quarantined_date >= ?', 'quarantined_date < ?'];
    const params: unknown[] = [q.window.from, nextDay(q.window.to)];
    const host = (q.host || '').toLowerCase();
    if (host) { parts.push('host_lc = ?'); params.push(host); }
    const threat = (q.threat || '').toLowerCase();
    if (threat) {
      parts.push('id IN (SELECT id FROM quarantine_record_threats WHERE name_lc = ? AND day >= ? AND day <= ?)');
      params.push(threat, q.window.from, q.window.to);
    }
    if (q.status && STATUS_GROUPS[q.status]) { parts.push('status_group = ?'); params.push(q.status); }
    const text = (q.q || '').toLowerCase();
    if (text) { parts.push('instr(search, ?) > 0'); params.push(text); }
    return { sql: parts.join(' AND '), params };
  }

  /** One page of the stored list, filtered and sorted as queryItems does (SQL: no copy of the list per request). */
  async listQuarantineRecords(q: ListQuery): Promise<{ rows: QuarantineRawRecord[]; total: number }> {
    await this.ready;
    const { sql, params } = this.where(q);
    const col = SORT_COLUMN[q.sort] ?? 'quarantined_date';
    const dir = q.dir === 'asc' ? 'ASC' : 'DESC';
    const order = col === 'quarantined_date' ? `quarantined_date ${dir}, id ASC` : `${col} ${dir}, quarantined_date DESC, id ASC`;
    const [rows, count] = await Promise.all([
      this.all(`SELECT raw FROM quarantine_records WHERE ${sql} ORDER BY ${order} LIMIT ? OFFSET ?`, [...params, q.perPage, (q.page - 1) * q.perPage]),
      this.get(`SELECT COUNT(*) AS n FROM quarantine_records WHERE ${sql}`, params),
    ]);
    const out: QuarantineRawRecord[] = [];
    for (const r of rows) {
      try { out.push(JSON.parse(String(r.raw)) as QuarantineRawRecord); } catch { /* a broken row is skipped */ }
    }
    return { rows: out, total: Number(count?.n ?? 0) };
  }

  /** Distinct hosts and threats of a window (most frequent first, at most `max` each), as facets() does. */
  async quarantineFacets(w: DateWindow, max = 200): Promise<{ hosts: string[]; threats: string[] }> {
    await this.ready;
    const [hosts, threats] = await Promise.all([
      this.all(`SELECT host, COUNT(*) AS n FROM quarantine_records WHERE day >= ? AND day <= ? AND host <> '' GROUP BY host ORDER BY n DESC, host ASC LIMIT ?`, [w.from, w.to, max]),
      this.all(`SELECT name, COUNT(*) AS n FROM quarantine_record_threats WHERE day >= ? AND day <= ? AND name <> '' GROUP BY name ORDER BY n DESC, name ASC LIMIT ?`, [w.from, w.to, max]),
    ]);
    return { hosts: hosts.map(r => String(r.host)), threats: threats.map(r => String(r.name)) };
  }

  /** Every stored record of a window, newest first (the harness and tests; the tab pages in SQL). */
  async quarantineRecordsIn(w: DateWindow): Promise<QuarantineRawRecord[]> {
    await this.ready;
    const rows = await this.all('SELECT raw FROM quarantine_records WHERE day >= ? AND day <= ? ORDER BY quarantined_date DESC, id ASC', [w.from, w.to]);
    return rows.map(r => JSON.parse(String(r.raw)) as QuarantineRawRecord);
  }

  /** The stored list without its records (a cheap read): null before the lane stored or started anything. */
  async quarantineSnapshotMeta(): Promise<QuarantineSnapshotMeta | null> {
    await this.ready;
    const [lane, n] = await Promise.all([this.getQuarantineLane(), this.countQuarantine()]);
    if (n === 0 && !lane.firstCompleteAt && !lane.sweepKind) return null;
    const from = lane.windowFrom ?? lane.sweepFrom;
    const to = lane.windowTo ?? lane.sweepTo;
    return {
      window: { from: from ?? '', to: to ?? '' },
      fetchedAt: lane.lastOkAt ?? lane.lastStartedAt ?? new Date(0).toISOString(),
      startedAt: lane.lastStartedAt ? Date.parse(lane.lastStartedAt) : 0,
      records: n,
      consoleTotal: lane.consoleTotal ?? null,
      truncated: lane.capHit === true,
      complete: lane.firstCompleteAt !== null,
    };
  }

  // ---------------------------------------------------------------- lane

  async getQuarantineLane(): Promise<QuarantineLaneState> {
    await this.ready;
    const r = (await this.get('SELECT * FROM quarantine_lane WHERE id = 1')) ?? {};
    const kind = str(r.sweep_kind);
    return {
      claimOwner: str(r.claim_owner),
      claimedAt: str(r.claimed_at),
      tickedAt: str(r.ticked_at),
      lastStartedAt: str(r.last_started_at),
      lastFinishedAt: str(r.last_finished_at),
      lastOkAt: str(r.last_ok_at),
      lastError: str(r.last_error),
      lastMs: num(r.last_ms),
      nextRunAt: str(r.next_run_at),
      consecutiveFailures: Number(r.consecutive_failures ?? 0),
      requestedAt: str(r.requested_at),
      sweepKind: kind === 'first' || kind === 'full' || kind === 'head' ? (kind as SweepKind) : null,
      sweepStartedMs: num(r.sweep_started_ms),
      sweepFrom: str(r.sweep_from),
      sweepTo: str(r.sweep_to),
      sweepFloor: str(r.sweep_floor),
      sweepCursor: str(r.sweep_cursor),
      sweepPage: num(r.sweep_page),
      sweepTotal: num(r.sweep_total),
      sweepRemaining: num(r.sweep_remaining),
      firstCompleteAt: str(r.first_complete_at),
      lastFullAt: str(r.last_full_at),
      lastRegularAt: str(r.last_regular_at),
      windowFrom: str(r.window_from),
      windowTo: str(r.window_to),
      consoleTotal: num(r.console_total),
      capHit: Number(r.cap_hit ?? 0) === 1,
      lastNew: num(r.last_new),
      lastUpdated: num(r.last_updated),
      lastRemoved: num(r.last_removed),
      lastPages: num(r.last_pages),
      waitingSince: str(r.waiting_since),
    };
  }

  /** A page served a stale list or asked for a refresh: ask the lane for a re-read (kept as is while one is already pending). */
  async requestQuarantineRefresh(atIso: string): Promise<void> {
    await this.ready;
    await this.run(
      `UPDATE quarantine_lane SET requested_at = ?
       WHERE id = 1 AND (requested_at IS NULL OR (last_started_at IS NOT NULL AND requested_at <= last_started_at))`,
      [atIso],
    );
  }

  /** Take the lane for one run (free, ours, or held by a claim older than staleBeforeIso). */
  async claimQuarantineLane(owner: string, atIso: string, staleBeforeIso: string): Promise<boolean> {
    await this.ready;
    const res = await this.run(
      `UPDATE quarantine_lane SET claim_owner = ?, claimed_at = ?, last_started_at = ?
       WHERE id = 1 AND (claim_owner IS NULL OR claim_owner = ? OR claimed_at IS NULL OR claimed_at < ?)`,
      [owner, atIso, atIso, owner, staleBeforeIso],
    );
    return res.changes > 0;
  }

  async heartbeatQuarantineLane(owner: string, atIso: string): Promise<boolean> {
    await this.ready;
    const res = await this.run('UPDATE quarantine_lane SET claimed_at = ? WHERE id = 1 AND claim_owner = ?', [atIso, owner]);
    return res.changes > 0;
  }

  /**
   * Save lane state: with owner, only while that claim is held (release frees it); without owner, unconditionally
   * (the wait for a console session, recorded without a claim).
   */
  async patchQuarantineLane(owner: string | null, patch: Partial<QuarantineLaneState>, release = false): Promise<void> {
    await this.ready;
    const sets = release ? ['claim_owner = NULL', 'claimed_at = NULL'] : [];
    const vals: unknown[] = [];
    for (const [k, v] of Object.entries(patch)) {
      if (!LANE_COLS[k] || v === undefined) continue;
      sets.push(`${LANE_COLS[k]} = ?`);
      vals.push(typeof v === 'boolean' ? (v ? 1 : 0) : v);
    }
    if (!sets.length) return;
    await this.run(`UPDATE quarantine_lane SET ${sets.join(', ')} WHERE id = 1${owner ? ' AND claim_owner = ?' : ''}`, owner ? [...vals, owner] : vals);
  }

  /** End a run: free the claim (only ours) and record its outcome. */
  async releaseQuarantineLane(owner: string, patch: Partial<Omit<QuarantineLaneState, 'claimOwner' | 'claimedAt' | 'tickedAt' | 'requestedAt'>>): Promise<void> {
    await this.patchQuarantineLane(owner, patch, true);
    // Nothing to patch still frees the claim
    if (!Object.values(patch).some(v => v !== undefined)) {
      await this.run('UPDATE quarantine_lane SET claim_owner = NULL, claimed_at = NULL WHERE id = 1 AND claim_owner = ?', [owner]);
    }
  }

  /** The lane's scheduler is alive (Status page: running vs. not started). */
  async tickQuarantineLane(atIso: string): Promise<void> {
    await this.ready;
    await this.run('UPDATE quarantine_lane SET ticked_at = ? WHERE id = 1', [atIso]);
  }

  close(): Promise<void> {
    const db = this.db;
    if (!db) return Promise.resolve();
    this.db = null;
    return new Promise((resolve, reject) => db.close(err => (err ? reject(err) : resolve())));
  }
}
