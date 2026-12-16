/**
 * Console activity storage: its own SQLite file (ACTIVITY_DB_PATH, default DATA_DIR/activity.db; :memory: under
 * NODE_ENV=test), WAL + busy_timeout like the other lane databases.
 *
 *  - activity_records: every record the lane read (Logs.readRecords), deduplicated on the console's _id; indexed
 *    columns (created, user, IP, model, action, target) plus the raw user / targets / details JSON.
 *  - activity_sessions: remote-shell sessions, built from their Session Started / Session Ended records.
 *  - activity_session_logs: the session log ZIP of a session (state pending / stored / unavailable / failed, attempts,
 *    next try, the original ZIP and the extracted transcript).
 *  - activity_lane: the lane's claim, cursor, last runs and backoff.
 *
 * The lane (activity-sync.ts) and the web side (activity-routes.ts, the Status card) meet only here. Rows outlive
 * the console's own history up to ACTIVITY_RETENTION_DAYS. This file holds personal data of named console users and
 * terminal transcripts: nothing here is logged.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';
import type { HistoryState } from './activity-history.js';
import type { WindowSizer } from './activity.js';
import { readActivityDbPath, type ActivityRow, type SessionFile, type ResumePoint, type SessionPatch } from './activity.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS activity_records (
  id TEXT PRIMARY KEY,
  created TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  day TEXT NOT NULL,
  user_name TEXT,
  user_name_lc TEXT,
  user_email TEXT,
  user_ip TEXT,
  role_name TEXT,
  record_source INTEGER,
  model INTEGER,
  action INTEGER,
  target_name TEXT,
  target_lc TEXT,
  targets TEXT,
  details TEXT,
  user_json TEXT,
  stream_id TEXT,
  new_device INTEGER NOT NULL DEFAULT 0,
  search TEXT NOT NULL DEFAULT '',
  ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_records_created ON activity_records (created_ms);
CREATE INDEX IF NOT EXISTS activity_records_created_text ON activity_records (created);
CREATE INDEX IF NOT EXISTS activity_records_user ON activity_records (user_name_lc, created_ms);
CREATE INDEX IF NOT EXISTS activity_records_model_action ON activity_records (model, action, created_ms);
CREATE INDEX IF NOT EXISTS activity_records_stream ON activity_records (stream_id);
-- The page's reads filter on the console day range (created) and group by area, action, user and day: one covering
-- index keeps list, facets and overview SQL-side and fast with a few hundred thousand rows (full history).
CREATE INDEX IF NOT EXISTS activity_records_cover ON activity_records (created, model, action, new_device, user_name);
CREATE TABLE IF NOT EXISTS activity_sessions (
  stream_id TEXT PRIMARY KEY,
  user_name TEXT,
  user_ip TEXT,
  shell_user TEXT,
  endpoint_name TEXT,
  started TEXT,
  started_ms INTEGER,
  ended TEXT,
  ended_ms INTEGER,
  uploaded TEXT,
  downloaded TEXT,
  uploaded_count INTEGER NOT NULL DEFAULT 0,
  downloaded_count INTEGER NOT NULL DEFAULT 0,
  start_record_id TEXT,
  end_record_id TEXT,
  first_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_sessions_started ON activity_sessions (started_ms);
CREATE TABLE IF NOT EXISTS activity_session_logs (
  stream_id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  next_try_ms INTEGER,
  first_checked_at TEXT,
  last_checked_at TEXT,
  fetched_at TEXT,
  zip_bytes INTEGER,
  text_bytes INTEGER,
  sha256 TEXT,
  entry_name TEXT,
  zip BLOB,
  transcript TEXT,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS activity_session_logs_due ON activity_session_logs (state, next_try_ms);
CREATE TABLE IF NOT EXISTS activity_lane (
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
  cursor_ms INTEGER,
  backfill_from_ms INTEGER,
  backlog INTEGER NOT NULL DEFAULT 0,
  last_ingested INTEGER,
  last_pages INTEGER,
  waiting_since TEXT,
  resume TEXT
);
INSERT OR IGNORE INTO activity_lane (id) VALUES (1);
`;

/** activity_lane columns added after the first release (ALTER TABLE on open). */
const LANE_COLUMNS_ADDED: ReadonlyArray<[string, string]> = [
  ['last_splits', 'INTEGER'], ['splits_total', 'INTEGER NOT NULL DEFAULT 0'], ['last_skipped', 'INTEGER'],
  ['skipped_total', 'INTEGER NOT NULL DEFAULT 0'], ['page_size', 'INTEGER'],
  ['history', 'TEXT'], ['forward_sizer', 'TEXT'],
];

type Row = Record<string, unknown>;

export interface ActivityLaneState {
  claimOwner: string | null;
  claimedAt: string | null;
  tickedAt: string | null;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  lastMs: number | null;
  /** Backoff / wait floor: no run before this. */
  nextRunAt: string | null;
  consecutiveFailures: number;
  /** Everything created before this instant has been read (ms); null = never ran (backfill pending). */
  cursorMs: number | null;
  backfillFromMs: number | null;
  /** The last run stopped at its page budget: the next tick goes on at once. */
  backlog: boolean;
  lastIngested: number | null;
  lastPages: number | null;
  /** The lane is waiting for a console session (it never logs in itself). */
  waitingSince: string | null;
  /** The window and page the last run stopped in (page budget spent), null when none. */
  resume: ResumePoint | null;
  /** Windows the console refused as too large (LogsQueryResultExceedsLimitException) and that were halved: last good run / all runs. */
  lastSplits: number | null;
  splitsTotal: number;
  /** One-second windows the console refused even so (their records are skipped): last good run / all runs. */
  lastSkipped: number | null;
  skippedTotal: number;
  /** Page size (records per readRecords call) of the last run. */
  pageSize: number | null;
  /** The one-time full-history read (activity-history.ts), null before it starts. */
  history: HistoryState | null;
  /** Window size of the backfill reader (adaptive, kept across runs), null before its first window. */
  forwardSizer: WindowSizer | null;
}

export type LanePatch = Partial<Omit<ActivityLaneState, 'claimOwner' | 'claimedAt' | 'tickedAt'>>;

export type SessionLogState = 'pending' | 'stored' | 'unavailable' | 'failed';

export interface SessionLogRow {
  streamId: string;
  state: SessionLogState;
  attempts: number;
  errors: number;
  nextTryMs: number | null;
  firstCheckedAt: string | null;
  lastCheckedAt: string | null;
  fetchedAt: string | null;
  zipBytes: number | null;
  textBytes: number | null;
  sha256: string | null;
  entryName: string | null;
  lastError: string | null;
}

export interface SessionRow {
  streamId: string;
  userName: string | null;
  userIp: string | null;
  shellUser: string | null;
  endpointName: string | null;
  started: string | null;
  startedMs: number | null;
  ended: string | null;
  endedMs: number | null;
  durationMs: number | null;
  uploaded: SessionFile[];
  downloaded: SessionFile[];
  uploadedCount: number;
  downloadedCount: number;
  startRecordId: string | null;
  endRecordId: string | null;
  log: SessionLogRow | null;
}

export interface StoredRecord {
  id: string;
  created: string;
  createdMs: number;
  userName: string | null;
  userEmail: string | null;
  userIp: string | null;
  roleName: string | null;
  recordSource: number | null;
  model: number | null;
  action: number | null;
  targetName: string | null;
  targets: unknown[];
  details: Record<string, unknown> | null;
  user: Record<string, unknown> | null;
  streamId: string | null;
}

export const ACTIVITY_SORTS = ['created', 'user', 'ip', 'model', 'action', 'target'] as const;
export type ActivitySort = typeof ACTIVITY_SORTS[number];
export const SESSION_SORTS = ['started', 'user', 'endpoint', 'duration', 'files', 'state'] as const;
export type SessionSort = typeof SESSION_SORTS[number];

/** Filters of the list, the facets and the overview (days are console days, YYYY-MM-DD, compared on `created`). */
export interface ActivityQuery {
  from?: string | null;
  to?: string | null;
  q?: string | null;
  user?: string | null;
  ip?: string | null;
  target?: string | null;
  models?: number[] | null;
  actions?: number[] | null;
  /** new_device: logins from a device the console had not seen. */
  flag?: 'new_device' | null;
  /** Epoch-ms bounds on created_ms (inclusive; the MCP list_activity window, finer than the console days). */
  fromMs?: number | null;
  toMs?: number | null;
  /**
   * Lower-cased host labels: the name of an endpoint target (target model 2 = Network / protected entity, or a target
   * without a model) or the details' endpointName equals one of them (exact, not contains). A policy or account that
   * shares a host's name does not match.
   */
  hosts?: string[] | null;
  /** Leave out the records of remote-shell sessions (their session rows stand for them). */
  noStream?: boolean;
}

export interface SessionQuery {
  from?: string | null;
  to?: string | null;
  user?: string | null;
  endpoint?: string | null;
  state?: SessionLogState | 'open' | null;
  /** Epoch-ms window the session overlaps (started at or before toMs, ended at or after fromMs; an open session by its start), inclusive. */
  fromMs?: number | null;
  toMs?: number | null;
  /** Lower-cased host labels the endpoint name equals (exact). */
  endpoints?: string[] | null;
  sort?: SessionSort;
  dir?: 'asc' | 'desc';
  limit: number;
  offset: number;
}

function likeArg(v: string): string {
  return `%${v.toLowerCase().replace(/[\\%_]/g, c => `\\${c}`)}%`;
}

const json = (v: unknown): string | null => (v === null || v === undefined ? null : JSON.stringify(v));
function parse<T>(v: unknown, def: T): T {
  if (typeof v !== 'string') return def;
  try { return JSON.parse(v) as T; } catch { return def; }
}
const str = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const num = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

export class ActivityStore {
  private db: sqlite3.Database | null = null;
  readonly ready: Promise<void>;

  constructor(readonly dbPath: string = readActivityDbPath()) {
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
      .then(() => this.addLaneColumns());
    this.ready.catch(() => undefined);
  }

  /** Lane columns added after the first release (an existing activity.db gets them on open). */
  private async addLaneColumns(): Promise<void> {
    const have = new Set((await this.all('PRAGMA table_info(activity_lane)')).map(r => String(r.name)));
    for (const [col, type] of LANE_COLUMNS_ADDED) {
      if (!have.has(col)) await this.exec(`ALTER TABLE activity_lane ADD COLUMN ${col} ${type}`);
    }
  }

  private conn(): sqlite3.Database {
    if (!this.db) throw new Error(`activity database ${this.dbPath} is not open`);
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

  /** Several writes in one transaction (one writer at a time: the lane's batches are small). */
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

  // ---------------------------------------------------------------- ingest

  /** Insert the records not stored yet (dedupe on the console's _id); returns how many were new. */
  async upsertRecords(rows: ActivityRow[], atIso: string): Promise<number> {
    await this.ready;
    if (!rows.length) return 0;
    return this.tx(async () => {
      let inserted = 0;
      for (const r of rows) {
        const res = await this.run(
          `INSERT INTO activity_records (id, created, created_ms, day, user_name, user_name_lc, user_email, user_ip, role_name, record_source,
             model, action, target_name, target_lc, targets, details, user_json, stream_id, new_device, search, ingested_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO NOTHING`,
          [r.id, r.created, r.createdMs, r.created.slice(0, 10), r.userName, r.userName?.toLowerCase() ?? null, r.userEmail, r.userIp, r.roleName,
            r.recordSource, r.model, r.action, r.targetName, r.targetName?.toLowerCase() ?? null, json(r.targets), json(r.details), json(r.user),
            r.streamId, r.details && r.details.newDevice === true ? 1 : 0, r.search, atIso],
        );
        inserted += res.changes;
      }
      return inserted;
    });
  }

  /** Merge remote-shell session facts (a start and an end record each add what they know). */
  async upsertSessions(patches: SessionPatch[]): Promise<void> {
    await this.ready;
    if (!patches.length) return;
    await this.tx(async () => {
      for (const p of patches) {
        const isEnd = p.ended !== null;
        await this.run(
          `INSERT INTO activity_sessions (stream_id, user_name, user_ip, shell_user, endpoint_name, started, started_ms, ended, ended_ms,
             uploaded, downloaded, uploaded_count, downloaded_count, start_record_id, end_record_id, first_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(stream_id) DO UPDATE SET
             user_name = COALESCE(activity_sessions.user_name, excluded.user_name),
             user_ip = COALESCE(activity_sessions.user_ip, excluded.user_ip),
             shell_user = COALESCE(activity_sessions.shell_user, excluded.shell_user),
             endpoint_name = COALESCE(activity_sessions.endpoint_name, excluded.endpoint_name),
             started = COALESCE(activity_sessions.started, excluded.started),
             started_ms = COALESCE(activity_sessions.started_ms, excluded.started_ms),
             ended = COALESCE(excluded.ended, activity_sessions.ended),
             ended_ms = COALESCE(excluded.ended_ms, activity_sessions.ended_ms),
             uploaded = COALESCE(excluded.uploaded, activity_sessions.uploaded),
             downloaded = COALESCE(excluded.downloaded, activity_sessions.downloaded),
             uploaded_count = MAX(activity_sessions.uploaded_count, excluded.uploaded_count),
             downloaded_count = MAX(activity_sessions.downloaded_count, excluded.downloaded_count),
             start_record_id = COALESCE(activity_sessions.start_record_id, excluded.start_record_id),
             end_record_id = COALESCE(excluded.end_record_id, activity_sessions.end_record_id),
             first_ms = MIN(activity_sessions.first_ms, excluded.first_ms)`,
          [p.streamId, p.userName, p.userIp, p.shellUser, p.endpointName, p.started, p.startedMs, p.ended, p.endedMs,
            json(p.uploaded), json(p.downloaded), p.uploaded?.length ?? 0, p.downloaded?.length ?? 0,
            isEnd ? null : p.recordId, isEnd ? p.recordId : null, p.startedMs ?? p.endedMs ?? 0],
        );
      }
    });
  }

  /**
   * Drop what is older than the retention (records by created, sessions by start, their logs with them). A cutoff
   * that is not a number, or not at least a day in the past, is refused (logged with [activity], nothing deleted): no
   * arithmetic slip (a retention of 0 = keep forever turned into "before now") can ever wipe the store.
   */
  async purgeBefore(cutoffMs: number, now: number = Date.now()): Promise<{ records: number; sessions: number; logs: number }> {
    await this.ready;
    if (!Number.isFinite(cutoffMs) || cutoffMs > now - 86_400_000) {
      console.error(`[activity] refused to prune the activity database with a cutoff ${Number.isFinite(cutoffMs) ? new Date(cutoffMs).toISOString() : String(cutoffMs)} (not at least a day in the past): nothing deleted`);
      return { records: 0, sessions: 0, logs: 0 };
    }
    return this.tx(async () => {
      const records = (await this.run('DELETE FROM activity_records WHERE created_ms < ?', [cutoffMs])).changes;
      const sessions = (await this.run('DELETE FROM activity_sessions WHERE COALESCE(started_ms, ended_ms, first_ms) < ?', [cutoffMs])).changes;
      const logs = (await this.run('DELETE FROM activity_session_logs WHERE stream_id NOT IN (SELECT stream_id FROM activity_sessions)')).changes;
      return { records, sessions, logs };
    });
  }

  // ---------------------------------------------------------------- session logs

  /**
   * A pending log row for every session that has ended (or started more than `openGiveUpMs` ago without an end
   * record: its end was never logged) and has none yet. Returns how many were added.
   */
  async addPendingSessionLogs(nowMs: number, openGiveUpMs: number): Promise<number> {
    await this.ready;
    const res = await this.run(
      `INSERT OR IGNORE INTO activity_session_logs (stream_id, state, attempts, errors, next_try_ms)
       SELECT s.stream_id, 'pending', 0, 0, ? FROM activity_sessions s
       WHERE (s.ended_ms IS NOT NULL OR COALESCE(s.started_ms, s.first_ms) < ?)
         AND NOT EXISTS (SELECT 1 FROM activity_session_logs l WHERE l.stream_id = s.stream_id)`,
      [nowMs, nowMs - openGiveUpMs],
    );
    return res.changes;
  }

  /** Pending logs whose next try is due, the longest overdue first (no session is starved by newer ones). */
  async dueSessionLogs(nowMs: number, limit: number): Promise<Array<{ streamId: string; attempts: number; errors: number; endedMs: number | null }>> {
    await this.ready;
    const rows = await this.all(
      `SELECT l.stream_id, l.attempts, l.errors, COALESCE(s.ended_ms, s.started_ms, s.first_ms) AS ended_ms
       FROM activity_session_logs l JOIN activity_sessions s ON s.stream_id = l.stream_id
       WHERE l.state = 'pending' AND COALESCE(l.next_try_ms, 0) <= ?
       ORDER BY COALESCE(l.next_try_ms, 0) ASC, COALESCE(s.ended_ms, s.started_ms, s.first_ms) DESC LIMIT ?`,
      [nowMs, limit],
    );
    return rows.map(r => ({ streamId: String(r.stream_id), attempts: Number(r.attempts), errors: Number(r.errors), endedMs: num(r.ended_ms) }));
  }

  async saveSessionLog(streamId: string, v: { zip: Buffer; transcript: string; zipBytes: number; textBytes: number; sha256: string; entryName: string; atIso: string }): Promise<void> {
    await this.ready;
    await this.run(
      `INSERT INTO activity_session_logs (stream_id, state, attempts, errors, next_try_ms, first_checked_at, last_checked_at, fetched_at, zip_bytes, text_bytes, sha256, entry_name, zip, transcript, last_error)
       VALUES (?, 'stored', 1, 0, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
       ON CONFLICT(stream_id) DO UPDATE SET state = 'stored', attempts = activity_session_logs.attempts + 1, next_try_ms = NULL,
         first_checked_at = COALESCE(activity_session_logs.first_checked_at, excluded.first_checked_at), last_checked_at = excluded.last_checked_at,
         fetched_at = excluded.fetched_at, zip_bytes = excluded.zip_bytes, text_bytes = excluded.text_bytes, sha256 = excluded.sha256,
         entry_name = excluded.entry_name, zip = excluded.zip, transcript = excluded.transcript, last_error = NULL`,
      [streamId, v.atIso, v.atIso, v.atIso, v.zipBytes, v.textBytes, v.sha256, v.entryName, v.zip, v.transcript],
    );
  }

  /** Record a check that did not store the log (never downgrades a stored one). */
  async markSessionLog(streamId: string, v: { state: Exclude<SessionLogState, 'stored'>; attemptsDelta: number; errorsDelta: number; nextTryMs: number | null; error: string | null; atIso: string }): Promise<void> {
    await this.ready;
    await this.run(
      `INSERT INTO activity_session_logs (stream_id, state, attempts, errors, next_try_ms, first_checked_at, last_checked_at, last_error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(stream_id) DO UPDATE SET state = excluded.state, attempts = activity_session_logs.attempts + ?, errors = activity_session_logs.errors + ?,
         next_try_ms = excluded.next_try_ms, first_checked_at = COALESCE(activity_session_logs.first_checked_at, excluded.first_checked_at),
         last_checked_at = excluded.last_checked_at, last_error = excluded.last_error
       WHERE activity_session_logs.state <> 'stored'`,
      [streamId, v.state, v.attemptsDelta, v.errorsDelta, v.nextTryMs, v.atIso, v.atIso, v.error, v.attemptsDelta, v.errorsDelta],
    );
  }

  async sessionLogBlob(streamId: string): Promise<{ zip: Buffer; transcript: string; entryName: string | null; sha256: string | null } | null> {
    await this.ready;
    const r = await this.get(`SELECT zip, transcript, entry_name, sha256 FROM activity_session_logs WHERE stream_id = ? AND state = 'stored'`, [streamId]);
    if (!r || !r.zip) return null;
    return { zip: Buffer.from(r.zip as Buffer), transcript: String(r.transcript ?? ''), entryName: str(r.entry_name), sha256: str(r.sha256) };
  }

  // ---------------------------------------------------------------- lane

  async getLane(): Promise<ActivityLaneState> {
    await this.ready;
    const r = (await this.get('SELECT * FROM activity_lane WHERE id = 1')) ?? {};
    return {
      claimOwner: str(r.claim_owner), claimedAt: str(r.claimed_at), tickedAt: str(r.ticked_at),
      lastStartedAt: str(r.last_started_at), lastFinishedAt: str(r.last_finished_at), lastOkAt: str(r.last_ok_at),
      lastError: str(r.last_error), lastMs: num(r.last_ms), nextRunAt: str(r.next_run_at),
      consecutiveFailures: Number(r.consecutive_failures ?? 0), cursorMs: num(r.cursor_ms), backfillFromMs: num(r.backfill_from_ms),
      backlog: Number(r.backlog ?? 0) === 1, lastIngested: num(r.last_ingested), lastPages: num(r.last_pages), waitingSince: str(r.waiting_since), resume: parse<ResumePoint | null>(r.resume, null),
      lastSplits: num(r.last_splits), splitsTotal: Number(r.splits_total ?? 0), lastSkipped: num(r.last_skipped),
      skippedTotal: Number(r.skipped_total ?? 0), pageSize: num(r.page_size),
      history: parse<HistoryState | null>(r.history, null),
      forwardSizer: parse<WindowSizer | null>(r.forward_sizer, null),
    };
  }

  async claimLane(owner: string, atIso: string, staleBeforeIso: string): Promise<boolean> {
    await this.ready;
    const res = await this.run(
      `UPDATE activity_lane SET claim_owner = ?, claimed_at = ?, last_started_at = ?
       WHERE id = 1 AND (claim_owner IS NULL OR claim_owner = ? OR claimed_at IS NULL OR claimed_at < ?)`,
      [owner, atIso, atIso, owner, staleBeforeIso],
    );
    return res.changes > 0;
  }

  async heartbeatLane(owner: string, atIso: string): Promise<boolean> {
    await this.ready;
    return (await this.run('UPDATE activity_lane SET claimed_at = ? WHERE id = 1 AND claim_owner = ?', [atIso, owner])).changes > 0;
  }

  /** Save progress while the claim is held (the cursor after each window: a crash loses at most one window). */
  async patchLane(owner: string | null, patch: LanePatch, release = false): Promise<void> {
    await this.ready;
    const cols: Record<string, string> = {
      lastStartedAt: 'last_started_at', lastFinishedAt: 'last_finished_at', lastOkAt: 'last_ok_at', lastError: 'last_error', lastMs: 'last_ms',
      nextRunAt: 'next_run_at', consecutiveFailures: 'consecutive_failures', cursorMs: 'cursor_ms', backfillFromMs: 'backfill_from_ms',
      backlog: 'backlog', lastIngested: 'last_ingested', lastPages: 'last_pages', waitingSince: 'waiting_since', resume: 'resume',
      lastSplits: 'last_splits', splitsTotal: 'splits_total', lastSkipped: 'last_skipped', skippedTotal: 'skipped_total', pageSize: 'page_size', history: 'history', forwardSizer: 'forward_sizer',
    };
    const sets = release ? ['claim_owner = NULL', 'claimed_at = NULL'] : [];
    const vals: unknown[] = [];
    for (const [k, v] of Object.entries(patch)) {
      if (!cols[k] || v === undefined) continue;
      sets.push(`${cols[k]} = ?`);
      vals.push(typeof v === 'boolean' ? (v ? 1 : 0) : v !== null && typeof v === 'object' ? JSON.stringify(v) : v);
    }
    if (!sets.length) return;
    await this.run(`UPDATE activity_lane SET ${sets.join(', ')} WHERE id = 1${owner ? ' AND claim_owner = ?' : ''}`, owner ? [...vals, owner] : vals);
  }

  async tickLane(atIso: string): Promise<void> {
    await this.ready;
    await this.run('UPDATE activity_lane SET ticked_at = ? WHERE id = 1', [atIso]);
  }

  /** Counts for the Status card. */
  async counts(): Promise<{ records: number; newest: string | null; oldest: string | null; sessions: number; logsStored: number; logsPending: number; logsUnavailable: number; logsFailed: number }> {
    await this.ready;
    const r = (await this.get('SELECT COUNT(*) AS n, MAX(created) AS newest, MIN(created) AS oldest FROM activity_records')) ?? {};
    const sess = (await this.get('SELECT COUNT(*) AS n FROM activity_sessions')) ?? {};
    const logs = await this.all('SELECT state, COUNT(*) AS n FROM activity_session_logs GROUP BY state');
    const by = (st: string) => Number(logs.find(x => x.state === st)?.n ?? 0);
    return {
      records: Number(r.n ?? 0), newest: str(r.newest), oldest: str(r.oldest), sessions: Number(sess.n ?? 0),
      logsStored: by('stored'), logsPending: by('pending'), logsUnavailable: by('unavailable'), logsFailed: by('failed'),
    };
  }

  /** Console user names, e-mails, IPs, target and endpoint names, shell users: the verification report scrubs them out of its texts. */
  async identityValues(limit: number = 5000): Promise<string[]> {
    await this.ready;
    const rec = await this.all('SELECT DISTINCT user_name, user_email, user_ip, target_name FROM activity_records ORDER BY created_ms DESC LIMIT ?', [limit]);
    const sess = await this.all('SELECT DISTINCT user_name, user_ip, shell_user, endpoint_name FROM activity_sessions LIMIT ?', [limit]);
    const out: string[] = [];
    for (const r of [...rec, ...sess]) for (const v of Object.values(r)) if (typeof v === 'string' && v) out.push(v);
    return out;
  }

  // ---------------------------------------------------------------- reads (web side)

  private where(q: ActivityQuery, skip: 'model' | 'action' | 'user' | null = null): { sql: string; args: unknown[] } {
    const w: string[] = [];
    const args: unknown[] = [];
    if (q.from) { w.push('created >= ?'); args.push(`${q.from}T00:00:00`); }
    if (q.to) { w.push('created <= ?'); args.push(`${q.to}T23:59:59`); }
    if (q.q) { w.push("search LIKE ? ESCAPE '\\'"); args.push(likeArg(q.q)); }
    if (q.user && skip !== 'user') { w.push("(user_name_lc LIKE ? ESCAPE '\\' OR LOWER(COALESCE(user_email, '')) LIKE ? ESCAPE '\\')"); args.push(likeArg(q.user), likeArg(q.user)); }
    if (q.ip) { w.push("COALESCE(user_ip, '') LIKE ? ESCAPE '\\'"); args.push(likeArg(q.ip)); }
    if (q.target) { w.push("COALESCE(target_lc, '') LIKE ? ESCAPE '\\'"); args.push(likeArg(q.target)); }
    if (q.models?.length && skip !== 'model') { w.push(`model IN (${q.models.map(() => '?').join(',')})`); args.push(...q.models); }
    if (q.actions?.length && skip !== 'action') { w.push(`action IN (${q.actions.map(() => '?').join(',')})`); args.push(...q.actions); }
    if (q.flag === 'new_device') w.push('new_device = 1');
    if (q.fromMs !== null && q.fromMs !== undefined) { w.push('created_ms >= ?'); args.push(q.fromMs); }
    if (q.toMs !== null && q.toMs !== undefined) { w.push('created_ms <= ?'); args.push(q.toMs); }
    if (q.hosts?.length) {
      const ph = q.hosts.map(() => '?').join(',');
      w.push(`(EXISTS (SELECT 1 FROM json_each(COALESCE(targets, '[]')) j WHERE LOWER(json_extract(j.value, '$.name')) IN (${ph}) AND COALESCE(json_extract(j.value, '$.model'), 2) = 2)`
        + ` OR LOWER(COALESCE(json_extract(details, '$.endpointName'), '')) IN (${ph}))`);
      args.push(...q.hosts, ...q.hosts);
    }
    if (q.noStream) w.push('stream_id IS NULL');
    return { sql: w.length ? `WHERE ${w.join(' AND ')}` : '', args };
  }

  private toRecord(r: Row): StoredRecord {
    return {
      id: String(r.id), created: String(r.created), createdMs: Number(r.created_ms), userName: str(r.user_name), userEmail: str(r.user_email),
      userIp: str(r.user_ip), roleName: str(r.role_name), recordSource: num(r.record_source), model: num(r.model), action: num(r.action),
      targetName: str(r.target_name), targets: parse<unknown[]>(r.targets, []), details: parse<Record<string, unknown> | null>(r.details, null),
      user: parse<Record<string, unknown> | null>(r.user_json, null), streamId: str(r.stream_id),
    };
  }

  /** byMs: time order on the epoch column (created_ms) instead of the console text, for merging with other epoch-ordered rows. */
  async listRecords(q: ActivityQuery, sort: ActivitySort, dir: 'asc' | 'desc', limit: number, offset: number, byMs = false): Promise<{ rows: StoredRecord[]; total: number }> {
    await this.ready;
    const { sql, args } = this.where(q);
    const col: Record<ActivitySort, string> = {
      created: 'created_ms', user: "COALESCE(user_name_lc, '')", ip: "COALESCE(user_ip, '')", model: 'COALESCE(model, -1)', action: 'COALESCE(action, -1)', target: "COALESCE(target_lc, '')",
    };
    const d = dir === 'asc' ? 'ASC' : 'DESC';
    const total = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_records ${sql}`, args))?.n ?? 0);
    // Time order on the indexed console time (created, then rowid): the index walks it, no sort of the whole range
    const order = sort === 'created' ? (byMs ? `created_ms ${d}, rowid ${d}` : `created ${d}, rowid ${d}`) : `${col[sort]} ${d}, created ${d}, rowid ${d}`;
    const rows = await this.all(`SELECT * FROM activity_records ${sql} ORDER BY ${order} LIMIT ? OFFSET ?`, [...args, limit, offset]);
    return { rows: rows.map(r => this.toRecord(r)), total };
  }

  async getRecord(id: string): Promise<StoredRecord | null> {
    await this.ready;
    const r = await this.get('SELECT * FROM activity_records WHERE id = ?', [id]);
    return r ? this.toRecord(r) : null;
  }

  /** Counts per model, action and user under every other filter (a facet ignores its own filter). */
  async facets(q: ActivityQuery): Promise<{ models: Array<{ code: number; count: number }>; actions: Array<{ code: number; count: number }>; users: Array<{ name: string; count: number }> }> {
    await this.ready;
    const m = this.where(q, 'model'), a = this.where(q, 'action'), u = this.where(q, 'user');
    const models = await this.all(`SELECT model AS code, COUNT(*) AS n FROM activity_records ${m.sql} GROUP BY model ORDER BY n DESC`, m.args);
    const actions = await this.all(`SELECT action AS code, COUNT(*) AS n FROM activity_records ${a.sql} GROUP BY action ORDER BY n DESC`, a.args);
    const users = await this.all(`SELECT user_name AS name, COUNT(*) AS n FROM activity_records ${u.sql} ${u.sql ? 'AND' : 'WHERE'} user_name IS NOT NULL GROUP BY user_name ORDER BY n DESC LIMIT 50`, u.args);
    return {
      models: models.filter(r => r.code !== null).map(r => ({ code: Number(r.code), count: Number(r.n) })),
      actions: actions.filter(r => r.code !== null).map(r => ({ code: Number(r.code), count: Number(r.n) })),
      users: users.map(r => ({ name: String(r.name), count: Number(r.n) })),
    };
  }

  /** The overview strip of a period (from/to console days). */
  async overview(from: string, to: string, codes: { logins: number[]; failed: number[]; changeModels: number[]; changeActions: number[] }): Promise<{
    total: number; perDay: Array<{ day: string; count: number }>; topUsers: Array<{ name: string; count: number }>;
    logins: number; failedLogins: number; failedUsers: Array<{ name: string; count: number }>; newDevice: number; newDeviceUsers: Array<{ name: string; count: number }>;
    changes: Array<{ model: number; count: number }>;
    sessions: { count: number; byUser: Array<{ name: string; count: number }>; downloaded: number; uploaded: number; logsStored: number };
  }> {
    await this.ready;
    const span = ['created >= ?', 'created <= ?'];
    const sargs = [`${from}T00:00:00`, `${to}T23:59:59`];
    const W = `WHERE ${span.join(' AND ')}`;
    const inList = (xs: number[]) => xs.map(() => '?').join(',') || 'NULL';
    const total = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_records ${W}`, sargs))?.n ?? 0);
    const perDay = (await this.all(`SELECT day, COUNT(*) AS n FROM activity_records ${W} GROUP BY day ORDER BY day`, sargs)).map(r => ({ day: String(r.day), count: Number(r.n) }));
    const topUsers = (await this.all(`SELECT user_name AS name, COUNT(*) AS n FROM activity_records ${W} AND user_name IS NOT NULL GROUP BY user_name ORDER BY n DESC, name LIMIT 8`, sargs)).map(r => ({ name: String(r.name), count: Number(r.n) }));
    const logins = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_records ${W} AND action IN (${inList(codes.logins)})`, [...sargs, ...codes.logins]))?.n ?? 0);
    const failedLogins = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_records ${W} AND action IN (${inList(codes.failed)})`, [...sargs, ...codes.failed]))?.n ?? 0);
    const failedUsers = (await this.all(`SELECT COALESCE(user_name, '?') AS name, COUNT(*) AS n FROM activity_records ${W} AND action IN (${inList(codes.failed)}) GROUP BY name ORDER BY n DESC LIMIT 5`, [...sargs, ...codes.failed])).map(r => ({ name: String(r.name), count: Number(r.n) }));
    const newDevice = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_records ${W} AND new_device = 1`, sargs))?.n ?? 0);
    const newDeviceUsers = (await this.all(`SELECT COALESCE(user_name, '?') AS name, COUNT(*) AS n FROM activity_records ${W} AND new_device = 1 GROUP BY name ORDER BY n DESC LIMIT 5`, sargs)).map(r => ({ name: String(r.name), count: Number(r.n) }));
    const changes = (await this.all(`SELECT model, COUNT(*) AS n FROM activity_records ${W} AND model IN (${inList(codes.changeModels)}) AND action IN (${inList(codes.changeActions)}) GROUP BY model ORDER BY n DESC`,
      [...sargs, ...codes.changeModels, ...codes.changeActions])).map(r => ({ model: Number(r.model), count: Number(r.n) }));
    const SW = "WHERE COALESCE(started, ended) >= ? AND COALESCE(started, ended) <= ?";
    const sc = (await this.get(`SELECT COUNT(*) AS n, COALESCE(SUM(downloaded_count), 0) AS d, COALESCE(SUM(uploaded_count), 0) AS u FROM activity_sessions ${SW}`, sargs)) ?? {};
    const byUser = (await this.all(`SELECT COALESCE(user_name, '?') AS name, COUNT(*) AS n FROM activity_sessions ${SW} GROUP BY name ORDER BY n DESC LIMIT 5`, sargs)).map(r => ({ name: String(r.name), count: Number(r.n) }));
    const stored = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_sessions s JOIN activity_session_logs l ON l.stream_id = s.stream_id ${SW.replace(/COALESCE\(started, ended\)/g, 'COALESCE(s.started, s.ended)')} AND l.state = 'stored'`, sargs))?.n ?? 0);
    return {
      total, perDay, topUsers, logins, failedLogins, failedUsers, newDevice, newDeviceUsers, changes,
      sessions: { count: Number(sc.n ?? 0), byUser, downloaded: Number(sc.d ?? 0), uploaded: Number(sc.u ?? 0), logsStored: stored },
    };
  }

  private toSession(r: Row): SessionRow {
    const startedMs = num(r.started_ms), endedMs = num(r.ended_ms);
    return {
      streamId: String(r.stream_id), userName: str(r.user_name), userIp: str(r.user_ip), shellUser: str(r.shell_user), endpointName: str(r.endpoint_name),
      started: str(r.started), startedMs, ended: str(r.ended), endedMs,
      durationMs: startedMs !== null && endedMs !== null && endedMs >= startedMs ? endedMs - startedMs : null,
      uploaded: parse<SessionFile[]>(r.uploaded, []), downloaded: parse<SessionFile[]>(r.downloaded, []),
      uploadedCount: Number(r.uploaded_count ?? 0), downloadedCount: Number(r.downloaded_count ?? 0),
      startRecordId: str(r.start_record_id), endRecordId: str(r.end_record_id),
      log: r.l_state === null || r.l_state === undefined ? null : {
        streamId: String(r.stream_id), state: String(r.l_state) as SessionLogState, attempts: Number(r.l_attempts ?? 0), errors: Number(r.l_errors ?? 0),
        nextTryMs: num(r.l_next_try_ms), firstCheckedAt: str(r.l_first_checked_at), lastCheckedAt: str(r.l_last_checked_at), fetchedAt: str(r.l_fetched_at),
        zipBytes: num(r.l_zip_bytes), textBytes: num(r.l_text_bytes), sha256: str(r.l_sha256), entryName: str(r.l_entry_name), lastError: str(r.l_last_error),
      },
    };
  }

  private static readonly SESSION_SELECT = `SELECT s.*, l.state AS l_state, l.attempts AS l_attempts, l.errors AS l_errors, l.next_try_ms AS l_next_try_ms,
      l.first_checked_at AS l_first_checked_at, l.last_checked_at AS l_last_checked_at, l.fetched_at AS l_fetched_at, l.zip_bytes AS l_zip_bytes,
      l.text_bytes AS l_text_bytes, l.sha256 AS l_sha256, l.entry_name AS l_entry_name, l.last_error AS l_last_error
    FROM activity_sessions s LEFT JOIN activity_session_logs l ON l.stream_id = s.stream_id`;

  async listSessions(q: SessionQuery): Promise<{ rows: SessionRow[]; total: number }> {
    await this.ready;
    const w: string[] = [];
    const args: unknown[] = [];
    if (q.from) { w.push('COALESCE(s.started, s.ended) >= ?'); args.push(`${q.from}T00:00:00`); }
    if (q.to) { w.push('COALESCE(s.started, s.ended) <= ?'); args.push(`${q.to}T23:59:59`); }
    if (q.user) { w.push("LOWER(COALESCE(s.user_name, '')) LIKE ? ESCAPE '\\'"); args.push(likeArg(q.user)); }
    if (q.endpoint) { w.push("LOWER(COALESCE(s.endpoint_name, '')) LIKE ? ESCAPE '\\'"); args.push(likeArg(q.endpoint)); }
    if (q.endpoints?.length) { w.push(`LOWER(COALESCE(s.endpoint_name, '')) IN (${q.endpoints.map(() => '?').join(',')})`); args.push(...q.endpoints); }
    if (q.fromMs !== null && q.fromMs !== undefined) { w.push('COALESCE(s.ended_ms, s.started_ms, s.first_ms) >= ?'); args.push(q.fromMs); }
    if (q.toMs !== null && q.toMs !== undefined) { w.push('COALESCE(s.started_ms, s.ended_ms, s.first_ms) <= ?'); args.push(q.toMs); }
    if (q.state === 'open') w.push('s.ended_ms IS NULL AND l.state IS NULL');
    else if (q.state === 'pending') w.push("(l.state = 'pending' OR (l.state IS NULL AND s.ended_ms IS NOT NULL))");
    else if (q.state) { w.push('l.state = ?'); args.push(q.state); }
    const W = w.length ? `WHERE ${w.join(' AND ')}` : '';
    const col: Record<SessionSort, string> = {
      started: 'COALESCE(s.started_ms, s.first_ms)', user: "LOWER(COALESCE(s.user_name, ''))", endpoint: "LOWER(COALESCE(s.endpoint_name, ''))",
      duration: 'COALESCE(s.ended_ms - s.started_ms, -1)', files: '(s.downloaded_count + s.uploaded_count)', state: "COALESCE(l.state, 'open')",
    };
    const d = q.dir === 'asc' ? 'ASC' : 'DESC';
    const total = Number((await this.get(`SELECT COUNT(*) AS n FROM activity_sessions s LEFT JOIN activity_session_logs l ON l.stream_id = s.stream_id ${W}`, args))?.n ?? 0);
    const rows = await this.all(`${ActivityStore.SESSION_SELECT} ${W} ORDER BY ${col[q.sort ?? 'started']} ${d}, s.first_ms ${d}, s.stream_id LIMIT ? OFFSET ?`, [...args, q.limit, q.offset]);
    return { rows: rows.map(r => this.toSession(r)), total };
  }

  async getSession(streamId: string): Promise<SessionRow | null> {
    await this.ready;
    const r = await this.get(`${ActivityStore.SESSION_SELECT} WHERE s.stream_id = ?`, [streamId]);
    return r ? this.toSession(r) : null;
  }

  close(): Promise<void> {
    const db = this.db;
    if (!db) return Promise.resolve();
    this.db = null;
    return new Promise((resolve, reject) => db.close(err => (err ? reject(err) : resolve())));
  }
}
