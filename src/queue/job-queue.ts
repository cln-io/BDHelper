import sqlite3 from 'sqlite3';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import type { JobKind, JobStatus, QueueJob, QueueStats, WebhookPayload } from '../types/index.js';
import { assertSafeWebhookUrl, sendWebhook } from './webhook.js';
import type { EvictReason, StoragePolicy, StorageStats } from './storage.js';
import {
  attachNotes, box, classifyJobError, fmtMs, fmtWhen, jobErrorMeaning, jobLogVerbose, jobPrefix, jobRedactor,
  notesOf, safeToken, scrubPaths, showPath, type StepLog
} from './job-log.js';
import { errorLog } from '../errorlog/recorder.js';
import { databasePath } from '../server/data-dir.js';

/** What an attempt gets besides the job: the step logger (undefined with JOB_LOG=quiet) and the host name hook. */
export interface JobRun {
  log?: StepLog;
  /** The executor learned the host name (resolver): later lines carry it. */
  setHost(name: string): void;
}

/** Human context of a job for the console story. */
export interface JobContext {
  kind: string;
  host: string;
  path: string | null;
}

export { attachNotes };

/** Thrown at submit time for bad input (→ HTTP 400). */
export class QueueValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'QueueValidationError';
  }
}

/** Thrown by an executor when retrying cannot help (job goes straight to `failed`). */
export class PermanentJobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PermanentJobError';
  }
}

export interface ExecutionOutcome<R> {
  status: 'completed' | 'stored_in_console';
  result: R;
  content?: Buffer;              // replaces the BLOB column (retrieval output); omit to keep it
}

/** In-memory byte progress of a running attempt (not persisted). */
export interface JobProgress {
  received: number;
  total: number | null;
  updatedAt: Date;
}

export interface WorkerState {
  running: boolean;
  intervalMs: number | null;
  cycleInProgress: boolean;
  /** Non-null while cycles are skipped (e.g. the remote shell rejects the session); the reason text. */
  paused: string | null;
  lastCycleAt: Date | null;
  nextCycleAt: Date | null;
}

export interface QueueActivity {
  oldestPendingAt: string | null;
  nextAttemptAt: string | null;
  oldestProcessingClaimAt: string | null;
  lastCompletedAt: string | null;
  lastFailedAt: string | null;
  recentErrors: Array<{ status: string; error: string; at: string | null }>;
}

export interface JobListFilters {
  status?: string;
  deviceId?: string;
  requestedBy?: string;
  page?: number;
  limit?: number;
}

// Retry delays per failed attempt: 1m, 2m, 5m, 15m, 30m, then hourly
export const BACKOFF_MINUTES = [1, 2, 5, 15, 30, 60];
/**
 * Retry window of a job without `expiresInDays` (QUEUE_EXPIRES_IN_DAYS overrides it). Its default
 * attempt budget is derived from the window (attemptsWithin), so only the window ends a job:
 * offline checks count as attempts, and a fixed budget would run out long before the window.
 */
export const DEFAULT_EXPIRES_IN_DAYS = 14;
/** Upper bound for QUEUE_EXPIRES_IN_DAYS and per-request expiresInDays (attemptsWithin caps at 10000 attempts, ~416 days). */
export const MAX_EXPIRES_IN_DAYS = 365;
/** Old defaults (before the window-derived budget): used only to recognise rows created under them. */
const LEGACY_DEFAULT_MAX_ATTEMPTS = 100;
const LEGACY_DEFAULT_EXPIRES_IN_DAYS = 7;
const TERMINAL: JobStatus[] = ['completed', 'stored_in_console', 'failed', 'expired', 'cancelled'];

export function backoffMs(attempts: number): number {
  const idx = Math.min(Math.max(attempts, 1), BACKOFF_MINUTES.length) - 1;
  return BACKOFF_MINUTES[idx] * 60 * 1000;
}

/** How many attempts fit into a window with the backoff schedule above (first attempt is immediate). */
export function attemptsWithin(windowMs: number): number {
  let elapsed = 0;
  let attempts = 0;
  while (elapsed < windowMs && attempts < 10000) {
    attempts++;
    elapsed += backoffMs(attempts);
  }
  return Math.max(attempts, 1);
}

/** QUEUE_EXPIRES_IN_DAYS: default retry window in days (positive, at most MAX_EXPIRES_IN_DAYS; default 14). */
export function readQueueExpiresInDays(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.QUEUE_EXPIRES_IN_DAYS;
  if (raw === undefined || raw.trim() === '') return DEFAULT_EXPIRES_IN_DAYS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    console.error(`⚠️ [QUEUE] QUEUE_EXPIRES_IN_DAYS is not a positive number; using the default of ${DEFAULT_EXPIRES_IN_DAYS} days`);
    return DEFAULT_EXPIRES_IN_DAYS;
  }
  return Math.min(n, MAX_EXPIRES_IN_DAYS);
}

/**
 * Window and attempt budget of a new job. No `maxAttempts` = every attempt that fits into the
 * window (the window alone ends the job); an explicit one is honoured, clamped to what fits.
 */
export function jobBudget(req: { maxAttempts?: number; expiresInDays?: number }, defaultDays: number = readQueueExpiresInDays()):
  { windowMs: number; maxAttempts: number } {
  const days = Number(req.expiresInDays) > 0 ? Math.min(Number(req.expiresInDays), MAX_EXPIRES_IN_DAYS) : defaultDays;
  const windowMs = Math.round(days * 86400000);
  const fit = attemptsWithin(windowMs);
  const maxAttempts = Number(req.maxAttempts) > 0 ? Math.min(Math.floor(Number(req.maxAttempts)), fit) : fit;
  return { windowMs, maxAttempts };
}

// Columns returned by every read except the explicit content fetch (never ship BLOBs in lists)
const JOB_COLUMNS = `id, kind, device_id, endpoint_id, requested_by, webhook_url, status, attempts, max_attempts,
  created_at, last_attempt, next_attempt, expires_at, completed_at, claimed_at, payload, result, error, content_size,
  content_evicted_at, evict_reason, last_download_at, expiry_window_ms`;

// Columns added after the first release (guarded ALTER TABLE, idempotent)
const ADDED_COLUMNS: Array<{ name: string; ddl: string }> = [
  { name: 'content_evicted_at', ddl: 'content_evicted_at TEXT' },
  { name: 'evict_reason', ddl: 'evict_reason TEXT' },
  { name: 'last_download_at', ddl: 'last_download_at TEXT' },
  // The job's retry window as submitted (a re-queue after expiry gets the same window again)
  { name: 'expiry_window_ms', ddl: 'expiry_window_ms INTEGER' }
];

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    device_id TEXT NOT NULL,
    endpoint_id TEXT,
    requested_by TEXT NOT NULL,
    webhook_url TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT ${LEGACY_DEFAULT_MAX_ATTEMPTS},
    created_at TEXT NOT NULL,
    last_attempt TEXT,
    next_attempt TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    completed_at TEXT,
    claimed_at TEXT,
    payload TEXT NOT NULL DEFAULT '{}',
    result TEXT,
    error TEXT,
    content BLOB,
    content_size INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_jobs_kind_status_next ON jobs(kind, status, next_attempt);
  CREATE INDEX IF NOT EXISTS idx_jobs_device_id ON jobs(device_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_expires_at ON jobs(expires_at);
  CREATE INDEX IF NOT EXISTS idx_jobs_created_at ON jobs(created_at);
`;

// One-time import of the tables used by the old per-kind queues (best effort)
const LEGACY_MIGRATIONS: Array<{ table: string; sql: string }> = [
  {
    table: 'file_retrieval_jobs',
    sql: `INSERT OR IGNORE INTO jobs (id, kind, device_id, requested_by, webhook_url, status, attempts, max_attempts,
            created_at, last_attempt, next_attempt, expires_at, completed_at, payload, result, error, content, content_size)
          SELECT id, 'file_retrieval', device_id, requested_by, webhook_url,
            CASE WHEN status = 'failed' AND error = 'Cancelled by user' THEN 'cancelled'
                 WHEN status = 'processing' THEN 'pending' ELSE status END,
            attempts, max_attempts, created_at, last_attempt, next_attempt, expires_at, completed_at,
            json_object('filePath', file_path),
            CASE WHEN status = 'completed' THEN json_object('fileName', file_name, 'fileSize', file_size) ELSE NULL END,
            error, file_content, length(file_content)
          FROM file_retrieval_jobs`
  },
  {
    table: 'file_upload_jobs',
    sql: `INSERT OR IGNORE INTO jobs (id, kind, device_id, requested_by, webhook_url, status, attempts, max_attempts,
            created_at, last_attempt, next_attempt, expires_at, completed_at, payload, result, error, content, content_size)
          SELECT id, 'file_upload', device_id, requested_by, webhook_url,
            CASE WHEN status = 'failed' AND error = 'Cancelled by user' THEN 'cancelled'
                 WHEN status = 'processing' THEN 'pending'
                 WHEN status = 'completed' THEN 'stored_in_console' ELSE status END,
            attempts, max_attempts, created_at, last_attempt, next_attempt, expires_at, completed_at,
            json_object('fileName', file_name, 'destinationPath', destination_path),
            CASE WHEN status = 'completed' THEN json_object('fileSize', file_size, 'endpointDelivered', json('false')) ELSE NULL END,
            error, file_content, length(file_content)
          FROM file_upload_jobs`
  }
];

/**
 * Single SQLite connection shared by every queue kind. `shared(path)` hands out one
 * reference-counted instance per path; the connection closes when the last user releases it.
 */
export class JobDatabase {
  private static instances = new Map<string, JobDatabase>();
  private db: sqlite3.Database;
  private refs = 0;
  private closed = false;
  readonly ready: Promise<void>;

  static shared(dbPath: string = databasePath('QUEUE_DB_PATH')): JobDatabase {
    const key = dbPath === ':memory:' ? dbPath : path.resolve(dbPath);
    let inst = JobDatabase.instances.get(key);
    if (!inst || inst.closed) {
      inst = new JobDatabase(dbPath);
      JobDatabase.instances.set(key, inst);
    }
    inst.refs++;
    return inst;
  }

  constructor(readonly dbPath: string) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new sqlite3.Database(dbPath);
    this.ready = this.initialize();
    // Avoid unhandled rejections; callers await `ready` and see the error there
    this.ready.catch(err => console.error('❌ [QUEUE-DB] Schema initialization failed:', err));
  }

  private async initialize(): Promise<void> {
    await this.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;').catch(() => undefined);
    await this.exec(SCHEMA);
    const have = new Set((await this.all<{ name: string }>('PRAGMA table_info(jobs)')).map(c => c.name));
    for (const col of ADDED_COLUMNS) {
      if (!have.has(col.name)) await this.exec(`ALTER TABLE jobs ADD COLUMN ${col.ddl}`);
    }
    const row = await this.get<{ user_version: number }>('PRAGMA user_version');
    if ((row?.user_version ?? 0) < 1) {
      for (const m of LEGACY_MIGRATIONS) {
        try {
          const exists = await this.get<{ name: string }>(
            `SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, [m.table]
          );
          if (!exists) continue;
          const { changes } = await this.run(m.sql);
          console.log(`📦 [QUEUE-DB] Migrated ${changes} rows from legacy table ${m.table}`);
        } catch (err) {
          console.error(`⚠️ [QUEUE-DB] Legacy migration of ${m.table} failed (continuing):`,
            err instanceof Error ? err.message : String(err));
        }
      }
      await this.exec('PRAGMA user_version = 1');
    }
    if (((await this.get<{ user_version: number }>('PRAGMA user_version'))?.user_version ?? 0) < 2) {
      // A failed upgrade is retried on the next start (user_version stays 1)
      if (await this.extendLegacyWindows(readQueueExpiresInDays())) await this.exec('PRAGMA user_version = 2');
    }
  }

  /**
   * One-time upgrade of jobs still waiting under the old defaults (7-day window, 100 attempts,
   * which ran out after ~4 days of offline checks): they get the current default window counted
   * from their creation and the attempt budget that fits into it. Only rows with exactly the old
   * defaults and no recorded window are touched; explicit per-request values and finished jobs
   * stay as they are (a request that explicitly asked for exactly 100 attempts / 7 days looks the
   * same as a default one and is extended too), and a window is never shortened below 7 days. Best effort: a failure is logged and the
   * jobs keep their old window.
   */
  private async extendLegacyWindows(days: number): Promise<boolean> {
    const legacyMs = LEGACY_DEFAULT_EXPIRES_IN_DAYS * 86400000;
    const { windowMs, maxAttempts } = jobBudget({}, days);
    if (windowMs <= legacyMs) return true;
    try {
      const { changes } = await this.run(
        `UPDATE jobs SET
           expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', created_at, '+' || ? || ' seconds'),
           max_attempts = ?, expiry_window_ms = ?
         WHERE status IN ('pending', 'processing') AND expiry_window_ms IS NULL AND max_attempts = ?
           AND ABS((julianday(expires_at) - julianday(created_at)) * 86400000 - ?) < 60000`,
        [Math.round(windowMs / 1000), maxAttempts, windowMs, LEGACY_DEFAULT_MAX_ATTEMPTS, legacyMs]
      );
      if (changes > 0) {
        console.log(`📦 [QUEUE-DB] ${changes} waiting job(s) created under the old 7-day / ${LEGACY_DEFAULT_MAX_ATTEMPTS}-attempt defaults now keep trying for ${days} days from their creation (max ${maxAttempts} attempts)`);
      }
      return true;
    } catch (err) {
      console.error('⚠️ [QUEUE-DB] Extending the retry window of waiting jobs failed (they keep their old window; retried on the next start):',
        err instanceof Error ? err.message : String(err));
      return false;
    }
  }

  exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.db.exec(sql, err => (err ? reject(err) : resolve())));
  }

  run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  get<T>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    return new Promise((resolve, reject) =>
      this.db.get(sql, params, (err: Error | null, row: T) => (err ? reject(err) : resolve(row))));
  }

  all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    return new Promise((resolve, reject) =>
      this.db.all(sql, params, (err: Error | null, rows: T[]) => (err ? reject(err) : resolve(rows))));
  }

  /** Release one reference; closes the connection when no queue uses it any more. */
  async release(): Promise<void> {
    this.refs = Math.max(this.refs - 1, 0);
    if (this.refs > 0 || this.closed) return;
    this.closed = true;
    await this.ready.catch(() => undefined);
    await new Promise<void>((resolve, reject) => this.db.close(err => (err ? reject(err) : resolve())));
  }
}

interface JobRow {
  id: string;
  kind: JobKind;
  device_id: string;
  endpoint_id: string | null;
  requested_by: string;
  webhook_url: string | null;
  status: JobStatus;
  attempts: number;
  max_attempts: number;
  created_at: string;
  last_attempt: string | null;
  next_attempt: string;
  expires_at: string;
  completed_at: string | null;
  claimed_at: string | null;
  payload: string | null;
  result: string | null;
  error: string | null;
  content_size: number | null;
  content_evicted_at?: string | null;
  evict_reason?: string | null;
  last_download_at?: string | null;
  expiry_window_ms?: number | null;
  content?: Buffer | null;
}

export interface JobQueueOptions {
  db?: JobDatabase;              // default: JobDatabase.shared()
  staleProcessingMinutes?: number; // `processing` older than this is recovered on worker start (default 30)
  batchSize?: number;            // max jobs per worker cycle (default 20)
  storage?: StoragePolicy | null; // content quota/retention for completed jobs (default: none)
  defaultExpiresInDays?: number;  // retry window of jobs without expiresInDays (default: QUEUE_EXPIRES_IN_DAYS, 14)
}

export interface NewJob<P> {
  deviceId: string;
  endpointId?: string;
  requestedBy: string;
  webhookUrl?: string;
  maxAttempts?: number;
  expiresInDays?: number;
  payload: P;
  content?: Buffer;
}

/**
 * Generic persistent job queue. Subclasses implement `execute()` for one `kind`.
 * Guarantees: atomic claim (pending → processing in one UPDATE), no overlapping worker cycles,
 * cancel sticks (results only land on rows still `processing`), stale `processing` recovery.
 */
export abstract class JobQueue<P extends object, R extends object> {
  protected readonly db: JobDatabase;
  private worker: NodeJS.Timeout | null = null;
  private cycle: Promise<void> | null = null;
  private stopping = false;
  private intervalMs: number | null = null;
  private lastCycleAt: Date | null = null;
  private lastTickAt: Date | null = null;
  private readonly progress = new Map<string, JobProgress>();
  protected readonly storage: StoragePolicy | null;
  private sweeper: NodeJS.Timeout | null = null;
  private lastSweepAt: Date | null = null;
  private readonly staleMinutes: number;
  private readonly batchSize: number;
  /** Retry window (days) of jobs submitted without expiresInDays. */
  readonly defaultExpiresInDays: number;

  protected constructor(readonly kind: JobKind, protected readonly label: string, opts: JobQueueOptions = {}) {
    this.db = opts.db ?? JobDatabase.shared();
    this.staleMinutes = opts.staleProcessingMinutes ?? 30;
    this.batchSize = opts.batchSize ?? 20;
    this.storage = opts.storage ?? null;
    this.defaultExpiresInDays = Number(opts.defaultExpiresInDays) > 0
      ? Math.min(Number(opts.defaultExpiresInDays), MAX_EXPIRES_IN_DAYS) : readQueueExpiresInDays();
  }

  /** Resolves once the schema (and legacy migration) is in place. */
  get ready(): Promise<void> {
    return this.db.ready;
  }

  /** Run one attempt. Throw to retry (with backoff), throw PermanentJobError to fail immediately. */
  protected abstract execute(job: QueueJob<P, R>, run?: JobRun): Promise<ExecutionOutcome<R>>;

  /** Kind / host / path of a job for the console lines (subclasses add the path). */
  /** Remote paths / file names of a job, kept out of the error log with JOB_LOG_PATHS=hash (scrubPaths). */
  protected jobPaths(job: QueueJob<P, R>): Array<string | null | undefined> {
    return [this.describeJob(job).path];
  }

  protected describeJob(job: QueueJob<P, R>): JobContext {
    const hostname = (job.payload as { hostname?: unknown } | undefined)?.hostname;
    return { kind: this.kind, host: typeof hostname === 'string' && hostname ? hostname : job.deviceId, path: null };
  }

  /** Extra fields for the success line (e.g. file name, size, sha256). */
  protected describeOutcome(_job: QueueJob<P, R>, _outcome: ExecutionOutcome<R>): string {
    return '';
  }

  /** Kind-specific additions to the webhook payload. */
  protected abstract webhookFields(job: QueueJob<P, R>): Partial<WebhookPayload>;

  // ---------------------------------------------------------------- submit / read

  protected async insertJob(req: NewJob<P>): Promise<QueueJob<P, R>> {
    await this.ready;
    if (req.webhookUrl) {
      try {
        await assertSafeWebhookUrl(req.webhookUrl);
      } catch (err) {
        throw new QueueValidationError(err instanceof Error ? err.message : String(err));
      }
    }
    const { windowMs, maxAttempts } = jobBudget(req, this.defaultExpiresInDays);

    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + windowMs);
    await this.db.run(
      `INSERT INTO jobs (id, kind, device_id, endpoint_id, requested_by, webhook_url, status, attempts, max_attempts,
         created_at, next_attempt, expires_at, payload, content, content_size, expiry_window_ms)
       VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, this.kind, req.deviceId, req.endpointId ?? null, req.requestedBy, req.webhookUrl ?? null, maxAttempts,
        now.toISOString(), now.toISOString(), expiresAt.toISOString(), JSON.stringify(req.payload),
        req.content ?? null, req.content ? req.content.length : null, windowMs]
    );
    const job = await this.getJob(id);
    if (!job) throw new Error('Job vanished after insert');
    if (jobLogVerbose()) {
      const c = this.describeJob(job);
      console.log(jobRedactor().redactString(`📨 ${jobPrefix(id, c.host)} ${c.kind} queued · job ${id} · device ${safeToken(req.deviceId)}${req.endpointId ? ` (endpoint ${safeToken(req.endpointId)})` : ' (endpoint not resolved yet)'}${c.path !== null ? ` · path ${showPath(c.path)}` : ''} · requested by ${safeToken(req.requestedBy)} · max ${maxAttempts} attempts · expires ${fmtWhen(expiresAt)}`));
    } else {
      console.log(`📨 [${this.label}] Job ${id} queued for ${req.deviceId} (max ${maxAttempts} attempts, expires ${expiresAt.toISOString()})`);
    }
    return job;
  }

  async getJob(jobId: string, opts: { includeContent?: boolean } = {}): Promise<QueueJob<P, R> | null> {
    await this.ready;
    const cols = opts.includeContent ? `${JOB_COLUMNS}, content` : JOB_COLUMNS;
    const row = await this.db.get<JobRow>(`SELECT ${cols} FROM jobs WHERE id = ? AND kind = ?`, [jobId, this.kind]);
    return row ? this.mapRow(row) : null;
  }

  private where(filters: JobListFilters): { sql: string; params: unknown[] } {
    let sql = 'WHERE kind = ?';
    const params: unknown[] = [this.kind];
    if (filters.status) { sql += ' AND status = ?'; params.push(filters.status); }
    if (filters.deviceId) { sql += ' AND (device_id = ? OR endpoint_id = ?)'; params.push(filters.deviceId, filters.deviceId); }
    if (filters.requestedBy) { sql += ' AND requested_by = ?'; params.push(filters.requestedBy); }
    return { sql, params };
  }

  async listJobs(filters: JobListFilters = {}): Promise<Array<QueueJob<P, R>>> {
    await this.ready;
    const { sql, params } = this.where(filters);
    const limit = Math.min(Math.max(filters.limit || 50, 1), 500);
    const offset = (Math.max(filters.page || 1, 1) - 1) * limit;
    const rows = await this.db.all<JobRow>(
      `SELECT ${JOB_COLUMNS} FROM jobs ${sql} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    return rows.map(r => this.mapRow(r));
  }

  async countJobs(filters: JobListFilters = {}): Promise<number> {
    await this.ready;
    const { sql, params } = this.where(filters);
    const row = await this.db.get<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM jobs ${sql}`, params);
    return row?.cnt ?? 0;
  }

  // ---------------------------------------------------------------- user actions

  /** Cancel a pending/processing job. A running attempt cannot overwrite the cancellation. */
  async cancelJob(jobId: string): Promise<boolean> {
    await this.ready;
    const { changes } = await this.db.run(
      `UPDATE jobs SET status = 'cancelled', error = 'Cancelled by user', completed_at = ?, claimed_at = NULL
       WHERE id = ? AND kind = ? AND status IN ('pending', 'processing')`,
      [new Date().toISOString(), jobId, this.kind]
    );
    if (changes > 0 && jobLogVerbose()) {
      const job = await this.getJob(jobId).catch(() => null);
      const c = job ? this.describeJob(job) : { kind: this.kind, host: '?', path: null };
      console.log(`🚫 ${jobPrefix(jobId, c.host)} ${c.kind} cancelled after ${job?.attempts ?? '?'} attempt(s)`);
    }
    return changes > 0;
  }

  /**
   * Re-queue a failed/expired/cancelled (or pending) job for an immediate attempt with a fresh
   * attempt budget (the job's max_attempts, which fits into its window). If the expiry already
   * passed, the job gets its window again from now: the one recorded at submit, else (rows from
   * before that column) expires_at − created_at.
   */
  async retryJob(jobId: string): Promise<boolean> {
    await this.ready;
    const now = new Date();
    const { changes } = await this.db.run(
      `UPDATE jobs SET status = 'pending', attempts = 0, error = NULL, completed_at = NULL, claimed_at = NULL,
         next_attempt = ?,
         expires_at = CASE WHEN expires_at <= ?
           THEN strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+' || CAST(COALESCE(expiry_window_ms / 1000.0,
             (julianday(expires_at) - julianday(created_at)) * 86400) AS INTEGER) || ' seconds')
           ELSE expires_at END
       WHERE id = ? AND kind = ? AND status IN ('failed', 'expired', 'cancelled', 'pending')`,
      [now.toISOString(), now.toISOString(), jobId, this.kind]
    );
    if (changes > 0 && jobLogVerbose()) {
      const job = await this.getJob(jobId).catch(() => null);
      console.log(`🔁 ${jobPrefix(jobId, job ? this.describeJob(job).host : '?')} re-queued for an immediate attempt (fresh budget of ${job?.maxAttempts ?? '?'} attempts, expires ${fmtWhen(job?.expiresAt)})`);
    }
    return changes > 0;
  }

  async getStats(): Promise<QueueStats> {
    await this.ready;
    const row = await this.db.get<Record<string, number | null>>(
      `SELECT COUNT(*) AS total,
         SUM(status = 'pending') AS pending, SUM(status = 'processing') AS processing,
         SUM(status = 'completed') AS completed, SUM(status = 'stored_in_console') AS stored,
         SUM(status = 'failed') AS failed, SUM(status = 'expired') AS expired, SUM(status = 'cancelled') AS cancelled,
         AVG(CASE WHEN status IN ('completed', 'stored_in_console') AND completed_at IS NOT NULL
           THEN (julianday(completed_at) - julianday(created_at)) * 86400000 END) AS avg_ms
       FROM jobs WHERE kind = ?`,
      [this.kind]
    );
    const n = (k: string) => Number(row?.[k] ?? 0);
    const succeeded = n('completed') + n('stored');
    const finished = succeeded + n('failed') + n('expired');
    return {
      totalJobs: n('total'),
      pendingJobs: n('pending'),
      processingJobs: n('processing'),
      completedJobs: n('completed'),
      storedInConsoleJobs: n('stored'),
      failedJobs: n('failed'),
      expiredJobs: n('expired'),
      cancelledJobs: n('cancelled'),
      averageCompletionTime: Math.round(n('avg_ms')),
      successRate: finished > 0 ? Math.round((succeeded / finished) * 10000) / 100 : 0
    };
  }

  /**
   * Timestamps for the "why is nothing moving" state report: oldest pending job, oldest
   * processing claim, last completion / failure, and the most recent stored error messages.
   */
  async getActivity(): Promise<QueueActivity> {
    await this.ready;
    const row = await this.db.get<Record<string, string | null>>(
      `SELECT MIN(CASE WHEN status = 'pending' THEN created_at END) AS oldest_pending,
         MIN(CASE WHEN status = 'pending' THEN next_attempt END) AS next_attempt,
         MIN(CASE WHEN status = 'processing' THEN claimed_at END) AS oldest_claim,
         MAX(CASE WHEN status IN ('completed', 'stored_in_console') THEN completed_at END) AS last_completed,
         MAX(CASE WHEN status IN ('failed', 'expired') THEN completed_at END) AS last_failed
       FROM jobs WHERE kind = ?`,
      [this.kind]
    );
    const errors = await this.db.all<{ status: string; error: string; at: string | null }>(
      `SELECT status, error, COALESCE(completed_at, last_attempt, created_at) AS at FROM jobs
       WHERE kind = ? AND error IS NOT NULL AND error != '' ORDER BY at DESC LIMIT 25`,
      [this.kind]
    );
    return {
      oldestPendingAt: row?.oldest_pending ?? null,
      nextAttemptAt: row?.next_attempt ?? null,
      oldestProcessingClaimAt: row?.oldest_claim ?? null,
      lastCompletedAt: row?.last_completed ?? null,
      lastFailedAt: row?.last_failed ?? null,
      recentErrors: errors.map(e => ({ status: e.status, error: e.error, at: e.at })),
    };
  }

  // ---------------------------------------------------------------- worker

  /** Start the background worker (idempotent: a second call is a no-op). */
  startWorker(intervalMs: number = 30000): void {
    if (this.worker) return;
    this.stopping = false;
    console.log(`🚀 [${this.label}] Worker started (interval ${intervalMs}ms, db ${this.db.dbPath})`);
    this.intervalMs = intervalMs;
    this.lastTickAt = new Date();
    this.worker = setInterval(() => { this.lastTickAt = new Date(); void this.runCycle(); }, intervalMs);
    if (this.storage) {
      this.sweeper = setInterval(() => { void this.sweepStorage().catch(e => this.logSweepFailure(e)); }, this.storage.sweepIntervalMs);
      this.sweeper.unref?.();
    }
    this.ready
      .then(() => this.recoverStaleJobs())
      .then(() => (this.storage ? this.sweepStorage().catch(e => this.logSweepFailure(e)) : undefined))
      .then(() => this.runCycle())
      .catch(err => console.error(`❌ [${this.label}] Worker start failed:`, err instanceof Error ? err.message : err));
  }

  /** Retention / quota sweep failed: nothing is evicted until the next sweep (STORAGE_SWEEP_INTERVAL_MS). */
  private logSweepFailure(e: unknown): void {
    console.error(`❌ [${this.label}] Storage sweep failed (retention and quota eviction did not run): ${e instanceof Error ? e.message : String(e)}`);
  }

  stopWorker(): void {
    this.stopping = true;
    if (this.worker) {
      clearInterval(this.worker);
      this.worker = null;
      this.intervalMs = null;
      if (this.sweeper) {
        clearInterval(this.sweeper);
        this.sweeper = null;
      }
      console.log(`🛑 [${this.label}] Worker stopped`);
    }
  }

  /** Put `processing` jobs whose claim is older than the stale window back to `pending`. */
  async recoverStaleJobs(): Promise<number> {
    await this.ready;
    const cutoff = new Date(Date.now() - this.staleMinutes * 60000).toISOString();
    const { changes } = await this.db.run(
      `UPDATE jobs SET status = 'pending', claimed_at = NULL, next_attempt = ?
       WHERE kind = ? AND status = 'processing' AND (claimed_at IS NULL OR claimed_at < ?)`,
      [new Date().toISOString(), this.kind, cutoff]
    );
    if (changes > 0) console.log(`♻️ [${this.label}] Recovered ${changes} stale processing job(s)`);
    return changes;
  }

  private pauseCheck: (() => string | null) | null = null;
  private pausedReason: string | null = null;

  /** Cycles are skipped (jobs stay pending, no attempt burned) while the check returns a reason. */
  setPauseCheck(fn: (() => string | null) | null): void {
    this.pauseCheck = fn;
  }

  /** One worker cycle. Overlapping calls share the in-flight cycle instead of starting another. */
  runCycle(): Promise<void> {
    if (this.cycle) return this.cycle;
    this.cycle = this.cycleBody().finally(() => { this.cycle = null; });
    return this.cycle;
  }

  /** Worker timer state for status pages. */
  getWorkerState(): WorkerState {
    const running = this.worker !== null;
    return {
      running,
      intervalMs: this.intervalMs,
      cycleInProgress: this.cycle !== null,
      paused: this.pausedReason,
      lastCycleAt: this.lastCycleAt,
      nextCycleAt: running && this.intervalMs !== null && this.lastTickAt
        ? new Date(this.lastTickAt.getTime() + this.intervalMs)
        : null
    };
  }

  /** Byte progress of the job's running attempt, if its executor reports any. */
  getProgress(jobId: string): JobProgress | null {
    return this.progress.get(jobId) ?? null;
  }

  /** Executors call this while transferring; cleared when the attempt ends. */
  protected reportProgress(jobId: string, received: number, total: number | null): void {
    this.progress.set(jobId, { received, total, updatedAt: new Date() });
  }

  private async cycleBody(): Promise<void> {
    this.lastCycleAt = new Date();
    try {
      await this.ready;
      const paused = this.pauseCheck ? this.pauseCheck() : null;
      if (paused) {
        if (paused !== this.pausedReason) {
          const n = await this.waitingCounts().catch(() => null);
          console.log(`⏸️  [${this.label}] Worker paused, ${n ? `${n.pending} pending job(s) (${n.due} due now)` : 'jobs'} stay pending: ${paused}`);
        }
        this.pausedReason = paused;
        return;
      }
      if (this.pausedReason) {
        const n = await this.waitingCounts().catch(() => null);
        console.log(`▶️  [${this.label}] Worker resumed${n ? `: ${n.pending} pending job(s), ${n.due} due now` : ''}`);
        this.pausedReason = null;
      }
      await this.expireJobs();
      for (let i = 0; i < this.batchSize && !this.stopping; i++) {
        const job = await this.claimNext();
        if (!job) break;
        try {
          await this.processJob(job);
        } finally {
          this.progress.delete(job.id);
        }
      }
    } catch (err) {
      console.error(`❌ [${this.label}] Worker cycle error:`, err instanceof Error ? err.message : String(err));
    }
  }

  /** Pending jobs of this kind and how many of them are due now (pause/resume lines). */
  async waitingCounts(): Promise<{ pending: number; due: number }> {
    await this.ready;
    const now = new Date().toISOString();
    const row = await this.db.get<{ pending: number | null; due: number | null }>(
      `SELECT COUNT(*) AS pending, SUM(next_attempt <= ? AND expires_at > ?) AS due FROM jobs WHERE kind = ? AND status = 'pending'`,
      [now, now, this.kind]
    );
    return { pending: Number(row?.pending ?? 0), due: Number(row?.due ?? 0) };
  }

  /** Atomically move the next due pending job to processing (single UPDATE … RETURNING). */
  private async claimNext(): Promise<QueueJob<P, R> | null> {
    const now = new Date().toISOString();
    const rows = await this.db.all<JobRow>(
      `UPDATE jobs SET status = 'processing', claimed_at = ?, last_attempt = ?, attempts = attempts + 1
       WHERE id = (
         SELECT id FROM jobs WHERE kind = ? AND status = 'pending' AND next_attempt <= ? AND expires_at > ?
         ORDER BY next_attempt ASC LIMIT 1
       ) AND status = 'pending'
       RETURNING ${JOB_COLUMNS}`,
      [now, now, this.kind, now, now]
    );
    return rows.length ? this.mapRow(rows[0]) : null;
  }

  private async expireJobs(): Promise<void> {
    const now = new Date().toISOString();
    const due = await this.db.all<JobRow>(
      `SELECT ${JOB_COLUMNS} FROM jobs WHERE kind = ? AND status = 'pending' AND expires_at <= ?`,
      [this.kind, now]
    );
    for (const row of due) {
      const { changes } = await this.db.run(
        `UPDATE jobs SET status = 'expired', completed_at = ?, error = COALESCE(error, 'Job expired')
         WHERE id = ? AND status = 'pending'`,
        [now, row.id]
      );
      if (changes > 0) {
        const job = this.mapRow({ ...row, status: 'expired', completed_at: now, error: row.error ?? 'Job expired' });
        try {
          const c = this.describeJob(job);
          const last = job.error && job.error !== 'Job expired' ? job.error : null;
          errorLog.record({
            source: 'job', severity: 'warn', kind: 'expired', route: c.kind,
            message: `${c.kind} expired after ${job.attempts}/${job.maxAttempts} attempt(s)${last ? `; last error: ${scrubPaths(last, this.jobPaths(job))}` : ''}`,
            context: {
              jobId: job.id, jobKind: c.kind, host: safeToken(c.host), errorClass: last ? classifyJobError(last) : 'expired', outcome: 'expired',
              attempt: job.attempts, maxAttempts: job.maxAttempts, requestedBy: safeToken(job.requestedBy), ...(c.path !== null ? { path: showPath(c.path) } : {}),
            },
          });
        } catch { /* never break the sweep */ }
        if (jobLogVerbose()) {
          const c = this.describeJob(job);
          console.log(jobRedactor().redactString(`⌛ ${jobPrefix(job.id, c.host)} ${c.kind} EXPIRED after ${job.attempts}/${job.maxAttempts} attempt(s), age ${fmtMs(Date.now() - job.createdAt.getTime())}${job.error && job.error !== 'Job expired' ? ` · last error: ${job.error}` : ''}`));
        } else {
          console.log(`⌛ [${this.label}] Job ${job.id} expired after ${job.attempts} attempt(s)`);
        }
        await this.notify(job);
      }
    }
  }

  private async processJob(job: QueueJob<P, R>): Promise<void> {
    const verbose = jobLogVerbose();
    const ctx = this.describeJob(job);
    const redactor = jobRedactor();
    const say = (icon: string, line: string): void => console.log(redactor.redactString(`${icon} ${jobPrefix(job.id, ctx.host)} ${line}`));
    const run: JobRun = {
      log: verbose ? (line: string) => say('🔹', line) : undefined,
      setHost: (name: string) => { if (name) ctx.host = name; }
    };
    const startedAt = Date.now();
    if (verbose) {
      say('🎯', `${ctx.kind} attempt ${job.attempts}/${job.maxAttempts}${ctx.path !== null ? ` · path ${showPath(ctx.path)}` : ''} · requested by ${safeToken(job.requestedBy)} · age ${fmtMs(startedAt - job.createdAt.getTime())} · expires ${fmtWhen(job.expiresAt)} · job ${job.id}`);
    } else {
      console.log(`🎯 [${this.label}] Job ${job.id} attempt ${job.attempts}/${job.maxAttempts} (device ${job.deviceId})`);
    }
    const finishedAt = new Date();
    try {
      const outcome = await this.execute(job, run);
      const doneAt = new Date().toISOString();
      const { changes } = await this.db.run(
        `UPDATE jobs SET status = ?, completed_at = ?, result = ?, error = NULL, claimed_at = NULL,
           content = CASE WHEN ? IS NULL THEN content ELSE ? END,
           content_size = CASE WHEN ? IS NULL THEN content_size ELSE ? END
         WHERE id = ? AND status = 'processing'`,
        [outcome.status, doneAt, JSON.stringify(outcome.result),
          outcome.content ? 1 : null, outcome.content ?? null,
          outcome.content ? 1 : null, outcome.content ? outcome.content.length : null, job.id]
      );
      if (changes === 0) {
        if (verbose) say('⚠️', `${ctx.kind} finished in ${fmtMs(Date.now() - startedAt)} but the job is no longer processing (cancelled meanwhile?): result discarded`);
        else console.log(`⚠️ [${this.label}] Job ${job.id} finished but is no longer processing (cancelled?) — result discarded`);
        return;
      }
      if (verbose) {
        const extra = this.describeOutcome(job, outcome);
        say('✅', `${ctx.kind} ${outcome.status === 'completed' ? 'READY' : outcome.status}${extra ? ` · ${extra}` : ''} · attempt ${job.attempts}/${job.maxAttempts} in ${fmtMs(Date.now() - startedAt)} · requested by ${safeToken(job.requestedBy)} · age ${fmtMs(Date.now() - job.createdAt.getTime())}`);
      } else {
        console.log(`✅ [${this.label}] Job ${job.id} → ${outcome.status}`);
      }
      if (this.storage && outcome.content) {
        // Synchronous quota check: one large retrieval must not leave the store over quota until the next sweep
        await this.enforceQuota().catch(err =>
          console.error(`❌ [${this.label}] Quota check failed:`, err instanceof Error ? err.message : String(err)));
      }
      await this.notify({ ...job, status: outcome.status, result: outcome.result, completedAt: new Date(doneAt),
        content: outcome.content, contentSize: outcome.content?.length ?? job.contentSize, error: undefined });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const permanent = err instanceof PermanentJobError;
      const nextAttempt = new Date(finishedAt.getTime() + backoffMs(job.attempts));
      let status: JobStatus = 'pending';
      // The window ending wins over the budget: the default budget is exactly what fits into it,
      // so its last attempt is also the last one before the expiry.
      if (permanent) status = 'failed';
      else if (nextAttempt >= job.expiresAt) status = 'expired';
      else if (job.attempts >= job.maxAttempts) status = 'failed';

      const terminal = TERMINAL.includes(status);
      const { changes } = await this.db.run(
        `UPDATE jobs SET status = ?, error = ?, next_attempt = ?, claimed_at = NULL, completed_at = ?
         WHERE id = ? AND status = 'processing'`,
        [status, message, nextAttempt.toISOString(), terminal ? new Date().toISOString() : null, job.id]
      );
      if (changes === 0) {
        if (verbose) say('⚠️', `${ctx.kind} attempt ${job.attempts} failed (${message}) but the job is no longer processing (cancelled meanwhile?)`);
        return;
      }
      this.recordFailure(job, ctx, { message, permanent, status, notes: notesOf(err), tookMs: Date.now() - startedAt });
      if (verbose) {
        this.logVerdict(job, ctx, { message, permanent, status, nextAttempt, tookMs: Date.now() - startedAt, notes: notesOf(err) }, say);
      } else if (terminal) {
        console.log(`🔴 [${this.label}] Job ${job.id} ${status}: ${message}`);
      } else {
        console.log(`🔄 [${this.label}] Job ${job.id} retry at ${nextAttempt.toISOString()}: ${message}`);
      }
      if (terminal) await this.notify({ ...job, status, error: message, completedAt: new Date() });
    }
  }

  /**
   * A failed attempt in the error log (the verdict above is a console.log story, not a warning): job id, host,
   * error class, outcome. Waiting for an offline host is the queue's normal job and is not recorded; a retry
   * is `warn`, an attempt that ended the job (failed / expired) `error`. The path follows JOB_LOG_PATHS.
   */
  private recordFailure(job: QueueJob<P, R>, ctx: JobContext, v: { message: string; permanent: boolean; status: JobStatus; notes: string[]; tookMs: number }): void {
    try {
      const errorClass = classifyJobError(v.message);
      if (errorClass === 'host_offline' && v.status === 'pending') return;
      const paths = this.jobPaths(job);
      errorLog.record({
        source: 'job', severity: v.status === 'pending' ? 'warn' : 'error', kind: errorClass, route: ctx.kind,
        message: `${ctx.kind} attempt failed (${errorClass.replace(/_/g, ' ')}): ${scrubPaths(v.message, paths)}`,
        context: {
          jobId: job.id, jobKind: ctx.kind, host: safeToken(ctx.host), errorClass, outcome: v.permanent ? 'permanent' : v.status,
          attempt: job.attempts, maxAttempts: job.maxAttempts, tookMs: v.tookMs, requestedBy: safeToken(job.requestedBy),
          ...(ctx.path !== null ? { path: showPath(ctx.path) } : {}),
          ...(v.notes.length ? { notes: v.notes.slice(0, 8).map(n => scrubPaths(n, paths)) } : {}),
        },
      });
    } catch { /* the error log must never break the worker */ }
  }

  /** The per-attempt verdict: a one-liner while the host is offline, a box for every other failure. */
  private logVerdict(
    job: QueueJob<P, R>, ctx: JobContext,
    v: { message: string; permanent: boolean; status: JobStatus; nextAttempt: Date; tookMs: number; notes: string[] },
    say: (icon: string, line: string) => void
  ): void {
    const kind = classifyJobError(v.message);
    const left = Math.max(job.maxAttempts - job.attempts, 0);
    const inMs = v.nextAttempt.getTime() - Date.now();
    const retryText = `next try ${fmtWhen(v.nextAttempt)} (in ${fmtMs(Math.max(inMs, 0))}), ${left} attempt(s) left, expires ${fmtWhen(job.expiresAt)}`;
    if (kind === 'host_offline' && v.status === 'pending') {
      say('⏳', `${ctx.kind} attempt ${job.attempts}/${job.maxAttempts}: host offline, waiting for host, ${retryText}`);
      return;
    }
    const outcome = v.status === 'pending'
      ? `WILL RETRY: ${retryText}`
      : v.status === 'expired'
        ? `EXPIRED: the next try (${fmtWhen(v.nextAttempt)}) would be after the expiry ${fmtWhen(job.expiresAt)}; no further attempts`
        : v.permanent
          ? 'PERMANENT: job failed, no further attempts (retrying cannot help)'
          : `FAILED: attempt budget used up (${job.attempts}/${job.maxAttempts})`;
    const dashboard = v.status === 'pending'
      ? (kind === 'host_offline' ? 'waiting_for_host' : 'queued (retrying)')
      : `${v.status}${kind === 'path_missing' && v.status === 'failed' ? ' · "File not found"' : ''}`;
    const command = v.notes.find(n => n.startsWith('precheck sent: '))?.slice('precheck sent: '.length) ?? null;
    const waitMatch = v.notes.map(n => /^ws events while waiting: (\d+)/.exec(n)).find(Boolean);
    const rows: Array<[string, string]> = [
      ['error', v.message],
      ['dashboard', dashboard],
      ['outcome', outcome],
      ['meaning', jobErrorMeaning(kind, { path: ctx.path, command, waitEvents: waitMatch ? Number(waitMatch[1]) : null })],
    ];
    if (ctx.path !== null) rows.push(['path', `${showPath(ctx.path)} (as submitted)`]);
    for (const n of v.notes) {
      const i = n.indexOf(': ');
      rows.push(i > 0 ? [n.slice(0, i), n.slice(i + 2)] : ['note', n]);
    }
    rows.push(['took', `${fmtMs(v.tookMs)} · requested by ${safeToken(job.requestedBy)} · age ${fmtMs(Date.now() - job.createdAt.getTime())}`]);
    const title = `${ctx.kind} attempt ${job.attempts}/${job.maxAttempts} FAILED (${kind.replace(/_/g, ' ')})`;
    for (const line of box(title, rows, '')) say(v.status === 'pending' ? '🔄' : '🔴', line.trimStart());
  }

  private async notify(job: QueueJob<P, R>): Promise<void> {
    if (!job.webhookUrl) return;
    const payload: WebhookPayload = {
      jobId: job.id,
      kind: job.kind,
      status: job.status,
      deviceId: job.deviceId,
      endpointId: job.endpointId,
      requestedBy: job.requestedBy,
      attempts: job.attempts,
      completedAt: job.completedAt,
      ...(job.error ? { error: job.error } : {}),
      ...this.webhookFields(job)
    };
    await sendWebhook(job.webhookUrl, payload);
  }

  // ---------------------------------------------------------------- content storage

  getStoragePolicy(): StoragePolicy | null {
    return this.storage;
  }

  private static readonly HELD = `kind = ? AND status = 'completed' AND content IS NOT NULL AND content_evicted_at IS NULL`;

  /** Drop a completed job's content; the row and its metadata (incl. content_size) stay. */
  async evictContent(jobId: string, reason: EvictReason): Promise<boolean> {
    await this.ready;
    const { changes } = await this.db.run(
      `UPDATE jobs SET content = NULL, content_evicted_at = ?, evict_reason = ? WHERE id = ? AND ${JobQueue.HELD}`,
      [new Date().toISOString(), reason, jobId, this.kind]
    );
    if (changes > 0) console.log(`🧹 [${this.label}] Content of job ${jobId} evicted (${reason})`);
    return changes > 0;
  }

  /** Remember when content was last fetched (quota eviction tiebreak). */
  async markDownloaded(jobId: string): Promise<void> {
    await this.ready;
    await this.db.run(`UPDATE jobs SET last_download_at = ? WHERE id = ? AND kind = ?`, [new Date().toISOString(), jobId, this.kind]);
  }

  /** Evict content older than the retention window. */
  async enforceRetention(now: Date = new Date()): Promise<number> {
    if (!this.storage || this.storage.retentionDays <= 0) return 0;
    await this.ready;
    const cutoff = new Date(now.getTime() - this.storage.retentionDays * 86400000).toISOString();
    const { changes } = await this.db.run(
      `UPDATE jobs SET content = NULL, content_evicted_at = ?, evict_reason = 'retention'
       WHERE ${JobQueue.HELD} AND completed_at < ?`,
      [now.toISOString(), this.kind, cutoff]
    );
    if (changes > 0) console.log(`🧹 [${this.label}] Retention: evicted content of ${changes} job(s) older than ${this.storage.retentionDays} days`);
    return changes;
  }

  /** While stored content exceeds the quota, evict the oldest completed jobs (least recently downloaded first on ties). */
  async enforceQuota(): Promise<number> {
    if (!this.storage) return 0;
    await this.ready;
    const used = await this.usedBytes();
    if (used <= this.storage.quotaBytes) return 0;
    const rows = await this.db.all<{ id: string; size: number }>(
      `SELECT id, COALESCE(content_size, length(content), 0) AS size FROM jobs WHERE ${JobQueue.HELD}
       ORDER BY completed_at ASC, COALESCE(last_download_at, '') ASC, id ASC`,
      [this.kind]
    );
    let remaining = used;
    let evicted = 0;
    for (const r of rows) {
      if (remaining <= this.storage.quotaBytes) break;
      if (await this.evictContent(r.id, 'quota')) {
        evicted++;
        remaining -= r.size;
      }
    }
    if (evicted > 0) {
      console.log(`🧹 [${this.label}] Quota: evicted ${evicted} job(s), ${remaining} of ${this.storage.quotaBytes} bytes in use`);
      await this.reclaimSpace();
    }
    return evicted;
  }

  /** One sweep: retention, then quota. */
  async sweepStorage(now: Date = new Date()): Promise<{ retention: number; quota: number }> {
    const retention = await this.enforceRetention(now);
    const quota = await this.enforceQuota();
    if (retention > 0 && quota === 0) await this.reclaimSpace();
    this.lastSweepAt = new Date();
    return { retention, quota };
  }

  /**
   * Freed pages are reused by SQLite but the file only shrinks with auto_vacuum=INCREMENTAL
   * (then incremental_vacuum runs here) or an explicit VACUUM (see vacuum()).
   */
  private async reclaimSpace(): Promise<void> {
    try {
      const row = await this.db.get<{ auto_vacuum: number }>('PRAGMA auto_vacuum');
      if (row?.auto_vacuum === 2) await this.db.exec('PRAGMA incremental_vacuum');
    } catch {
      // best effort
    }
  }

  /** Rewrite the database file to return freed space to the OS (blocks the DB while it runs). */
  async vacuum(): Promise<{ beforeBytes: number | null; afterBytes: number | null }> {
    await this.ready;
    const size = (): number | null => {
      if (this.db.dbPath === ':memory:') return null;
      try { return fs.statSync(this.db.dbPath).size; } catch { return null; }
    };
    const beforeBytes = size();
    await this.db.exec('VACUUM');
    return { beforeBytes, afterBytes: size() };
  }

  private async usedBytes(): Promise<number> {
    const row = await this.db.get<{ used: number | null }>(
      `SELECT SUM(COALESCE(content_size, length(content), 0)) AS used FROM jobs WHERE ${JobQueue.HELD}`, [this.kind]);
    return Number(row?.used ?? 0);
  }

  async getStorageStats(): Promise<StorageStats> {
    await this.ready;
    const held = await this.db.get<{ used: number | null; n: number; oldest: string | null }>(
      `SELECT SUM(COALESCE(content_size, length(content), 0)) AS used, COUNT(*) AS n, MIN(completed_at) AS oldest
       FROM jobs WHERE ${JobQueue.HELD}`, [this.kind]);
    const ev = await this.db.all<{ reason: string; n: number }>(
      `SELECT evict_reason AS reason, COUNT(*) AS n FROM jobs WHERE kind = ? AND content_evicted_at IS NOT NULL GROUP BY evict_reason`,
      [this.kind]);
    const evictedCount: Record<EvictReason, number> = { quota: 0, retention: 0, manual: 0 };
    for (const r of ev) if (r.reason in evictedCount) evictedCount[r.reason as EvictReason] = Number(r.n);
    const usedBytes = Number(held?.used ?? 0);
    const quotaBytes = this.storage?.quotaBytes ?? 0;
    return {
      usedBytes,
      quotaBytes,
      percent: quotaBytes > 0 ? Math.round((usedBytes / quotaBytes) * 1000) / 10 : (usedBytes > 0 ? 100 : 0),
      retentionDays: this.storage?.retentionDays ?? 0,
      jobsWithContent: Number(held?.n ?? 0),
      oldestContentAt: held?.oldest ?? null,
      evictedCount,
      lastSweepAt: this.lastSweepAt ? this.lastSweepAt.toISOString() : null
    };
  }

  /**
   * Jobs queued before the hostname was stored (payload.hostname): look the name up once, best effort, for the
   * console lines only (the online decision stays with the caller), and keep it on the row.
   */
  protected async learnHostname(
    job: QueueJob<P, R>, endpointId: string,
    devices: { resolve(ref: string, o: { exactOnly: boolean }): Promise<{ name?: string | null }> }, run?: JobRun
  ): Promise<void> {
    try {
      const status = await devices.resolve(job.deviceId, { exactOnly: true });
      if (status?.name) {
        run?.setHost(status.name);
        await this.saveResolution(job.id, endpointId, { ...job.payload, hostname: status.name } as P);
      }
    } catch {
      // best effort: the device id stays in the prefix
    }
  }

  /** Persist values resolved during an attempt (e.g. endpointId) on the job row. */
  protected async saveResolution(jobId: string, endpointId: string, payload: P): Promise<void> {
    await this.db.run(`UPDATE jobs SET endpoint_id = ?, payload = ? WHERE id = ?`,
      [endpointId, JSON.stringify(payload), jobId]);
  }

  private mapRow(row: JobRow): QueueJob<P, R> {
    const parse = <T>(s: string | null): T | undefined => {
      if (!s) return undefined;
      try { return JSON.parse(s) as T; } catch { return undefined; }
    };
    const job: QueueJob<P, R> = {
      id: row.id,
      kind: row.kind,
      deviceId: row.device_id,
      endpointId: row.endpoint_id ?? undefined,
      requestedBy: row.requested_by,
      webhookUrl: row.webhook_url ?? undefined,
      status: row.status,
      attempts: row.attempts,
      maxAttempts: row.max_attempts,
      createdAt: new Date(row.created_at),
      lastAttempt: row.last_attempt ? new Date(row.last_attempt) : undefined,
      nextAttempt: new Date(row.next_attempt),
      expiresAt: new Date(row.expires_at),
      completedAt: row.completed_at ? new Date(row.completed_at) : undefined,
      claimedAt: row.claimed_at ? new Date(row.claimed_at) : undefined,
      payload: parse<P>(row.payload) ?? ({} as P),
      result: parse<R>(row.result),
      error: row.error ?? undefined,
      contentSize: row.content_size ?? undefined
    };
    if (row.content_evicted_at) job.contentEvictedAt = new Date(row.content_evicted_at);
    if (row.evict_reason) job.evictReason = row.evict_reason as EvictReason;
    if (row.last_download_at) job.lastDownloadAt = new Date(row.last_download_at);
    if (row.content) job.content = Buffer.from(row.content);
    return job;
  }

  /** Stop the worker, wait for the in-flight cycle, release the shared DB connection. */
  async close(): Promise<void> {
    this.stopWorker();
    if (this.cycle) await this.cycle.catch(() => undefined);
    await this.db.release();
  }
}
