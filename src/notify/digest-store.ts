/**
 * The daily digest's SQLite file (DIGEST_DB_PATH, default DATA_DIR/digest.db): the only place the digest lane and
 * the web side meet (the Status card and its routes read it; the "Preview" / "Send now" button writes a request row
 * that the lane picks up). Nothing here is kept in process memory.
 *
 * digest_days: one row per calendar day in DIGEST_TIMEZONE, the send-once record.
 *  - claimDay() is ONE upsert statement: a new day is inserted as `claimed`; an existing row is taken over only when
 *    it is `failed` with tries left and its retry time reached, or `claimed` with an expired lease (a crash before
 *    anything was sent). Of several processes (replicas, a restart) exactly one gets changes = 1 and goes on.
 *  - Before the mail goes to the relay the row becomes `sending`; a `sending` row whose lease expired (crash during
 *    the send) becomes `interrupted` and is never sent again: the relay may already have it (at most once).
 *  - Final states: sent, notice_sent (the "digest unavailable" mail), gave_up, skipped, interrupted.
 * digest_requests: the Status card's preview / send-now requests and their result (subject, text, html).
 * digest_lane: the lane's last tick (the card shows whether the lane runs at all).
 */
import sqlite3 from 'sqlite3';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { databasePath } from '../server/data-dir.js';

export function readDigestDbPath(env: NodeJS.ProcessEnv = process.env): string {
  return databasePath('DIGEST_DB_PATH', env);
}

export type DayState = 'claimed' | 'sending' | 'sent' | 'notice_sent' | 'failed' | 'gave_up' | 'skipped' | 'interrupted';
export const FINAL_DAY_STATES: ReadonlySet<DayState> = new Set(['sent', 'notice_sent', 'gave_up', 'skipped', 'interrupted']);

export interface DigestDay {
  day: string;
  state: DayState;
  attempts: number;
  owner: string | null;
  claimedAt: string | null;
  leaseUntil: string | null;
  nextTryAt: string | null;
  finishedAt: string | null;
  /** Recipients of the mail that went out. */
  recipients: number | null;
  subject: string | null;
  /** Why it failed / was skipped (no addresses, redacted). */
  reason: string | null;
  updatedAt: string;
}

export type RequestMode = 'preview' | 'send';
export type RequestState = 'pending' | 'running' | 'sending' | 'done' | 'failed';
/** States of a request that is not finished (one at a time). */
const OPEN_REQUEST_STATES = "('pending', 'running', 'sending')";

export interface DigestRequest {
  id: string;
  mode: RequestMode;
  requestedBy: string;
  requestedAt: string;
  state: RequestState;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  subject: string | null;
  text: string | null;
  html: string | null;
  recipients: number | null;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS digest_days (
  day TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  owner TEXT,
  claimed_at TEXT,
  lease_until TEXT,
  next_try_at TEXT,
  finished_at TEXT,
  recipients INTEGER,
  subject TEXT,
  reason TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS digest_requests (
  id TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  state TEXT NOT NULL,
  owner TEXT,
  started_at TEXT,
  finished_at TEXT,
  error TEXT,
  subject TEXT,
  text TEXT,
  html TEXT,
  recipients INTEGER
);
CREATE INDEX IF NOT EXISTS idx_digest_requests_at ON digest_requests(requested_at);
CREATE TABLE IF NOT EXISTS digest_lane (
  key TEXT PRIMARY KEY,
  value TEXT
);
`;

type Row = Record<string, unknown>;
const s = (v: unknown): string | null => (v === null || v === undefined ? null : String(v));
const n = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

function toDay(r: Row): DigestDay {
  return {
    day: String(r.day), state: String(r.state) as DayState, attempts: Number(r.attempts ?? 0), owner: s(r.owner),
    claimedAt: s(r.claimed_at), leaseUntil: s(r.lease_until), nextTryAt: s(r.next_try_at), finishedAt: s(r.finished_at),
    recipients: n(r.recipients), subject: s(r.subject), reason: s(r.reason), updatedAt: String(r.updated_at),
  };
}

function toRequest(r: Row): DigestRequest {
  return {
    id: String(r.id), mode: String(r.mode) as RequestMode, requestedBy: String(r.requested_by), requestedAt: String(r.requested_at),
    state: String(r.state) as RequestState, startedAt: s(r.started_at), finishedAt: s(r.finished_at), error: s(r.error),
    subject: s(r.subject), text: s(r.text), html: s(r.html), recipients: n(r.recipients),
  };
}

/** Days and requests kept (older rows are pruned by the lane). */
const KEEP_DAYS = 90;
const KEEP_REQUESTS = 50;

export class DigestStore {
  private db: sqlite3.Database | null = null;
  readonly ready: Promise<void>;

  constructor(readonly dbPath: string = readDigestDbPath()) {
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
      // busy_timeout first and on its own: replicas share the file, and a refused WAL switch must not skip it
      .then(() => this.exec('PRAGMA busy_timeout = 5000;'))
      .then(() => this.exec('PRAGMA journal_mode = WAL;').catch(e => console.warn(`[digest] WAL mode not available for ${dbPath}: ${e instanceof Error ? e.message : String(e)}`)))
      .then(() => this.exec(SCHEMA));
    this.ready.catch(() => undefined);
  }

  private conn(): sqlite3.Database {
    if (!this.db) throw new Error(`digest database ${this.dbPath} is not open`);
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

  // ------------------------------------------------------------------ lane

  async touch(nowIso: string): Promise<void> {
    await this.run(`INSERT INTO digest_lane(key, value) VALUES ('last_tick', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [nowIso]);
  }

  async lastTick(): Promise<string | null> {
    const r = (await this.all(`SELECT value FROM digest_lane WHERE key = 'last_tick'`))[0];
    return r ? s(r.value) : null;
  }

  // ------------------------------------------------------------------ days

  async getDay(day: string): Promise<DigestDay | null> {
    const r = (await this.all('SELECT * FROM digest_days WHERE day = ?', [day]))[0];
    return r ? toDay(r) : null;
  }

  async recentDays(limit = 7): Promise<DigestDay[]> {
    return (await this.all('SELECT * FROM digest_days ORDER BY day DESC LIMIT ?', [limit])).map(toDay);
  }

  /**
   * Take the day (atomic, one statement): true for exactly one caller. A new day, a `failed` day with tries left
   * whose retry time has come, or a `claimed` day whose lease expired (its holder died before sending anything).
   */
  async claimDay(day: string, owner: string, nowIso: string, leaseUntilIso: string, maxAttempts: number): Promise<boolean> {
    const r = await this.run(
      `INSERT INTO digest_days(day, state, attempts, owner, claimed_at, lease_until, next_try_at, updated_at)
       VALUES (?, 'claimed', 1, ?, ?, ?, NULL, ?)
       ON CONFLICT(day) DO UPDATE SET state = 'claimed', attempts = digest_days.attempts + 1, owner = excluded.owner,
         claimed_at = excluded.claimed_at, lease_until = excluded.lease_until, next_try_at = NULL, updated_at = excluded.updated_at
       WHERE digest_days.attempts < ? AND (
         (digest_days.state = 'failed' AND (digest_days.next_try_at IS NULL OR digest_days.next_try_at <= ?))
         OR (digest_days.state = 'claimed' AND digest_days.lease_until < ?))`,
      [day, owner, nowIso, leaseUntilIso, nowIso, maxAttempts, nowIso, nowIso],
    );
    return r.changes === 1;
  }

  /** claimed → sending, only by the holder (the last step before the relay gets the mail). */
  async markSending(day: string, owner: string, nowIso: string, leaseUntilIso: string): Promise<boolean> {
    const r = await this.run(`UPDATE digest_days SET state = 'sending', lease_until = ?, updated_at = ? WHERE day = ? AND owner = ? AND state = 'claimed'`, [leaseUntilIso, nowIso, day, owner]);
    return r.changes === 1;
  }

  /** The holder's outcome: a final state, or `failed` with the next try time. */
  async finishDay(day: string, owner: string, nowIso: string, out: { state: DayState; reason?: string | null; nextTryAt?: string | null; recipients?: number | null; subject?: string | null }): Promise<boolean> {
    const r = await this.run(
      `UPDATE digest_days SET state = ?, reason = ?, next_try_at = ?, recipients = COALESCE(?, recipients), subject = COALESCE(?, subject),
         finished_at = CASE WHEN ? THEN ? ELSE finished_at END, lease_until = NULL, updated_at = ?
       WHERE day = ? AND owner = ? AND state IN ('claimed', 'sending')`,
      [out.state, out.reason ?? null, out.nextTryAt ?? null, out.recipients ?? null, out.subject ?? null,
        FINAL_DAY_STATES.has(out.state) ? 1 : 0, nowIso, nowIso, day, owner],
    );
    return r.changes === 1;
  }

  /** A day without a row is recorded as skipped (missed window, weekend); true when this call recorded it. */
  async skipDay(day: string, reason: string, nowIso: string): Promise<boolean> {
    const r = await this.run(`INSERT OR IGNORE INTO digest_days(day, state, attempts, reason, finished_at, updated_at) VALUES (?, 'skipped', 0, ?, ?, ?)`, [day, reason, nowIso, nowIso]);
    return r.changes === 1;
  }

  /** A failed day whose catch-up window has passed: gave_up (true when this call changed it). */
  async giveUp(day: string, reason: string, nowIso: string): Promise<boolean> {
    const r = await this.run(`UPDATE digest_days SET state = 'gave_up', reason = ?, finished_at = ?, next_try_at = NULL, updated_at = ? WHERE day = ? AND state IN ('failed', 'claimed') AND (state = 'failed' OR lease_until < ?)`, [reason, nowIso, nowIso, day, nowIso]);
    return r.changes === 1;
  }

  /** `sending` rows whose lease expired → interrupted (never resent). The days changed by this call. */
  async interruptStaleSends(nowIso: string): Promise<string[]> {
    const stale = await this.all(`SELECT day FROM digest_days WHERE state = 'sending' AND lease_until < ?`, [nowIso]);
    const out: string[] = [];
    for (const r of stale) {
      const u = await this.run(
        `UPDATE digest_days SET state = 'interrupted', reason = 'the process stopped while the mail was being sent: not sent again (the relay may already have it)', finished_at = ?, lease_until = NULL, updated_at = ? WHERE day = ? AND state = 'sending' AND lease_until < ?`,
        [nowIso, nowIso, String(r.day), nowIso],
      );
      if (u.changes === 1) out.push(String(r.day));
    }
    return out;
  }

  // ------------------------------------------------------------------ requests

  /**
   * A new preview / send request (one statement, so replicas cannot both pass): refused while another request is
   * open, and for a send when `requestedBy` already has `limit.max` sends since `limit.sinceIso`. Null = refused.
   */
  async createRequest(mode: RequestMode, requestedBy: string, nowIso: string, limit?: { max: number; sinceIso: string }): Promise<DigestRequest | null> {
    const id = crypto.randomUUID();
    const r = await this.run(
      `INSERT INTO digest_requests(id, mode, requested_by, requested_at, state)
       SELECT ?, ?, ?, ?, 'pending'
       WHERE NOT EXISTS (SELECT 1 FROM digest_requests WHERE state IN ${OPEN_REQUEST_STATES})
         AND (? IS NULL OR (SELECT COUNT(*) FROM digest_requests WHERE mode = ? AND requested_by = ? AND requested_at >= ? AND state <> 'failed') < ?)`,
      [id, mode, requestedBy, nowIso, limit ? 1 : null, mode, requestedBy, limit?.sinceIso ?? nowIso, limit?.max ?? 0],
    );
    return r.changes === 1 ? this.getRequest(id) : null;
  }

  /** Another request is open (pending, running or sending). */
  async hasOpenRequest(): Promise<boolean> {
    return (await this.all(`SELECT 1 FROM digest_requests WHERE state IN ${OPEN_REQUEST_STATES} LIMIT 1`)).length > 0;
  }

  async getRequest(id: string): Promise<DigestRequest | null> {
    const r = (await this.all('SELECT * FROM digest_requests WHERE id = ?', [id]))[0];
    return r ? toRequest(r) : null;
  }

  async latestRequest(): Promise<DigestRequest | null> {
    const r = (await this.all('SELECT * FROM digest_requests ORDER BY requested_at DESC, rowid DESC LIMIT 1'))[0];
    return r ? toRequest(r) : null;
  }

  /** Send-now requests of one user since a time that did not fail (the route's per-admin limit, persisted). */
  async countSendsSince(requestedBy: string, sinceIso: string): Promise<number> {
    const r = (await this.all(`SELECT COUNT(*) AS c FROM digest_requests WHERE mode = 'send' AND requested_by = ? AND requested_at >= ? AND state <> 'failed'`, [requestedBy, sinceIso]))[0];
    return Number(r?.c ?? 0);
  }

  /** Pending requests nobody ran since `beforeIso` (no lane was running) → failed. */
  async expirePendingRequests(beforeIso: string, nowIso: string): Promise<number> {
    const r = await this.run(`UPDATE digest_requests SET state = 'failed', finished_at = ?, error = 'expired: the digest lane did not run it (no console session yet, or the lane is stopped); request it again' WHERE state = 'pending' AND requested_at < ?`, [nowIso, beforeIso]);
    return r.changes;
  }

  /** running → sending, only by its holder (the last step before the relay gets a send-now mail). */
  async markRequestSending(id: string, owner: string): Promise<boolean> {
    const r = await this.run(`UPDATE digest_requests SET state = 'sending' WHERE id = ? AND owner = ? AND state = 'running'`, [id, owner]);
    return r.changes === 1;
  }

  /** The oldest pending request, taken by `owner` (atomic), or null. */
  async claimRequest(owner: string, nowIso: string): Promise<DigestRequest | null> {
    const row = (await this.all(`SELECT id FROM digest_requests WHERE state = 'pending' ORDER BY requested_at, rowid LIMIT 1`))[0];
    if (!row) return null;
    const r = await this.run(`UPDATE digest_requests SET state = 'running', owner = ?, started_at = ? WHERE id = ? AND state = 'pending'`, [owner, nowIso, String(row.id)]);
    return r.changes === 1 ? this.getRequest(String(row.id)) : null;
  }

  /** The holder's outcome (false: the request was taken from it, e.g. marked stale by another process). */
  async finishRequest(id: string, owner: string, nowIso: string, out: { state: 'done' | 'failed'; error?: string | null; subject?: string | null; text?: string | null; html?: string | null; recipients?: number | null }): Promise<boolean> {
    const r = await this.run(
      `UPDATE digest_requests SET state = ?, finished_at = ?, error = ?, subject = ?, text = ?, html = ?, recipients = ? WHERE id = ? AND owner = ? AND state IN ('running', 'sending')`,
      [out.state, nowIso, out.error ?? null, out.subject ?? null, out.text ?? null, out.html ?? null, out.recipients ?? null, id, owner],
    );
    return r.changes === 1;
  }

  /** Requests left running / sending by a process that stopped (started before `beforeIso`) → failed, never rerun. */
  async failStaleRequests(beforeIso: string, nowIso: string): Promise<number> {
    const r = await this.run(`UPDATE digest_requests SET state = 'failed', finished_at = ?, error = CASE state WHEN 'sending' THEN 'interrupted while sending: not sent again (the relay may already have it)' ELSE 'interrupted: the process stopped while it ran' END WHERE state IN ('running', 'sending') AND started_at < ?`, [nowIso, beforeIso]);
    return r.changes;
  }

  async prune(): Promise<void> {
    await this.run(`DELETE FROM digest_days WHERE day NOT IN (SELECT day FROM digest_days ORDER BY day DESC LIMIT ?)`, [KEEP_DAYS]);
    // Requests of the last 2 hours stay whatever their number (the per-hour send limit counts them)
    await this.run(`DELETE FROM digest_requests WHERE state NOT IN ${OPEN_REQUEST_STATES} AND requested_at < ? AND id NOT IN (SELECT id FROM digest_requests ORDER BY requested_at DESC LIMIT ?)`, [new Date(Date.now() - 2 * 3_600_000).toISOString(), KEEP_REQUESTS]);
  }

  close(): Promise<void> {
    const db = this.db;
    if (!db) return Promise.resolve();
    this.db = null;
    return new Promise((resolve, reject) => db.close(err => (err ? reject(err) : resolve())));
  }
}
