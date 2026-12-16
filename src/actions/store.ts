/**
 * Pending write actions, kept in the dashboard database (DASHBOARD_DB_PATH, table pending_actions) next to the audit
 * trail. Every state change is one conditional UPDATE, so two clicks, two tabs or two instances on the same file
 * cannot both approve: claim() moves pending → executing only while the row is still pending and not expired, and
 * exactly one caller sees `changes === 1`. Final states are never left again; nothing here retries a write.
 */
import type sqlite3 from 'sqlite3';
import type { ActionChange, ActionStatus, ActionTarget, PendingAction } from './types.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS pending_actions (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  target TEXT NOT NULL,
  params TEXT NOT NULL,
  changes TEXT NOT NULL,
  reason TEXT,
  proposer_username TEXT NOT NULL,
  proposer_name TEXT,
  proposer_uid TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  approver_username TEXT,
  approver_uid TEXT,
  decided_at TEXT,
  finished_at TEXT,
  result TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS idx_pa_owner ON pending_actions(proposer_uid, status);
CREATE INDEX IF NOT EXISTS idx_pa_status ON pending_actions(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_pa_created ON pending_actions(created_at);
`;

/** An `executing` row older than this is a write whose outcome was never recorded (process stopped): `unknown`. */
export const STALE_EXECUTING_MS = 10 * 60_000;

/**
 * The stale threshold in force: at least STALE_EXECUTING_MS and always well past the console RPC timeout
 * (RPC_TIMEOUT_MS, default 15 s; twice it plus a minute), so a slow but live approval is never swept to unknown while
 * its request is still in flight.
 */
export function staleExecutingMs(env: NodeJS.ProcessEnv = process.env): number {
  const rpc = Number(env.RPC_TIMEOUT_MS);
  const timeout = Number.isFinite(rpc) && rpc > 0 ? rpc : 15_000;
  return Math.max(STALE_EXECUTING_MS, 2 * timeout + 60_000);
}

type Row = Record<string, unknown>;

function json<T>(v: unknown, fallback: T): T {
  if (typeof v !== 'string' || !v) return fallback;
  try { return JSON.parse(v) as T; } catch { return fallback; }
}

function rowToAction(r: Row): PendingAction {
  return {
    id: String(r.id),
    type: String(r.type),
    status: String(r.status) as ActionStatus,
    target: json<ActionTarget>(r.target, { kind: 'incident', id: '', label: '', consoleUrl: null }),
    params: json<Record<string, unknown>>(r.params, {}),
    changes: json<ActionChange[]>(r.changes, []),
    reason: (r.reason as string | null) ?? null,
    proposer: { username: String(r.proposer_username), name: (r.proposer_name as string | null) ?? null, uid: String(r.proposer_uid) },
    createdAt: String(r.created_at),
    expiresAt: String(r.expires_at),
    approver: r.approver_username ? { username: String(r.approver_username), uid: (r.approver_uid as string | null) ?? null } : null,
    decidedAt: (r.decided_at as string | null) ?? null,
    finishedAt: (r.finished_at as string | null) ?? null,
    result: json<Record<string, unknown> | null>(r.result, null),
    error: (r.error as string | null) ?? null,
  };
}

export interface NewPendingAction {
  id: string;
  type: string;
  target: ActionTarget;
  params: Record<string, unknown>;
  changes: ActionChange[];
  reason: string | null;
  proposer: { username: string; name: string | null; uid: string };
  createdAt: string;
  expiresAt: string;
}

export interface ListActionsFilter {
  /** Only this owner's actions (normalised uid); null = every action (admins). */
  ownerUid: string | null;
  status?: ActionStatus | null;
  limit: number;
  offset: number;
}

export class PendingActionStore {
  /** `ready`: the owning database's initialisation (this table included); every read and write waits for it. */
  constructor(private readonly db: sqlite3.Database, private readonly ready: () => Promise<void> = async () => undefined) {}

  init(): Promise<void> {
    return new Promise((resolve, reject) => this.db.exec(SCHEMA, err => (err ? reject(err) : resolve())));
  }

  private async run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    await this.ready();
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err); else resolve({ changes: this.changes });
      });
    });
  }

  private async all(sql: string, params: unknown[] = []): Promise<Row[]> {
    await this.ready();
    return new Promise((resolve, reject) => {
      this.db.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  /**
   * Inserts the proposal unless the owner is over a limit, in one statement (no count-then-insert race):
   * 'pending' = their pending actions not yet expired, 'rate' = their proposals created since `sinceIso`. `group`
   * adds stricter limits counted over the given types only (response actions): 'group_pending' / 'group_rate'.
   */
  async insertWithinLimits(
    a: NewPendingAction,
    limits: { maxPending: number; maxPerWindow: number; sinceIso: string },
    group?: { types: readonly string[]; maxPending: number; maxPerWindow: number } | null,
  ): Promise<'ok' | 'pending' | 'rate' | 'group_pending' | 'group_rate'> {
    const g = group && group.types.length ? group : null;
    const marks = g ? g.types.map(() => '?').join(', ') : '';
    const groupSql = g
      ? `AND (SELECT COUNT(*) FROM pending_actions WHERE proposer_uid = ? AND type IN (${marks}) AND status = 'pending' AND expires_at > ?) < ?
         AND (SELECT COUNT(*) FROM pending_actions WHERE proposer_uid = ? AND type IN (${marks}) AND created_at >= ?) < ?`
      : '';
    const res = await this.run(
      `INSERT INTO pending_actions (id, type, status, target, params, changes, reason, proposer_username, proposer_name, proposer_uid, created_at, expires_at)
       SELECT ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM pending_actions WHERE proposer_uid = ? AND status = 'pending' AND expires_at > ?) < ?
         AND (SELECT COUNT(*) FROM pending_actions WHERE proposer_uid = ? AND created_at >= ?) < ?
         ${groupSql}`,
      [a.id, a.type, JSON.stringify(a.target), JSON.stringify(a.params), JSON.stringify(a.changes), a.reason,
        a.proposer.username, a.proposer.name, a.proposer.uid, a.createdAt, a.expiresAt,
        a.proposer.uid, a.createdAt, limits.maxPending, a.proposer.uid, limits.sinceIso, limits.maxPerWindow,
        ...(g ? [a.proposer.uid, ...g.types, a.createdAt, g.maxPending, a.proposer.uid, ...g.types, limits.sinceIso, g.maxPerWindow] : [])],
    );
    if (res.changes === 1) return 'ok';
    const count = async (sql: string, params: unknown[]): Promise<number> => Number((await this.all(sql, params))[0]?.n ?? 0);
    if (g) {
      const inList = `type IN (${marks})`;
      if (await count(`SELECT COUNT(*) AS n FROM pending_actions WHERE proposer_uid = ? AND ${inList} AND status = 'pending' AND expires_at > ?`, [a.proposer.uid, ...g.types, a.createdAt]) >= g.maxPending) return 'group_pending';
      if (await count(`SELECT COUNT(*) AS n FROM pending_actions WHERE proposer_uid = ? AND ${inList} AND created_at >= ?`, [a.proposer.uid, ...g.types, limits.sinceIso]) >= g.maxPerWindow) return 'group_rate';
    }
    return await count("SELECT COUNT(*) AS n FROM pending_actions WHERE proposer_uid = ? AND status = 'pending' AND expires_at > ?", [a.proposer.uid, a.createdAt]) >= limits.maxPending ? 'pending' : 'rate';
  }

  async get(id: string): Promise<PendingAction | null> {
    const rows = await this.all('SELECT * FROM pending_actions WHERE id = ?', [id]);
    return rows[0] ? rowToAction(rows[0]) : null;
  }

  async list(f: ListActionsFilter): Promise<{ rows: PendingAction[]; total: number }> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (f.ownerUid !== null) { where.push('proposer_uid = ?'); params.push(f.ownerUid); }
    if (f.status) { where.push('status = ?'); params.push(f.status); }
    const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const count = await this.all(`SELECT COUNT(*) AS n FROM pending_actions ${w}`, params);
    const rows = await this.all(`SELECT * FROM pending_actions ${w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, [...params, f.limit, f.offset]);
    return { rows: rows.map(rowToAction), total: Number(count[0]?.n ?? 0) };
  }

  /**
   * Final states that time decides: pending past its expiry → expired; executing for longer than STALE_EXECUTING_MS
   * → unknown (the write may or may not have reached the console; it is NOT retried). Returns the rows changed.
   */
  async sweep(nowIso: string, staleBeforeIso: string): Promise<{ expired: PendingAction[]; unknown: PendingAction[] }> {
    const exp = await this.all("SELECT * FROM pending_actions WHERE status = 'pending' AND expires_at <= ?", [nowIso]);
    const expired: PendingAction[] = [];
    for (const r of exp) {
      const res = await this.run("UPDATE pending_actions SET status = 'expired', finished_at = ? WHERE id = ? AND status = 'pending' AND expires_at <= ?", [nowIso, r.id, nowIso]);
      if (res.changes === 1) expired.push({ ...rowToAction(r), status: 'expired', finishedAt: nowIso });
    }
    const stale = await this.all("SELECT * FROM pending_actions WHERE status = 'executing' AND decided_at <= ?", [staleBeforeIso]);
    const unknown: PendingAction[] = [];
    const why = 'the service stopped before the outcome of this write was recorded; it was not retried: check the console';
    for (const r of stale) {
      const res = await this.run("UPDATE pending_actions SET status = 'unknown', finished_at = ?, error = ? WHERE id = ? AND status = 'executing' AND decided_at <= ?", [nowIso, why, r.id, staleBeforeIso]);
      if (res.changes === 1) unknown.push({ ...rowToAction(r), status: 'unknown', finishedAt: nowIso, error: why });
    }
    return { expired, unknown };
  }

  /** pending → `to` (executing or rejected) for this approver, only while pending and not expired. True = this caller won. */
  async claim(id: string, to: 'executing' | 'rejected', approver: { username: string; uid: string | null }, nowIso: string): Promise<boolean> {
    const res = await this.run(
      `UPDATE pending_actions SET status = ?, approver_username = ?, approver_uid = ?, decided_at = ?${to === 'rejected' ? ', finished_at = ?' : ''}
       WHERE id = ? AND status = 'pending' AND expires_at > ?`,
      to === 'rejected' ? [to, approver.username, approver.uid, nowIso, nowIso, id, nowIso] : [to, approver.username, approver.uid, nowIso, id, nowIso],
    );
    return res.changes === 1;
  }

  /**
   * Retention: removes decided actions (done / failed / unknown / rejected / expired) that finished before
   * `beforeIso` (rows without finished_at: by decided_at, then created_at). Pending and executing rows are never
   * removed. Returns the number removed. The audit events (dashboard events table) are not touched.
   */
  async prune(beforeIso: string): Promise<number> {
    const res = await this.run(
      `DELETE FROM pending_actions WHERE status IN ('done', 'failed', 'unknown', 'rejected', 'expired')
         AND COALESCE(finished_at, decided_at, created_at) < ?`,
      [beforeIso],
    );
    return res.changes;
  }

  /**
   * Replaces the result of a DONE action (the follow-up note's outcome is added to it); never touches the status, so
   * the recorded outcome of the action itself cannot change. True = updated.
   */
  async setDoneResult(id: string, result: Record<string, unknown>): Promise<boolean> {
    const res = await this.run("UPDATE pending_actions SET result = ? WHERE id = ? AND status = 'done'", [JSON.stringify(result), id]);
    return res.changes === 1;
  }

  /** executing → done / failed / unknown, once. */
  async finish(id: string, status: 'done' | 'failed' | 'unknown', outcome: { result?: Record<string, unknown> | null; error?: string | null }, nowIso: string): Promise<boolean> {
    const res = await this.run(
      "UPDATE pending_actions SET status = ?, result = ?, error = ?, finished_at = ? WHERE id = ? AND status = 'executing'",
      [status, outcome.result ? JSON.stringify(outcome.result) : null, outcome.error ?? null, nowIso, id],
    );
    return res.changes === 1;
  }
}
