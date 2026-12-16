/**
 * Persistent error log: one row per error fingerprint (src/errorlog/fingerprint.ts) with its count,
 * first/last seen, the app versions it was seen in and its triage state, plus a bounded set of recent
 * sample occurrences per group. Own SQLite file (ERROR_LOG_DB_PATH, default ./errors.db), WAL +
 * busy_timeout like the queue DB, so the service can run unattended for weeks and the errors can be
 * collected later (GET /dashboard/api/errors/export).
 *
 * Bounds (src/errorlog/config.ts): ERROR_LOG_MAX_GROUPS groups (the least recently seen go first),
 * ERROR_LOG_MAX_SAMPLES samples per group (newest kept), ERROR_LOG_RETENTION_DAYS by last_seen.
 *
 * Every value written here was redacted by the recorder (src/errorlog/recorder.ts) before it was queued.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';

export const SEVERITIES = ['error', 'warn', 'info'] as const;
export type Severity = typeof SEVERITIES[number];
export const STATES = ['open', 'acknowledged', 'resolved'] as const;
export type GroupState = typeof STATES[number];
export const SOURCES = ['http', 'console', 'process', 'job', 'inventory', 'mail', 'login', 'client'] as const;
export type ErrorSource = typeof SOURCES[number];
export const SORTS = ['last_seen', 'count', 'first_seen'] as const;

export interface ErrorSample {
  at: string;
  message: string;
  context: Record<string, unknown> | null;
  stack: string | null;
  version: string;
  commit: string | null;
}

/** One fingerprint's occurrences since the last flush (built by the recorder). */
export interface PendingGroup {
  id: string;
  source: string;
  severity: Severity;
  kind: string | null;
  route: string | null;
  status: number | null;
  pattern: string;
  title: string;
  count: number;
  firstAt: string;
  lastAt: string;
  version: string;
  /** Newest last, at most maxSamples. */
  samples: ErrorSample[];
}

export interface ErrorGroup {
  id: string;
  source: string;
  severity: Severity;
  kind: string | null;
  route: string | null;
  status: number | null;
  pattern: string;
  title: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
  firstVersion: string;
  lastVersion: string;
  state: GroupState;
  stateAt: string | null;
  stateBy: string | null;
  note: string | null;
  resolvedVersion: string | null;
  reopenedAt: string | null;
  reopenedVersion: string | null;
  reopenCount: number;
  sampleCount: number;
}

export interface ListFilters {
  since?: string;
  until?: string;
  sources?: string[];
  severities?: Severity[];
  states?: GroupState[];
  minCount?: number;
  q?: string;
  sort?: typeof SORTS[number];
  dir?: 'asc' | 'desc';
  limit?: number;
  offset?: number;
}

export interface StoreLimits {
  maxGroups: number;
  maxSamples: number;
  retentionDays: number;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS error_groups (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  severity TEXT NOT NULL,
  kind TEXT,
  route TEXT,
  status_code INTEGER,
  pattern TEXT NOT NULL,
  title TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  first_version TEXT NOT NULL,
  last_version TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open',
  state_at TEXT,
  state_by TEXT,
  note TEXT,
  resolved_version TEXT,
  reopened_at TEXT,
  reopened_version TEXT,
  reopen_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_error_groups_last_seen ON error_groups(last_seen);
CREATE INDEX IF NOT EXISTS idx_error_groups_count ON error_groups(count);
CREATE TABLE IF NOT EXISTS error_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id TEXT NOT NULL,
  at TEXT NOT NULL,
  message TEXT NOT NULL,
  context TEXT,
  stack TEXT,
  version TEXT NOT NULL,
  commit_sha TEXT
);
CREATE INDEX IF NOT EXISTS idx_error_samples_group ON error_samples(group_id, id);
`;

/** Groups browser reports may hold: a tenth of the store, 10 to 200. */
export function clientGroupCap(maxGroups: number): number {
  return Math.max(10, Math.min(200, Math.floor(maxGroups / 10)));
}

/** Groups one source may hold: half of the store (at least 10). */
export function sourceGroupCap(maxGroups: number): number {
  return Math.max(10, Math.floor(maxGroups / 2));
}

/**
 * A resolved group reopens only for an occurrence AFTER it was resolved (an occurrence recorded before the
 * resolve but written after it must not undo it). SET expressions of an UPSERT all see the old row.
 */
const REOPENS = "state = 'resolved' AND excluded.last_seen >= IFNULL(state_at, '')";

const SEVERITY_RANK = "CASE {c} WHEN 'error' THEN 3 WHEN 'warn' THEN 2 ELSE 1 END";
const rank = (c: string): string => SEVERITY_RANK.replace('{c}', c);

type Row = Record<string, unknown>;

function toGroup(r: Row): ErrorGroup {
  return {
    id: String(r.id),
    source: String(r.source),
    severity: String(r.severity) as Severity,
    kind: (r.kind as string | null) ?? null,
    route: (r.route as string | null) ?? null,
    status: r.status_code === null || r.status_code === undefined ? null : Number(r.status_code),
    pattern: String(r.pattern),
    title: String(r.title),
    count: Number(r.count),
    firstSeen: String(r.first_seen),
    lastSeen: String(r.last_seen),
    firstVersion: String(r.first_version),
    lastVersion: String(r.last_version),
    state: String(r.state) as GroupState,
    stateAt: (r.state_at as string | null) ?? null,
    stateBy: (r.state_by as string | null) ?? null,
    note: (r.note as string | null) ?? null,
    resolvedVersion: (r.resolved_version as string | null) ?? null,
    reopenedAt: (r.reopened_at as string | null) ?? null,
    reopenedVersion: (r.reopened_version as string | null) ?? null,
    reopenCount: Number(r.reopen_count ?? 0),
    sampleCount: Number(r.sample_count ?? 0),
  };
}

function toSample(r: Row): ErrorSample {
  let context: Record<string, unknown> | null = null;
  if (typeof r.context === 'string' && r.context) {
    try { context = JSON.parse(r.context) as Record<string, unknown>; } catch { context = { unparsed: r.context }; }
  }
  return {
    at: String(r.at),
    message: String(r.message),
    context,
    stack: (r.stack as string | null) ?? null,
    version: String(r.version),
    commit: (r.commit_sha as string | null) ?? null,
  };
}

const escapeLike = (s: string): string => s.replace(/[\\%_]/g, c => `\\${c}`);

export class ErrorLogStore {
  private db: sqlite3.Database;
  readonly ready: Promise<void>;
  /** Writes run one after another (a batch is one transaction on this connection). */
  private chain: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(readonly dbPath: string, readonly limits: StoreLimits) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(dbPath));
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new sqlite3.Database(dbPath);
    this.ready = this.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;').catch(() => undefined)
      .then(() => this.exec(SCHEMA));
  }

  private exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.db.exec(sql, err => (err ? reject(err) : resolve())));
  }

  private run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.db.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  /** Queue `fn` behind every earlier write. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(() => this.ready).then(fn);
    this.chain = next.catch(() => undefined);
    return next;
  }

  private async tx<T>(fn: () => Promise<T>): Promise<T> {
    await this.exec('BEGIN');
    try {
      const out = await fn();
      await this.exec('COMMIT');
      return out;
    } catch (e) {
      await this.exec('ROLLBACK').catch(() => undefined);
      throw e;
    }
  }

  /** Merge a batch of pending groups: counts add up, a resolved group reopens, samples stay bounded. */
  writeBatch(groups: PendingGroup[]): Promise<void> {
    if (groups.length === 0) return Promise.resolve();
    return this.serial(() => this.tx(async () => {
      for (const g of groups) {
        await this.run(
          `INSERT INTO error_groups (id, source, severity, kind, route, status_code, pattern, title, count,
             first_seen, last_seen, first_version, last_version)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             count = count + excluded.count,
             first_version = CASE WHEN excluded.first_seen < first_seen THEN excluded.first_version ELSE first_version END,
             last_version = CASE WHEN excluded.last_seen >= last_seen THEN excluded.last_version ELSE last_version END,
             first_seen = MIN(first_seen, excluded.first_seen),
             last_seen = MAX(last_seen, excluded.last_seen),
             severity = CASE WHEN ${rank('excluded.severity')} > ${rank('severity')} THEN excluded.severity ELSE severity END,
             reopened_at = CASE WHEN ${REOPENS} THEN excluded.last_seen ELSE reopened_at END,
             reopened_version = CASE WHEN ${REOPENS} THEN excluded.last_version ELSE reopened_version END,
             reopen_count = reopen_count + (CASE WHEN ${REOPENS} THEN 1 ELSE 0 END),
             state_by = CASE WHEN ${REOPENS} THEN NULL ELSE state_by END,
             state = CASE WHEN ${REOPENS} THEN 'open' ELSE state END,
             state_at = CASE WHEN ${REOPENS} THEN excluded.last_seen ELSE state_at END`,
          [g.id, g.source, g.severity, g.kind, g.route, g.status, g.pattern, g.title, g.count,
            g.firstAt, g.lastAt, g.version, g.version]
        );
        for (const s of g.samples) {
          await this.run(
            'INSERT INTO error_samples (group_id, at, message, context, stack, version, commit_sha) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [g.id, s.at, s.message, s.context ? JSON.stringify(s.context) : null, s.stack, s.version, s.commit]
          );
        }
        if (g.samples.length > 0) {
          await this.run(
            `DELETE FROM error_samples WHERE group_id = ? AND id NOT IN
               (SELECT id FROM error_samples WHERE group_id = ? ORDER BY id DESC LIMIT ?)`,
            [g.id, g.id, Math.max(this.limits.maxSamples, 0)]
          );
        }
      }
      await this.enforceGroupCap();
    }));
  }

  /**
   * Bounds, applied after every batch and prune:
   *  1. browser reports (source `client`, written by any signed-in user) keep at most clientGroupCap()
   *     groups and are evicted only among themselves, so a flood of reports never pushes server-side
   *     errors out;
   *  2. no single source holds more than sourceGroupCap() groups (a looping source cannot fill the store);
   *  3. the whole store holds maxGroups.
   * Within a cap the victims are, in order: resolved, acknowledged, then open groups; within those
   * info before warn before error; then the least recently seen.
   */
  private async enforceGroupCap(): Promise<number> {
    let removed = 0;
    removed += await this.evict("source = 'client'", clientGroupCap(this.limits.maxGroups));
    const perSource = await this.all("SELECT source, COUNT(*) AS n FROM error_groups GROUP BY source HAVING COUNT(*) > ?", [sourceGroupCap(this.limits.maxGroups)]);
    for (const r of perSource) removed += await this.evict('source = ?', sourceGroupCap(this.limits.maxGroups), [r.source]);
    removed += await this.evict('1 = 1', this.limits.maxGroups);
    return removed;
  }

  private async evict(where: string, cap: number, params: unknown[] = []): Promise<number> {
    const [{ n }] = (await this.all(`SELECT COUNT(*) AS n FROM error_groups WHERE ${where}`, params)) as Array<{ n: number }>;
    const over = Number(n) - cap;
    if (over <= 0) return 0;
    const victims = (await this.all(
      `SELECT id FROM error_groups WHERE ${where}
       ORDER BY CASE state WHEN 'resolved' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, ${rank('severity')} ASC, last_seen ASC, count ASC
       LIMIT ?`, [...params, over])).map(r => String(r.id));
    for (const id of victims) {
      await this.run('DELETE FROM error_samples WHERE group_id = ?', [id]);
      await this.run('DELETE FROM error_groups WHERE id = ?', [id]);
    }
    return victims.length;
  }

  /** Retention by last_seen (and the group cap); returns the number of groups removed. */
  prune(now: number = Date.now()): Promise<number> {
    return this.serial(() => this.tx(async () => {
      let removed = 0;
      if (this.limits.retentionDays > 0) {
        const cutoff = new Date(now - this.limits.retentionDays * 86_400_000).toISOString();
        removed += (await this.run('DELETE FROM error_groups WHERE last_seen < ?', [cutoff])).changes;
        await this.run('DELETE FROM error_samples WHERE group_id NOT IN (SELECT id FROM error_groups)');
      }
      removed += await this.enforceGroupCap();
      return removed;
    }));
  }

  private where(f: ListFilters): { sql: string; params: unknown[] } {
    const conds: string[] = [];
    const params: unknown[] = [];
    if (f.since) { conds.push('last_seen >= ?'); params.push(f.since); }
    if (f.until) { conds.push('first_seen <= ?'); params.push(f.until); }
    const inList = (col: string, values?: readonly string[]) => {
      if (!values || values.length === 0) return;
      conds.push(`${col} IN (${values.map(() => '?').join(', ')})`);
      params.push(...values);
    };
    inList('source', f.sources);
    inList('severity', f.severities);
    inList('state', f.states);
    if (f.minCount && f.minCount > 1) { conds.push('count >= ?'); params.push(f.minCount); }
    const q = (f.q || '').trim();
    if (q) {
      const like = `%${escapeLike(q)}%`;
      conds.push(`(pattern LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR IFNULL(route, '') LIKE ? ESCAPE '\\' OR IFNULL(kind, '') LIKE ? ESCAPE '\\' OR source LIKE ? ESCAPE '\\' OR id = ?)`);
      params.push(like, like, like, like, like, q);
    }
    return { sql: conds.length ? `WHERE ${conds.join(' AND ')}` : '', params };
  }

  async list(f: ListFilters = {}): Promise<{ rows: ErrorGroup[]; total: number }> {
    await this.ready;
    const w = this.where(f);
    const sort = (SORTS as readonly string[]).includes(f.sort ?? '') ? f.sort! : 'last_seen';
    const dir = f.dir === 'asc' ? 'ASC' : 'DESC';
    const [{ n }] = (await this.all(`SELECT COUNT(*) AS n FROM error_groups ${w.sql}`, w.params)) as Array<{ n: number }>;
    const rows = await this.all(
      `SELECT g.*, (SELECT COUNT(*) FROM error_samples s WHERE s.group_id = g.id) AS sample_count
       FROM error_groups g ${w.sql} ORDER BY ${sort} ${dir}, id ${dir} LIMIT ? OFFSET ?`,
      [...w.params, f.limit ?? 50, f.offset ?? 0]
    );
    return { rows: rows.map(toGroup), total: Number(n) };
  }

  async get(id: string): Promise<(ErrorGroup & { samples: ErrorSample[] }) | null> {
    await this.ready;
    const rows = await this.all(
      'SELECT g.*, (SELECT COUNT(*) FROM error_samples s WHERE s.group_id = g.id) AS sample_count FROM error_groups g WHERE id = ?', [id]);
    if (!rows[0]) return null;
    const samples = (await this.all('SELECT * FROM error_samples WHERE group_id = ? ORDER BY id DESC', [id])).map(toSample);
    return { ...toGroup(rows[0]), samples };
  }

  /** Samples of many groups at once (export), newest first per group. */
  async samplesFor(ids: string[]): Promise<Map<string, ErrorSample[]>> {
    await this.ready;
    const out = new Map<string, ErrorSample[]>();
    for (let i = 0; i < ids.length; i += 500) {
      const chunk = ids.slice(i, i + 500);
      const rows = await this.all(
        `SELECT * FROM error_samples WHERE group_id IN (${chunk.map(() => '?').join(', ')}) ORDER BY id DESC`, chunk);
      for (const r of rows) {
        const k = String(r.group_id);
        if (!out.has(k)) out.set(k, []);
        out.get(k)!.push(toSample(r));
      }
    }
    return out;
  }

  /** Totals over the whole store (or a filter): groups, occurrences, per source/severity/state, seen range, versions. */
  async summary(f: ListFilters = {}): Promise<{
    groups: number; occurrences: number; firstSeen: string | null; lastSeen: string | null;
    bySource: Record<string, number>; bySeverity: Record<string, number>; byState: Record<string, number>;
    versions: string[];
  }> {
    await this.ready;
    const w = this.where(f);
    const [t] = await this.all(
      `SELECT COUNT(*) AS groups, IFNULL(SUM(count), 0) AS occurrences, MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen FROM error_groups ${w.sql}`, w.params);
    const by = async (col: string): Promise<Record<string, number>> => {
      const rows = await this.all(`SELECT ${col} AS k, COUNT(*) AS n FROM error_groups ${w.sql} GROUP BY ${col}`, w.params);
      return Object.fromEntries(rows.map(r => [String(r.k), Number(r.n)]));
    };
    const versionRows = await this.all(
      `SELECT v FROM (SELECT first_version AS v, first_seen AS t FROM error_groups ${w.sql}
         UNION ALL SELECT last_version AS v, last_seen AS t FROM error_groups ${w.sql}) GROUP BY v ORDER BY MIN(t)`,
      [...w.params, ...w.params]);
    return {
      groups: Number(t.groups),
      occurrences: Number(t.occurrences),
      firstSeen: (t.first_seen as string | null) ?? null,
      lastSeen: (t.last_seen as string | null) ?? null,
      bySource: await by('source'),
      bySeverity: await by('severity'),
      byState: await by('state'),
      versions: versionRows.map(r => String(r.v)),
    };
  }

  /** open / acknowledged / resolved; resolving remembers the version it was resolved in. */
  setState(id: string, state: GroupState, by: string, version: string, note?: string | null): Promise<boolean> {
    return this.serial(async () => {
      const at = new Date().toISOString();
      const sets = ['state = ?', 'state_at = ?', 'state_by = ?', 'resolved_version = CASE WHEN ? = \'resolved\' THEN ? ELSE resolved_version END'];
      const params: unknown[] = [state, at, by, state, version];
      if (note !== undefined) { sets.push('note = ?'); params.push(note); }
      params.push(id);
      return (await this.run(`UPDATE error_groups SET ${sets.join(', ')} WHERE id = ?`, params)).changes > 0;
    });
  }

  delete(id: string): Promise<boolean> {
    return this.serial(() => this.tx(async () => {
      await this.run('DELETE FROM error_samples WHERE group_id = ?', [id]);
      return (await this.run('DELETE FROM error_groups WHERE id = ?', [id])).changes > 0;
    }));
  }

  /** Delete every group matching the states (empty = all) last seen before `before` (optional). */
  purge(opts: { states?: GroupState[]; before?: string }): Promise<number> {
    return this.serial(() => this.tx(async () => {
      const conds: string[] = [];
      const params: unknown[] = [];
      if (opts.states && opts.states.length) { conds.push(`state IN (${opts.states.map(() => '?').join(', ')})`); params.push(...opts.states); }
      if (opts.before) { conds.push('last_seen < ?'); params.push(opts.before); }
      const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
      const { changes } = await this.run(`DELETE FROM error_groups ${where}`, params);
      await this.run('DELETE FROM error_samples WHERE group_id NOT IN (SELECT id FROM error_groups)');
      return changes;
    }));
  }

  /** Wait for queued writes, then close. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.chain.catch(() => undefined);
    await this.ready.catch(() => undefined);
    await new Promise<void>(resolve => this.db.close(() => resolve()));
  }

  get isClosed(): boolean {
    return this.closed;
  }
}
