/**
 * Bulk tag editor storage: its own SQLite file (TAGS_DB_PATH, default DATA_DIR/tags.db; :memory: under NODE_ENV=test),
 * WAL + busy_timeout like the other lane databases (one file per independent lifecycle).
 *
 *  - tag_operations: one row per preview / operation. A preview is a row in state `preview` (hidden from the lists)
 *    until it is started (→ queued) or its 10 minutes pass (→ preview-expired). Then queued → running ⇄ verifying →
 *    done | stopped | cancelled | failed. Counts are kept on the row (refreshCounts after every host change).
 *  - tag_operation_hosts: one row per selected host: the intent (adds / removes, tag ids; `new:<name>` for a tag the
 *    operation creates, until its id is known), the local before-state at preview time, the FRESH console before-set
 *    read right before the write, the expected after-set, what the read-back observed, the result
 *    (pending | ok | skipped:<reason> | mismatch | failed) and the error class.
 *  - tags_engine: the single-flight claim of the job engine (owner + heartbeat): one engine in all processes.
 *  - tags_meta: the preview-token signing secret (random, created once).
 *
 * The engine (engine.ts) and the web side (routes.ts) meet only here. Holds user names (requested_by) and host /
 * tag names: nothing here is logged.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

export const OPERATION_KINDS = ['add', 'remove', 'mixed', 'revert', 'rename', 'delete'] as const;
export type OperationKind = typeof OPERATION_KINDS[number];
export const OPERATION_STATES = ['preview', 'preview-expired', 'queued', 'running', 'verifying', 'done', 'stopped', 'cancelled', 'failed'] as const;
export type OperationState = typeof OPERATION_STATES[number];
export const ACTIVE_STATES: readonly OperationState[] = ['queued', 'running', 'verifying'];
export const TERMINAL_STATES: readonly OperationState[] = ['done', 'stopped', 'cancelled', 'failed'];
export const HOST_RESULTS = ['pending', 'ok', 'skipped', 'mismatch', 'failed'] as const;
export type HostResultClass = typeof HOST_RESULTS[number];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tag_operations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  state TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT NOT NULL,
  expires_at TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  stop_reason TEXT,
  stop_message TEXT,
  stop_detail TEXT,
  parameters TEXT NOT NULL,
  hosts_hash TEXT NOT NULL,
  batch_size INTEGER NOT NULL,
  batches_done INTEGER NOT NULL DEFAULT 0,
  canary_verified INTEGER NOT NULL DEFAULT 0,
  new_tags_written_at TEXT,
  consecutive_errors INTEGER NOT NULL DEFAULT 0,
  next_try_at TEXT,
  last_error TEXT,
  revert_of TEXT,
  hosts_total INTEGER NOT NULL DEFAULT 0,
  n_pending INTEGER NOT NULL DEFAULT 0,
  n_ok INTEGER NOT NULL DEFAULT 0,
  n_skipped INTEGER NOT NULL DEFAULT 0,
  n_mismatch INTEGER NOT NULL DEFAULT 0,
  n_failed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS tag_operations_state ON tag_operations (state, created_at);
CREATE INDEX IF NOT EXISTS tag_operations_created ON tag_operations (created_at);
CREATE TABLE IF NOT EXISTS tag_operation_hosts (
  operation_id TEXT NOT NULL,
  protected_entity_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  name TEXT,
  adds TEXT NOT NULL,
  removes TEXT NOT NULL,
  preview_before TEXT,
  before_ids TEXT,
  expected_ids TEXT,
  observed_ids TEXT,
  result TEXT NOT NULL DEFAULT 'pending',
  error_class TEXT,
  batch INTEGER,
  written_at TEXT,
  verified_at TEXT,
  updated_at TEXT,
  PRIMARY KEY (operation_id, protected_entity_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS tag_operation_hosts_seq ON tag_operation_hosts (operation_id, seq);
CREATE INDEX IF NOT EXISTS tag_operation_hosts_result ON tag_operation_hosts (operation_id, result, seq);
CREATE TABLE IF NOT EXISTS tags_engine (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  claim_owner TEXT,
  claim_heartbeat_at TEXT
);
INSERT OR IGNORE INTO tags_engine (id) VALUES (1);
CREATE TABLE IF NOT EXISTS tags_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

type Row = Record<string, unknown>;

/** Operation parameters (frozen at preview time). */
export interface OperationParameters {
  add: string[];
  remove: string[];
  addNew: Array<{ name: string; description: string | null; id?: string | null }>;
  selection: { type: 'ids' | 'filter' | 'revert'; filter?: Record<string, unknown>; count: number };
  /** Tag names at preview time (for the report; ids are authoritative). */
  tagNames?: Record<string, string>;
  /** Non-fatal problems the result view shows (e.g. a created tag whose description could not be set). */
  warnings?: OperationWarning[];
}

export interface OperationWarning {
  code: 'new_tag_description_not_set';
  tagId: string;
  name: string;
  message: string;
  at: string;
}

export interface OperationRow {
  id: string;
  kind: OperationKind;
  state: OperationState;
  requestedBy: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  updatedAt: string;
  expiresAt: string | null;
  cancelRequested: boolean;
  stopReason: string | null;
  stopMessage: string | null;
  stopDetail: Record<string, unknown> | null;
  parameters: OperationParameters;
  hostsHash: string;
  batchSize: number;
  batchesDone: number;
  canaryVerified: boolean;
  newTagsWrittenAt: string | null;
  consecutiveErrors: number;
  nextTryAt: string | null;
  lastError: string | null;
  revertOf: string | null;
  counts: { hosts: number; pending: number; ok: number; skipped: number; mismatch: number; failed: number };
}

export interface OperationHostRow {
  operationId: string;
  protectedEntityId: string;
  seq: number;
  name: string | null;
  adds: string[];
  removes: string[];
  previewBefore: string[] | null;
  beforeIds: string[] | null;
  expectedIds: string[] | null;
  observedIds: string[] | null;
  /** pending | ok | skipped:<reason> | mismatch | failed */
  result: string;
  errorClass: string | null;
  batch: number | null;
  writtenAt: string | null;
  verifiedAt: string | null;
  updatedAt: string | null;
}

export interface NewHostInput {
  protectedEntityId: string;
  name: string | null;
  adds: string[];
  removes: string[];
  previewBefore: string[] | null;
  /** null = a target; else skipped:<reason> */
  skipped: string | null;
}

function arr(v: unknown): string[] | null {
  if (typeof v !== 'string') return null;
  try {
    const p = JSON.parse(v);
    return Array.isArray(p) ? p.map(String) : null;
  } catch {
    return null;
  }
}

function obj(v: unknown): Record<string, unknown> | null {
  if (typeof v !== 'string') return null;
  try {
    const p = JSON.parse(v);
    return p && typeof p === 'object' && !Array.isArray(p) ? p : null;
  } catch {
    return null;
  }
}

function rowToOp(r: Row): OperationRow {
  const params = (obj(r.parameters) ?? {}) as unknown as OperationParameters;
  return {
    id: String(r.id), kind: String(r.kind) as OperationKind, state: String(r.state) as OperationState, requestedBy: String(r.requested_by),
    createdAt: String(r.created_at), startedAt: (r.started_at as string | null) ?? null, finishedAt: (r.finished_at as string | null) ?? null,
    updatedAt: String(r.updated_at), expiresAt: (r.expires_at as string | null) ?? null, cancelRequested: Number(r.cancel_requested) === 1,
    stopReason: (r.stop_reason as string | null) ?? null, stopMessage: (r.stop_message as string | null) ?? null, stopDetail: obj(r.stop_detail),
    parameters: { add: params.add ?? [], remove: params.remove ?? [], addNew: params.addNew ?? [], selection: params.selection ?? { type: 'ids', count: 0 }, tagNames: params.tagNames ?? {}, warnings: params.warnings ?? [] },
    hostsHash: String(r.hosts_hash), batchSize: Number(r.batch_size), batchesDone: Number(r.batches_done), canaryVerified: Number(r.canary_verified) === 1,
    newTagsWrittenAt: (r.new_tags_written_at as string | null) ?? null, consecutiveErrors: Number(r.consecutive_errors ?? 0),
    nextTryAt: (r.next_try_at as string | null) ?? null, lastError: (r.last_error as string | null) ?? null, revertOf: (r.revert_of as string | null) ?? null,
    counts: {
      hosts: Number(r.hosts_total ?? 0), pending: Number(r.n_pending ?? 0), ok: Number(r.n_ok ?? 0), skipped: Number(r.n_skipped ?? 0),
      mismatch: Number(r.n_mismatch ?? 0), failed: Number(r.n_failed ?? 0),
    },
  };
}

function rowToHost(r: Row): OperationHostRow {
  return {
    operationId: String(r.operation_id), protectedEntityId: String(r.protected_entity_id), seq: Number(r.seq), name: (r.name as string | null) ?? null,
    adds: arr(r.adds) ?? [], removes: arr(r.removes) ?? [], previewBefore: arr(r.preview_before), beforeIds: arr(r.before_ids),
    expectedIds: arr(r.expected_ids), observedIds: arr(r.observed_ids), result: String(r.result), errorClass: (r.error_class as string | null) ?? null,
    batch: r.batch === null || r.batch === undefined ? null : Number(r.batch), writtenAt: (r.written_at as string | null) ?? null,
    verifiedAt: (r.verified_at as string | null) ?? null, updatedAt: (r.updated_at as string | null) ?? null,
  };
}

/** sha256 over the sorted protected entity ids of a host set (binds a preview token to its hosts). */
export function hostSetHash(ids: string[]): string {
  return crypto.createHash('sha256').update([...ids].sort().join('\n')).digest('hex');
}

/** Host-row columns the engine sets. */
export interface HostPatch {
  result?: string;
  errorClass?: string | null;
  batch?: number | null;
  beforeIds?: string[] | null;
  expectedIds?: string[] | null;
  observedIds?: string[] | null;
  adds?: string[];
  removes?: string[];
  writtenAt?: string | null;
  verifiedAt?: string | null;
}

/** Operation columns the engine / routes set. */
export interface OpPatch {
  state?: OperationState;
  startedAt?: string | null;
  finishedAt?: string | null;
  cancelRequested?: boolean;
  stopReason?: string | null;
  stopMessage?: string | null;
  stopDetail?: Record<string, unknown> | null;
  batchesDone?: number;
  canaryVerified?: boolean;
  newTagsWrittenAt?: string | null;
  consecutiveErrors?: number;
  nextTryAt?: string | null;
  lastError?: string | null;
  parameters?: OperationParameters;
}

const OP_COLS: Record<keyof OpPatch, string> = {
  state: 'state', startedAt: 'started_at', finishedAt: 'finished_at', cancelRequested: 'cancel_requested', stopReason: 'stop_reason',
  stopMessage: 'stop_message', stopDetail: 'stop_detail', batchesDone: 'batches_done', canaryVerified: 'canary_verified',
  newTagsWrittenAt: 'new_tags_written_at', consecutiveErrors: 'consecutive_errors', nextTryAt: 'next_try_at', lastError: 'last_error', parameters: 'parameters',
};
const HOST_COLS: Record<keyof HostPatch, string> = {
  result: 'result', errorClass: 'error_class', batch: 'batch', beforeIds: 'before_ids', expectedIds: 'expected_ids', observedIds: 'observed_ids',
  adds: 'adds', removes: 'removes', writtenAt: 'written_at', verifiedAt: 'verified_at',
};

function enc(v: unknown): unknown {
  if (v === undefined) return null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (Array.isArray(v) || (v && typeof v === 'object')) return JSON.stringify(v);
  return v;
}

export class TagOpsStore {
  private db!: sqlite3.Database;
  readonly ready: Promise<void>;
  private txChain: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(readonly dbPath: string) {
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
      .then(() => this.exec(SCHEMA));
    this.ready.catch(() => undefined);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private exec(sql: string): Promise<void> {
    return new Promise((resolve, reject) => this.db.exec(sql, err => (err ? reject(err) : resolve())));
  }

  private run(sql: string, params: unknown = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown = []): Promise<Row[]> {
    return new Promise((resolve, reject) => this.db.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || []))));
  }

  private async get(sql: string, params: unknown = []): Promise<Row | undefined> {
    return (await this.all(sql, params))[0];
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.txChain.then(fn);
    this.txChain = next.catch(() => undefined);
    return next;
  }

  private tx<T>(fn: () => Promise<T>): Promise<T> {
    return this.exclusive(async () => {
      await this.run('BEGIN IMMEDIATE');
      try {
        const out = await fn();
        await this.run('COMMIT');
        return out;
      } catch (e) {
        await this.run('ROLLBACK').catch(() => undefined);
        throw e;
      }
    });
  }

  // ------------------------------------------------------------------ meta

  /** The preview-token signing secret (created once, random 32 bytes). */
  async secret(): Promise<Buffer> {
    await this.ready;
    return this.tx(async () => {
      const r = await this.get("SELECT value FROM tags_meta WHERE key = 'preview_secret'");
      if (r && typeof r.value === 'string' && r.value.length >= 64) return Buffer.from(r.value, 'hex');
      const v = crypto.randomBytes(32).toString('hex');
      await this.run("INSERT OR REPLACE INTO tags_meta (key, value) VALUES ('preview_secret', ?)", [v]);
      return Buffer.from(v, 'hex');
    });
  }

  // ------------------------------------------------------------------ previews / operations

  /** Store a preview (state `preview`) with its hosts, one transaction. */
  async createPreview(op: { id: string; kind: OperationKind; requestedBy: string; createdAt: string; expiresAt: string; parameters: OperationParameters;
    batchSize: number; revertOf?: string | null }, hosts: NewHostInput[]): Promise<OperationRow> {
    await this.ready;
    const targets = hosts.filter(h => h.skipped === null).map(h => h.protectedEntityId);
    await this.tx(async () => {
      await this.run(`INSERT INTO tag_operations (id, kind, state, requested_by, created_at, updated_at, expires_at, parameters, hosts_hash, batch_size, revert_of)
        VALUES (?, ?, 'preview', ?, ?, ?, ?, ?, ?, ?, ?)`,
      [op.id, op.kind, op.requestedBy, op.createdAt, op.createdAt, op.expiresAt, JSON.stringify(op.parameters), hostSetHash(targets), op.batchSize, op.revertOf ?? null]);
      const CH = 100;
      for (let i = 0; i < hosts.length; i += CH) {
        const part = hosts.slice(i, i + CH);
        const vals: unknown[] = [];
        part.forEach((h, j) => vals.push(op.id, h.protectedEntityId, i + j, h.name, JSON.stringify(h.adds), JSON.stringify(h.removes),
          h.previewBefore ? JSON.stringify(h.previewBefore) : null, h.skipped ? `skipped:${h.skipped}` : 'pending', op.createdAt));
        await this.run(`INSERT INTO tag_operation_hosts (operation_id, protected_entity_id, seq, name, adds, removes, preview_before, result, updated_at)
          VALUES ${part.map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?)').join(',')}`, vals);
      }
      await this.refreshCountsIn(op.id);
    });
    return (await this.getOperation(op.id))!;
  }

  private async refreshCountsIn(id: string): Promise<void> {
    await this.run(`UPDATE tag_operations SET
      hosts_total = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id),
      n_pending = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id AND result = 'pending'),
      n_ok = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id AND result = 'ok'),
      n_skipped = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id AND result LIKE 'skipped:%'),
      n_mismatch = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id AND result = 'mismatch'),
      n_failed = (SELECT COUNT(*) FROM tag_operation_hosts WHERE operation_id = $id AND result = 'failed')
      WHERE id = $id`, { $id: id });
  }

  /** A one-step change without hosts (rename / delete of a tag) recorded as a finished operation (who changed what). */
  async recordInstant(op: { id: string; kind: OperationKind; state: 'done' | 'failed'; requestedBy: string; at: string; parameters: OperationParameters;
    stopReason?: string | null; stopMessage?: string | null }): Promise<void> {
    await this.ready;
    await this.exclusive(() => this.run(`INSERT INTO tag_operations (id, kind, state, requested_by, created_at, started_at, finished_at, updated_at, parameters, hosts_hash, batch_size, stop_reason, stop_message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    [op.id, op.kind, op.state, op.requestedBy, op.at, op.at, op.at, op.at, JSON.stringify(op.parameters), hostSetHash([]), op.stopReason ?? null, op.stopMessage ?? null]));
  }

  /**
   * Start a preview: preview → queued, only while no other operation is queued / running / verifying (checked in the
   * same IMMEDIATE transaction: two starts, in this process or another, can never both win).
   */
  async startPreview(id: string, now: string): Promise<{ ok: true; op: OperationRow } | { ok: false; reason: 'operation_running' | 'preview_expired' | 'not_found'; running?: OperationRow }> {
    await this.ready;
    const out = await this.tx(async () => {
      const r = await this.get('SELECT * FROM tag_operations WHERE id = ?', [id]);
      if (!r) return { ok: false as const, reason: 'not_found' as const };
      if (r.state !== 'preview' || (typeof r.expires_at === 'string' && r.expires_at <= now)) return { ok: false as const, reason: 'preview_expired' as const };
      const active = await this.get(`SELECT * FROM tag_operations WHERE state IN ('queued', 'running', 'verifying') ORDER BY created_at LIMIT 1`);
      if (active) return { ok: false as const, reason: 'operation_running' as const, running: rowToOp(active) };
      await this.run(`UPDATE tag_operations SET state = 'queued', expires_at = NULL, updated_at = ? WHERE id = ? AND state = 'preview'`, [now, id]);
      return { ok: true as const };
    });
    if (!out.ok) return out;
    return { ok: true, op: (await this.getOperation(id))! };
  }

  async getOperation(id: string): Promise<OperationRow | null> {
    await this.ready;
    const r = await this.get('SELECT * FROM tag_operations WHERE id = ?', [id]);
    return r ? rowToOp(r) : null;
  }

  /** The queued / running / verifying operation (oldest first; there is at most one). */
  async activeOperation(): Promise<OperationRow | null> {
    await this.ready;
    const r = await this.get(`SELECT * FROM tag_operations WHERE state IN ('queued', 'running', 'verifying') ORDER BY created_at LIMIT 1`);
    return r ? rowToOp(r) : null;
  }

  /** Operations newest first (previews never listed; preview-expired neither). */
  async listOperations(limit: number, offset: number): Promise<{ rows: OperationRow[]; total: number }> {
    await this.ready;
    const w = `state NOT IN ('preview', 'preview-expired')`;
    const [rows, n] = await Promise.all([
      this.all(`SELECT * FROM tag_operations WHERE ${w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, [limit, offset]),
      this.get(`SELECT COUNT(*) AS n FROM tag_operations WHERE ${w}`),
    ]);
    return { rows: rows.map(rowToOp), total: Number(n?.n ?? 0) };
  }

  /** Update an operation; `onlyIfState` makes it a compare-and-set (returns false when the state differs). */
  async updateOperation(id: string, patch: OpPatch, now: string, onlyIfState?: readonly OperationState[]): Promise<boolean> {
    await this.ready;
    const sets: string[] = ['updated_at = ?'];
    const vals: unknown[] = [now];
    for (const [k, col] of Object.entries(OP_COLS) as Array<[keyof OpPatch, string]>) {
      if (patch[k] === undefined) continue;
      sets.push(`${col} = ?`);
      vals.push(enc(patch[k]));
    }
    let where = 'id = ?';
    vals.push(id);
    if (onlyIfState && onlyIfState.length) {
      where += ` AND state IN (${onlyIfState.map(() => '?').join(',')})`;
      vals.push(...onlyIfState);
    }
    const r = await this.exclusive(() => this.run(`UPDATE tag_operations SET ${sets.join(', ')} WHERE ${where}`, vals));
    return r.changes > 0;
  }

  /** Update host rows (one transaction) and refresh the operation's counts. */
  async updateHosts(opId: string, patches: Array<{ protectedEntityId: string; patch: HostPatch }>, now: string): Promise<void> {
    await this.ready;
    if (patches.length === 0) return;
    await this.tx(async () => {
      for (const { protectedEntityId, patch } of patches) {
        const sets: string[] = ['updated_at = ?'];
        const vals: unknown[] = [now];
        for (const [k, col] of Object.entries(HOST_COLS) as Array<[keyof HostPatch, string]>) {
          if (patch[k] === undefined) continue;
          sets.push(`${col} = ?`);
          vals.push(enc(patch[k]));
        }
        vals.push(opId, protectedEntityId);
        await this.run(`UPDATE tag_operation_hosts SET ${sets.join(', ')} WHERE operation_id = ? AND protected_entity_id = ?`, vals);
      }
      await this.refreshCountsIn(opId);
    });
  }

  /** Replace a placeholder id (`new:<name>`) in every host intent of an operation with the created tag's id. */
  async resolvePlaceholder(opId: string, placeholder: string, tagId: string, now: string): Promise<void> {
    await this.ready;
    const rows = await this.all('SELECT protected_entity_id, adds, removes, expected_ids FROM tag_operation_hosts WHERE operation_id = ?', [opId]);
    const sub = (a: string[] | null) => (a ? a.map(x => (x === placeholder ? tagId : x)) : null);
    await this.updateHosts(opId, rows.filter(r => String(r.adds).includes(JSON.stringify(placeholder)) || String(r.expected_ids ?? '').includes(JSON.stringify(placeholder)))
      .map(r => ({ protectedEntityId: String(r.protected_entity_id), patch: { adds: sub(arr(r.adds)) ?? [], removes: sub(arr(r.removes)) ?? [], expectedIds: sub(arr(r.expected_ids)) } })), now);
  }

  /** Host rows of an operation in seq order; `result` filters by class (skipped matches every skipped:<reason>). */
  async listHosts(opId: string, opts: { result?: HostResultClass | null; limit: number; offset: number; targetsFirst?: boolean }): Promise<{ rows: OperationHostRow[]; total: number }> {
    await this.ready;
    let w = 'operation_id = ?';
    const p: unknown[] = [opId];
    if (opts.result === 'skipped') w += " AND result LIKE 'skipped:%'";
    else if (opts.result) { w += ' AND result = ?'; p.push(opts.result); }
    const order = opts.targetsFirst ? "(result LIKE 'skipped:%'), seq" : 'seq';
    const [rows, n] = await Promise.all([
      this.all(`SELECT * FROM tag_operation_hosts WHERE ${w} ORDER BY ${order} LIMIT ? OFFSET ?`, [...p, opts.limit, opts.offset]),
      this.get(`SELECT COUNT(*) AS n FROM tag_operation_hosts WHERE ${w}`, p),
    ]);
    return { rows: rows.map(rowToHost), total: Number(n?.n ?? 0) };
  }

  /** Every host row of an operation (seq order). */
  async allHosts(opId: string): Promise<OperationHostRow[]> {
    await this.ready;
    return (await this.all('SELECT * FROM tag_operation_hosts WHERE operation_id = ? ORDER BY seq', [opId])).map(rowToHost);
  }

  /** Pending hosts already written but not verified (resume after a restart), seq order. */
  async writtenUnverified(opId: string): Promise<OperationHostRow[]> {
    await this.ready;
    return (await this.all(`SELECT * FROM tag_operation_hosts WHERE operation_id = ? AND result = 'pending' AND written_at IS NOT NULL ORDER BY seq`, [opId])).map(rowToHost);
  }

  /** The next `limit` pending, not yet written hosts (seq order). */
  async nextPending(opId: string, limit: number): Promise<OperationHostRow[]> {
    await this.ready;
    return (await this.all(`SELECT * FROM tag_operation_hosts WHERE operation_id = ? AND result = 'pending' AND written_at IS NULL ORDER BY seq LIMIT ?`, [opId, limit])).map(rowToHost);
  }

  /** previews past their expiry → preview-expired; preview-expired rows older than a day are deleted with their hosts. */
  async expirePreviews(now: string): Promise<{ expired: number; deleted: number }> {
    await this.ready;
    return this.tx(async () => {
      const expired = (await this.run(`UPDATE tag_operations SET state = 'preview-expired', updated_at = ? WHERE state = 'preview' AND expires_at <= ?`, [now, now])).changes;
      const dayAgo = new Date(Date.parse(now) - 86_400_000).toISOString();
      const old = (await this.all(`SELECT id FROM tag_operations WHERE state = 'preview-expired' AND updated_at < ?`, [dayAgo])).map(r => String(r.id));
      for (const id of old) {
        await this.run('DELETE FROM tag_operation_hosts WHERE operation_id = ?', [id]);
        await this.run('DELETE FROM tag_operations WHERE id = ?', [id]);
      }
      return { expired, deleted: old.length };
    });
  }

  /**
   * Delete finished operations (done / stopped / cancelled / failed) that finished before `cutoffMs`, with their hosts.
   * Refuses (deletes nothing, logs) a cutoff that is not at least one day in the past or not a number: no arithmetic
   * slip (retention 0 = keep forever turned into "before now") can ever wipe the operation history.
   */
  async purgeFinishedBefore(cutoffMs: number, now: number = Date.now()): Promise<number> {
    await this.ready;
    if (!Number.isFinite(cutoffMs) || cutoffMs > now - 86_400_000) {
      console.error(`[tags] refused to prune the tag operations with a cutoff ${Number.isFinite(cutoffMs) ? new Date(cutoffMs).toISOString() : String(cutoffMs)} (not at least a day in the past): nothing deleted`);
      return 0;
    }
    const cutoff = new Date(cutoffMs).toISOString();
    return this.tx(async () => {
      const ids = (await this.all(`SELECT id FROM tag_operations WHERE state IN ('done', 'stopped', 'cancelled', 'failed') AND finished_at IS NOT NULL AND finished_at < ?`, [cutoff])).map(r => String(r.id));
      for (const id of ids) {
        await this.run('DELETE FROM tag_operation_hosts WHERE operation_id = ?', [id]);
        await this.run('DELETE FROM tag_operations WHERE id = ?', [id]);
      }
      return ids.length;
    });
  }

  /** Operations per state + the last finished one (counts only: the Status card / verification report). */
  async stats(): Promise<{ byState: Record<string, number>; last: { id: string; state: string; kind: string; finishedAt: string | null; counts: OperationRow['counts'] } | null }> {
    await this.ready;
    const rows = await this.all(`SELECT state, COUNT(*) AS n FROM tag_operations WHERE state NOT IN ('preview') GROUP BY state`);
    const byState: Record<string, number> = {};
    for (const r of rows) byState[String(r.state)] = Number(r.n);
    const l = await this.get(`SELECT * FROM tag_operations WHERE state IN ('done', 'stopped', 'cancelled', 'failed') ORDER BY finished_at DESC LIMIT 1`);
    const last = l ? rowToOp(l) : null;
    return { byState, last: last ? { id: last.id, state: last.state, kind: last.kind, finishedAt: last.finishedAt, counts: last.counts } : null };
  }

  // ------------------------------------------------------------------ engine claim

  /** Take (or renew) the engine claim: free, ours, or stale (heartbeat before `staleBefore`). */
  async claimEngine(owner: string, now: string, staleBefore: string): Promise<boolean> {
    await this.ready;
    const r = await this.exclusive(() => this.run(`UPDATE tags_engine SET claim_owner = ?, claim_heartbeat_at = ? WHERE id = 1
      AND (claim_owner IS NULL OR claim_owner = ? OR claim_heartbeat_at IS NULL OR claim_heartbeat_at < ?)`, [owner, now, owner, staleBefore]));
    return r.changes > 0;
  }

  async releaseEngine(owner: string): Promise<void> {
    await this.ready;
    await this.exclusive(() => this.run('UPDATE tags_engine SET claim_owner = NULL, claim_heartbeat_at = NULL WHERE id = 1 AND claim_owner = ?', [owner]));
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.ready.catch(() => undefined);
    await this.txChain.catch(() => undefined);
    await new Promise<void>(resolve => (this.db ? this.db.close(() => resolve()) : resolve()));
  }
}
