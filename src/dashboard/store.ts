/**
 * Dashboard persistence: file requests + their event/audit trail.
 * Own SQLite file (DASHBOARD_DB_PATH, default ./dashboard.db), independent of the queue DB.
 */
import sqlite3 from 'sqlite3';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { PendingActionStore } from '../actions/store.js';

export const REQUEST_STATUSES = [
  'queued', 'waiting_for_host', 'retrieving', 'ready', 'failed', 'cancelled', 'expired', 'evicted',
] as const;
export type RequestStatus = typeof REQUEST_STATUSES[number];
// `evicted`: was ready, the retrieved content was dropped by the storage policy (quota/retention/manual)
export const TERMINAL_STATUSES: ReadonlySet<string> = new Set(['ready', 'failed', 'cancelled', 'expired', 'evicted']);
export const CANCELLABLE_STATUSES: ReadonlySet<string> = new Set(['queued', 'waiting_for_host', 'retrieving']);

export type EventType = 'created' | 'status_changed' | 'cancelled' | 'downloaded' | 'viewed' | 'content_deleted'
  // mail notifications (src/notify/notifications.ts): detail.status = the status that was notified
  | 'notified' | 'mail_failed'
  // Quarantine tab (src/dashboard/quarantine-routes.ts): request_id is "quarantine:<record id>" (no file_requests
  // row); detail carries hostname, filePath, threat, archive name, bytes / sha256 of a download
  | 'quarantine_retrieve' | 'quarantine_download'
  // Console activity page (src/dashboard/activity-routes.ts): request_id is "activity:<stream id>"; detail carries the
  // session's endpoint (hostname), bytes and sha256 of the remote-shell session log served
  | 'activity_session_log'
  // Bulk tag editor (src/tags): request_id is "tags:op:<operation id>" or "tags:tag:<tag id>"; detail carries the
  // operation id, kind, counts, from / to state and reason, or the tag id and its names (never shown in the console log)
  | 'tags_operation_started' | 'tags_operation_state' | 'tags_operation_cancel' | 'tags_tag_edited' | 'tags_tag_deleted'
  // "tags:hostlist:<uuid>": a pasted host list validated (counts only, never the pasted names)
  | 'tags_hostlist_validated'
  // MCP endpoint (src/mcp/registry.ts): request_id is "mcp:<uuid>" (one per tool call); detail carries the tool, via,
  // outcome (ok / error / refused), error code, ms, args_digest (a fingerprint) and arg_keys (argument names); failed
  // and refused calls also args_preview (truncated, redacted; src/mcp/usage.ts), removed after MCP_USAGE_RETENTION_DAYS,
  // and calls the SDK refused (invalid_arguments) the schema issues
  | 'mcp_tool_call'
  // MCP Live Search (src/mcp/tools/live-search.ts): request_id is "mcp:live:<uuid>"; one event before the SQL is sent
  // (phase requested: hosts, endpoint ids, the SQL text and its sha256, reason) and one after (phase sent / failed:
  // smartViewId or the error). Live Search runs the SQL on the endpoints, so the text itself is kept here
  | 'mcp_live_search'
  // MCP write actions (src/actions): request_id is "action:<uuid>"; detail.phase proposed / approved / rejected /
  // done / failed / unknown / expired, the action type, target, proposer, approver, error. The proposed text itself
  // stays in pending_actions (the audit keeps its sha256 and length)
  | 'mcp_write_action';

/** request_id of the audit events of a console quarantine record (no file_requests row behind it). */
export const QUARANTINE_EVENT_PREFIX = 'quarantine:';
/** request_id of the audit events of a remote-shell session log download (console activity page). */
export const ACTIVITY_EVENT_PREFIX = 'activity:';

/** Called after a request's status column was written (synchronous; must not block or throw). */
export type StatusListener = (requestId: string, status: RequestStatus) => void;
/** Called after an event row was written (synchronous; must not block or throw). */
export type EventListener = (event: Omit<FileRequestEvent, 'id'>) => void;

export interface FileRequest {
  id: string;
  hostQuery: string;
  hostname: string;
  endpointId: string;
  deviceOnlineAtSubmit: boolean | null;
  filePath: string;
  reason: string | null;
  requestedByUsername: string;
  requestedByName: string | null;
  requestedByEmail: string | null;
  createdAt: string;
  updatedAt: string;
  status: RequestStatus;
  queueJobId: string | null;
  attempts: number;
  nextAttemptAt: string | null;
  lastError: string | null;
  fileSize: number | null;
  completedAt: string | null;
  downloadedByUsername: string | null;
  downloadedAt: string | null;
  downloadCount: number;
  /** Name/type of the retrieved content as the queue reported it (e.g. "<base>.zip", application/zip). */
  fileName: string | null;
  contentType: string | null;
  /** Storage policy: when the content was evicted and why ('quota' | 'retention' | 'manual'). */
  contentEvictedAt: string | null;
  evictReason: string | null;
  /** completed_at + STORAGE_RETENTION_DAYS (null = no age limit / not ready). */
  contentExpiresAt: string | null;
}

export interface FileRequestEvent {
  id: number;
  requestId: string;
  at: string;
  actorUsername: string | null;
  type: EventType;
  detail: Record<string, unknown> | null;
}

/** One MCP tool call as the usage page reads it (an mcp_tool_call audit event). */
export interface McpToolCallRow {
  at: string;
  actor: string | null;
  tool: string;
  outcome: string;
  code: string | null;
  ms: number | null;
  argsPreview: string | null;
  issues: string[] | null;
}

export interface AuditEntry extends FileRequestEvent {
  hostname: string | null;
  filePath: string | null;
  requestedByUsername: string | null;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS file_requests (
  id TEXT PRIMARY KEY,
  host_query TEXT NOT NULL,
  hostname TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  device_online_at_submit INTEGER,
  file_path TEXT NOT NULL,
  reason TEXT,
  requested_by_username TEXT NOT NULL,
  requested_by_name TEXT,
  requested_by_email TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  status TEXT NOT NULL,
  queue_job_id TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  last_error TEXT,
  file_size INTEGER,
  completed_at TEXT,
  downloaded_by_username TEXT,
  downloaded_at TEXT,
  download_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fr_requester ON file_requests(requested_by_username);
CREATE INDEX IF NOT EXISTS idx_fr_status ON file_requests(status);
CREATE INDEX IF NOT EXISTS idx_fr_created ON file_requests(created_at);
CREATE TABLE IF NOT EXISTS file_request_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES file_requests(id),
  at TEXT NOT NULL,
  actor_username TEXT,
  type TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_fre_request ON file_request_events(request_id);
CREATE INDEX IF NOT EXISTS idx_fre_at ON file_request_events(at);
`;

type Row = Record<string, unknown>;

/** Quarantine lane tables earlier builds created here (now in QuarantineStore's own file). */
export const MOVED_QUARANTINE_TABLES = ['quarantine_snapshot', 'quarantine_lane'] as const;

const COLUMN_MAP: Record<string, string> = {
  hostQuery: 'host_query',
  hostname: 'hostname',
  endpointId: 'endpoint_id',
  deviceOnlineAtSubmit: 'device_online_at_submit',
  filePath: 'file_path',
  reason: 'reason',
  requestedByUsername: 'requested_by_username',
  requestedByName: 'requested_by_name',
  requestedByEmail: 'requested_by_email',
  createdAt: 'created_at',
  updatedAt: 'updated_at',
  status: 'status',
  queueJobId: 'queue_job_id',
  attempts: 'attempts',
  nextAttemptAt: 'next_attempt_at',
  lastError: 'last_error',
  fileSize: 'file_size',
  completedAt: 'completed_at',
  downloadedByUsername: 'downloaded_by_username',
  downloadedAt: 'downloaded_at',
  downloadCount: 'download_count',
  fileName: 'file_name',
  contentType: 'content_type',
  contentEvictedAt: 'content_evicted_at',
  evictReason: 'evict_reason',
  contentExpiresAt: 'content_expires_at',
};

/** Columns added after the first release: ALTER TABLE … ADD COLUMN when missing (idempotent). */
const ADDED_COLUMNS: Array<{ name: string; ddl: string }> = [
  { name: 'file_name', ddl: 'file_name TEXT' },
  { name: 'content_type', ddl: 'content_type TEXT' },
  { name: 'content_evicted_at', ddl: 'content_evicted_at TEXT' },
  { name: 'evict_reason', ddl: 'evict_reason TEXT' },
  { name: 'content_expires_at', ddl: 'content_expires_at TEXT' },
];

function toDb(key: string, value: unknown): unknown {
  if (key === 'deviceOnlineAtSubmit') return value === null || value === undefined ? null : value ? 1 : 0;
  return value === undefined ? null : value;
}

function rowToRequest(r: Row): FileRequest {
  const online = r.device_online_at_submit;
  return {
    id: String(r.id),
    hostQuery: String(r.host_query),
    hostname: String(r.hostname),
    endpointId: String(r.endpoint_id),
    deviceOnlineAtSubmit: online === null || online === undefined ? null : Number(online) === 1,
    filePath: String(r.file_path),
    reason: (r.reason as string | null) ?? null,
    requestedByUsername: String(r.requested_by_username),
    requestedByName: (r.requested_by_name as string | null) ?? null,
    requestedByEmail: (r.requested_by_email as string | null) ?? null,
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
    status: r.status as RequestStatus,
    queueJobId: (r.queue_job_id as string | null) ?? null,
    attempts: Number(r.attempts ?? 0),
    nextAttemptAt: (r.next_attempt_at as string | null) ?? null,
    lastError: (r.last_error as string | null) ?? null,
    fileSize: r.file_size === null || r.file_size === undefined ? null : Number(r.file_size),
    completedAt: (r.completed_at as string | null) ?? null,
    downloadedByUsername: (r.downloaded_by_username as string | null) ?? null,
    downloadedAt: (r.downloaded_at as string | null) ?? null,
    downloadCount: Number(r.download_count ?? 0),
    fileName: (r.file_name as string | null) ?? null,
    contentType: (r.content_type as string | null) ?? null,
    contentEvictedAt: (r.content_evicted_at as string | null) ?? null,
    evictReason: (r.evict_reason as string | null) ?? null,
    contentExpiresAt: (r.content_expires_at as string | null) ?? null,
  };
}

function parseDetail(v: unknown): Record<string, unknown> | null {
  if (typeof v !== 'string' || !v) return null;
  try {
    const p = JSON.parse(v);
    return typeof p === 'object' && p !== null ? p : null;
  } catch {
    return null;
  }
}

function rowToEvent(r: Row): FileRequestEvent {
  return {
    id: Number(r.id),
    requestId: String(r.request_id),
    at: String(r.at),
    actorUsername: (r.actor_username as string | null) ?? null,
    type: r.type as EventType,
    detail: parseDetail(r.detail),
  };
}

export interface ListRequestsFilter {
  owner?: string | null;
  status?: string | null;
  q?: string | null;
  limit: number;
  offset: number;
}

export type NewFileRequest = Omit<FileRequest,
  'id' | 'createdAt' | 'updatedAt' | 'attempts' | 'nextAttemptAt' | 'lastError' | 'fileSize' | 'completedAt' |
  'downloadedByUsername' | 'downloadedAt' | 'downloadCount' | 'fileName' | 'contentType' |
  'contentEvictedAt' | 'evictReason' | 'contentExpiresAt'> & { id?: string };

export class DashboardStore {
  private db: sqlite3.Database;
  readonly ready: Promise<void>;
  private statusListeners: StatusListener[] = [];
  private eventListeners: EventListener[] = [];
  /** MCP write actions awaiting a person's approval (src/actions), same file. */
  readonly actions: PendingActionStore;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(dbPath));
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new sqlite3.Database(dbPath);
    this.actions = new PendingActionStore(this.db, () => this.ready);
    this.ready = new Promise<void>((resolve, reject) => {
      this.db.exec(SCHEMA, err => (err ? reject(err) : resolve()));
    }).then(() => this.migrate()).then(() => this.actions.init());
  }

  private async migrate(): Promise<void> {
    const have = new Set((await this.all('PRAGMA table_info(file_requests)')).map(c => String(c.name)));
    for (const col of ADDED_COLUMNS) {
      if (!have.has(col.name)) await this.run(`ALTER TABLE file_requests ADD COLUMN ${col.ddl}`);
    }
    await this.dropMovedQuarantineTables();
  }

  /**
   * Builds 27a2d3e / a61b626 kept the Quarantine tab's list in this file; it now has its own (QUARANTINE_DB_PATH).
   * The list is a cache the lane refills on its first run: the two tables are dropped, nothing is copied.
   */
  private async dropMovedQuarantineTables(): Promise<void> {
    const rows = await this.all(`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${MOVED_QUARANTINE_TABLES.map(() => '?').join(', ')})`, [...MOVED_QUARANTINE_TABLES]);
    const found = rows.map(r => String(r.name));
    if (found.length === 0) return;
    for (const t of found) await this.run(`DROP TABLE IF EXISTS ${t}`);
    console.log(`[dashboard] dropped ${found.join(', ')} from the dashboard database: the quarantine list now has its own file (QUARANTINE_DB_PATH) and is read again by the lane`);
  }

  /** Column names of file_requests (migration checks / tests). */
  async columns(): Promise<string[]> {
    await this.ready;
    return (await this.all('PRAGMA table_info(file_requests)')).map(c => String(c.name));
  }

  private run(sql: string, params: unknown[] = []): Promise<{ changes: number; lastID: number }> {
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes, lastID: this.lastID });
      });
    });
  }

  private all(sql: string, params: unknown[] = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.db.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  private async get(sql: string, params: unknown[] = []): Promise<Row | undefined> {
    const rows = await this.all(sql, params);
    return rows[0];
  }

  async createRequest(input: NewFileRequest): Promise<FileRequest> {
    await this.ready;
    const now = new Date().toISOString();
    const full: FileRequest = {
      ...input,
      id: input.id || crypto.randomUUID(),
      createdAt: now,
      updatedAt: now,
      attempts: 0,
      nextAttemptAt: null,
      lastError: null,
      fileSize: null,
      completedAt: null,
      downloadedByUsername: null,
      downloadedAt: null,
      downloadCount: 0,
      fileName: null,
      contentType: null,
      contentEvictedAt: null,
      evictReason: null,
      contentExpiresAt: null,
    };
    const keys = Object.keys(COLUMN_MAP);
    const cols = ['id', ...keys.map(k => COLUMN_MAP[k])];
    const vals = [full.id, ...keys.map(k => toDb(k, (full as unknown as Row)[k]))];
    await this.run(
      `INSERT INTO file_requests (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`,
      vals,
    );
    return full;
  }

  async getRequest(id: string): Promise<FileRequest | null> {
    await this.ready;
    const r = await this.get('SELECT * FROM file_requests WHERE id = ?', [id]);
    return r ? rowToRequest(r) : null;
  }

  async updateRequest(id: string, patch: Partial<Omit<FileRequest, 'id'>>): Promise<void> {
    await this.ready;
    const entries = Object.entries(patch).filter(([k]) => k in COLUMN_MAP && k !== 'updatedAt');
    const sets = entries.map(([k]) => `${COLUMN_MAP[k]} = ?`);
    const vals = entries.map(([k, v]) => toDb(k, v));
    sets.push('updated_at = ?');
    vals.push(new Date().toISOString());
    await this.run(`UPDATE file_requests SET ${sets.join(', ')} WHERE id = ?`, [...vals, id]);
    if (patch.status) this.emitStatus(id, patch.status);
  }

  /** Subscribe to status writes (every path: sync loop, cancel, manual delete). Returns an unsubscribe. */
  onStatusChange(listener: StatusListener): () => void {
    this.statusListeners.push(listener);
    return () => {
      this.statusListeners = this.statusListeners.filter(l => l !== listener);
    };
  }

  private emitStatus(id: string, status: RequestStatus): void {
    for (const l of this.statusListeners) {
      try {
        l(id, status);
      } catch (e) {
        console.warn(`[dashboard] status listener failed for request ${id}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }

  /** Requests in one of `statuses` finished (completed_at, else updated_at) at/after `sinceIso` (mail catch-up after a restart). */
  async listByStatusSince(statuses: readonly RequestStatus[], sinceIso: string): Promise<FileRequest[]> {
    await this.ready;
    if (statuses.length === 0) return [];
    const rows = await this.all(
      `SELECT * FROM file_requests WHERE status IN (${statuses.map(() => '?').join(', ')}) AND COALESCE(completed_at, updated_at) >= ? ORDER BY COALESCE(completed_at, updated_at) ASC`,
      [...statuses, sinceIso],
    );
    return rows.map(rowToRequest);
  }

  /** Atomic download bookkeeping. */
  async recordDownload(id: string, username: string): Promise<void> {
    await this.ready;
    const now = new Date().toISOString();
    await this.run(
      `UPDATE file_requests SET downloaded_by_username = ?, downloaded_at = ?, download_count = download_count + 1,
       updated_at = ? WHERE id = ?`,
      [username, now, now, id],
    );
  }

  async listRequests(f: ListRequestsFilter): Promise<{ rows: FileRequest[]; total: number }> {
    await this.ready;
    const where: string[] = [];
    const params: unknown[] = [];
    if (f.owner) {
      where.push('requested_by_username = ?');
      params.push(f.owner);
    }
    if (f.status) {
      where.push('status = ?');
      params.push(f.status);
    }
    if (f.q) {
      const like = `%${f.q.replace(/[\\%_]/g, m => '\\' + m)}%`;
      where.push(`(hostname LIKE ? ESCAPE '\\' OR file_path LIKE ? ESCAPE '\\' OR requested_by_username LIKE ? ESCAPE '\\'
        OR requested_by_name LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\')`);
      params.push(like, like, like, like, like);
    }
    const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const countRow = await this.get(`SELECT COUNT(*) AS n FROM file_requests ${w}`, params);
    const rows = await this.all(
      `SELECT * FROM file_requests ${w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
      [...params, f.limit, f.offset],
    );
    return { rows: rows.map(rowToRequest), total: Number(countRow?.n ?? 0) };
  }

  async listActive(): Promise<FileRequest[]> {
    await this.ready;
    const terminal = [...TERMINAL_STATUSES];
    const rows = await this.all(
      `SELECT * FROM file_requests WHERE status NOT IN (${terminal.map(() => '?').join(', ')}) ORDER BY created_at ASC`,
      terminal,
    );
    return rows.map(rowToRequest);
  }

  /**
   * Personal values held in this database (requester names / e-mails, host names, requested paths, event actors),
   * newest requests first: the verification report (verify.ts) scrubs them out of every text it shows.
   */
  async identityValues(limit: number = 5000): Promise<string[]> {
    await this.ready;
    const rows = await this.all(
      `SELECT host_query, hostname, file_path, requested_by_username, requested_by_name, requested_by_email
       FROM file_requests ORDER BY created_at DESC LIMIT ?`, [limit]);
    const actors = await this.all('SELECT DISTINCT actor_username AS a FROM file_request_events WHERE actor_username IS NOT NULL LIMIT ?', [limit]);
    const proposers = await this.all(`SELECT DISTINCT proposer_username AS a FROM pending_actions UNION SELECT DISTINCT proposer_name FROM pending_actions
       UNION SELECT DISTINCT approver_username FROM pending_actions LIMIT ?`, [limit]);
    const out: string[] = [];
    for (const r of proposers) if (typeof r.a === 'string' && r.a) out.push(r.a);
    for (const r of rows) for (const v of Object.values(r)) if (typeof v === 'string' && v) out.push(v);
    for (const r of actors) if (typeof r.a === 'string' && r.a) out.push(r.a);
    return out;
  }

  /** Ready requests (their content can still be evicted by the queue's storage policy). */
  async listReady(): Promise<FileRequest[]> {
    await this.ready;
    const rows = await this.all(`SELECT * FROM file_requests WHERE status = 'ready' ORDER BY completed_at ASC`);
    return rows.map(rowToRequest);
  }

  /** Most recently finished requests (terminal statuses), newest first. */
  async listRecentTerminal(limit: number, owner: string | null = null): Promise<FileRequest[]> {
    await this.ready;
    const terminal = [...TERMINAL_STATUSES];
    const params: unknown[] = [...terminal];
    let w = `status IN (${terminal.map(() => '?').join(', ')})`;
    if (owner) {
      w += ' AND requested_by_username = ?';
      params.push(owner);
    }
    const rows = await this.all(
      `SELECT * FROM file_requests WHERE ${w} ORDER BY COALESCE(completed_at, updated_at) DESC, id DESC LIMIT ?`,
      [...params, limit],
    );
    return rows.map(rowToRequest);
  }

  async addEvent(requestId: string, type: EventType, actorUsername: string | null,
    detail: Record<string, unknown> | null = null): Promise<void> {
    await this.ready;
    const at = new Date().toISOString();
    await this.run(
      'INSERT INTO file_request_events (request_id, at, actor_username, type, detail) VALUES (?, ?, ?, ?, ?)',
      [requestId, at, actorUsername, type, detail ? JSON.stringify(detail) : null],
    );
    for (const l of this.eventListeners) {
      try {
        l({ requestId, at, actorUsername, type, detail });
      } catch (e) {
        console.warn(`[dashboard] event listener failed for request ${requestId}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }

  /** Subscribe to event writes (the audit trail: created, status_changed, cancelled, downloaded, mail...). */
  onEvent(listener: EventListener): () => void {
    this.eventListeners.push(listener);
    return () => {
      this.eventListeners = this.eventListeners.filter(l => l !== listener);
    };
  }

  async listEvents(requestId: string): Promise<FileRequestEvent[]> {
    await this.ready;
    const rows = await this.all(
      'SELECT * FROM file_request_events WHERE request_id = ? ORDER BY id ASC',
      [requestId],
    );
    return rows.map(rowToEvent);
  }

  /**
   * Who started the MCP Live Search run with this smartViewId (its `sent` mcp_live_search event), or null. The
   * ownership check of get_live_query_results: kept in the audit table, so it survives restarts.
   */
  async liveSearchRunOwner(smartViewId: string): Promise<{ username: string | null; uid: string | null } | null> {
    await this.ready;
    if (!/^[0-9a-f]{24}$/i.test(smartViewId)) return null;
    const rows = await this.all("SELECT actor_username, detail FROM file_request_events WHERE type = 'mcp_live_search' AND detail LIKE ? ORDER BY at",
      [`%"smartViewId":"${smartViewId}"%`]);
    for (const r of rows) {
      const d = parseDetail(r.detail);
      if (d && d.phase === 'sent' && typeof d.smartViewId === 'string' && d.smartViewId.toLowerCase() === smartViewId.toLowerCase()) {
        return { username: (r.actor_username as string | null) ?? null, uid: typeof d.uid === 'string' ? d.uid : null };
      }
    }
    return null;
  }

  /** The MCP Live Search runs requested since `sinceIso` (their `requested` events): actor and uid. The persisted run limit. */
  async liveSearchRunsSince(sinceIso: string): Promise<Array<{ username: string | null; uid: string | null }>> {
    await this.ready;
    const rows = await this.all("SELECT actor_username, detail FROM file_request_events WHERE type = 'mcp_live_search' AND at >= ?", [sinceIso]);
    const out: Array<{ username: string | null; uid: string | null }> = [];
    for (const r of rows) {
      const d = parseDetail(r.detail);
      if (d?.phase === 'requested') out.push({ username: (r.actor_username as string | null) ?? null, uid: typeof d.uid === 'string' ? d.uid : null });
    }
    return out;
  }

  /**
   * The MCP tool calls since `sinceIso` (mcp_tool_call events), newest first, at most `limit`: the usage page's
   * raw material (src/dashboard/mcp-usage.ts). Unreadable details are skipped.
   */
  async listMcpToolCalls(sinceIso: string, limit: number): Promise<McpToolCallRow[]> {
    await this.ready;
    const rows = await this.all(
      `SELECT at, actor_username, json_extract(detail, '$.tool') AS tool, json_extract(detail, '$.outcome') AS outcome,
         json_extract(detail, '$.code') AS code, json_extract(detail, '$.ms') AS ms, json_extract(detail, '$.args_preview') AS args_preview,
         json_extract(detail, '$.issues') AS issues
       FROM file_request_events WHERE type = 'mcp_tool_call' AND at >= ? AND json_valid(detail) ORDER BY at DESC, id DESC LIMIT ?`,
      [sinceIso, limit],
    );
    return rows.filter(r => typeof r.tool === 'string').map(r => {
      let issues: string[] | null = null;
      if (typeof r.issues === 'string') {
        try {
          const v = JSON.parse(r.issues);
          if (Array.isArray(v)) issues = v.filter((x): x is string => typeof x === 'string');
        } catch { /* not a list: none */ }
      }
      return {
        at: String(r.at),
        actor: (r.actor_username as string | null) ?? null,
        tool: r.tool as string,
        outcome: typeof r.outcome === 'string' ? r.outcome : 'ok',
        code: typeof r.code === 'string' ? r.code : null,
        ms: typeof r.ms === 'number' && Number.isFinite(r.ms) ? r.ms : null,
        argsPreview: typeof r.args_preview === 'string' ? r.args_preview : null,
        issues,
      };
    });
  }

  /**
   * Removes args_preview and issues from the MCP tool call events older than `beforeIso` (the audit events stay):
   * the bounded retention of the argument previews (MCP_USAGE_RETENTION_DAYS). Returns the events changed.
   */
  async pruneMcpArgPreviews(beforeIso: string, afterIso: string | null = null): Promise<number> {
    await this.ready;
    // afterIso: the previous sweep's cutoff, so a sweep reads only the events that expired since (index on at)
    const r = await this.run(
      `UPDATE file_request_events SET detail = json_remove(detail, '$.args_preview', '$.issues')
       WHERE at < ? AND at >= ? AND type = 'mcp_tool_call' AND json_valid(detail)
         AND (json_type(detail, '$.args_preview') IS NOT NULL OR json_type(detail, '$.issues') IS NOT NULL)`,
      [beforeIso, afterIso ?? ''],
    );
    return r.changes;
  }

  async listAudit(limit: number, offset: number): Promise<{ rows: AuditEntry[]; total: number }> {
    await this.ready;
    const countRow = await this.get('SELECT COUNT(*) AS n FROM file_request_events');
    const rows = await this.all(
      // Quarantine events have no file_requests row: host and path come from their detail
      // (json_valid first: one unreadable detail must not fail the whole audit page)
      `SELECT e.*, COALESCE(r.hostname, CASE WHEN json_valid(e.detail) THEN json_extract(e.detail, '$.hostname') END) AS r_hostname,
         COALESCE(r.file_path, CASE WHEN json_valid(e.detail) THEN json_extract(e.detail, '$.filePath') END) AS r_file_path,
         r.requested_by_username AS r_requester
       FROM file_request_events e LEFT JOIN file_requests r ON r.id = e.request_id
       ORDER BY e.id DESC LIMIT ? OFFSET ?`,
      [limit, offset],
    );
    return {
      rows: rows.map(r => ({
        ...rowToEvent(r),
        hostname: (r.r_hostname as string | null) ?? null,
        filePath: (r.r_file_path as string | null) ?? null,
        requestedByUsername: (r.r_requester as string | null) ?? null,
      })),
      total: Number(countRow?.n ?? 0),
    };
  }

  close(): Promise<void> {
    return new Promise((resolve, reject) => this.db.close(err => (err ? reject(err) : resolve())));
  }
}
