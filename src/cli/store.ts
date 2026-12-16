/**
 * Store commands of the operator CLI (docs/cli.md). Every one reads the database files READ-ONLY (src/cli/db.ts) and
 * runs inside the container next to the server; `--url` is refused (these read files, not the server):
 *   store                        every database file: path, sizes, journal mode, schema version, rows per table,
 *                                free disk, storage quota and retention
 *   queue list | queue show <id> file-retrieval requests of the dashboard (dashboard.db) and their queue jobs (queue.db;
 *                                the stored file content is never read)
 *   hosts [--search q]           the hostname index (inventory.db) and its sync lanes
 *   quarantine                   the stored quarantine list (quarantine.db) and its lane
 *   actions                      write-back / response-action proposals and their decisions (dashboard.db)
 *   errors [--follow]            the error log groups (errors.db)
 *   mcp usage [--days 1|7|31]    MCP tool calls per tool and per user (mcp_tool_call audit events, dashboard.db)
 */
import { DATABASE_FILES } from '../server/data-dir.js';
import { percentile } from '../dashboard/mcp-usage.js';
import { ACTION_STATUSES } from '../actions/types.js';
import { absDataDir, columns, count, dbFacts, diskFacts, hasTable, quotaFacts, withDb, type Db, type Row } from './db.js';
import { CliError, emit, flag, has, limitFlag, UsageError, type Args, type Handler } from './common.js';
import { bytes, clip, fact, heading, isoShort, line, paint, plain, safe, table, WIDTH, type Out } from './output.js';

function noRemote(a: Args, what: string): void {
  if (flag(a, 'url')) throw new UsageError(`${what} reads the local database files only: run it inside the container (docker exec <container> node dist/cli/index.js ${what})`);
}

/** Runs `fn` on one database; a missing file or table is an error with its reason (exit 1). */
function read<T>(variable: string, table: string, env: NodeJS.ProcessEnv, fn: (db: Db) => T): T {
  const r = withDb(variable, env, db => {
    if (!hasTable(db, table)) throw new CliError(`the database has no ${table} table yet (the server creates it on first start)`);
    return fn(db);
  });
  if (r.value === null && r.note) throw new CliError(`${variable} (${r.path}): ${r.note}`);
  return r.value as T;
}

const all = (db: Db, sql: string, ...p: Array<string | number>): Row[] => db.prepare(sql).all(...p) as Row[];
const str = (x: unknown): string | null => (typeof x === 'string' && x ? x : null);

// ------------------------------------------------------------------ store

export const store: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'store');
  const facts = DATABASE_FILES.map(d => dbFacts(d.variable, ctx.env, { quickCheck: has(a, 'check') }));
  const dir = absDataDir(ctx.env);
  const disk = diskFacts(dir);
  const quota = quotaFacts(ctx.env);
  fact(o, 'data dir', dir);
  fact(o, 'free disk', disk ? `${bytes(disk.free)} of ${bytes(disk.total)} (${disk.free_pct} %)` : 'unknown (statfs not supported here)');
  fact(o, 'quota', `${quota.used_bytes === null ? '?' : bytes(quota.used_bytes)} of ${quota.quota_bytes ? bytes(quota.quota_bytes) : 'none (0 = storing content disabled)'}${quota.percent !== null ? ` (${quota.percent} %)` : ''} · ${quota.files_held ?? '?'} file(s) held · retention ${quota.retention_days || 'no limit'} day(s)`);
  for (const d of facts) {
    line(o);
    heading(o, `${d.name}  ${d.path}`);
    if (!d.exists || d.note) { line(o, paint(o, 'gray', `  ${d.note ?? 'no file'}`)); continue; }
    fact(o, '  files', `db ${bytes(d.files.db)} · wal ${d.files.wal === null ? 'none' : bytes(d.files.wal)} · shm ${d.files.shm === null ? 'none' : bytes(d.files.shm)}`);
    fact(o, '  journal', `${d.journal_mode ?? '?'} · user_version ${d.user_version ?? '?'}${d.quick_check ? ` · quick_check ${d.quick_check}` : ''}`);
    for (const [t, n] of Object.entries(d.tables)) fact(o, '  rows', `${t.padEnd(28)} ${n}`);
  }
  emit(io, o, json, { data_dir: dir, disk, quota, databases: facts }, ctx);
  return facts.some(d => d.note && d.exists) || facts.some(d => d.quick_check && d.quick_check !== 'ok') ? 1 : 0;
};

// ------------------------------------------------------------------ queue

const REQUEST_COLS = 'id, hostname, file_path, status, requested_by_username, created_at, updated_at, attempts, last_error, file_size, completed_at, downloaded_at, download_count, queue_job_id';
const JOB_COLS = ['id', 'kind', 'device_id', 'requested_by', 'status', 'attempts', 'max_attempts', 'created_at', 'last_attempt', 'next_attempt', 'expires_at', 'completed_at', 'claimed_at', 'error', 'content_size', 'content_evicted_at', 'evict_reason'];

function jobOf(env: NodeJS.ProcessEnv, id: string | null): Row | null {
  if (!id) return null;
  return withDb('QUEUE_DB_PATH', env, db => {
    if (!hasTable(db, 'jobs')) return null;
    const have = columns(db, 'jobs');
    // the content BLOB is never selected
    const cols = JOB_COLS.filter(c => have.has(c)).join(', ');
    return (db.prepare(`SELECT ${cols} FROM jobs WHERE id = ?`).get(id) as Row | undefined) ?? null;
  }).value;
}

export const queue: Handler = async (a, io, o, json, ctx) => {
  const sub = a.cmd[1] ?? 'list';
  if (sub !== 'list' && sub !== 'show') throw new UsageError('queue list [--status s] [--limit n] | queue show <id>');
  noRemote(a, `queue ${sub}`);
  if (sub === 'list') {
    const status = flag(a, 'status');
    const rows = read('DASHBOARD_DB_PATH', 'file_requests', ctx.env, db => all(db, `SELECT ${REQUEST_COLS} FROM file_requests ${status ? 'WHERE status = ?' : ''} ORDER BY created_at DESC LIMIT ?`, ...(status ? [status] : []), limitFlag(a, 30)));
    const byStatus = read('DASHBOARD_DB_PATH', 'file_requests', ctx.env, db => all(db, 'SELECT status, COUNT(*) AS n FROM file_requests GROUP BY status ORDER BY n DESC'));
    const jobs = withDb('QUEUE_DB_PATH', ctx.env, db => (hasTable(db, 'jobs') ? all(db, 'SELECT kind, status, COUNT(*) AS n FROM jobs GROUP BY kind, status ORDER BY kind, status') : [])).value ?? [];
    table(o, ['id', 'created', 'status', 'host', 'requested by', 'tries', 'size', 'file'], rows.map(r => [String(r.id).slice(0, 8), isoShort(r.created_at), r.status, r.hostname, r.requested_by_username, r.attempts, bytes(r.file_size as number | null), r.file_path]));
    line(o, paint(o, 'gray', `requests by status: ${byStatus.map(r => `${r.status} ${r.n}`).join(' · ') || 'none'}`));
    line(o, paint(o, 'gray', `queue jobs: ${jobs.map(r => `${r.kind}/${r.status} ${r.n}`).join(' · ') || 'none'}`));
    emit(io, o, json, { requests: rows, by_status: byStatus, jobs }, ctx);
    return 0;
  }
  const id = a.cmd[2];
  if (!id || !/^[A-Za-z0-9-]{4,64}$/.test(id)) throw new UsageError('queue show <id>   (the full id, or its first 8 characters as `queue list` prints them)');
  const req = read('DASHBOARD_DB_PATH', 'file_requests', ctx.env, db => {
    const hits = all(db, `SELECT ${REQUEST_COLS}, reason, endpoint_id, host_query, next_attempt_at FROM file_requests WHERE id = ? OR id LIKE ? LIMIT 2`, id, `${id.replace(/[%_]/g, '')}%`);
    if (hits.length > 1 && hits[0].id !== id) throw new UsageError('that id prefix matches more than one request: give more of it');
    if (!hits.length) return null;
    const events = all(db, 'SELECT at, actor_username, type, detail FROM file_request_events WHERE request_id = ? ORDER BY id', String(hits[0].id));
    return { ...hits[0], events };
  });
  if (!req) throw new CliError(`no file request ${plain(id)}`);
  const job = jobOf(ctx.env, str((req as Row).queue_job_id));
  for (const k of ['id', 'status', 'hostname', 'host_query', 'endpoint_id', 'file_path', 'reason', 'requested_by_username', 'created_at', 'updated_at', 'attempts', 'next_attempt_at', 'last_error', 'file_size', 'completed_at', 'downloaded_at', 'download_count']) {
    const val = (req as Row)[k];
    if (val !== null && val !== undefined && val !== '') fact(o, k, k.endsWith('_at') ? isoShort(val) : val);
  }
  if (job) { line(o); heading(o, 'queue job'); for (const [k, val] of Object.entries(job)) if (val !== null && val !== undefined) fact(o, k, val); }
  line(o);
  heading(o, 'events');
  table(o, ['at', 'by', 'type', 'detail'], ((req as { events: Row[] }).events).map(e => [isoShort(e.at), e.actor_username, e.type, e.detail]));
  emit(io, o, json, { request: req, job }, ctx);
  return 0;
};

// ------------------------------------------------------------------ hosts

export const hosts: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'hosts');
  const q = (flag(a, 'search') ?? '').trim().toLowerCase();
  const like = `%${q.replace(/[\\%_]/g, c => `\\${c}`)}%`;
  const { rows, lanes, total, online } = read('INVENTORY_DB_PATH', 'endpoints', ctx.env, db => ({
    rows: all(db, `SELECT name, fqdn, ip, os, is_online, has_remote_access, last_sync, last_seen, group_path FROM endpoints ${q ? "WHERE name_lc LIKE ? ESCAPE '\\' OR lower(COALESCE(fqdn, '')) LIKE ? ESCAPE '\\' OR COALESCE(ip, '') LIKE ? ESCAPE '\\'" : ''} ORDER BY name_lc LIMIT ?`, ...(q ? [like, like, like] : []), limitFlag(a, 30)),
    lanes: hasTable(db, 'inventory_state') ? all(db, 'SELECT lane, last_started_at, last_finished_at, last_ok_at, last_error, rows_seen, next_run_at FROM inventory_state ORDER BY lane') : [],
    total: count(db, 'SELECT COUNT(*) AS n FROM endpoints'),
    online: count(db, 'SELECT COUNT(*) AS n FROM endpoints WHERE is_online = 1'),
  }));
  table(o, ['host', 'ip', 'os', 'online', 'remote', 'last seen', 'group'], rows.map(r => [r.name, r.ip, r.os, r.is_online === 1 ? 'yes' : r.is_online === 0 ? 'no' : '?', r.has_remote_access === 1 ? 'yes' : r.has_remote_access === 0 ? 'no' : '?', isoShort(r.last_seen), r.group_path]));
  line(o, paint(o, 'gray', `${rows.length} shown${q ? ` matching "${plain(q)}"` : ''} · ${total} in the index · ${online} online at the last sweep`));
  line(o);
  heading(o, 'sync lanes');
  table(o, ['lane', 'last ok', 'last finished', 'rows', 'next run', 'last error'], lanes.map(l => [l.lane, isoShort(l.last_ok_at), isoShort(l.last_finished_at), l.rows_seen, isoShort(l.next_run_at), l.last_error]));
  emit(io, o, json, { hosts: rows, total, online, lanes }, ctx);
  return 0;
};

// ------------------------------------------------------------------ quarantine

export const quarantine: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'quarantine');
  const { rows, total, lane } = read('QUARANTINE_DB_PATH', 'quarantine_records', ctx.env, db => ({
    rows: all(db, 'SELECT id, quarantined_date, host, threat_lc, status_label, size_key FROM quarantine_records ORDER BY quarantined_date DESC, id LIMIT ?', limitFlag(a, 30)),
    total: count(db, 'SELECT COUNT(*) AS n FROM quarantine_records'),
    lane: hasTable(db, 'quarantine_lane') ? (db.prepare('SELECT * FROM quarantine_lane WHERE id = 1').get() as Row | undefined) ?? null : null,
  }));
  table(o, ['quarantined', 'host', 'threat', 'status', 'size', 'id'], rows.map(r => [isoShort(r.quarantined_date), r.host, r.threat_lc, r.status_label, bytes(r.size_key as number), String(r.id).slice(0, 12)]));
  line(o, paint(o, 'gray', `${rows.length} shown, newest first · ${total} stored (the last 30 days the lane keeps)`));
  const laneView = lane ? { last_ok_at: lane.last_ok_at ?? null, last_finished_at: lane.last_finished_at ?? null, last_error: lane.last_error ?? null, consecutive_failures: lane.consecutive_failures ?? null, next_run_at: lane.next_run_at ?? null, claim_owner: lane.claim_owner ? 'held' : null } : null;
  if (laneView) { line(o); heading(o, 'lane'); for (const [k, val] of Object.entries(laneView)) fact(o, k, k.endsWith('_at') ? isoShort(val) : val ?? '-'); }
  emit(io, o, json, { records: rows, total, lane: laneView }, ctx);
  return 0;
};

// ------------------------------------------------------------------ actions

export const actions: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'actions');
  const status = flag(a, 'status');
  if (status && !(ACTION_STATUSES as readonly string[]).includes(status)) throw new UsageError(`--status is one of ${ACTION_STATUSES.join(', ')}`);
  const { rows, byStatus } = read('DASHBOARD_DB_PATH', 'pending_actions', ctx.env, db => ({
    rows: all(db, `SELECT id, type, status, target, reason, proposer_username, created_at, expires_at, approver_username, decided_at, finished_at, error FROM pending_actions ${status ? 'WHERE status = ?' : ''} ORDER BY created_at DESC LIMIT ?`, ...(status ? [status] : []), limitFlag(a, 30)),
    byStatus: all(db, 'SELECT status, COUNT(*) AS n FROM pending_actions GROUP BY status ORDER BY n DESC'),
  }));
  const view: Row[] = rows.map(r => { let target: unknown = r.target; try { target = JSON.parse(String(r.target)); } catch { /* as stored */ } return { ...r, target }; });
  table(o, ['created', 'id', 'type', 'status', 'proposed by', 'decided by', 'target', 'error'], view.map(r => [isoShort(r.created_at), String(r.id).slice(0, 8), r.type, r.status, r.proposer_username, r.approver_username ?? '-', clip(safe(o, r.target), 40), r.error ?? '']));
  line(o, paint(o, 'gray', `by status: ${byStatus.map(r => `${r.status} ${r.n}`).join(' · ') || 'none'} · approve or reject on the dashboard (Actions); the CLI never decides`));
  emit(io, o, json, { actions: view, by_status: byStatus }, ctx);
  return 0;
};

// ------------------------------------------------------------------ errors

const ERROR_COLS = 'id, source, severity, kind, route, status_code, title, count, first_seen, last_seen, last_version, state';

function errorRows(db: Db, a: Args, afterIso?: string): Row[] {
  const where: string[] = []; const p: Array<string | number> = [];
  const state = flag(a, 'state');
  if (state) { where.push('state = ?'); p.push(state); }
  if (afterIso) { where.push('last_seen > ?'); p.push(afterIso); }
  return all(db, `SELECT ${ERROR_COLS} FROM error_groups ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY last_seen DESC LIMIT ?`, ...p, afterIso ? 200 : limitFlag(a, 30));
}

const sleep = (ms: number, signal?: AbortSignal): Promise<void> => new Promise(resolve => {
  const t = setTimeout(resolve, ms);
  signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
});

const errorLine = (o: Out, r: Row): string => `${isoShort(r.last_seen)} ${String(r.severity).toUpperCase().padEnd(5)} ${String(r.source).padEnd(8)} x${r.count} ${clip(safe(o, r.title), WIDTH - 50)} [${String(r.id).slice(0, 8)}]`;

export const errors: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'errors');
  const rows = read('ERROR_LOG_DB_PATH', 'error_groups', ctx.env, db => errorRows(db, a));
  if (!has(a, 'follow')) {
    table(o, ['last seen', 'sev', 'source', 'count', 'state', 'title', 'id'], rows.map(r => [isoShort(r.last_seen), r.severity, r.source, r.count, r.state, r.title, String(r.id).slice(0, 8)]));
    line(o, paint(o, 'gray', `${rows.length} group(s), most recent first · the dashboard's Error log page has the samples`));
    emit(io, o, json, { groups: rows }, ctx);
    return 0;
  }
  // --follow: the newest groups, then every group seen again, until Ctrl-C
  const print = (rs: Row[]): void => { for (const r of rs) io.out(json ? `${JSON.stringify(ctx.redactor.redact(r))}\n` : `${errorLine(o, r)}\n`); };
  print([...rows].reverse());
  let last = rows.reduce((m, r) => (String(r.last_seen) > m ? String(r.last_seen) : m), '');
  while (!io.signal?.aborted) {
    await sleep(io.followIntervalMs ?? 2_000, io.signal);
    if (io.signal?.aborted) break;
    const fresh = read('ERROR_LOG_DB_PATH', 'error_groups', ctx.env, db => errorRows(db, a, last || '0'));
    print([...fresh].reverse());
    last = fresh.reduce((m, r) => (String(r.last_seen) > m ? String(r.last_seen) : m), last);
  }
  return 0;
};

// ------------------------------------------------------------------ mcp usage

export interface McpUsage {
  days: number;
  since: string;
  calls: number;
  tools: Array<{ tool: string; calls: number; ok: number; errors: number; refused: number; p50_ms: number | null; p95_ms: number | null; users: number; last_at: string | null; codes: Record<string, number> }>;
  users: Array<{ user: string; calls: number }>;
}

export function mcpUsage(env: NodeJS.ProcessEnv, days: number, now: number): McpUsage {
  const since = new Date(now - days * 86_400_000).toISOString();
  const rows = read('DASHBOARD_DB_PATH', 'file_request_events', env, db => all(db,
    `SELECT at, actor_username AS actor, json_extract(detail, '$.tool') AS tool, json_extract(detail, '$.outcome') AS outcome, json_extract(detail, '$.code') AS code, json_extract(detail, '$.ms') AS ms
     FROM file_request_events WHERE type = 'mcp_tool_call' AND at >= ? AND json_valid(detail) ORDER BY at DESC LIMIT 100000`, since));
  const by = new Map<string, { ok: number; errors: number; refused: number; ms: number[]; users: Set<string>; last: string | null; codes: Record<string, number> }>();
  const users = new Map<string, number>();
  for (const r of rows) {
    if (typeof r.tool !== 'string') continue;
    const b = by.get(r.tool) ?? { ok: 0, errors: 0, refused: 0, ms: [], users: new Set<string>(), last: null, codes: {} };
    const outcome = typeof r.outcome === 'string' ? r.outcome : 'ok';
    if (outcome === 'error') b.errors++; else if (outcome === 'refused') b.refused++; else b.ok++;
    if (typeof r.ms === 'number') b.ms.push(r.ms);
    if (typeof r.code === 'string') b.codes[r.code] = (b.codes[r.code] ?? 0) + 1;
    const actor = typeof r.actor === 'string' ? r.actor : '(unknown)';
    b.users.add(actor);
    users.set(actor, (users.get(actor) ?? 0) + 1);
    if (!b.last || String(r.at) > b.last) b.last = String(r.at);
    by.set(r.tool, b);
  }
  const tools = [...by.entries()].map(([tool, b]) => {
    const s = [...b.ms].sort((x, y) => x - y);
    return { tool, calls: b.ok + b.errors + b.refused, ok: b.ok, errors: b.errors, refused: b.refused, p50_ms: percentile(s, 50), p95_ms: percentile(s, 95), users: b.users.size, last_at: b.last, codes: b.codes };
  }).sort((x, y) => y.calls - x.calls);
  return { days, since, calls: rows.length, tools, users: [...users.entries()].map(([user, calls]) => ({ user, calls })).sort((x, y) => y.calls - x.calls) };
}

export function daysFlag(a: Args): number {
  const d = Number(flag(a, 'days') ?? 7);
  if (![1, 7, 31].includes(d)) throw new UsageError('--days is 1, 7 or 31');
  return d;
}

export const mcpUsageCmd: Handler = async (a, io, o, json, ctx) => {
  noRemote(a, 'mcp usage');
  const u = mcpUsage(ctx.env, daysFlag(a), (io.now ?? Date.now)());
  table(o, ['tool', 'calls', 'ok', 'errors', 'refused', 'p50 ms', 'p95 ms', 'users', 'last call', 'codes'], u.tools.map(t => [t.tool, t.calls, t.ok, t.errors, t.refused, t.p50_ms ?? '-', t.p95_ms ?? '-', t.users, isoShort(t.last_at), Object.entries(t.codes).map(([k, n]) => `${k}:${n}`).join(' ')]));
  line(o);
  table(o, ['user', 'calls'], u.users.map(x => [x.user, x.calls]));
  line(o, paint(o, 'gray', `${u.calls} call(s) in the last ${u.days} day(s) · tools never called: \`mcp list\` shows every registered tool`));
  emit(io, o, json, u, ctx);
  return 0;
};
