/**
 * Live Search: osquery SQL that the targeted endpoints RUN (the one MCP feature that acts on endpoints). Off unless
 * MCP_LIVE_SEARCH_ENABLED=true: the three tools below are then not registered at all (src/mcp/server.ts), and each
 * handler checks the flag again.
 *
 * Console calls, verified live 2026-12-09 (browser network tab, one endpoint):
 *  1. run:   LiveSearchSmartViews.addRecentView {details: {category: "recent", type: 2, specifics: {queryContent,
 *            isQueryEdited: true, targetFilters: {companyId, companyName, endpoints: [<24-hex endpointId>], tags: [],
 *            operatingSystems: ["3", "4", "6"]}}}} → the saved view; its _id is the smartViewId. `endpoints` takes the
 *            endpointId (NOT the protectedEntityId) and an EMPTY list means EVERY endpoint: never sent empty here.
 *  2. poll:  LiveSearchQueryExecutions.getLastQueryExecution {smartViewId} → {success, data: {_id (queryExecutionId),
 *            content, deleteResultsAt (+30 min), doNotStoreResultsAfter (+2 min), endpointsStatistics {totalCount,
 *            withDeliveredResultsCount, withDismissedResultsCount, withDeliveryErrorCount, ...}, hasExpiredResults,
 *            hasFinishedStoringResults, ...}}; the console polls every 5 s.
 *  3. rows:  LiveSearchResults.readRecords {page (0-based), limit, filter: [], queryExecutionId} → {success, total,
 *            data: [{queryExecutionId, endpoint: {id, name}, ...}]}. The column values sit in each row's `data` object
 *            (read from the console's grid code: rows map to Object.assign({endpoint: s.endpoint.name, endpointId:
 *            s.endpoint.id}, s.data), columns = Object.keys(execution.resultsFields)); parsed defensively.
 * Inferred (console client code, not seen live): the "finished" rule (the four with* counts reach totalCount, results
 * expired, or doNotStoreResultsAfterTimestamp (seconds) passed), LiveSearchResultsMetadata.readRecords (per-endpoint
 * status, same arguments as the rows) and LiveSearchSmartViews.readViews (the built-in query library, list_live_queries).
 * Nothing else of LiveSearchSmartViews is ever called (no saves, favourites or deletes).
 *
 * Guards of run_live_query: the flag; 1..MCP_LIVE_SEARCH_MAX_ENDPOINTS hosts, each resolved in the inventory to one
 * 24-hex endpointId (unknown / ambiguous refused); a single SELECT / WITH statement (checkLiveSql); a per-user limit
 * (MCP_LIVE_SEARCH_MAX_RUNS per 10 minutes); an audit event written BEFORE the SQL is sent (no audit = no run); the
 * request body is checked once more right before sending (liveRunRequest).
 */
import crypto from 'crypto';
import { z } from 'zod';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { HuntingPort, LiveRunGate } from '../deps.js';
import { RPCException } from '../../types/index.js';
import { mcpInfo, mcpWarn, recordToolError, safe } from '../log.js';
import { fitBudget } from './util.js';
import { consoleCall } from './incidents.js';
import { resolveHostRef } from './hostref.js';
import { companyOf, huntingOf } from './events.js';

export const LIVE_TOOL_NAMES: ReadonlySet<string> = new Set(['run_live_query', 'get_live_query_results', 'list_live_queries']);

/** Poll timing (tests shorten it). The console polls every 5 s. */
export const LIVE_TIMING = { pollMs: 5000, firstPollMs: 3000, marginMs: 8000 };

const OBJECT_ID = /^[0-9a-f]{24}$/i;
const MAX_SQL = 20_000;
/** OS codes of the console's target filter (Constants.OS_TYPES: 3 Windows, 4 Linux, 6 macOS), as captured. */
const OPERATING_SYSTEMS = ['3', '4', '6'];
const OS_WORD: Record<string, string> = { 3: 'windows', 4: 'linux', 6: 'macos' };
const DEFAULT_WAIT_SEC = 40;
const ROW_PAGE = 50;
/** Pages of rows one run_live_query call reads at most (more with get_live_query_results). */
const RUN_ROW_PAGES = 2;
const WINDOW_MS = 10 * 60_000;

// ---------------------------------------------------------------- the SQL guard

/**
 * Statements that change state; never part of a hunt. One statement starting with SELECT / WITH already excludes most
 * of them (WITH … INSERT / UPDATE / DELETE / REPLACE is the real case); the rest are defence in depth. Words that are
 * also osquery column names (rpm_packages.release, ...) are not listed: they cannot start a second statement anyway.
 */
const FORBIDDEN_WORDS = /\b(attach|detach|pragma|insert|update|delete|create|drop|alter|vacuum|reindex|savepoint|rollback|commit)\b/i;
const FORBIDDEN_FUNCTIONS = /\b(load_extension|writefile|readfile|fts3_tokenizer)\s*\(/i;
/** osquery tables that act instead of read: carves (file carving), curl / curl_certificate (outbound connections from the endpoint). */
const FORBIDDEN_TABLES = ['carves', 'curl', 'curl_certificate'];
/** Tables that read the disk on every target (allowed, with a warning). */
const HEAVY_TABLES = ['yara', 'hash', 'file', 'magic', 'authenticode'];

export interface LiveSqlCheck {
  /** The SQL as it will be sent (trimmed). */
  sql: string;
  /** Tables named after FROM / JOIN (lower case). */
  tables: string[];
  warnings: string[];
}

const refuse = (why: string): never => { throw new ToolError('invalid_argument', `SQL refused: ${why}`, false); };

/**
 * One SELECT (or WITH … SELECT) statement, else invalid_argument. A small SQLite tokenizer separates code from string
 * literals, quoted identifiers and comments first, so a `;` or a keyword inside a string never counts, and one hidden
 * after a comment or a quote always does. An unterminated string, identifier or comment is refused.
 */
export function checkLiveSql(raw: string): LiveSqlCheck {
  const sql = String(raw ?? '').trim();
  if (!sql) refuse('it is empty');
  if (sql.length > MAX_SQL) refuse(`longer than ${MAX_SQL} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(sql)) refuse('it contains control characters');
  // Code with every quoted text replaced by a placeholder: __s<n>__ 'string', __d<n>__ "string or name", __q<n>__ `name` / [name]
  let code = '';
  const texts: string[] = [];
  const placeholder = (kind: 's' | 'd' | 'q', text: string): string => { texts.push(text); return ` __${kind}${texts.length - 1}__ `; };
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    if (c === '\'' || c === '"' || c === '`') {
      let j = i + 1;
      let text = '';
      for (;;) {
        if (j >= n) refuse(`an unterminated ${c === '\'' ? 'string' : 'quoted name'}`);
        if (sql[j] === c) {
          if (sql[j + 1] === c) { text += c; j += 2; continue; }
          break;
        }
        text += sql[j++];
      }
      code += placeholder(c === '\'' ? 's' : c === '"' ? 'd' : 'q', text);
      i = j + 1;
    } else if (c === '[') {
      const j = sql.indexOf(']', i + 1);
      if (j < 0) refuse('an unterminated [name]');
      code += placeholder('q', sql.slice(i + 1, j));
      i = j + 1;
    } else if (c === '/' && sql[i + 1] === '*') {
      const j = sql.indexOf('*/', i + 2);
      if (j < 0) refuse('an unterminated /* comment');
      code += ' ';
      i = j + 2;
    } else if (c === '-' && sql[i + 1] === '-') {
      const j = sql.indexOf('\n', i + 2);
      code += ' ';
      i = j < 0 ? n : j + 1;
    } else {
      code += c;
      i++;
    }
  }
  let body = code.trim();
  if (body.endsWith(';')) body = body.slice(0, -1).trim();
  if (!body) refuse('it has no statement (only comments)');
  if (body.includes(';')) refuse('one statement only (a ; outside a string)');
  const first = /^([A-Za-z]+)/.exec(body)?.[1]?.toLowerCase();
  if (first !== 'select' && first !== 'with') refuse('it must start with SELECT or WITH (read-only queries only)');
  const word = FORBIDDEN_WORDS.exec(body);
  if (word) refuse(`${word[1].toUpperCase()} is not allowed (read-only queries only)`);
  if (/\breplace\s+into\b/i.test(body)) refuse('REPLACE INTO is not allowed (read-only queries only)');
  const fn = FORBIDDEN_FUNCTIONS.exec(body);
  if (fn) refuse(`the function ${fn[1]} is not allowed`);
  const names = sqlNames(body, texts);
  for (const f of names.functions) if (FORBIDDEN_FUNCTION_NAMES.has(f)) refuse(`the function ${f} is not allowed`);
  const tables = [...new Set(names.tables)];
  for (const t of FORBIDDEN_TABLES) {
    // Fail closed, whatever the position: any bare word, quoted name or string literal equal to the table name refuses
    // the query (also a value such as WHERE name = 'curl': rephrase it, e.g. name LIKE 'cur_'). The positional parser
    // below is not trusted for this check.
    const bare = (body.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? []).some(w => w.toLowerCase() === t);
    const quoted = texts.some(x => x.trim().toLowerCase() === t);
    if (bare || quoted || names.tables.includes(t) || names.quotedNames.includes(t)) refuse(`the name ${t} is not allowed (the table ${t} acts on or from the endpoint; for a value use LIKE, e.g. LIKE '${t.slice(0, -1)}_')`);
  }
  const warnings: string[] = [];
  const heavy = HEAVY_TABLES.filter(t => tables.includes(t));
  if (heavy.length) warnings.push(`${heavy.join(', ')} read${heavy.length === 1 ? 's' : ''} files on every target: keep the WHERE narrow (paths, not whole disks)`);
  if (texts.some(t => t.includes('%%'))) warnings.push('a %% pattern walks directories recursively on every target');
  return { sql, tables, warnings };
}

/** Clause words that decide what a name after a comma is (a FROM / JOIN list item, or a value). */
const CLAUSE_WORDS = new Set(['select', 'from', 'join', 'on', 'using', 'where', 'group', 'order', 'having', 'limit', 'offset', 'values', 'case', 'when', 'then', 'else', 'union', 'intersect', 'except', 'window']);
const TABLE_LIST = new Set(['from', 'join', 'on', 'using']);
const FORBIDDEN_FUNCTION_NAMES = new Set(['load_extension', 'writefile', 'readfile', 'fts3_tokenizer']);

/**
 * Names in the code: `tables` = every name in table position (right after FROM / JOIN, after `schema.` there, or after a
 * comma of the FROM / JOIN list at the same parenthesis depth; an ON clause cannot hold a bare comma, so that is the
 * next list item too), quoted or not, since SQLite also reads 'text' and "text" there as a table name (FROM 'carves');
 * `quotedNames` = `name` / [name] anywhere; `functions` = every name, quoted or not, right before "(" ("load_extension"(...)).
 * A quoted text elsewhere ("WHERE name = 'curl'") and an alias ("SELECT 1 AS curl") are values, not tables.
 */
function sqlNames(body: string, texts: string[]): { tables: string[]; quotedNames: string[]; functions: string[] } {
  const tables: string[] = [];
  const quotedNames: string[] = [];
  const functions: string[] = [];
  const clause: Array<string | null> = [null];
  const toks = body.match(/__[sdq]\d+__|[A-Za-z_][A-Za-z0-9_]*|\S/g) ?? [];
  let prev = '';
  let prev2 = '';
  for (let k = 0; k < toks.length; k++) {
    const tok = toks[k];
    const low = tok.toLowerCase();
    const m = /^__([sdq])(\d+)__$/.exec(tok);
    const isName = !!m || /^[a-z_]/.test(low);
    if (isName) {
      const text = m ? (texts[Number(m[2])] ?? '').trim().toLowerCase() : low;
      const top = clause[clause.length - 1];
      const tablePos = prev === 'from' || prev === 'join'
        || (prev === ',' && top !== null && TABLE_LIST.has(top))
        || (prev === '.' && (top === 'from' || top === 'join') && /^[a-z_]/.test(prev2));
      if (tablePos && !(prev === 'from' && !m && CLAUSE_WORDS.has(low))) tables.push(text);
      if (m && m[1] === 'q') quotedNames.push(text);
      if (toks[k + 1] === '(') functions.push(text);
    }
    if (tok === '(') clause.push(null);
    else if (tok === ')') { if (clause.length > 1) clause.pop(); }
    else if (!m && CLAUSE_WORDS.has(low)) clause[clause.length - 1] = low;
    prev2 = prev;
    prev = m ? '' : low;
  }
  return { tables, quotedNames, functions };
}

// ---------------------------------------------------------------- the run limit

/** Runs per key in a sliding window: at most `max` within `windowMs`. */
export class LiveRunLimiter implements LiveRunGate {
  private readonly runs = new Map<string, number[]>();
  constructor(private readonly max: number, private readonly windowMs = WINDOW_MS, private readonly now: () => number = Date.now) {}
  take(key: string): number {
    const t = this.now();
    const list = (this.runs.get(key) ?? []).filter(at => t - at < this.windowMs);
    if (list.length >= this.max) {
      this.runs.set(key, list);
      return Math.max(1, Math.ceil((list[0] + this.windowMs - t) / 1000));
    }
    list.push(t);
    this.runs.set(key, list);
    return 0;
  }
  release(key: string): void {
    this.runs.get(key)?.pop();
  }
}

// ---------------------------------------------------------------- console request and answers

/** The run request exactly as verified live; refuses (again) anything but 1..max 24-hex endpoint ids. */
export function liveRunRequest(company: { id: string; name: string | null }, endpointIds: readonly string[], sql: string, maxEndpoints: number): Record<string, unknown> {
  if (!Array.isArray(endpointIds) || endpointIds.length < 1) throw new ToolError('invalid_argument', 'no endpoint to run on (an empty list would mean every endpoint: never sent)', false);
  if (endpointIds.length > maxEndpoints) throw new ToolError('invalid_argument', `${endpointIds.length} endpoints: at most ${maxEndpoints} per run (MCP_LIVE_SEARCH_MAX_ENDPOINTS)`, false);
  if (!endpointIds.every(id => typeof id === 'string' && OBJECT_ID.test(id))) throw new ToolError('invalid_argument', 'an endpoint id is not a 24-hex console id', false);
  if (new Set(endpointIds.map(id => id.toLowerCase())).size !== endpointIds.length) throw new ToolError('invalid_argument', 'the same endpoint twice', false);
  if (!OBJECT_ID.test(company.id)) throw new ToolError('console_error', 'no company id', true);
  return {
    details: {
      category: 'recent', type: 2,
      specifics: {
        queryContent: sql, isQueryEdited: true,
        targetFilters: { companyId: company.id, companyName: company.name ?? '', endpoints: [...endpointIds], tags: [], operatingSystems: [...OPERATING_SYSTEMS] },
      },
    },
  };
}

interface Execution {
  _id?: string;
  smartViewId?: string;
  content?: string;
  hasExpiredResults?: boolean;
  hasFinishedStoringResults?: boolean;
  resultsFields?: Record<string, unknown>;
  endpointsStatistics?: Record<string, number>;
  [k: string]: unknown;
}

/** A console time: `<name>Timestamp` (seconds, or ms when that large) first, else the field itself as given. */
function timeField(x: Execution, name: string): { at: number | null; raw: unknown } {
  const ts = x[`${name}Timestamp`];
  const raw = x[name];
  const num = typeof ts === 'number' && Number.isFinite(ts) ? ts : typeof raw === 'number' && Number.isFinite(raw) ? raw : null;
  if (num !== null) return { at: num > 1e12 ? num : num * 1000, raw };
  return { at: null, raw };
}

const iso = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());

export type LiveState = 'not_started' | 'in_progress' | 'finished' | 'expired';

/** The console's own rule (isQueryExecutionFinished), except that a missing deadline is not "finished". */
export function executionState(x: Execution | null, now = Date.now()): LiveState {
  if (!x || !x._id) return 'not_started';
  if (x.hasExpiredResults) return 'expired';
  const s = x.endpointsStatistics;
  if (s && typeof s.totalCount === 'number' && s.totalCount > 0) {
    const done = (s.withDeliveredResultsCount ?? 0) + (s.withDeliveryErrorCount ?? 0) + (s.withDismissedResultsCount ?? 0) + (s.withFailedSessionStartCount ?? 0);
    if (done >= s.totalCount) return 'finished';
  }
  const stop = timeField(x, 'doNotStoreResultsAfter').at;
  if (stop !== null && now > stop) return 'finished';
  return 'in_progress';
}

function executionView(x: Execution | null): Record<string, unknown> {
  if (!x) return { state: 'not_started' };
  const s = x.endpointsStatistics ?? {};
  const del = timeField(x, 'deleteResultsAt');
  const stop = timeField(x, 'doNotStoreResultsAfter');
  return {
    state: executionState(x),
    queryExecutionId: x._id ?? null,
    endpoints: {
      targeted: s.totalCount ?? null,
      delivered: s.withDeliveredResultsCount ?? null,
      deliveryError: s.withDeliveryErrorCount ?? null,
      timedOut: s.withDismissedResultsCount ?? null,
      failedToConnect: s.withFailedSessionStartCount ?? null,
    },
    acceptsResultsUntil: iso(stop.at) ?? (stop.raw ?? null),
    resultsDeletedAt: iso(del.at) ?? (del.raw ?? null),
    ...(x.hasExpiredResults ? { expired: true } : {}),
    columns: x.resultsFields && typeof x.resultsFields === 'object' ? Object.keys(x.resultsFields) : [],
  };
}

async function lastExecution(port: HuntingPort, smartViewId: string): Promise<Execution | null> {
  const r = await consoleCall('reading the Live Search status failed', () => port.call('LiveSearchQueryExecutions', 'getLastQueryExecution', { smartViewId }));
  const res = r?.result as { success?: boolean; data?: unknown } | Execution | null | undefined;
  if (!res || typeof res !== 'object') return null;
  if ('success' in res && res.success === false) throw new ToolError('console_error', 'the console refused the Live Search status read', true);
  const data = 'data' in res ? (res as { data?: unknown }).data : res;
  return data && typeof data === 'object' ? data as Execution : null;
}

const clipValue = (v: unknown): unknown => {
  if (v === null || v === undefined) return v;
  if (typeof v === 'number' || typeof v === 'boolean') return v;
  const t = typeof v === 'string' ? v : JSON.stringify(v);
  return t.length > 500 ? `${t.slice(0, 499)}…` : t;
};

/** One result row: host and endpointId, then the SQL's columns (from `data`; other keys when `data` is missing). */
export function liveRow(r: Record<string, unknown>): { row: Record<string, unknown>; shapeOk: boolean } {
  const ep = (r.endpoint && typeof r.endpoint === 'object' ? r.endpoint : {}) as Record<string, unknown>;
  const row: Record<string, unknown> = { host: typeof ep.name === 'string' ? ep.name : null, endpointId: typeof ep.id === 'string' ? ep.id : null };
  const data = r.data;
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    for (const [k, v] of Object.entries(data as Record<string, unknown>)) row[k] = clipValue(v);
    return { row, shapeOk: true };
  }
  for (const [k, v] of Object.entries(r)) if (!['endpoint', 'queryExecutionId', '_id'].includes(k)) row[k] = clipValue(v);
  return { row, shapeOk: false };
}

interface RowsRead { total: number; items: Array<Record<string, unknown>>; pagesRead: number; rawKeys?: string[]; error?: string }

/** Rows from `page` (1-based for the caller; the console counts from 0), at most `pages` pages, stopping at `deadline`. */
async function readRows(ctx: ToolContext, port: HuntingPort, queryExecutionId: string, page: number, limit: number, pages: number, deadline: number): Promise<RowsRead> {
  const items: Array<Record<string, unknown>> = [];
  let total = 0;
  let pagesRead = 0;
  let rawKeys: string[] | undefined;
  for (let p = page; p < page + pages; p++) {
    if (pagesRead > 0 && Date.now() > deadline) break;
    const r = await consoleCall('reading the Live Search results failed', () => port.call('LiveSearchResults', 'readRecords', { page: p - 1, limit, filter: [], queryExecutionId }));
    const res = r?.result as { success?: boolean; total?: unknown; data?: unknown } | null | undefined;
    if (!res || typeof res !== 'object' || res.success === false) throw new ToolError('console_error', 'the console answered the Live Search results read without rows', true);
    total = Number(res.total) || 0;
    const data = Array.isArray(res.data) ? res.data.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object') : [];
    pagesRead++;
    for (const d of data) {
      const { row, shapeOk } = liveRow(d);
      if (!shapeOk && !rawKeys) {
        rawKeys = Object.keys(d).slice(0, 30);
        mcpWarn(`Live Search: a result row has no data object (keys: ${safe(rawKeys.join(','), 300)}); its other keys are returned as columns (user ${safe(ctx.user.username, 100)})`);
        recordToolError('run_live_query', 'warn', 'unexpected_shape', `Live Search row without a data object (keys ${rawKeys.join(',')})`, ctx.user.username);
      }
      items.push(row);
    }
    if (data.length < limit || (p * limit) >= total) break;
  }
  return { total, items, pagesRead, ...(rawKeys ? { rawKeys } : {}) };
}

const METADATA_STATUS: Record<number, string> = { 0: 'pending', 1: 'delivered', 2: 'timed_out', 3: 'error', 4: 'not_delivered', 5: 'failed_to_connect' };

/** Per-endpoint status (inferred shape): read when some endpoint did not deliver. Best effort: an error is a note. */
async function readMetadata(ctx: ToolContext, port: HuntingPort, queryExecutionId: string): Promise<Record<string, unknown>> {
  try {
    const r = await port.call('LiveSearchResultsMetadata', 'readRecords', { page: 0, limit: 50, filter: [], queryExecutionId });
    const res = r?.result as { data?: unknown } | null | undefined;
    const data = Array.isArray(res?.data) ? res!.data as Array<Record<string, unknown>> : [];
    return {
      note: 'per-endpoint status (inferred from the console client; not yet seen live)',
      items: data.slice(0, 50).map(d => {
        const ep = (d.endpoint && typeof d.endpoint === 'object' ? d.endpoint : {}) as Record<string, unknown>;
        const status = typeof d.status === 'number' ? d.status : null;
        return {
          host: (typeof ep.name === 'string' ? ep.name : typeof d.endpoint === 'string' ? d.endpoint : null),
          status: status === null ? null : METADATA_STATUS[status] ?? `status_${status}`,
          error: typeof d.errorReason === 'string' ? clipValue(d.errorReason) : null,
          rowsSent: typeof d.sentRows === 'number' ? d.sentRows : null,
          rowsAvailable: typeof d.availableRows === 'number' ? d.availableRows : null,
        };
      }),
    };
  } catch (e) {
    const message = safe(e instanceof Error ? e.message : e, 300);
    mcpWarn(`tool run_live_query: the per-endpoint status could not be read: ${message} (user ${safe(ctx.user.username, 100)})`);
    recordToolError('run_live_query', 'warn', 'console_error', `per-endpoint status read failed: ${message}`, ctx.user.username);
    return { error: 'console_error', message };
  }
}

const sleep = (ms: number, signal: AbortSignal): Promise<void> => new Promise(resolve => {
  if (ms <= 0 || signal.aborted) return resolve();
  const t = setTimeout(resolve, ms);
  signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
});

/** Seconds a call may wait for endpoints: the request, bounded by the tool time limit minus room for the row reads. */
function waitBudgetSec(ctx: ToolContext, wanted: number): number {
  const room = Math.floor((ctx.deps.config.toolTimeoutMs - LIVE_TIMING.marginMs) / 1000);
  return Math.max(0, Math.min(wanted, room));
}

/**
 * Poll the run's status until it is finished, expired or the wait is over, then read the rows (when there are any)
 * and, for endpoints that did not deliver, their status. The answer always carries the ids and the `next` call.
 */
async function collect(ctx: ToolContext, port: HuntingPort, opts: { smartViewId: string | null; queryExecutionId: string | null; waitSec: number; page: number; limit: number; pages: number; started: number; expectExecutionId?: string | null }): Promise<Record<string, unknown>> {
  const hardDeadline = opts.started + ctx.deps.config.toolTimeoutMs - 3000;
  // The wait ends with the caller's wish or, at the latest, marginMs before the tool time limit (counted from the call's start)
  const waitUntil = Math.min(Date.now() + opts.waitSec * 1000, opts.started + ctx.deps.config.toolTimeoutMs - LIVE_TIMING.marginMs);
  let exec: Execution | null = null;
  if (opts.smartViewId) {
    // At least one status read; then every pollMs while the wait lasts (the console polls every 5 s)
    let polled = false;
    for (;;) {
      const delay = polled ? LIVE_TIMING.pollMs : opts.waitSec > 0 ? LIVE_TIMING.firstPollMs : 0;
      const canWait = Date.now() + delay <= waitUntil;
      if (polled && !canWait) break;
      if (canWait && delay > 0) {
        await sleep(delay, ctx.signal);
        if (ctx.signal.aborted) break;
      }
      exec = await lastExecution(port, opts.smartViewId);
      polled = true;
      const st = executionState(exec);
      if (st === 'finished' || st === 'expired' || opts.waitSec === 0) break;
    }
  }
  // A query_execution_id given with the run must be that run's execution (never another run's rows)
  if (opts.expectExecutionId && (!exec?._id || exec._id.toLowerCase() !== opts.expectExecutionId)) {
    mcpWarn(`tool get_live_query_results refused: queryExecutionId ${opts.expectExecutionId} does not belong to smartViewId ${opts.smartViewId} (user ${safe(ctx.user.username, 100)})`);
    throw new ToolError('not_found', 'no Live Search run with this id that you started through run_live_query', false);
  }
  const execId = exec?._id ?? opts.queryExecutionId;
  const state: LiveState | 'unknown' = opts.smartViewId ? executionState(exec) : 'unknown';
  const out: Record<string, unknown> = {
    smartViewId: opts.smartViewId,
    queryExecutionId: execId ?? null,
    status: opts.smartViewId ? executionView(exec) : { state: 'unknown', note: 'no smart_view_id given: rows only, no status' },
  };
  // Rows exist once the execution lists its columns (the console's own test), or when only the execution id is known
  const hasRows = !!execId && state !== 'expired' && (!opts.smartViewId || (exec?.resultsFields && typeof exec.resultsFields === 'object'));
  if (hasRows && Date.now() < hardDeadline) {
    const rows = await readRows(ctx, port, execId!, opts.page, opts.limit, opts.pages, hardDeadline);
    const offset = (opts.page - 1) * opts.limit;
    const lastPage = opts.page + rows.pagesRead - 1;
    const more = rows.total > offset + rows.items.length;
    out.rows = {
      total: rows.total, offset, returned: rows.items.length, truncated: more, next_offset: more ? offset + rows.items.length : null,
      ...(rows.rawKeys ? { shapeNote: `rows came without a data object; their keys (${rows.rawKeys.join(', ')}) are shown as columns` } : {}),
      items: rows.items,
    };
    if (more) out.nextPage = lastPage + 1;
  } else if (state === 'expired') {
    out.rows = { total: null, note: 'the results expired (the console keeps them 30 minutes): run the query again' };
  } else {
    out.rows = { total: null, note: state === 'finished' ? 'no endpoint returned rows' : 'no rows yet' };
  }
  const stats = exec?.endpointsStatistics;
  if (execId && state === 'finished' && stats && ((stats.withDeliveryErrorCount ?? 0) + (stats.withDismissedResultsCount ?? 0) + (stats.withFailedSessionStartCount ?? 0)) > 0 && Date.now() < hardDeadline) {
    out.endpointStatus = await readMetadata(ctx, port, execId);
  }
  const ref = opts.smartViewId ? `smart_view_id: "${opts.smartViewId}"` : `query_execution_id: "${execId}"`;
  if (state === 'in_progress' || state === 'not_started') {
    out.next = `get_live_query_results { ${ref}, wait_seconds: 30 } (endpoints have 2 minutes to answer; results are kept 30 minutes)`;
  } else if (typeof out.nextPage === 'number') {
    out.next = `get_live_query_results { ${ref}, page: ${out.nextPage as number} }`;
  }
  return out;
}

// ---------------------------------------------------------------- the built-in query library

export interface LibraryQuery { id: string; label: string; featured: boolean; os: string[]; sql: string; description: string; tables: string[] }

let libraryCache: { at: number; items: LibraryQuery[] } | null = null;
const LIBRARY_TTL_MS = 60 * 60_000;

export function resetLiveQueryLibrary(): void { libraryCache = null; }

function describeSql(sql: string): { description: string; tables: string[] } {
  const m = /^\s*\/\*([\s\S]*?)\*\//.exec(sql);
  const description = m ? m[1].replace(/\s+/g, ' ').trim() : '';
  let tables: string[] = [];
  try { tables = checkLiveSql(sql).tables; } catch { tables = [...new Set([...sql.matchAll(/\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*)/gi)].map(x => x[1].toLowerCase()))]; }
  return { description: description.length > 300 ? `${description.slice(0, 299)}…` : description, tables };
}

/** The console's built-in queries (Predefined + Featured) from LiveSearchSmartViews.readViews, cached one hour. */
async function library(port: HuntingPort): Promise<LibraryQuery[]> {
  if (libraryCache && Date.now() - libraryCache.at < LIBRARY_TTL_MS) return libraryCache.items;
  const r = await consoleCall('reading the Live Search query library failed', () => port.call('LiveSearchSmartViews', 'readViews', {}));
  const res = r?.result as unknown;
  const list = Array.isArray(res) ? res : Array.isArray((res as { data?: unknown })?.data) ? (res as { data: unknown[] }).data : [];
  const items: LibraryQuery[] = [];
  for (const v of list as Array<Record<string, unknown>>) {
    if (!v || typeof v !== 'object') continue;
    const category = v.category;
    if (category !== 'default' && category !== 'featured') continue;
    const sp = (v.specifics && typeof v.specifics === 'object' ? v.specifics : {}) as Record<string, unknown>;
    const sql = typeof sp.queryContent === 'string' ? sp.queryContent : '';
    const id = typeof v._id === 'string' ? v._id : '';
    if (!sql || !OBJECT_ID.test(id)) continue;
    const tf = (sp.targetFilters && typeof sp.targetFilters === 'object' ? sp.targetFilters : {}) as Record<string, unknown>;
    const os = Array.isArray(tf.operatingSystems) ? (tf.operatingSystems as unknown[]).map(o => OS_WORD[String(o)] ?? String(o)) : [];
    items.push({ id, label: String(v.label ?? ''), featured: category === 'featured', os, sql, ...describeSql(sql) });
  }
  if (!items.length) mcpWarn(`tool list_live_queries: LiveSearchSmartViews.readViews gave no built-in query (${list.length} view(s) read)`);
  libraryCache = { at: Date.now(), items };
  return items;
}

// ---------------------------------------------------------------- the tools

function assertEnabled(ctx: ToolContext): void {
  if (!ctx.deps.config.liveSearch?.enabled) throw new ToolError('disabled', 'Live Search is off on this server (MCP_LIVE_SEARCH_ENABLED is not true)', false);
}

interface Target { host: string; endpointId: string; online: boolean | null; dashboardUrl: string | null; consoleUrl: string | null }

/** Each reference → one inventory host with a 24-hex endpointId; unknown, ambiguous or id-less hosts refuse the run. */
async function resolveTargets(ctx: ToolContext, refs: string[], max: number): Promise<Target[]> {
  const cleaned = refs.map(r => String(r ?? '').trim());
  if (!cleaned.length || cleaned.some(r => !r)) throw new ToolError('invalid_argument', 'hosts needs 1 or more host names (never empty: an empty target is every endpoint)', false);
  if (cleaned.length > max) throw new ToolError('invalid_argument', `${cleaned.length} hosts: at most ${max} per run (MCP_LIVE_SEARCH_MAX_ENDPOINTS)`, false);
  if (!ctx.deps.inventory) throw new ToolError('unavailable', 'Live Search needs the host inventory (endpoint ids); it is not available on this server', false);
  const out: Target[] = [];
  for (const ref of cleaned) {
    const h = await resolveHostRef(ctx, ref);
    if (h.source !== 'inventory' || !h.endpointId || !OBJECT_ID.test(h.endpointId)) {
      throw new ToolError('invalid_argument', `host "${ref}" has no endpoint id in the inventory: it cannot be targeted`, false);
    }
    if (out.some(t => t.endpointId.toLowerCase() === h.endpointId!.toLowerCase())) continue;
    const found = await ctx.deps.inventory.store.lookup(h.endpointId).catch(() => null);
    const inv = found?.byId[0];
    out.push({ host: h.name, endpointId: h.endpointId.toLowerCase(), online: inv?.isOnline ?? null, dashboardUrl: h.dashboardUrl, consoleUrl: h.consoleUrl });
  }
  if (out.length > max) throw new ToolError('invalid_argument', `${out.length} endpoints: at most ${max} per run`, false);
  return out;
}

export const runLiveQuery = defineTool({
  name: 'run_live_query',
  title: 'Run a Live Search query ON endpoints',
  description: 'Runs one read-only osquery SELECT ON the named online endpoints (acts on them; audited). Prefer list_live_queries and query_id. '
    + 'Args: sql or query_id, hosts (1 to the server limit), wait_seconds, reason.',
  input: z.object({
    sql: z.string().max(MAX_SQL).optional().describe('One SELECT / WITH statement (osquery SQLite; edr_* tables have history). Use list_live_queries for tested ones.'),
    query_id: z.string().max(24).optional().describe('Id of a built-in query from list_live_queries (instead of sql).'),
    hosts: z.array(z.string().min(1).max(255)).min(1).max(50).describe('Host names, FQDNs, IPs or endpoint ids, resolved in the inventory; 1 to the server limit (default 5).'),
    wait_seconds: z.number().int().min(0).max(120).optional().describe('How long to wait for the endpoints (default 40, bounded by the tool time limit).'),
    reason: z.string().max(300).optional().describe('Why (kept in the audit trail).'),
    limit: z.number().int().optional().describe('Result rows per page, 1-50 (default 50).'),
  }),
  readOnly: false,
  // Conservative hint: it does not change endpoints, but it makes them work, so clients that confirm such tools ask a person first
  destructive: true,
  idempotent: false,
  role: 'user',
  limit: { min: 1, max: ROW_PAGE, default: ROW_PAGE },
  handler: async (ctx, args) => {
    const started = Date.now();
    assertEnabled(ctx);
    const cfg = ctx.deps.config.liveSearch;
    if ((args.sql ? 1 : 0) + (args.query_id ? 1 : 0) !== 1) throw new ToolError('invalid_argument', 'give exactly one of sql or query_id', false);
    if (args.query_id && !OBJECT_ID.test(args.query_id)) throw new ToolError('invalid_argument', 'query_id is the 24-hex id list_live_queries shows', false);
    const { port } = huntingOf(ctx);
    let source: Record<string, unknown> = { kind: 'sql' };
    let text = args.sql ?? '';
    if (args.query_id) {
      const q = (await library(port)).find(x => x.id.toLowerCase() === args.query_id!.toLowerCase());
      if (!q) throw new ToolError('not_found', `no built-in query ${args.query_id} (list_live_queries lists them)`, false);
      text = q.sql;
      source = { kind: 'built_in', id: q.id, label: q.label };
    }
    const checked = checkLiveSql(text);
    const targets = await resolveTargets(ctx, args.hosts, cfg.maxEndpoints);
    if (!ctx.deps.liveRuns || !ctx.deps.liveRunStore) throw new ToolError('unavailable', 'the Live Search run limit / run store is not wired on this server', false);
    if (!ctx.deps.audit) throw new ToolError('unavailable', 'no audit trail on this server: Live Search runs are refused', false);
    const company = await companyOf(port);
    // Checked before anything is counted or sent
    const body = liveRunRequest(company, targets.map(t => t.endpointId), checked.sql, cfg.maxEndpoints);
    // The limit is per token subject (uid), not the display name: counted here (concurrent calls) and from the audit
    // table (restarts, several instances)
    const key = ctx.user.uid || ctx.user.username;
    const limited = (wait: number): ToolError => new ToolError('rate_limited', `at most ${cfg.maxRunsPer10Min} Live Search runs per 10 minutes per user (MCP_LIVE_SEARCH_MAX_RUNS); retry in ${wait} s`, true, undefined, wait);
    const stored = (await ctx.deps.liveRunStore.requestedSince(new Date(Date.now() - 10 * 60_000).toISOString()))
      .filter(r => (r.uid ? r.uid === ctx.user.uid : r.username === ctx.user.username)).length;
    if (stored >= cfg.maxRunsPer10Min) throw limited(60);
    const wait = ctx.deps.liveRuns.take(key);
    if (wait) throw limited(wait);
    const sha = crypto.createHash('sha256').update(checked.sql, 'utf8').digest('hex');
    const subject = `mcp:live:${crypto.randomUUID()}`;
    const hosts = targets.map(t => t.host);
    const auditBase = {
      via: 'mcp', tool: 'run_live_query', hosts, endpointIds: targets.map(t => t.endpointId), sql_sha256: sha, sql_chars: checked.sql.length,
      ...(args.query_id ? { query_id: args.query_id } : {}), ...(ctx.user.uid ? { uid: ctx.user.uid } : {}),
    };
    try {
      await ctx.deps.audit(subject, 'mcp_live_search', ctx.user.username, {
        ...auditBase, phase: 'requested', sql: checked.sql.length > 4000 ? `${checked.sql.slice(0, 3999)}…` : checked.sql,
        ...(args.reason ? { reason: args.reason } : {}),
      });
    } catch (e) {
      const message = safe(e instanceof Error ? e.message : e, 300);
      mcpWarn(`tool run_live_query: the audit entry could not be written, run refused: ${message} (user ${safe(ctx.user.username, 100)})`);
      // Nothing was sent: the run does not count
      ctx.deps.liveRuns.release(key);
      throw new ToolError('audit_failed', 'the audit entry could not be written: the query was not run', true);
    }
    mcpInfo(`Live Search run by ${safe(ctx.user.username, 100)} on ${targets.length} endpoint(s) ${safe(hosts.join(','), 300)} (endpointIds ${targets.map(t => t.endpointId).join(',')}) sql sha256 ${sha.slice(0, 16)} (${checked.sql.length} chars): ${safe(checked.sql, 500)}`);
    let view: unknown;
    try {
      const r = await port.call('LiveSearchSmartViews', 'addRecentView', body);
      view = r?.result;
    } catch (e) {
      // The console answered with an exception: not run. Anything else (timeout, dropped connection): the console may
      // have started it, so the caller must not simply retry
      const definite = e instanceof RPCException;
      const message = safe(e instanceof Error ? e.message : e, 300);
      await ctx.deps.audit(subject, 'mcp_live_search', ctx.user.username, { ...auditBase, phase: definite ? 'failed' : 'unknown', code: definite ? 'console_error' : 'dispatch_unknown', error: message })
        .catch(err => mcpWarn(`tool run_live_query: the failure audit entry could not be written: ${safe(err instanceof Error ? err.message : err, 200)}`));
      if (!definite) {
        throw new ToolError('dispatch_unknown', `starting the Live Search query got no answer (${message}): it may have run. Check Incidents > Search > Live (Recent) in the console before running it again`, false);
      }
      throw await consoleCall('starting the Live Search query failed', () => Promise.reject(e)).catch(err => err);
    }
    const v = (view && typeof view === 'object' ? view : {}) as Record<string, unknown>;
    const smartViewId = typeof v._id === 'string' ? v._id : typeof (v.data as Record<string, unknown> | undefined)?._id === 'string' ? (v.data as Record<string, unknown>)._id as string : null;
    if (!smartViewId || !OBJECT_ID.test(smartViewId)) {
      shapeError(ctx, `LiveSearchSmartViews.addRecentView answered without a view id (keys: ${Object.keys(v).slice(0, 20).join(',')})`);
      await ctx.deps.audit(subject, 'mcp_live_search', ctx.user.username, { ...auditBase, phase: 'failed', code: 'unexpected_shape' }).catch(() => undefined);
      throw new ToolError('console_error', 'the console accepted the run but gave no view id: open Incidents > Search > Live in the console to see it', false);
    }
    // The sent event is also the run's ownership record (get_live_query_results): written inside the deadline below
    const sentAudit = ctx.deps.audit(subject, 'mcp_live_search', ctx.user.username, { ...auditBase, phase: 'sent', smartViewId })
      .catch(err => {
        mcpWarn(`tool run_live_query: the sent audit entry could not be written (get_live_query_results will not find the run): ${safe(err instanceof Error ? err.message : err, 200)}`);
        recordToolError('run_live_query', 'warn', 'audit_failed', 'the sent audit entry could not be written', ctx.user.username);
      });
    const offline = targets.filter(t => t.online === false).map(t => t.host);
    const warnings = [...checked.warnings, ...(offline.length ? [`offline in the inventory: ${offline.join(', ')} (an offline endpoint ends as failed to connect or timed out)`] : [])];
    // The run is sent: whatever happens next, the answer must carry its smartViewId (a lost id invites a second run).
    // A console read that hangs past the tool time limit is cut here, before the registry's own timeout.
    const idsOnly = (why: string): Record<string, unknown> => ({
      smartViewId, queryExecutionId: null, status: { state: 'unknown', note: why },
      next: `get_live_query_results { smart_view_id: "${smartViewId}", wait_seconds: 30 }`,
    });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cutoff = new Promise<Record<string, unknown>>(resolve => {
      timer = setTimeout(() => resolve(idsOnly('the status could not be read in time; the query was sent')), Math.max(0, started + ctx.deps.config.toolTimeoutMs - 2000 - Date.now()));
    });
    let collected: Record<string, unknown>;
    try {
      collected = await Promise.race([
        sentAudit.then(() => collect(ctx, port, { smartViewId, queryExecutionId: null, waitSec: waitBudgetSec(ctx, args.wait_seconds ?? DEFAULT_WAIT_SEC), page: 1, limit: args.limit as number, pages: RUN_ROW_PAGES, started })),
        cutoff,
      ]);
    } catch (e) {
      // A status or row read failed after the run was sent: report the run, with the error, instead of failing the call
      const message = safe(e instanceof Error ? e.message : e, 300);
      mcpWarn(`tool run_live_query: reading the run's status / rows failed after it was sent: ${message} (user ${safe(ctx.user.username, 100)})`);
      recordToolError('run_live_query', 'warn', e instanceof ToolError ? e.code : 'console_error', `status / rows read failed after the run was sent: ${message}`, ctx.user.username);
      collected = { ...idsOnly('the status could not be read; the query was sent'), error: e instanceof ToolError ? e.code : 'console_error', message };
    } finally {
      if (timer) clearTimeout(timer);
    }
    const out: Record<string, unknown> = {
      ran: true,
      actsOnEndpoints: 'this query was sent to the endpoints below; each one runs it (audited, also in the console\'s recent Live Search views)',
      source,
      targets,
      ...(warnings.length ? { warnings } : {}),
      ...collected,
      limits: 'each endpoint has 2 minutes and returns at most 1,000 rows; results are deleted after 30 minutes',
    };
    return fitBudget(out, ['rows'], () => `get_live_query_results { smart_view_id: "${smartViewId}", limit: 10 }`);
  },
});

function shapeError(ctx: ToolContext, what: string): void {
  mcpWarn(`tool run_live_query: ${what} (user ${safe(ctx.user.username, 100)})`);
  recordToolError('run_live_query', 'error', 'unexpected_shape', what, ctx.user.username);
}

export const getLiveQueryResults = defineTool({
  name: 'get_live_query_results',
  title: 'Live Search status and rows',
  description: 'Status and result rows of a Live Search run you started (the `next` of run_live_query). Read-only. Args: smart_view_id, page, limit, wait_seconds.',
  input: z.object({
    smart_view_id: z.string().max(24).describe('The run\'s smartViewId (from run_live_query).'),
    query_execution_id: z.string().max(24).optional().describe('Optional: the run\'s queryExecutionId, checked against the run.'),
    page: z.number().int().min(1).max(2000).optional().describe('Row page, from 1 (default 1).'),
    wait_seconds: z.number().int().min(0).max(120).optional().describe('Wait for the run to finish first (default 0).'),
    limit: z.number().int().optional().describe('Rows per page, 1-50 (default 50).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: ROW_PAGE, default: ROW_PAGE },
  handler: async (ctx, args) => {
    const started = Date.now();
    assertEnabled(ctx);
    const sv = args.smart_view_id?.trim().toLowerCase() || '';
    const qe = args.query_execution_id?.trim().toLowerCase() || null;
    for (const [name, v] of [['smart_view_id', sv], ['query_execution_id', qe]] as const) {
      if (v !== null && !OBJECT_ID.test(v)) throw new ToolError('invalid_argument', `${name} is a 24-hex id`, false);
    }
    // Only runs this user started through run_live_query (the audit table), unless an administrator asks. Unknown and
    // someone else's ids get the same answer: the existence of another person's run is not disclosed
    const notFound = (): ToolError => new ToolError('not_found', 'no Live Search run with this id that you started through run_live_query', false);
    if (!ctx.deps.liveRunStore) throw new ToolError('unavailable', 'the Live Search run store is not wired on this server', false);
    const owner = await ctx.deps.liveRunStore.owner(sv);
    const mine = !!owner && (owner.uid ? owner.uid === ctx.user.uid : owner.username === ctx.user.username);
    if (!mine && !ctx.isAdmin) {
      mcpWarn(`tool get_live_query_results refused: smartViewId ${sv} is ${owner ? 'another user\'s run' : 'not a run started through MCP'} (user ${safe(ctx.user.username, 100)})`);
      recordToolError('get_live_query_results', 'warn', 'not_found', owner ? 'another user\'s Live Search run requested' : 'unknown Live Search run requested', ctx.user.username);
      throw notFound();
    }
    const { port } = huntingOf(ctx);
    const page = args.page ?? 1;
    const out = await collect(ctx, port, { smartViewId: sv, queryExecutionId: null, waitSec: waitBudgetSec(ctx, args.wait_seconds ?? 0), page, limit: args.limit as number, pages: 1, started, expectExecutionId: qe });
    return fitBudget(out, ['rows'], () => `get_live_query_results with the same id, page ${page} and limit 10`);
  },
});

export const listLiveQueries = defineTool({
  name: 'list_live_queries',
  title: 'Built-in Live Search queries',
  description: 'The console\'s built-in Live Search queries (tested SQL and tables). Read-only. Args: query (text), os, featured, id (one query with its SQL), offset, limit.',
  input: z.object({
    query: z.string().max(200).optional().describe('Text in the name, description, tables or SQL (e.g. rdp, scheduled, edr_process_create).'),
    os: z.enum(['windows', 'linux', 'macos']).optional().describe('Only queries for this OS.'),
    featured: z.boolean().optional().describe('Only the console\'s featured queries.'),
    id: z.string().max(24).optional().describe('One query by id: with its full SQL.'),
    offset: z.number().int().min(0).max(1000).optional().describe('First row (next_offset of the previous answer).'),
    limit: z.number().int().optional().describe('Rows, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    assertEnabled(ctx);
    const { port } = huntingOf(ctx);
    const all = await library(port);
    if (args.id) {
      const q = all.find(x => x.id.toLowerCase() === args.id!.trim().toLowerCase());
      if (!q) throw new ToolError('not_found', `no built-in query ${args.id}`, false);
      return { ...q, sql: q.sql.length > 8000 ? `${q.sql.slice(0, 7999)}…` : q.sql, run: `run_live_query { query_id: "${q.id}", hosts: ["<host>"] }` };
    }
    const text = args.query?.trim().toLowerCase();
    const hits = all.filter(q => (!args.os || q.os.includes(args.os)) && (!args.featured || q.featured)
      && (!text || `${q.label} ${q.description} ${q.tables.join(' ')} ${q.sql}`.toLowerCase().includes(text)));
    hits.sort((a, b) => Number(b.featured) - Number(a.featured) || a.label.localeCompare(b.label));
    const offset = args.offset ?? 0;
    const limit = args.limit as number;
    const page = hits.slice(offset, offset + limit).map(q => ({ id: q.id, label: q.label, featured: q.featured, os: q.os, tables: q.tables, description: q.description }));
    const more = hits.length > offset + page.length;
    const out: Record<string, unknown> = {
      libraryQueries: all.length,
      queries: { total: hits.length, offset, returned: page.length, truncated: more, next_offset: more ? offset + page.length : null, items: page },
      howToUse: 'list_live_queries { id } shows the SQL; run_live_query { query_id, hosts } runs it on the named endpoints',
      ...(more ? { next: `list_live_queries with the same arguments and offset ${offset + page.length}` } : {}),
    };
    return fitBudget(out, ['queries'], () => 'list_live_queries with a narrower query');
  },
});
