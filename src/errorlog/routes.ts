/**
 * Error log API, mounted by registerDashboard next to the rest of /dashboard/api (same-origin check,
 * Authentik identity headers, DASHBOARD_USER_GROUP):
 *   /dashboard/api/errors          admins only (DASHBOARD_ADMIN_GROUP; direct access counts as admin)
 *   /dashboard/api/client-errors   any dashboard user: the dashboard pages report their own errors
 * The raw /api/* routes carry no per-user checks (Traefik protects the service); the error log holds
 * user names and request paths, so it lives under the admin-gated dashboard API instead.
 */
import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { actorName, authentikMiddleware, currentUser, requireAdmin, requireUserGroup } from '../dashboard/authentik.js';
import { sameOriginOnly } from '../dashboard/routes.js';
import { RateLimiter } from '../diagnostics/security.js';
import { normalizePath } from './fingerprint.js';
import { errorLog, type ErrorRecorder } from './recorder.js';
import {
  SEVERITIES, SORTS, SOURCES, STATES, type ErrorGroup, type ErrorLogStore, type GroupState, type ListFilters, type Severity,
} from './store.js';

export const EXPORT_FORMAT = 'bdhelper-error-log';
export const EXPORT_VERSION = 1;
export const CLIENT_KINDS = ['error', 'unhandledrejection', 'fetch', 'console'] as const;
/** Reads wait at most this long for the pending events to be written (else they answer what is stored). */
const READ_FLUSH_WAIT_MS = 1000;
const ID_RE = /^[0-9a-f]{24}$/;

export interface ErrorLogRouteDeps {
  /** The store the recorder writes to (null while it is not open: 503). */
  store: () => ErrorLogStore | null;
  recorder?: ErrorRecorder;
  /** POST /client-errors per user (default 30 per 10 minutes). */
  clientRateLimit?: { max: number; windowMs: number };
  /** POST /client-errors for all users together (default 200 per 10 minutes). */
  clientGlobalRateLimit?: { max: number; windowMs: number };
}

class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string) {
    super(message);
  }
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof ApiError) {
    res.status(err.status).json({ error: err.message, ...(err.code ? { code: err.code } : {}) });
    return;
  }
  const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status: unknown }).status) : 500;
  if (status === 400 || status === 413 || status === 415) {
    res.status(status).json({ error: status === 413 ? 'Request body too large' : 'Invalid request body' });
    return;
  }
  console.error(`[errorlog] internal error: ${err instanceof Error ? err.message : String(err)}`);
  res.status(500).json({ error: 'Internal error' });
}

function common(limit: string): RequestHandler[] {
  return [
    (_req, res, next) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      next();
    },
    sameOriginOnly,
    authentikMiddleware,
    requireUserGroup(),
    express.json({ limit }),
  ];
}

const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '');

function intParam(v: unknown, def: number, min: number, max: number): number {
  const n = typeof v === 'string' ? parseInt(v, 10) : NaN;
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(n, min), max);
}

/** ISO date-time, or a relative age (`7d`, `12h`, `30m`) counted back from now. */
export function parseWhen(v: unknown, name: string, now: number = Date.now()): string | undefined {
  const s = str(v);
  if (!s) return undefined;
  const rel = /^(\d{1,5})([dhm])$/.exec(s);
  if (rel) return new Date(now - Number(rel[1]) * ({ d: 86_400_000, h: 3_600_000, m: 60_000 } as const)[rel[2] as 'd' | 'h' | 'm']).toISOString();
  const t = Date.parse(s);
  if (!/^\d{4}-\d{2}-\d{2}/.test(s) || Number.isNaN(t)) throw new ApiError(400, `${name} must be an ISO date-time or an age such as 7d, 12h, 30m`, 'invalid_filter');
  return new Date(t).toISOString();
}

function listParam<T extends string>(v: unknown, allowed: readonly T[], name: string, def: T[] | undefined): T[] | undefined {
  const s = str(v);
  if (!s) return def;
  if (s === 'all') return undefined;
  const parts = s.split(',').map(x => x.trim()).filter(Boolean);
  const bad = parts.filter(p => !(allowed as readonly string[]).includes(p));
  if (bad.length) throw new ApiError(400, `${name} must be all or a comma-separated list of ${allowed.join(', ')}`, 'invalid_filter');
  return parts as T[];
}

/** The filters of GET /errors and /errors/export (export defaults to everything). */
export function parseFilters(q: Record<string, unknown>, defaults: { severities?: Severity[] } = {}): ListFilters & { sort: typeof SORTS[number]; dir: 'asc' | 'desc' } {
  const qtext = str(q.q);
  if (qtext.length > 200) throw new ApiError(400, 'q must be at most 200 characters', 'invalid_filter');
  const sort = str(q.sort) || 'last_seen';
  if (!(SORTS as readonly string[]).includes(sort)) throw new ApiError(400, `sort must be one of ${SORTS.join(', ')}`, 'invalid_filter');
  const dir = str(q.dir) === 'asc' ? 'asc' : 'desc';
  return {
    since: parseWhen(q.since, 'since'),
    until: parseWhen(q.until, 'until'),
    // Sources are open-ended (a new source must stay filterable), only their shape is checked
    sources: (() => {
      const s = str(q.source);
      if (!s || s === 'all') return undefined;
      const parts = s.split(',').map(x => x.trim()).filter(Boolean);
      if (parts.some(p => !/^[a-z][a-z0-9_-]{0,29}$/.test(p))) throw new ApiError(400, `source must be all or a comma-separated list such as ${SOURCES.join(', ')}`, 'invalid_filter');
      return parts;
    })(),
    severities: listParam(q.severity, SEVERITIES, 'severity', defaults.severities),
    states: listParam(q.state, STATES, 'state', undefined),
    minCount: intParam(q.min_count, 0, 0, 1_000_000_000),
    q: qtext || undefined,
    sort: sort as typeof SORTS[number],
    dir,
  };
}

function filtersEcho(f: ListFilters & { sort: string; dir: string }): Record<string, unknown> {
  return {
    since: f.since ?? null, until: f.until ?? null, source: f.sources ?? 'all', severity: f.severities ?? 'all',
    state: f.states ?? 'all', min_count: f.minCount ?? 0, q: f.q ?? null, sort: f.sort, dir: f.dir,
  };
}

/** CSV cell: quoted, and a leading = + - @ neutralised (spreadsheet formula injection). */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

const CSV_COLUMNS: Array<[string, (g: ErrorGroup) => unknown]> = [
  ['id', g => g.id], ['source', g => g.source], ['severity', g => g.severity], ['state', g => g.state], ['count', g => g.count],
  ['first_seen', g => g.firstSeen], ['last_seen', g => g.lastSeen], ['first_version', g => g.firstVersion], ['last_version', g => g.lastVersion],
  ['kind', g => g.kind], ['route', g => g.route], ['status', g => g.status], ['title', g => g.title], ['pattern', g => g.pattern],
  ['resolved_version', g => g.resolvedVersion], ['reopened_version', g => g.reopenedVersion], ['note', g => g.note],
];

/** Admin API: list, one group with its samples, export, state changes, delete / purge. */
export function createErrorLogRouter(deps: ErrorLogRouteDeps): express.Router {
  const recorder = deps.recorder ?? errorLog;
  /** Pending events written first, bounded: a slow disk never holds an admin read for long. */
  const settle = (): Promise<void> => new Promise<void>(resolve => {
    const t = setTimeout(resolve, READ_FLUSH_WAIT_MS);
    t.unref?.();
    recorder.flush().then(() => { clearTimeout(t); resolve(); }, () => { clearTimeout(t); resolve(); });
  });
  const r = express.Router();
  for (const m of common('4kb')) r.use(m);
  r.use(requireAdmin());
  const storeOf = async (): Promise<ErrorLogStore> => {
    const s = deps.store();
    if (!s || s.isClosed) throw new ApiError(503, 'The error log is not available (its database did not open; see the service log)', 'error_log_unavailable');
    await s.ready;
    return s;
  };
  const limitsOf = (s: ErrorLogStore) => ({ maxGroups: s.limits.maxGroups, maxSamples: s.limits.maxSamples, retentionDays: s.limits.retentionDays });

  /**
   * @swagger
   * components:
   *   schemas:
   *     DashboardErrorGroup:
   *       type: object
   *       description: "One distinct error (one fingerprint: source + kind + route + status + the message with ids, numbers, timestamps, host names and paths replaced by placeholders)."
   *       properties:
   *         id: { type: string, description: 24 hex characters (the fingerprint) }
   *         source: { type: string, description: "http, console, process, job, inventory, mail, login or client" }
   *         severity: { type: string, enum: [error, warn, info] }
   *         kind: { type: string, nullable: true, description: "HTTP method, job error class, inventory lane, console tag, browser error kind, ..." }
   *         route: { type: string, nullable: true, description: Route pattern or page }
   *         status: { type: integer, nullable: true, description: HTTP status }
   *         pattern: { type: string, description: The normalised message (the grouping text) }
   *         title: { type: string, description: The first occurrence's message (redacted) }
   *         count: { type: integer }
   *         firstSeen: { type: string, format: date-time }
   *         lastSeen: { type: string, format: date-time }
   *         firstVersion: { type: string }
   *         lastVersion: { type: string }
   *         state: { type: string, enum: [open, acknowledged, resolved] }
   *         stateAt: { type: string, format: date-time, nullable: true }
   *         stateBy: { type: string, nullable: true }
   *         note: { type: string, nullable: true }
   *         resolvedVersion: { type: string, nullable: true }
   *         reopenedAt: { type: string, format: date-time, nullable: true, description: When a resolved error occurred again }
   *         reopenedVersion: { type: string, nullable: true, description: The version it occurred again in }
   *         reopenCount: { type: integer }
   *         sampleCount: { type: integer }
   *     DashboardErrorSample:
   *       type: object
   *       properties:
   *         at: { type: string, format: date-time }
   *         message: { type: string, description: Full message (redacted, capped) }
   *         context: { type: object, nullable: true, description: "Structured fields of the occurrence (method, path, user, durationMs, jobId, host, errorClass, ...; redacted)" }
   *         stack: { type: string, nullable: true }
   *         version: { type: string }
   *         commit: { type: string, nullable: true }
   *     DashboardErrorSummary:
   *       type: object
   *       properties:
   *         groups: { type: integer }
   *         occurrences: { type: integer }
   *         firstSeen: { type: string, format: date-time, nullable: true }
   *         lastSeen: { type: string, format: date-time, nullable: true }
   *         bySource: { type: object, additionalProperties: { type: integer } }
   *         bySeverity: { type: object, additionalProperties: { type: integer } }
   *         byState: { type: object, additionalProperties: { type: integer } }
   *         versions: { type: array, items: { type: string }, description: App versions seen, oldest first }
   * /dashboard/api/errors:
   *   get:
   *     summary: Error log, one row per distinct error (admin group only)
   *     description: "Admin group only (DASHBOARD_ADMIN_GROUP; direct access counts as admin). Every HTTP error response, console warning/error, uncaught exception, failed queue attempt, failed inventory lane, failed mail and failed console login of the service, plus errors the dashboard pages report, grouped by fingerprint with count, first/last seen and the versions seen. Default severity error,warn (the info level holds expected 401/403/404/405 answers). since/until take an ISO date-time or an age such as 7d. Bounded by ERROR_LOG_MAX_GROUPS, ERROR_LOG_MAX_SAMPLES and ERROR_LOG_RETENTION_DAYS."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: since, schema: { type: string }, description: "Last seen at or after (ISO date-time or 7d / 12h / 30m)" }
   *       - { in: query, name: until, schema: { type: string }, description: "First seen at or before" }
   *       - { in: query, name: source, schema: { type: string }, description: "all or comma-separated: http, console, process, job, inventory, mail, login, client" }
   *       - { in: query, name: severity, schema: { type: string, default: 'error,warn' }, description: "all or comma-separated: error, warn, info" }
   *       - { in: query, name: state, schema: { type: string, default: all }, description: "all or comma-separated: open, acknowledged, resolved" }
   *       - { in: query, name: min_count, schema: { type: integer, minimum: 0 } }
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 }, description: "Text in the message, route, kind or source, or a group id" }
   *       - { in: query, name: sort, schema: { type: string, enum: [last_seen, count, first_seen], default: last_seen } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc], default: desc } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 200, default: 50 } }
   *     responses:
   *       200:
   *         description: One page of groups, the summary of the filtered set and the store limits
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 filters: { type: object }
   *                 summary: { $ref: '#/components/schemas/DashboardErrorSummary' }
   *                 limits: { type: object, properties: { maxGroups: { type: integer }, maxSamples: { type: integer }, retentionDays: { type: integer } } }
   *                 recorder: { type: object, description: "Counters of this process: recorded, dropped (queue full or write failed), shed (browser reports refused by the rate limits), pending, writeFailures, lastWriteError" }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardErrorGroup' } }
   *       400: { description: "Invalid filter (code invalid_filter)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       503: { description: "The error log database is not open (code error_log_unavailable)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *   delete:
   *     summary: Purge groups by state (admin group only)
   *     description: "Deletes every group in the given state(s) (state is required: resolved, acknowledged, open, a comma-separated list, or all), optionally only those last seen before `before`. The deletion is logged to the console."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: state, required: true, schema: { type: string }, description: "all or comma-separated: open, acknowledged, resolved" }
   *       - { in: query, name: before, schema: { type: string }, description: "Only groups last seen before (ISO date-time or 30d)" }
   *     responses:
   *       200: { description: "{ deleted: n }", content: { application/json: { schema: { type: object, properties: { deleted: { type: integer } } } } } }
   *       400: { description: "Missing or invalid state / before (code invalid_filter)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       503: { description: "The error log database is not open (code error_log_unavailable)" }
   */
  r.get('/', wrap(async (req, res) => {
    const store = await storeOf();
    const f = parseFilters(req.query as Record<string, unknown>, { severities: ['error', 'warn'] });
    const page = intParam(req.query.page, 1, 1, 100000);
    const perPage = intParam(req.query.per_page, 50, 1, 200);
    await settle();
    const [{ rows, total }, summary] = await Promise.all([
      store.list({ ...f, limit: perPage, offset: (page - 1) * perPage }),
      store.summary(f),
    ]);
    res.json({
      meta: { total, page, per_page: perPage, total_pages: Math.max(Math.ceil(total / perPage), 1) },
      filters: filtersEcho(f), summary, limits: limitsOf(store), recorder: recorder.stats(), data: rows,
    });
  }));

  r.delete('/', wrap(async (req, res) => {
    const store = await storeOf();
    const raw = str(req.query.state);
    if (!raw) throw new ApiError(400, 'state is required (resolved, acknowledged, open, a comma-separated list, or all)', 'invalid_filter');
    const states = listParam(raw, STATES, 'state', undefined);
    const before = parseWhen(req.query.before, 'before');
    await settle();
    const deleted = await store.purge({ states, before });
    const user = currentUser(res);
    console.log(`[errorlog] ${actorName(user)} purged ${deleted} error group(s) (state ${raw}${before ? `, last seen before ${before}` : ''})`);
    res.json({ deleted });
  }));

  /**
   * @swagger
   * /dashboard/api/errors/export:
   *   get:
   *     summary: Export the error log as one document (admin group only)
   *     description: "Everything needed to hand the collected errors to a developer or paste them into an issue: format bdhelper-error-log version 1, the build that produced it, the version range and time range covered, totals per source / severity / state, the store limits and every matching group with its samples (newest first). format=ndjson writes the same as one header line plus one line per group; format=csv one row per group without samples. Same filters as GET /dashboard/api/errors, but every severity and state by default. Sent as an attachment (bdhelper-errors-<time>.<ext>)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: format, schema: { type: string, enum: [json, ndjson, csv], default: json } }
   *       - { in: query, name: since, schema: { type: string } }
   *       - { in: query, name: until, schema: { type: string } }
   *       - { in: query, name: source, schema: { type: string } }
   *       - { in: query, name: severity, schema: { type: string, default: all } }
   *       - { in: query, name: state, schema: { type: string, default: all } }
   *       - { in: query, name: min_count, schema: { type: integer, minimum: 0 } }
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 } }
   *       - { in: query, name: sort, schema: { type: string, enum: [last_seen, count, first_seen], default: last_seen } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc], default: desc } }
   *     responses:
   *       200:
   *         description: The export
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 format: { type: string, enum: [bdhelper-error-log] }
   *                 version: { type: integer }
   *                 generatedAt: { type: string, format: date-time }
   *                 build: { type: object, properties: { version: { type: string }, commit: { type: string, nullable: true } } }
   *                 filters: { type: object }
   *                 range: { type: object, properties: { firstSeen: { type: string, nullable: true }, lastSeen: { type: string, nullable: true } } }
   *                 versions: { type: object, properties: { first: { type: string, nullable: true }, last: { type: string, nullable: true }, seen: { type: array, items: { type: string } } } }
   *                 totals: { $ref: '#/components/schemas/DashboardErrorSummary' }
   *                 limits: { type: object }
   *                 recorder: { type: object }
   *                 groups:
   *                   type: array
   *                   items:
   *                     allOf:
   *                       - $ref: '#/components/schemas/DashboardErrorGroup'
   *                       - type: object
   *                         properties:
   *                           samples: { type: array, items: { $ref: '#/components/schemas/DashboardErrorSample' } }
   *           application/x-ndjson: { schema: { type: string } }
   *           text/csv: { schema: { type: string } }
   *       400: { description: "Invalid filter or format (code invalid_filter)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       503: { description: "The error log database is not open (code error_log_unavailable)" }
   */
  r.get('/export', wrap(async (req, res) => {
    const store = await storeOf();
    const format = str(req.query.format) || 'json';
    if (!['json', 'ndjson', 'csv'].includes(format)) throw new ApiError(400, 'format must be json, ndjson or csv', 'invalid_filter');
    const f = parseFilters(req.query as Record<string, unknown>);
    await settle();
    const rows: ErrorGroup[] = [];
    for (let offset = 0; ; offset += 500) {
      const page = await store.list({ ...f, limit: 500, offset });
      rows.push(...page.rows);
      if (page.rows.length < 500) break;
    }
    const summary = await store.summary(f);
    const now = new Date();
    const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
    const user = currentUser(res);
    console.log(`[errorlog] ${actorName(user)} exported ${rows.length} error group(s) as ${format}`);
    const ext = format === 'ndjson' ? 'ndjson' : format;
    res.setHeader('Content-Disposition', `attachment; filename="bdhelper-errors-${stamp}.${ext}"`);
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      const lines = [CSV_COLUMNS.map(([h]) => h).join(','), ...rows.map(g => CSV_COLUMNS.map(([, fn]) => csvCell(fn(g))).join(','))];
      res.send(`${lines.join('\r\n')}\r\n`);
      return;
    }
    const samples = await store.samplesFor(rows.map(g => g.id));
    const build = recorder.version();
    const header = {
      format: EXPORT_FORMAT, version: EXPORT_VERSION, generatedAt: now.toISOString(), build,
      filters: filtersEcho(f),
      range: { firstSeen: summary.firstSeen, lastSeen: summary.lastSeen },
      versions: { first: summary.versions[0] ?? null, last: summary.versions[summary.versions.length - 1] ?? null, seen: summary.versions },
      totals: summary, limits: limitsOf(store), recorder: recorder.stats(),
    };
    const groups = rows.map(g => ({ ...g, samples: samples.get(g.id) ?? [] }));
    if (format === 'ndjson') {
      res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
      res.send(`${[JSON.stringify({ type: 'header', ...header }), ...groups.map(g => JSON.stringify({ type: 'group', ...g }))].join('\n')}\n`);
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(`${JSON.stringify({ ...header, groups }, null, 2)}\n`);
  }));

  /**
   * @swagger
   * /dashboard/api/errors/{id}:
   *   get:
   *     summary: One error group with its samples (admin group only)
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f]{24}$' } }
   *     responses:
   *       200:
   *         description: The group and its recent occurrences, newest first
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/DashboardErrorGroup'
   *                 - type: object
   *                   properties:
   *                     samples: { type: array, items: { $ref: '#/components/schemas/DashboardErrorSample' } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       404: { description: "No such group (deleted, pruned, or a malformed id)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *   patch:
   *     summary: Acknowledge, resolve or reopen an error group (admin group only)
   *     description: "state open, acknowledged or resolved, with an optional note (null clears it, absent keeps it). A resolved group reopens by itself when the error occurs again, with the version it occurred in (reopenedVersion)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f]{24}$' } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [state]
   *             properties:
   *               state: { type: string, enum: [open, acknowledged, resolved] }
   *               note: { type: string, nullable: true, maxLength: 500 }
   *     responses:
   *       200: { description: The updated group, content: { application/json: { schema: { $ref: '#/components/schemas/DashboardErrorGroup' } } } }
   *       400: { description: "Invalid state or note (code invalid_state)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       404: { description: No such group }
   *   delete:
   *     summary: Delete one error group and its samples (admin group only)
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f]{24}$' } }
   *     responses:
   *       200: { description: "{ deleted: true }" }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       404: { description: No such group }
   */
  r.get('/:id', wrap(async (req, res) => {
    const store = await storeOf();
    const id = String(req.params.id);
    if (!ID_RE.test(id)) throw new ApiError(404, 'Error group not found');
    await settle();
    const g = await store.get(id);
    if (!g) throw new ApiError(404, 'Error group not found');
    res.json(g);
  }));

  r.patch('/:id', wrap(async (req, res) => {
    const store = await storeOf();
    const id = String(req.params.id);
    if (!ID_RE.test(id)) throw new ApiError(404, 'Error group not found');
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { state?: unknown; note?: unknown };
    if (typeof body.state !== 'string' || !(STATES as readonly string[]).includes(body.state)) {
      throw new ApiError(400, `state must be one of ${STATES.join(', ')}`, 'invalid_state');
    }
    if (body.note !== undefined && body.note !== null && (typeof body.note !== 'string' || body.note.length > 500)) {
      throw new ApiError(400, 'note must be a string of at most 500 characters, or null', 'invalid_state');
    }
    const user = currentUser(res);
    const by = actorName(user);
    const note = body.note === undefined ? undefined : body.note === null ? null : String(body.note).trim() || null;
    await settle();
    if (!(await store.setState(id, body.state as GroupState, by, recorder.version().version, note))) throw new ApiError(404, 'Error group not found');
    const g = await store.get(id);
    if (!g) throw new ApiError(404, 'Error group not found');
    res.json(Object.fromEntries(Object.entries(g).filter(([k]) => k !== 'samples')));
  }));

  r.delete('/:id', wrap(async (req, res) => {
    const store = await storeOf();
    const id = String(req.params.id);
    if (!ID_RE.test(id)) throw new ApiError(404, 'Error group not found');
    await settle();
    if (!(await store.delete(id))) throw new ApiError(404, 'Error group not found');
    res.json({ deleted: true });
  }));

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });
  r.use(errorHandler);
  return r;
}

/** Only the path of a page / script / API URL the browser reports (no origin, query or fragment). */
export function pathOnly(v: unknown, max = 200): string | null {
  const s = str(v);
  if (!s) return null;
  let p = s;
  try { p = new URL(s, 'http://x.invalid').pathname; } catch { p = s.split(/[?#]/)[0]; }
  return p.slice(0, max) || null;
}

/** POST /client-errors: the dashboard pages' window.onerror / unhandledrejection / fetch failures. */
export function createClientErrorRouter(deps: ErrorLogRouteDeps): express.Router {
  const recorder = deps.recorder ?? errorLog;
  const limiter = new RateLimiter(deps.clientRateLimit?.max ?? 30, deps.clientRateLimit?.windowMs ?? 10 * 60_000);
  const globalLimiter = new RateLimiter(deps.clientGlobalRateLimit?.max ?? 200, deps.clientGlobalRateLimit?.windowMs ?? 10 * 60_000);
  const r = express.Router();
  for (const m of common('8kb')) r.use(m);

  /**
   * @swagger
   * /dashboard/api/client-errors:
   *   post:
   *     summary: Report a browser-side error of a dashboard page (any dashboard user)
   *     description: "The dashboard pages call this from window.onerror, unhandledrejection and the failure paths of their API helpers. The user is taken from the Authentik headers, never from the body; URLs are reduced to their path. Body at most 8 KB, message 1000 and stack 2000 characters (longer is cut). Rate limited per user (default 30 per 10 minutes) and for all users together (200 per 10 minutes); 429 with Retry-After, counted as shed in the list and the export. Source (client), severity (at most warn: script errors warn, API failures info), user, version and time are assigned by the server; other fields of the wrong type are refused (400). The messages are grouped harder (quoted strings and words with digits replaced) and browser groups have their own small quota (a tenth of ERROR_LOG_MAX_GROUPS, at most 200), evicted only among themselves, so reports never push server-side errors out. Stored in the error log (source client, admins read it at /dashboard/api/errors)."
   *     tags:
   *       - Dashboard
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [kind, message]
   *             properties:
   *               kind: { type: string, enum: [error, unhandledrejection, fetch, console] }
   *               message: { type: string, maxLength: 1000 }
   *               stack: { type: string, maxLength: 2000 }
   *               page: { type: string, description: Page URL or path (only the path is kept) }
   *               script: { type: string, description: Script URL of window.onerror (only the path is kept) }
   *               line: { type: integer }
   *               col: { type: integer }
   *               api: { type: string, description: "fetch: the API path that failed (only the path is kept)" }
   *               method: { type: string }
   *               status: { type: integer, description: "fetch: the HTTP status, absent when there was no answer" }
   *     responses:
   *       204: { description: Recorded }
   *       400: { description: "Missing or invalid kind / message (code invalid_report)", content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       413: { description: Body larger than 8 KB }
   *       429:
   *         description: "Too many reports (code rate_limited); Retry-After header"
   *         headers:
   *           Retry-After: { schema: { type: integer } }
   */
  r.post('/', (req, res, next) => {
    try {
      const body = (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {}) as Record<string, unknown>;
      const kind = str(body.kind);
      if (!(CLIENT_KINDS as readonly string[]).includes(kind)) throw new ApiError(400, `kind must be one of ${CLIENT_KINDS.join(', ')}`, 'invalid_report');
      if (typeof body.message !== 'string' || !body.message.trim()) throw new ApiError(400, 'message is required', 'invalid_report');
      // Every other field has one type or is absent; source, severity, user, version and time are never read from the body
      for (const k of ['stack', 'page', 'script', 'api', 'method']) {
        if (body[k] !== undefined && body[k] !== null && typeof body[k] !== 'string') throw new ApiError(400, `${k} must be a string`, 'invalid_report');
      }
      for (const k of ['line', 'col', 'status']) {
        if (body[k] !== undefined && body[k] !== null && (typeof body[k] !== 'number' || !Number.isFinite(body[k]))) throw new ApiError(400, `${k} must be a number`, 'invalid_report');
      }
      const user = currentUser(res);
      const who = actorName(user);
      const wait = limiter.check(user ? `u:${user.username}` : `ip:${req.ip || 'unknown'}`);
      const waitAll = wait > 0 ? 0 : globalLimiter.check('all');
      if (wait > 0 || waitAll > 0) {
        recorder.shed++;
        res.setHeader('Retry-After', String(Math.ceil(Math.max(wait, waitAll) / 1000)));
        throw new ApiError(429, 'Too many error reports: try again later', 'rate_limited');
      }
      const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null);
      const status = num(body.status);
      const page = pathOnly(body.page) ?? '/dashboard/';
      const method = str(body.method).toUpperCase().replace(/[^A-Z]/g, '').slice(0, 10) || null;
      const api = pathOnly(body.api);
      // Untrusted reports stay below server-side errors: at most warn (script errors), API failures info
      const severity = kind === 'error' || kind === 'unhandledrejection' ? 'warn' : 'info';
      const ua = req.get('user-agent') || '';
      recorder.record({
        source: 'client', severity, kind,
        // fetch failures group by the API route that failed, page errors by the page
        route: kind === 'fetch' && api ? `${method ?? 'GET'} ${normalizePath(api)}` : normalizePath(page),
        status,
        message: body.message.slice(0, 1000),
        stack: typeof body.stack === 'string' ? body.stack.slice(0, 2000) : null,
        context: {
          user: who, page,
          ...(pathOnly(body.script) ? { script: pathOnly(body.script) } : {}),
          ...(num(body.line) !== null ? { line: num(body.line) } : {}),
          ...(num(body.col) !== null ? { col: num(body.col) } : {}),
          ...(api ? { api } : {}), ...(method ? { method } : {}), ...(status !== null ? { status } : {}),
          ...(ua ? { userAgent: ua.slice(0, 200) } : {}),
        },
      });
      res.status(204).end();
    } catch (e) {
      next(e);
    }
  });

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });
  r.use(errorHandler);
  return r;
}
