/**
 * /dashboard/api/quarantine: the Quarantine tab's API, a thin layer over the console's quarantine flow
 * (QuarantineService / the EDRClient methods behind /api/quarantine) that adds the Authentik user-group
 * check, same-origin protection, the audit trail (one event per retrieval request and per download, on
 * the Audit tab) and the console error mapping of the /api routes (502 / 503 bodies of route-errors.ts).
 *
 * Listing and downloading only: restore, delete and exclusions are deliberately not offered here.
 * A quarantined file is live malware: it only ever leaves inside a password-protected ZIP.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { authentikMiddleware, requireUserGroup } from './authentik.js';
import { downloadSignal, sameOriginOnly } from './routes.js';
import type { DashboardStore } from './store.js';
import { QuarantineService, type QuarantineConsole } from './quarantine.js';
import { knownErrorResponse, isRpcError } from '../server/route-errors.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { scrubPaths } from '../queue/job-log.js';
import { readDownloadArchivePassword } from '../server/config.js';
import { dashboardActor, isServiceError, serviceErrorBody } from '../services/actor.js';
import { createQuarantineAccess, type QuarantineAccess, type RecordRef } from '../services/quarantine.js';

export interface QuarantineRouteDeps {
  store: DashboardStore;
  console: QuarantineConsole;
  service?: QuarantineService;
  /**
   * Password the console is asked to put on the archives it builds for this tab, shown to the analyst:
   * DOWNLOAD_ARCHIVE_PASSWORD, or "infected" when that is empty (a sample never leaves without a password).
   */
  archivePassword?: string;
  /** Retrieval requests per user (default 30 per 10 minutes). */
  retrieveRateLimit?: { max: number; windowMs: number };
  /** Largest archive read from the console (default 256 MiB). */
  maxArchiveBytes?: number;
  /** Quarantine service shared with the MCP tools (default: one over these deps). */
  access?: QuarantineAccess;
}

/**
 * The tab's archive password: QUARANTINE_ARCHIVE_PASSWORD when set (for a console that refuses the default),
 * else DOWNLOAD_ARCHIVE_PASSWORD, never empty ("infected" then): a sample never leaves without a password.
 */
export function quarantineArchivePassword(configured: string = readDownloadArchivePassword(), env: NodeJS.ProcessEnv = process.env): string {
  const own = env.QUARANTINE_ARCHIVE_PASSWORD;
  if (typeof own === 'string' && own.trim() !== '') return own;
  return configured || 'infected';
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

function redact(s: string): string {
  return new Redactor(environmentSecrets()).redactString(s).slice(0, 600);
}

/** Record id, quarantine day hint (query on, else body on) and list window of a request. */
function refOf(req: Request): RecordRef {
  const on = req.query.on ?? (req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).on : undefined);
  return { id: req.params.id, on, from: req.query.from, to: req.query.to };
}

function contentDisposition(name: string): string {
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

export function createQuarantineRouter(deps: QuarantineRouteDeps): express.Router {
  const { store } = deps;
  const access = deps.access ?? createQuarantineAccess({
    store, console: deps.console, service: deps.service ?? new QuarantineService(deps.console),
    password: quarantineArchivePassword(deps.archivePassword), retrieveRateLimit: deps.retrieveRateLimit, maxArchiveBytes: deps.maxArchiveBytes,
  });
  const r = express.Router();

  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  // Before the gates (their 403 carries the signal too), as for request downloads
  r.get('/:id/download', downloadSignal);
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());
  r.use(express.json({ limit: '4kb' }));
  r.use((_req, _res, next) => { store.ready.then(() => next(), next); });

  /**
   * @swagger
   * components:
   *   schemas:
   *     DashboardQuarantineItem:
   *       type: object
   *       description: "One record of the console's quarantine (QuarantineEndpoints.readRecords), as the Quarantine tab shows it. No archive URL or storage id."
   *       properties:
   *         id: { type: string, description: "Record id (24 hex)" }
   *         endpointId: { type: string }
   *         endpointName: { type: string, nullable: true }
   *         endpointIp: { type: string, nullable: true }
   *         protectedEntityId: { type: string, nullable: true }
   *         company: { type: string, nullable: true }
   *         filePath: { type: string }
   *         fileName: { type: string }
   *         size: { type: integer, nullable: true }
   *         threats: { type: array, items: { type: object, properties: { name: { type: string }, type: { type: integer, nullable: true } } } }
   *         threatName: { type: string, nullable: true }
   *         actionStatus: { type: integer, description: "Console actionStatus: 0 none, 1 delete pending, 2 restore pending, 3 delete failed, 4 restore failed, 5 retrieve pending, 6 retrieving, 7 retrieved, 8 retrieve failed, 16 save pending, 17 save failed" }
   *         statusGroup: { type: string, enum: [quarantined, retrieving, retrieved, failed, pending, other] }
   *         statusLabel: { type: string }
   *         module: { type: integer, nullable: true }
   *         moduleLabel: { type: string, nullable: true, description: "Scan module that quarantined the file (On-access scan, Advanced Threat Control, ...)" }
   *         quarantinedDate: { type: string, description: "Console time without offset (YYYY-MM-DDTHH:mm:ss), as the console sends it" }
   *         canSubmitToSandbox: { type: boolean }
   *         retrieval:
   *           type: object
   *           properties:
   *             state: { type: string, enum: [none, in_progress, ready, foreign, failed, blocked], description: "ready = an archive this dashboard requested is on the console (download); foreign = an archive made elsewhere, password unknown (retrieve again); blocked = a delete/restore/save is pending" }
   *             archiveName: { type: string, nullable: true }
   *             expiresAt: { type: string, nullable: true, description: "Console time without offset (about 24 h after the archive was built)" }
   *     DashboardQuarantineEvent:
   *       type: object
   *       properties:
   *         at: { type: string, format: date-time }
   *         actorUsername: { type: string, nullable: true }
   *         type: { type: string, enum: [quarantine_retrieve, quarantine_download] }
   *         detail: { type: object, nullable: true }
   */

  /**
   * @swagger
   * /dashboard/api/quarantine:
   *   get:
   *     summary: Quarantined files from the console (filters, sort and paging over a date window)
   *     description: "Dashboard user group (DASHBOARD_USER_GROUP), not admin-only. The console filters by quarantine date only (HAR). With the background lane on (QUARANTINE_SYNC_INTERVAL_SEC, default 300 s), the default window (the last 30 days) is kept COMPLETE in its own SQLite file (QUARANTINE_DB_PATH), one row per record: a first pass reads it newest first, at most QUARANTINE_MAX_PAGES (default 20) pages of 100 per 15 s tick, continued until the whole window is stored (resumed after a restart); then regular runs read the newest records and re-read the days whose records can still change, and a full re-pass every QUARANTINE_FULL_PASS_SEC (default 6 h) drops what the console no longer lists. Every window inside the default window is answered from that stored list at once (window.source snapshot), with q, host, threat and status filters, sorting, paging and the facets done in SQL. While the first pass is still reading, window.loading is true, window.complete false, window.stored the records stored so far and window.expected about how many the window holds (the console's total when it reports one): the list is partial, ask again shortly. window.truncated is true only when the safety bound QUARANTINE_MAX_RECORDS (default 50,000) was hit (only the newest records are kept). A list whose last good run is older than the interval asks the lane for a re-read without waiting (window.refreshing); refresh=1 asks for a re-read too (the lane picks it up within 15 s). Before the lane stored or started anything, and for windows outside the default window, the window is read on demand (sequential readRecords pages of 100, at most QUARANTINE_MAX_PAGES; truncated true beyond), filtered here and kept for QUARANTINE_CACHE_MS (default 60 s); refresh=1 re-reads it (at most every 20 s). No audit event (listing is not audited)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: from, schema: { type: string, format: date }, description: "First quarantine day (YYYY-MM-DD)" }
   *       - { in: query, name: to, schema: { type: string, format: date }, description: "Last quarantine day (YYYY-MM-DD)" }
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 }, description: "Text in file name, path, host, IP or threat name" }
   *       - { in: query, name: host, schema: { type: string, maxLength: 256 }, description: "Endpoint name (exact, case-insensitive)" }
   *       - { in: query, name: threat, schema: { type: string, maxLength: 256 }, description: "Threat name (exact, case-insensitive)" }
   *       - { in: query, name: status, schema: { type: string, enum: [quarantined, retrieving, retrieved, failed, pending] } }
   *       - { in: query, name: sort, schema: { type: string, enum: [date, host, file, path, threat, size, status], default: date } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc], default: desc } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, maximum: 100000, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 100, default: 25 } }
   *       - { in: query, name: refresh, schema: { type: string, enum: ['1'] }, description: "Re-read the window from the console (at most every 20 s)" }
   *     responses:
   *       200:
   *         description: One page
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 filters: { type: object, description: "The applied filters (from, to, q, host, threat, status, sort, dir, page, per_page)" }
   *                 window:
   *                   type: object
   *                   properties:
   *                     from: { type: string }
   *                     to: { type: string }
   *                     records: { type: integer, description: "Records of the window in the list answered from (stored, or read for this request)" }
   *                     consoleTotal: { type: integer, nullable: true, description: "The console's total for the window (stored list: the whole default window, after the first pass)" }
   *                     truncated: { type: boolean, description: "Only part of the window: the safety bound QUARANTINE_MAX_RECORDS was hit (stored list), or the page cap of an on-demand read" }
   *                     fetchedAt: { type: string, format: date-time, description: "When the list was read from the console (for source snapshot: the lane's last good run, of any age)" }
   *                     source: { type: string, enum: [snapshot, console], description: "snapshot = the stored list of the background lane (answered at once); console = read for this request" }
   *                     refreshing: { type: boolean, description: "A background read is running, was just requested, or the first pass is still loading: ask again in a few seconds for the newer list" }
   *                     complete: { type: boolean, description: "The list holds the whole window (false while the lane's first pass is still reading it)" }
   *                     loading: { type: boolean, description: "The first pass is still reading this window: the rows are a partial list" }
   *                     expected: { type: integer, nullable: true, description: "About how many records the default window holds (the console's total; null for other windows or when the console reports none)" }
   *                     stored: { type: integer, nullable: true, description: "Records the lane stored so far (the whole default window; null for an on-demand read)" }
   *                 facets:
   *                   type: object
   *                   properties:
   *                     hosts: { type: array, items: { type: string } }
   *                     threats: { type: array, items: { type: string } }
   *                 archivePassword: { type: string, description: "Password of the archives the console builds for this tab (DOWNLOAD_ARCHIVE_PASSWORD, infected when that is empty)" }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardQuarantineItem' } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       502: { $ref: '#/components/responses/ConsoleLoginFailed' }
   *       503: { $ref: '#/components/responses/ConsoleNotConfigured' }
   */
  r.get('/', wrap(async (req, res) => {
    res.json(await access.list(dashboardActor(req, res), {
      from: req.query.from, to: req.query.to, q: req.query.q, host: req.query.host, threat: req.query.threat, status: req.query.status,
      sort: req.query.sort, dir: req.query.dir, page: req.query.page, perPage: req.query.per_page, refresh: req.query.refresh === '1',
    }));
  }));

  /**
   * @swagger
   * /dashboard/api/quarantine/{id}:
   *   get:
   *     summary: One quarantine record, read fresh from the console, with its audit history
   *     description: "Dashboard user group. Reads the window around on (the record's quarantine day, +-1 day; usually one readRecords call), else from..to (default the last 30 days); fresh reads are shared for 15 s. history = the retrieval and download events of this record (newest last)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[a-fA-F0-9]{24}$' } }
   *       - { in: query, name: on, schema: { type: string, format: date }, description: "The record's quarantine day (YYYY-MM-DD)" }
   *       - { in: query, name: from, schema: { type: string, format: date } }
   *       - { in: query, name: to, schema: { type: string, format: date } }
   *     responses:
   *       200:
   *         description: The record
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 item: { $ref: '#/components/schemas/DashboardQuarantineItem' }
   *                 archivePassword: { type: string }
   *                 history: { type: array, items: { $ref: '#/components/schemas/DashboardQuarantineEvent' } }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not in the console's quarantine for that period (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       502: { $ref: '#/components/responses/ConsoleLoginFailed' }
   *       503: { $ref: '#/components/responses/ConsoleNotConfigured' }
   */
  r.get('/:id', wrap(async (req, res) => {
    res.json(await access.get(dashboardActor(req, res), refOf(req)));
  }));

  /**
   * @swagger
   * /dashboard/api/quarantine/{id}/retrieve:
   *   post:
   *     summary: Ask the console to retrieve a quarantined file into a password-protected archive
   *     description: "Dashboard user group. Runs QuarantineEndpoints.validateRetrieveAction for the endpoint (an RPC exception = 403 retrieval_not_allowed) and retrieveQuarantineFile with the record as read from the console, an archive name bdh-<UTC time>-<4 chars> and the password archivePassword. The console then builds the archive (actionStatus 5/6, then 7): poll GET /dashboard/api/quarantine/{id}. Records a quarantine_retrieve audit event. 30 per user per 10 minutes."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[a-fA-F0-9]{24}$' } }
   *       - { in: query, name: on, schema: { type: string, format: date }, description: "The record's quarantine day" }
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               on: { type: string, format: date, description: "The record's quarantine day (also as query parameter)" }
   *               force: { type: boolean, description: "Retrieve again although an archive of this dashboard is on the console (e.g. it expired)" }
   *     responses:
   *       202:
   *         description: Retrieval requested
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 item: { $ref: '#/components/schemas/DashboardQuarantineItem' }
   *                 archiveName: { type: string }
   *                 archivePassword: { type: string }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403:
   *         description: "The console does not allow a retrieval for this endpoint (code retrieval_not_allowed, reason), or the user-group / same-origin checks"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       404:
   *         description: "Not in the console's quarantine (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       409:
   *         description: "A retrieval is already running (code retrieval_in_progress), an archive is ready (code already_retrieved; force true to retrieve again), or a delete / restore is pending on the record (code record_busy)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       429:
   *         description: "Too many retrieval requests (code rate_limited); Retry-After header"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       502: { $ref: '#/components/responses/ConsoleLoginFailed' }
   *       503: { $ref: '#/components/responses/ConsoleNotConfigured' }
   */
  r.post('/:id/retrieve', wrap(async (req, res) => {
    const force = req.body && typeof req.body === 'object' && (req.body as Record<string, unknown>).force === true;
    res.status(202).json(await access.retrieve(dashboardActor(req, res), { ...refOf(req), force }));
  }));

  /**
   * @swagger
   * /dashboard/api/quarantine/{id}/download:
   *   get:
   *     summary: Download the retrieved archive of a quarantined file (password-protected ZIP)
   *     description: "Dashboard user group. Only for an archive this dashboard requested (retrieval.state ready). Runs QuarantineFiles.validateRetrievedFile, reads GET /storage/quarantine/<fileId> from the console (at most 256 MiB) and serves it as application/zip with Content-Disposition attachment (<host>_<file>.quarantine.zip). The console's archive is protected with archivePassword: it is served as-is only when every entry provably opens with that password (ZipCrypto: decrypted, inflated, CRC-32 checked; WinZip AES: password verifier and HMAC); anything else (not a ZIP, an unencrypted or directory entry, another password, a malformed, multi-disk or Zip64 archive) is wrapped in a ZipCrypto ZIP with the same password first, so the file never leaves unprotected. Records a quarantine_download audit event (bytes, sha256 of the served file, wrapped). With ?dl=<token> from the dashboard's own iframe, every response sets the download signal cookie bdh_dl_<dls>, as on GET /dashboard/api/requests/{id}/download."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[a-fA-F0-9]{24}$' } }
   *       - { in: query, name: on, schema: { type: string, format: date }, description: "The record's quarantine day" }
   *       - { in: query, name: dl, required: false, schema: { type: string, pattern: '^[A-Za-z0-9]{16,32}$' }, description: "Download start signal token" }
   *       - { in: query, name: dls, required: false, schema: { type: integer, minimum: 0, maximum: 3, default: 0 }, description: "Signal cookie slot" }
   *     responses:
   *       200:
   *         description: The password-protected archive
   *         headers:
   *           Content-Disposition: { schema: { type: string }, description: "attachment; filename=\"<host>_<file>.quarantine.zip\"" }
   *         content:
   *           application/zip:
   *             schema: { type: string, format: binary }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not in the console's quarantine (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       409:
   *         description: "No archive of this dashboard is ready (code not_retrieved), or the archive on the console was made elsewhere and its password is unknown (code archive_password_unknown): retrieve it here"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       410:
   *         description: "The console refused or no longer has the archive (expired or deleted; code archive_unavailable): retrieve it again"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       502:
   *         description: "Console storage answered an error page or another status (code console_storage_failed), the archive is too large (code archive_too_large), or a console login / RPC failure"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       503: { $ref: '#/components/responses/ConsoleNotConfigured' }
   */
  r.get('/:id/download', wrap(async (req, res) => {
    const dl = await access.prepareDownload(dashboardActor(req, res), refOf(req));
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', contentDisposition(dl.fileName));
    res.setHeader('Content-Length', String(dl.body.length));
    res.end(dl.body);
  }));

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });

  // Errors: the /api mapping (console not configured 503, login / transport failures 502/503, RPC failure 502)
  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (isServiceError(err)) {
      if (err.retryAfterSec !== undefined) res.setHeader('Retry-After', String(err.retryAfterSec));
      res.status(err.httpStatus).json(serviceErrorBody(err));
      return;
    }
    const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status: unknown }).status) : 0;
    if (status === 400 || status === 413) {
      res.status(status).json({ error: status === 413 ? 'Request body too large' : 'Invalid request body' });
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    const where = `${req.method} /dashboard/api/quarantine${req.path === '/' ? '' : req.path}`;
    console.error(`[quarantine] ${where} failed: ${redact(scrubPaths(message))}`);
    const known = knownErrorResponse(err);
    if (known) {
      for (const [k, v] of Object.entries(known.headers ?? {})) res.setHeader(k, v);
      res.status(known.status).json(known.body);
      return;
    }
    if (isRpcError(err)) {
      res.status(502).json({ error: 'GravityZone RPC failed', message: redact(err.message), code: 'rpc_failed', ...(err.exceptionType ? { exceptionType: err.exceptionType } : {}) });
      return;
    }
    res.status(500).json({ error: 'Internal error' });
  });

  return r;
}
