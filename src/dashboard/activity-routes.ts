/**
 * /dashboard/api/activity: the console activity page's API (page /dashboard/console-activity, navbar Console activity).
 * Every signed-in dashboard user (the DASHBOARD_USER_GROUP gate of the Hosts and Quarantine views, same-origin
 * protection), not admin-only. Reads only activity.db, which the background lane (activity-sync.ts) fills; the one
 * console call made here is a single try to fetch a remote-shell session log that is not stored yet, on an explicit
 * download (rate-limited, audited). Never a long poll: a log the console does not have answers 409 at once.
 *
 * Transcripts are untrusted endpoint output and may hold secrets: served as text/plain (ANSI stripped) or as the
 * original ZIP, never as HTML, never logged.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { authentikMiddleware, requireUserGroup } from './authentik.js';
import { downloadSignal, sameOriginOnly } from './routes.js';
import type { DashboardStore } from './store.js';
import type { ActivityStore } from './activity-store.js';
import type { ActivityConsole } from './activity.js';
import type { ActivityLaneStatus } from './activity-sync.js';
import { knownErrorResponse, isRpcError } from '../server/route-errors.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { dashboardActor, isServiceError, serviceErrorBody } from '../services/actor.js';
import { createActivityService, type ActivityService } from '../services/activity.js';

// Moved to the service layer (src/services/activity.ts); re-exported for existing importers.
export {
  LOGIN_ACTIONS, FAILED_LOGIN_ACTIONS, CHANGE_MODELS, CHANGE_ACTIONS, recordItem, transcriptState, sessionItem, sessionFileName,
  type TranscriptState,
} from '../services/activity.js';

export interface ActivityRouteDeps {
  store: DashboardStore;
  activity: ActivityStore;
  /** Console calls of the download route (shared session handling); absent = stored logs only. */
  console?: Pick<ActivityConsole, 'remoteShellAuditExists' | 'openRemoteShellAuditLog'>;
  lane: () => Promise<ActivityLaneStatus>;
  /** The lane prefetches session logs (ACTIVITY_SESSION_LOGS). */
  sessionLogs: boolean;
  downloadRateLimit?: { max: number; windowMs: number };
  /** Inline transcript views per user (default 120 per 10 minutes: reading several sessions in a row). */
  transcriptRateLimit?: { max: number; windowMs: number };
  zone?: string | null;
  now?: () => number;
  /** Activity service shared with the MCP tools (default: one over these deps). */
  service?: ActivityService;
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

function redact(s: string): string { return new Redactor(environmentSecrets()).redactString(s).slice(0, 600); }

function contentDisposition(kind: 'attachment' | 'inline', name: string): string {
  return `${kind}; filename="${name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_')}"`;
}

export function createActivityRouter(deps: ActivityRouteDeps): express.Router {
  const { store, activity } = deps;
  const svc = deps.service ?? createActivityService(deps);
  const r = express.Router();

  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.get('/sessions/:streamId/download', downloadSignal);
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());
  r.use((_req, _res, next) => { Promise.all([store.ready, activity.ready]).then(() => next(), next); });

  /**
   * @swagger
   * components:
   *   schemas:
   *     DashboardActivityRecord:
   *       type: object
   *       description: "One record of the console's user activity (Logs.readRecords), as stored by the activity lane."
   *       properties:
   *         id: { type: string, description: "Console record id" }
   *         created: { type: string, description: "Console time, no offset (console zone)" }
   *         user:
   *           type: object
   *           properties:
   *             name: { type: string, nullable: true }
   *             email: { type: string, nullable: true }
   *             ip: { type: string, nullable: true }
   *             role: { type: string, nullable: true }
   *         recordSource: { type: integer, nullable: true }
   *         model: { type: integer, nullable: true, description: "Console area code (Constants.Logs.models)" }
   *         modelLabel: { type: string, description: "The console's label, or 'Area <n>'" }
   *         action: { type: integer, nullable: true, description: "Console action code (Constants.Logs.actions)" }
   *         actionLabel: { type: string, description: "The console's label, or 'Action <n>'" }
   *         targets: { type: array, items: { type: object } }
   *         targetName: { type: string, nullable: true }
   *         summary: { type: string, description: "Short readable line of the details" }
   *         streamId: { type: string, nullable: true, description: "Remote-shell stream id (session records)" }
   *         details: { type: object, nullable: true, description: "Raw console details (single record only)" }
   *     DashboardActivitySession:
   *       type: object
   *       description: "A remote-shell session built from its Session Started / Session Ended records, with the state of its session log."
   *       properties:
   *         streamId: { type: string }
   *         user: { type: string, nullable: true }
   *         userIp: { type: string, nullable: true }
   *         endpointName: { type: string, nullable: true }
   *         started: { type: string, nullable: true }
   *         ended: { type: string, nullable: true }
   *         durationMs: { type: integer, nullable: true }
   *         uploadedCount: { type: integer }
   *         downloadedCount: { type: integer }
   *         transcript:
   *           type: object
   *           properties:
   *             state: { type: string, enum: [stored, pending, unavailable, failed, open], description: "stored = in activity.db; pending = the console has no log yet, retried with backoff; unavailable = the console still had none 48 h after the session ended; failed = repeated errors or a rejected ZIP; open = the session has not ended" }
   *             nextTryAt: { type: string, format: date-time, nullable: true }
   *             fetchedAt: { type: string, format: date-time, nullable: true }
   *             zipBytes: { type: integer, nullable: true }
   *             sha256: { type: string, nullable: true }
   */

  /**
   * @swagger
   * /dashboard/api/activity:
   *   get:
   *     summary: "Console activity: what the console's users did (stored by the background lane)"
   *     description: "Every signed-in dashboard user (DASHBOARD_USER_GROUP), as the Hosts and Quarantine views. Reads only activity.db (ACTIVITY_DB_PATH), which the activity lane fills from the console's Logs.readRecords every ACTIVITY_SYNC_INTERVAL_SEC. Days are console days (from/to, default the last 30 days). user, ip and target match by contains (case-insensitive); model and action take comma-separated codes; flag=new_device keeps logins from a new device. Facets count every value under the other filters."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: from, schema: { type: string, format: date } }
   *       - { in: query, name: to, schema: { type: string, format: date } }
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 }, description: "Text in user, IP, role, targets, labels or details" }
   *       - { in: query, name: user, schema: { type: string, maxLength: 256 } }
   *       - { in: query, name: ip, schema: { type: string, maxLength: 64 } }
   *       - { in: query, name: target, schema: { type: string, maxLength: 256 } }
   *       - { in: query, name: model, schema: { type: string }, description: "Area codes, comma-separated" }
   *       - { in: query, name: action, schema: { type: string }, description: "Action codes, comma-separated" }
   *       - { in: query, name: flag, schema: { type: string, enum: [new_device] } }
   *       - { in: query, name: sort, schema: { type: string, enum: [created, user, ip, model, action, target], default: created } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc], default: desc } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 100, default: 50 } }
   *     responses:
   *       200:
   *         description: One page
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 filters: { type: object }
   *                 facets: { type: object, description: "models / actions ({code, label, count}) and users ({name, count})" }
   *                 lane: { type: object, description: "updatedAt (last good read), completeThrough, backfilling, running, waitingForSession, lastError" }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardActivityRecord' } }
   *       400:
   *         description: "A malformed parameter (code invalid_param)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/', wrap(async (req, res) => {
    res.json(await svc.listRecords(dashboardActor(req, res), req.query));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/facets:
   *   get:
   *     summary: "Console activity: counts per area, action and user under the given filters"
   *     description: "Same filters as GET /dashboard/api/activity; each facet ignores its own filter. labels = every area / action code the console defines, with its label."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200: { description: "models, actions, users, labels", content: { application/json: { schema: { type: object } } } }
   *       400:
   *         description: "A malformed parameter (code invalid_param)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/facets', wrap(async (req, res) => {
    res.json(await svc.facets(dashboardActor(req, res), req.query));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/overview:
   *   get:
   *     summary: "Console activity: summary of a period (the page's overview strip)"
   *     description: "Events per console day, the most active users, logins and failed logins, logins from a new device, remote-shell sessions (count, by user, files downloaded / uploaded, session logs stored) and account / policy / authentication-setting changes. from/to: console days, default the last 30. Each block carries the filter that lists its records (link)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: from, schema: { type: string, format: date } }
   *       - { in: query, name: to, schema: { type: string, format: date } }
   *     responses:
   *       200: { description: The overview, content: { application/json: { schema: { type: object } } } }
   *       400:
   *         description: "A malformed parameter (code invalid_param)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/overview', wrap(async (req, res) => {
    res.json(await svc.overview(dashboardActor(req, res), req.query));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/sessions:
   *   get:
   *     summary: "Console activity: remote-shell sessions with the state of their session logs"
   *     description: "Sessions built from the stored Session Started / Session Ended records. from/to: console days of the start (default the last 30); user and endpoint match by contains; state = the session log state."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: from, schema: { type: string, format: date } }
   *       - { in: query, name: to, schema: { type: string, format: date } }
   *       - { in: query, name: user, schema: { type: string, maxLength: 256 } }
   *       - { in: query, name: endpoint, schema: { type: string, maxLength: 256 } }
   *       - { in: query, name: state, schema: { type: string, enum: [stored, pending, unavailable, failed, open] } }
   *       - { in: query, name: sort, schema: { type: string, enum: [started, user, endpoint, duration, files, state], default: started } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc], default: desc } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 100, default: 50 } }
   *     responses:
   *       200:
   *         description: One page
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 prefetch: { type: boolean, description: "The lane fetches session logs in the background (ACTIVITY_SESSION_LOGS)" }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardActivitySession' } }
   *       400:
   *         description: "A malformed parameter (code invalid_param)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/sessions', wrap(async (req, res) => {
    res.json(await svc.listSessions(dashboardActor(req, res), req.query));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/sessions/{streamId}:
   *   get:
   *     summary: "Console activity: one remote-shell session (facts, file lists, session log state)"
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: streamId, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{8,128}$' } }
   *     responses:
   *       200: { description: "The session (session) and its records (records)", content: { application/json: { schema: { type: object } } } }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not in the stored activity (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/sessions/:streamId', wrap(async (req, res) => {
    res.json(await svc.getSession(dashboardActor(req, res), req.params.streamId));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/sessions/{streamId}/transcript:
   *   get:
   *     summary: "Console activity: the stored transcript of a remote-shell session, as plain text"
   *     description: "The terminal transcript from the session log, with ANSI / terminal escape sequences removed. text/plain only (never HTML), with a sandbox CSP. No console call: 409 while no log is stored (code not_ready, unavailable or session_open). Audited like a download (activity_session_log, format text: who viewed which session, never the text); 120 views per user per 10 minutes (429 rate_limited)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: streamId, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{8,128}$' } }
   *     responses:
   *       200: { description: The transcript, content: { text/plain: { schema: { type: string } } } }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not in the stored activity (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       409:
   *         description: "No session log stored (code not_ready, unavailable or session_open)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       429:
   *         description: "Too many transcript views (code rate_limited, Retry-After)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/sessions/:streamId/transcript', wrap(async (req, res) => {
    const t = await svc.viewTranscript(dashboardActor(req, res), req.params.streamId);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Content-Disposition', contentDisposition('inline', t.fileName));
    res.end(t.text);
  }));

  function sendZip(res: Response, z: { zip: Buffer; fileName: string }): void {
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', contentDisposition('attachment', z.fileName));
    res.setHeader('Content-Length', String(z.zip.length));
    res.end(z.zip);
  }

  /**
   * @swagger
   * /dashboard/api/activity/sessions/{streamId}/download:
   *   get:
   *     summary: "Console activity: download the session log of a remote-shell session (the console's ZIP)"
   *     description: "The stored ZIP (one .txt entry: the terminal transcript), as an attachment named <endpoint>_<start>_session.zip. When no log is stored yet, one try at the console (RemoteShellAudit.fileExists, then downloadLog; at most once a minute per session): stored and served when the console has it, else 409 at once (code not_ready / unavailable / session_open; never a long wait). Audited (activity_session_log with bytes and sha256); 30 downloads per user per 10 minutes."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: streamId, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{8,128}$' } }
   *       - { in: query, name: dl, required: false, schema: { type: string, pattern: '^[A-Za-z0-9]{16,32}$' }, description: "Download start signal token" }
   *       - { in: query, name: dls, required: false, schema: { type: integer, minimum: 0, maximum: 3, default: 0 }, description: "Signal cookie slot" }
   *     responses:
   *       200: { description: The ZIP, content: { application/zip: { schema: { type: string, format: binary } } } }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not in the stored activity (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       409:
   *         description: "No session log yet (code not_ready, unavailable, failed or session_open)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       429:
   *         description: "Too many downloads (code rate_limited, Retry-After)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       502: { $ref: '#/components/responses/ConsoleLoginFailed' }
   *       503: { $ref: '#/components/responses/ConsoleNotConfigured' }
   */
  r.get('/sessions/:streamId/download', wrap(async (req, res) => {
    sendZip(res, await svc.prepareSessionLog(dashboardActor(req, res), req.params.streamId));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/{id}:
   *   get:
   *     summary: "Console activity: one stored record with its raw details"
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' } }
   *     responses:
   *       200: { description: "The record (item) and, for a remote-shell record, its session (session)", content: { application/json: { schema: { type: object } } } }
   *       400:
   *         description: "Invalid id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not stored (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/:id', wrap(async (req, res) => {
    res.json(await svc.getRecord(dashboardActor(req, res), req.params.id));
  }));

  /**
   * @swagger
   * /dashboard/api/activity/{id}/session-log:
   *   get:
   *     summary: "Console activity: the session log ZIP of the remote-shell session a record belongs to"
   *     description: "Same as GET /dashboard/api/activity/sessions/{streamId}/download for the record's streamId (404 code no_session for a record without one)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' } }
   *     responses:
   *       200: { description: The ZIP, content: { application/zip: { schema: { type: string, format: binary } } } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404:
   *         description: "Not stored, or no remote-shell session (codes not_found, no_session)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       409:
   *         description: "No session log yet"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       429:
   *         description: "Too many downloads (code rate_limited)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/:id/session-log', wrap(async (req, res) => {
    sendZip(res, await svc.prepareRecordSessionLog(dashboardActor(req, res), req.params.id));
  }));

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });

  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const where = `${req.method} /dashboard/api/activity${req.path === '/' ? '' : req.path}`;
    if (isServiceError(err)) {
      if (err.httpStatus >= 500 || err.code === 'invalid_param') console.error(`[activity] ${where}: ${err.httpStatus} ${err.message}`);
      if (err.retryAfterSec !== undefined) res.setHeader('Retry-After', String(err.retryAfterSec));
      res.status(err.httpStatus).json(serviceErrorBody(err));
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    console.error(`[activity] ${where} failed: ${redact(message)}`);
    const known = knownErrorResponse(err);
    if (known) {
      for (const [k, v] of Object.entries(known.headers ?? {})) res.setHeader(k, v);
      res.status(known.status).json(known.body);
      return;
    }
    if (isRpcError(err)) {
      res.status(502).json({ error: 'GravityZone RPC failed', message: redact(message), code: 'rpc_failed' });
      return;
    }
    res.status(500).json({ error: 'Internal error' });
  });

  return r;
}
