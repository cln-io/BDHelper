/**
 * /dashboard/api routes: file requests with requester tracking and audit.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import {
  authentikMiddleware, requireUserGroup, requireAdmin, currentUser, isAdmin, sendJsonQuiet, actorName, DIRECT_ACCESS_USER,
} from './authentik.js';
import type { FileQueuePort } from './queue-port.js';
import type { DeviceLookup, HostSummary } from './hosts.js';
import type { DashboardStore } from './store.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { readDownloadArchivePassword } from '../server/config.js';
import { buildStatus, collectHealthFacts, computeHealth, createSessionProbe, type StatusSources } from './status.js';
import { networkCheckHandlers, type NetworkCheckOptions } from '../diagnose/network-route.js';
import { readTheme } from './theme.js';
import type { CompactPresence, PresenceLookup } from '../inventory/presence.js';
import { Mailer, readMailConfig, escapeHtml, addressOf, mailErrorHint, MAX_EMAIL_LENGTH, isPlainEmail } from '../notify/mailer.js';
import { BRAND_NAME, mailBrandHeaderHtml } from '../brand.js';
import { RateLimiter } from '../diagnostics/security.js';
import { dashboardActor, isServiceError, serviceErrorBody } from '../services/actor.js';
import { createFileRequestService, type FileRequestService } from '../services/file-requests.js';

// Moved to the service layer (src/services/file-requests.ts); re-exported for existing importers.
export { MAX_PATH_LENGTH, MAX_REASON_LENGTH, validateFilePath, downloadName, isZip, downloadMeta } from '../services/file-requests.js';

export interface DashboardDeps {
  store: DashboardStore;
  port: FileQueuePort;
  lookup: DeviceLookup;
  /** Password of the console's download ZIP (DOWNLOAD_ARCHIVE_PASSWORD; non-secret convention). */
  archivePassword?: string;
  /** Health sources for GET /status (queue stats/worker, console probe, storage). */
  status?: StatusSources;
  /** STORAGE_RETENTION_DAYS of the retrieval queue (UI: "expires …"); null = no age limit. */
  retentionDays?: number | null;
  /** Visual theme name exposed in /me (default: DASHBOARD_THEME, else `gravityzone`). */
  theme?: string;
  /** Host presence tracker (src/inventory/presence.ts): adds `presence` to host results and request rows. */
  presence?: PresenceLookup;
  /** Outbound mail (GET /mail, POST /mail/test, the status page's Mail card). Default: from the environment. */
  mailer?: Mailer;
  /** POST /mail/test limit per admin (default 5 per 10 minutes). */
  mailTestRateLimit?: { max: number; windowMs: number };
  /** Firewall check of GET /network (admins): redactor, network primitive overrides, rate limit. */
  network?: NetworkCheckOptions;
  /** File-request service shared with the MCP tools (default: one over store / port / lookup). */
  requests?: FileRequestService;
  /**
   * Switchable features the page needs to know before calling their APIs (GET /me `features`), so a page never
   * asks an API that is switched off: writeActions = MCP_WRITE_ACTIONS_ENABLED (the actions API answers 404
   * `disabled` otherwise). Absent: not reported (the page then learns it from that 404).
   */
  features?: { writeActions: boolean };
}

/** Best-effort presence for many keys: a failing or absent tracker yields an empty map. */
async function presenceFor(lookup: PresenceLookup | undefined, keys: Array<string | null | undefined>): Promise<Record<string, CompactPresence>> {
  const ids = keys.filter((k): k is string => typeof k === 'string' && k.length > 0);
  if (!lookup || ids.length === 0) return {};
  try {
    return await lookup(ids);
  } catch {
    return {};
  }
}

// One plain address: moved to the mailer (shared with DIGEST_RECIPIENTS); re-exported for existing importers.
export { MAX_EMAIL_LENGTH, isPlainEmail };

/**
 * `extra` is server-side context only (logged at LOG_LEVEL=debug|trace, redacted); the client gets
 * `{error, code?}`. `fields` is the one exception: per-field validation messages are fixed strings
 * written by this module (no request data), and the UI shows them next to the inputs.
 */
class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    public extra: Record<string, unknown> = {},
    public code?: string,
    public fields?: Record<string, string>,
    /** Extra fields sent in the body (unlike `extra`, which is only logged at debug level). */
    public body?: Record<string, unknown>
  ) {
    super(message);
  }
}

function debugEnabled(): boolean {
  return process.env.LOG_LEVEL === 'debug' || process.env.LOG_LEVEL === 'trace';
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;

function wrap(fn: AsyncHandler): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    fn(req, res).catch(next);
  };
}

function strParam(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

/** `dl` token of a download URL: echoed as the value of the signal cookie, never in its name. */
export const DOWNLOAD_TOKEN = /^[A-Za-z0-9]{16,32}$/;
/** Signal cookies: a fixed set of names bdh_dl_0..3 (slot `dls`, default 0), so downloads overwrite, never accumulate. */
export const DOWNLOAD_COOKIE_PREFIX = 'bdh_dl_';
export const DOWNLOAD_SLOTS = 4;
export const DOWNLOAD_COOKIE_MAX_AGE_S = 60;

/** Short error text of a JSON error body for the signal cookie ("error: message"). */
function signalText(body: unknown): string {
  if (!body || typeof body !== 'object') return '';
  const b = body as Record<string, unknown>;
  const parts = [b.error, b.message].filter((v, i, a): v is string => typeof v === 'string' && v.trim() !== '' && a.indexOf(v) === i);
  return parts.join(': ').slice(0, 180);
}

/**
 * Whether this download comes from the dashboard's own hidden iframe: Sec-Fetch-Site same-origin
 * and Sec-Fetch-Dest iframe are required (a request without them, e.g. curl or an old browser,
 * still gets the file, only no signal), and an Origin or Referer, when sent, must name this host
 * (as in sameOriginOnly). Keeps cross-site pages from planting cookies in a signed-in browser.
 */
function signalAllowed(req: Request): boolean {
  if (req.headers['sec-fetch-site'] !== 'same-origin' || req.headers['sec-fetch-dest'] !== 'iframe') return false;
  const fwdHost = req.headers['x-forwarded-host'];
  const host = (Array.isArray(fwdHost) ? fwdHost[0] : fwdHost)?.split(',')[0].trim() || req.headers.host;
  for (const v of [req.headers.origin, req.headers.referer]) {
    if (!v) continue;
    let h = '';
    try {
      h = new URL(v).host;
    } catch {
      h = '';
    }
    if (!host || h !== host) return false;
  }
  return true;
}

/**
 * Download start signal (GET /requests/:id/download?dl=<token>[&dls=<slot>]). The page downloads
 * through a hidden same-origin iframe and polls document.cookie: whatever this route answers (the
 * file, or a JSON error from any layer below), the response sets the cookie bdh_dl_<slot> to
 * "<token>.ok" (2xx) or "<token>.<status>:<url-encoded error text>" (4xx/5xx; none on a redirect).
 * Its arrival is the moment the browser has the response headers, i.e. when its download UI
 * appears. Cookie: Path=/dashboard, SameSite=Lax, not HttpOnly (the page reads it and clears it),
 * Secure on https, Max-Age 60; the token is the page's random value, nothing secret. Only for a
 * valid token from the dashboard's own iframe (signalAllowed), the response may also be framed by
 * the dashboard itself (frame-ancestors 'self', X-Frame-Options SAMEORIGIN).
 */
export function downloadSignal(req: Request, res: Response, next: NextFunction): void {
  const token = typeof req.query.dl === 'string' ? req.query.dl : '';
  const slot = req.query.dls === undefined ? '0' : req.query.dls;
  if (!DOWNLOAD_TOKEN.test(token) || typeof slot !== 'string' || !/^[0-9]$/.test(slot) || Number(slot) >= DOWNLOAD_SLOTS) { next(); return; }
  if (!signalAllowed(req)) { next(); return; }
  const name = `${DOWNLOAD_COOKIE_PREFIX}${slot}`;
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  const csp = res.getHeader('Content-Security-Policy');
  if (typeof csp === 'string') res.setHeader('Content-Security-Policy', csp.replace(/frame-ancestors\s+'none'/i, "frame-ancestors 'self'"));
  const proto = String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim().toLowerCase();
  const secure = req.secure || proto === 'https';
  let errorBody: unknown;
  const json = res.json.bind(res);
  res.json = (body: unknown) => { errorBody = body; return json(body); };
  const writeHead = res.writeHead;
  res.writeHead = function (this: Response, ...args: Parameters<Response['writeHead']>) {
    const status = typeof args[0] === 'number' ? args[0] : this.statusCode;
    // No signal on a redirect: the iframe follows it and the page judges where it lands.
    if (!this.headersSent && (status < 300 || status >= 400)) {
      const result = status < 400 ? 'ok' : `${status}:${encodeURIComponent(signalText(errorBody ?? res.locals?.errorLogBody))}`;
      this.append('Set-Cookie', `${name}=${token}.${result}; Path=/dashboard; Max-Age=${DOWNLOAD_COOKIE_MAX_AGE_S}; SameSite=Lax${secure ? '; Secure' : ''}`);
    }
    return writeHead.apply(this, args);
  } as Response['writeHead'];
  next();
}

function contentDisposition(name: string): string {
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

/**
 * Reject browser cross-site requests (CSRF / cross-origin reads with the
 * Authentik session cookie). Non-browser clients send neither header.
 */
export function sameOriginOnly(req: Request, res: Response, next: NextFunction): void {
  const site = req.headers['sec-fetch-site'];
  if (site === 'cross-site') {
    sendJsonQuiet(res, 403, { error: 'Forbidden', message: 'Cross-site requests are not allowed' });
    return;
  }
  const origin = req.headers.origin;
  if (origin) {
    const fwdHost = req.headers['x-forwarded-host'];
    const host = (Array.isArray(fwdHost) ? fwdHost[0] : fwdHost)?.split(',')[0].trim() || req.headers.host;
    let originHost = '';
    try {
      originHost = new URL(origin).host;
    } catch {
      originHost = '';
    }
    if (!host || originHost !== host) {
      sendJsonQuiet(res, 403, { error: 'Forbidden', message: 'Cross-origin requests are not allowed' });
      return;
    }
  }
  next();
}

export function createDashboardApiRouter(deps: DashboardDeps): express.Router {
  const { store, port, lookup } = deps;
  const archivePassword = deps.archivePassword ?? readDownloadArchivePassword();
  const statusSources: StatusSources = deps.status ?? {};
  const retentionDays = deps.retentionDays ?? null;
  const probe = createSessionProbe(statusSources.console, statusSources.sessionCacheMs, statusSources.now);
  const mailer = deps.mailer ?? new Mailer(readMailConfig());
  const requests = deps.requests ?? createFileRequestService({
    store, port, lookup, archivePassword, presence: deps.presence, retentionDays, baseUrl: () => mailer.config.baseUrl,
  });
  const r = express.Router();

  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  // Before the gates: their 403s carry the signal too.
  r.get('/requests/:id/download', downloadSignal);
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  /**
   * @swagger
   * /dashboard/api/session:
   *   get:
   *     summary: Sign-in session probe of the dashboard pages
   *     description: "Answers { session: active } whenever the request reaches the service. The dashboard pages call it with redirect: manual on a heartbeat and whenever an API call fails: once the forward-auth session behind the proxy has ended, the proxy answers it (like every request) with a redirect to the identity provider, a 401 or its sign-in page instead, and the page shows its session-ended dialog. Detection only: it checks nothing itself. Before the group gate and the database (it must answer while the database is not ready), never redirects, no-store. user = X-Authentik-Username, null on direct access."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: The request reached the service
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               required: [session]
   *               properties:
   *                 session: { type: string, enum: [active] }
   *                 user: { type: string, nullable: true }
   *       401: { description: "DASHBOARD_REQUIRE_AUTH=true and no X-Authentik-Username header (direct access)" }
   */
  r.get('/session', (_req, res) => {
    const user = currentUser(res);
    res.json({ session: 'active', user: user ? user.username : null });
  });
  r.use(requireUserGroup());
  r.use(express.json({ limit: '16kb' }));
  // Never serve before the schema exists.
  r.use((_req, _res, next) => {
    store.ready.then(() => next(), next);
  });

  /**
   * @swagger
   * components:
   *   schemas:
   *     DashboardError:
   *       type: object
   *       description: "Error body of /dashboard/api. `code` and `fields` only on some errors. The group gates and the same-origin check answer { error: Forbidden, message, userGroups? } instead."
   *       properties:
   *         error: { type: string }
   *         code: { type: string }
   *         fields: { type: object, additionalProperties: { type: string }, description: Per-field validation messages (fixed strings) }
   *     DashboardUser:
   *       type: object
   *       description: From the X-Authentik-* headers; null on direct access (no proxy, counts as admin).
   *       properties:
   *         username: { type: string }
   *         name: { type: string }
   *         email: { type: string, description: "\"\" when the header is missing" }
   *         groups: { type: array, items: { type: string } }
   *         uid: { type: string }
   *     DashboardDownloadInfo:
   *       type: object
   *       properties:
   *         archivePassword: { type: string, description: "Password of the ZipCrypto ZIP the download route serves (DOWNLOAD_ARCHIVE_PASSWORD, default infected; \"\" = downloads are served unwrapped)" }
   *         retentionDays: { type: integer, nullable: true, description: "STORAGE_RETENTION_DAYS of the retrieval queue; null = no age limit" }
   *     DashboardPresence:
   *       type: object
   *       nullable: true
   *       description: Compact host presence from the presence tracker; null when the host has no samples or the tracker is unavailable.
   *       properties:
   *         currentState: { type: string, enum: [online, offline, unknown] }
   *         lastOnlineAt: { type: string, format: date-time, nullable: true }
   *         nextLikelyOnline:
   *           type: object
   *           properties:
   *             at: { type: string, format: date-time, nullable: true }
   *             confidence: { type: number }
   *             basis: { type: string, enum: [bucket, pooled, transition, none] }
   *             pool: { type: string, enum: [workdays, weekend], description: Only for basis pooled }
   *         typicalLabel: { type: string, nullable: true }
   *         typicalBasis: { type: string, nullable: true, enum: [bucket, pooled, mixed, null] }
   *         samples: { type: integer }
   *         onlineRatio: { type: number, nullable: true }
   *         timeZone: { type: string, nullable: true }
   *     DashboardHost:
   *       type: object
   *       properties:
   *         id: { type: string, description: Protected entity / device id }
   *         endpointId: { type: string }
   *         name: { type: string }
   *         fqdn: { type: string, nullable: true }
   *         ip: { type: string, nullable: true }
   *         os: { type: string, nullable: true }
   *         isOnline: { type: boolean, nullable: true }
   *         lastSeen: { type: string, nullable: true }
   *         lastUser: { type: string, nullable: true, description: Hostname index results only }
   *         matchedBy: { type: string, description: "Hostname index results only (exact, prefix, substring, fqdn, ip, user, ...)" }
   *         presence: { $ref: '#/components/schemas/DashboardPresence' }
   *     DashboardFileRequest:
   *       type: object
   *       properties:
   *         id: { type: string, format: uuid }
   *         hostQuery: { type: string }
   *         hostname: { type: string }
   *         endpointId: { type: string }
   *         deviceOnlineAtSubmit: { type: boolean, nullable: true }
   *         filePath: { type: string }
   *         reason: { type: string, nullable: true }
   *         requestedByUsername: { type: string, description: "Authentik username, or anonymous on direct access" }
   *         requestedByName: { type: string, nullable: true }
   *         requestedByEmail: { type: string, nullable: true }
   *         createdAt: { type: string, format: date-time }
   *         updatedAt: { type: string, format: date-time }
   *         status: { type: string, enum: [queued, waiting_for_host, retrieving, ready, failed, cancelled, expired, evicted] }
   *         queueJobId: { type: string, nullable: true }
   *         attempts: { type: integer }
   *         nextAttemptAt: { type: string, format: date-time, nullable: true }
   *         lastError: { type: string, nullable: true }
   *         fileSize: { type: integer, nullable: true }
   *         completedAt: { type: string, format: date-time, nullable: true }
   *         downloadedByUsername: { type: string, nullable: true }
   *         downloadedAt: { type: string, format: date-time, nullable: true }
   *         downloadCount: { type: integer }
   *         fileName: { type: string, nullable: true, description: "Name of the stored content as the queue reported it (e.g. <base>.zip)" }
   *         contentType: { type: string, nullable: true }
   *         contentEvictedAt: { type: string, format: date-time, nullable: true }
   *         evictReason: { type: string, nullable: true, enum: [quota, retention, manual, null] }
   *         contentExpiresAt: { type: string, format: date-time, nullable: true, description: "completedAt + STORAGE_RETENTION_DAYS" }
   *     DashboardFileRequestRow:
   *       allOf:
   *         - $ref: '#/components/schemas/DashboardFileRequest'
   *         - type: object
   *           properties:
   *             presence: { $ref: '#/components/schemas/DashboardPresence' }
   *     DashboardRequestEvent:
   *       type: object
   *       properties:
   *         id: { type: integer }
   *         requestId: { type: string }
   *         at: { type: string, format: date-time }
   *         actorUsername: { type: string, nullable: true }
   *         type: { type: string, enum: [created, status_changed, cancelled, downloaded, viewed, content_deleted, notified, mail_failed] }
   *         detail: { type: object, nullable: true }
   *     DashboardAuditEntry:
   *       allOf:
   *         - $ref: '#/components/schemas/DashboardRequestEvent'
   *         - type: object
   *           properties:
   *             hostname: { type: string, nullable: true }
   *             filePath: { type: string, nullable: true }
   *             requestedByUsername: { type: string, nullable: true }
   *     DashboardPageMeta:
   *       type: object
   *       properties:
   *         total: { type: integer }
   *         page: { type: integer }
   *         per_page: { type: integer }
   *         total_pages: { type: integer }
   *     DashboardHealth:
   *       type: object
   *       properties:
   *         level: { type: string, enum: [ok, warning, critical] }
   *         reasons: { type: array, items: { type: string }, description: "Critical reasons first, then warnings" }
   *         items:
   *           type: array
   *           items:
   *             type: object
   *             properties:
   *               level: { type: string, enum: [warning, critical] }
   *               reason: { type: string }
   *     DashboardMailStatus:
   *       type: object
   *       description: No secrets.
   *       properties:
   *         enabled: { type: boolean, description: "Request notifications are sent: a relay (SMTP_SERVER) is set and MAIL_ENABLED is true or unset" }
   *         enabledSetting: { type: string, enum: ['true', 'false', unset], description: "MAIL_ENABLED as set; unset = on whenever SMTP_SERVER is set" }
   *         configured: { type: boolean, description: SMTP_SERVER is set }
   *         host: { type: string, nullable: true, description: SMTP_SERVER }
   *         port: { type: integer, description: SMTP_PORT }
   *         secure: { type: boolean, description: "Implicit TLS (port 465 or SMTP_SECURE)" }
   *         startTlsAuto: { type: boolean, description: SMTP_ENABLE_STARTTLS_AUTO }
   *         tlsInsecure: { type: boolean, description: SMTP_TLS_INSECURE }
   *         authentication: { type: string, description: "SMTP_AUTHENTICATION (none, plain, login, cram_md5)" }
   *         hasUser: { type: boolean, description: "SMTP_USER_NAME is set (the name is not shown)" }
   *         domain: { type: string, nullable: true, description: "SMTP_DOMAIN (EHLO name)" }
   *         from: { type: string, description: EMAIL_FROM_ADDRESS }
   *         baseUrl: { type: string, nullable: true, description: MAIL_BASE_URL }
   *         bcc: { type: boolean, description: MAIL_BCC is set }
   *         warnings: { type: array, items: { type: string }, description: Configuration problems (no secrets) }
   *         lastSend:
   *           type: object
   *           nullable: true
   *           properties:
   *             at: { type: string, format: date-time }
   *             ok: { type: boolean }
   *             error: { type: string, nullable: true }
   *     DashboardMailTestResult:
   *       type: object
   *       properties:
   *         ok: { type: boolean, description: The relay accepted the message }
   *         to: { type: string, description: "The recipient (body to, else the caller's X-Authentik-Email)" }
   *         from: { type: string, description: EMAIL_FROM_ADDRESS used }
   *         durationMs: { type: integer }
   *         messageId: { type: string }
   *         response: { type: string, description: "The relay's final SMTP reply, e.g. 250 2.0.0 Ok: queued as 4F1A2" }
   *         accepted: { type: array, items: { type: string } }
   *         rejected: { type: array, items: { type: string } }
   *         error: { type: string, description: "Relay error (redacted, max 500 characters); only when ok is false" }
   *         code: { type: string, description: "Error code (EDNS, ESOCKET, ETIMEDOUT, ECONNECTION, ETLS, EAUTH, EENVELOPE, ...)" }
   *         originalCode: { type: string, description: "System error under it (ECONNREFUSED, ENOTFOUND, ...)" }
   *         command: { type: string, description: "SMTP step that failed (CONN, EHLO, AUTH, MAIL FROM, RCPT TO, DATA)" }
   *         responseCode: { type: integer, description: SMTP reply code of the refusal }
   *         hint: { type: string, nullable: true, description: What to check for this failure }
   *         notificationsOn: { type: boolean, description: Request notifications are on (the test mail is sent either way) }
   *         mail: { $ref: '#/components/schemas/DashboardMailStatus' }
   *     DashboardNetworkReport:
   *       type: object
   *       properties:
   *         generatedAt: { type: string, format: date-time }
   *         sourceNode: { type: string, description: Hostname of this container }
   *         durationMs: { type: integer }
   *         targets:
   *           type: array
   *           items:
   *             type: object
   *             properties:
   *               key: { type: string, enum: [console, sso, websocket, api, proxy] }
   *               label: { type: string }
   *               host: { type: string }
   *               port: { type: integer }
   *               purpose: { type: string }
   *               source: { type: string, description: Env variable or RPC the host came from }
   *               via: { type: string, enum: [direct, proxy] }
   *               status: { type: string, enum: [reachable, blocked, refused, dns-failed, tls-error, unknown] }
   *               addresses: { type: array, items: { type: string } }
   *               tcpMs: { type: integer, nullable: true }
   *               tlsAuthorized: { type: boolean, nullable: true }
   *               httpStatus: { type: integer, nullable: true }
   *               server: { type: string, nullable: true }
   *               error: { type: string, nullable: true }
   *               hint: { type: string, nullable: true }
   *         unreachable: { type: integer }
   *         notes: { type: array, items: { type: string }, description: "Discovery problems (an RPC that did not answer, a variable that does not parse)" }
   *         ticket: { type: string, description: Ready-made firewall request text }
   *   responses:
   *     DashboardForbidden:
   *       description: "Cross-site / cross-origin browser request, or the user is not in DASHBOARD_USER_GROUP (when set): { error: Forbidden, message, userGroups? }"
   *     DashboardAdminForbidden:
   *       description: "Not in DASHBOARD_ADMIN_GROUP (also the cross-origin and user-group checks): { error: Forbidden, message, userGroups }"
   *     DashboardNotFound:
   *       description: "Request not found, or it belongs to someone else (non-admins only see their own)"
   *       content:
   *         application/json:
   *           schema: { $ref: '#/components/schemas/DashboardError' }
   */

  /**
   * @swagger
   * /dashboard/api/me:
   *   get:
   *     summary: Current user, logout URL, admin flag, theme and download settings
   *     description: "Identity from X-Authentik-* headers (Traefik forward-auth). user is null on direct access (no proxy), which counts as admin. logoutUrl = AUTHENTIK_LOGOUT_URL (default /outpost.goauthentik.io/sign_out). The UI shows download.archivePassword next to the download button."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Current user
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 user: { allOf: [{ $ref: '#/components/schemas/DashboardUser' }], nullable: true }
   *                 logoutUrl: { type: string }
   *                 isAdmin: { type: boolean }
   *                 theme: { type: string, enum: [gravityzone, brick], description: "DASHBOARD_THEME (default gravityzone)" }
   *                 download: { $ref: '#/components/schemas/DashboardDownloadInfo' }
   *                 features:
   *                   type: object
   *                   description: "Switchable features, so the page never calls an API that is off (the navbar's Pending actions link and its count)"
   *                   properties:
   *                     writeActions: { type: boolean, description: "MCP_WRITE_ACTIONS_ENABLED; false = /dashboard/api/actions answers 404 disabled" }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/me', (_req, res) => {
    const user = currentUser(res);
    res.json({
      user, logoutUrl: res.locals.logoutUrl, isAdmin: isAdmin(user), theme: readTheme(deps.theme), download: { archivePassword, retentionDays },
      ...(deps.features ? { features: { writeActions: deps.features.writeActions === true } } : {}),
    });
  });

  /**
   * @swagger
   * /dashboard/api/hosts:
   *   get:
   *     summary: Host search for the request form
   *     description: "Hostname index first (GET /api/inventory/hosts), then the live device search, then the hostname resolver. Fewer than 2 characters (after trimming) answers []. At most 50 hosts, each with the `presence` of its id or endpointId (null = no samples)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: q, required: true, schema: { type: string, minLength: 2, maxLength: 128 }, description: "Hostname, FQDN, IP or user fragment" }
   *     responses:
   *       200:
   *         description: Matching hosts (max 50)
   *         content:
   *           application/json:
   *             schema: { type: array, maxItems: 50, items: { $ref: '#/components/schemas/DashboardHost' } }
   *       400:
   *         description: q longer than 128 characters
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       502:
   *         description: Device lookup failed
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   */
  r.get('/hosts', wrap(async (req, res) => {
    const q = strParam(req.query.q);
    if (q.length < 2) {
      res.json([]);
      return;
    }
    if (q.length > 128) throw new HttpError(400, 'q must be at most 128 characters');
    let hosts: HostSummary[];
    try {
      hosts = await lookup(q);
    } catch (e) {
      throw new HttpError(502, `Device lookup failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    const top = hosts.slice(0, 50);
    const pres = await presenceFor(deps.presence, top.flatMap(h => [h.id, h.endpointId]));
    res.json(top.map(h => ({ ...h, presence: pres[h.id] ?? pres[h.endpointId] ?? null })));
  }));

  /**
   * @swagger
   * /dashboard/api/requests:
   *   post:
   *     summary: Create a file request (queues a file retrieval job)
   *     description: "The requester is the Authentik user (anonymous on direct access). A best-effort host lookup records hostname, endpoint id and online state; an offline host starts as waiting_for_host, otherwise queued. Refused with 503 remote_shell_unavailable while the remote-shell gate is enforced and the websocket service is known to be unusable (see remoteShell on GET /dashboard/api/status). JSON body limit 16 kB."
   *     tags:
   *       - Dashboard
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hostId, filePath]
   *             properties:
   *               hostId: { type: string, maxLength: 128, description: "id or endpointId of a host from GET /dashboard/api/hosts (no whitespace or NUL)" }
   *               filePath: { type: string, maxLength: 1024, description: "Path on the endpoint; one pair of surrounding quotes (Copy as path) is stripped; no NUL or line breaks" }
   *               hostQuery: { type: string, maxLength: 256, description: "What was typed into the host search (re-used for the lookup)" }
   *               reason: { type: string, maxLength: 1000 }
   *     responses:
   *       201:
   *         description: Request created
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardFileRequest' }
   *       400:
   *         description: "Validation failed (code validation_failed, fields per input), or invalid JSON body"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       413: { description: "Request body too large ({ error })" }
   *       502:
   *         description: The retrieval could not be queued
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       503:
   *         description: "Remote shell unavailable (gate closed): error (why), code remote_shell_unavailable, remoteShell (the probe: ok, reason, host, error, checkedAt), action (what the operator should do) and statusPage; the same fields as the /api 503 without timestamp. An offline host is never a 503: the request is created as waiting_for_host."
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/RemoteShellUnavailable' }
   */
  r.post('/requests', wrap(async (req, res) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const fr = await requests.createRequest(dashboardActor(req, res), {
      hostId: body.hostId, hostQuery: body.hostQuery, filePath: body.filePath, reason: body.reason,
    });
    res.status(201).json(fr);
  }));

  /**
   * @swagger
   * /dashboard/api/requests:
   *   get:
   *     summary: List file requests (own; all=1 for admins), newest first
   *     description: "q searches hostname, file path, requester username/name and reason (cut to 200 characters). page and per_page are clamped to their ranges. Each row carries the `presence` of its endpoint (null = no samples)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: all, schema: { type: string, enum: ['1', 'true'] }, description: Every requester's requests (admin group only) }
   *       - { in: query, name: status, schema: { type: string, enum: [queued, waiting_for_host, retrieving, ready, failed, cancelled, expired, evicted] } }
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, maximum: 100000, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 100, default: 25 } }
   *     responses:
   *       200:
   *         description: One page of requests
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 filters:
   *                   type: object
   *                   properties:
   *                     scope: { type: string, enum: [all, mine] }
   *                     status: { type: string, nullable: true }
   *                     q: { type: string, nullable: true }
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardFileRequestRow' } }
   *       400:
   *         description: Unknown status
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       403:
   *         description: "all=1 without the admin group ({ error }), or the user-group / same-origin checks"
   */
  r.get('/requests', wrap(async (req, res) => {
    res.json(await requests.listRequests(dashboardActor(req, res), {
      all: req.query.all === '1' || req.query.all === 'true',
      status: req.query.status, q: req.query.q, page: req.query.page, perPage: req.query.per_page,
    }));
  }));

  /**
   * @swagger
   * /dashboard/api/requests/{id}:
   *   get:
   *     summary: One file request (records a viewed event)
   *     description: "Own requests only; admins see every request. No presence block (use GET /api/inventory/hosts/{id}/presence)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: The request
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardFileRequest' }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404: { $ref: '#/components/responses/DashboardNotFound' }
   */
  r.get('/requests/:id', wrap(async (req, res) => {
    res.json(await requests.getRequest(dashboardActor(req, res), String(req.params.id)));
  }));

  /**
   * @swagger
   * /dashboard/api/requests/{id}/events:
   *   get:
   *     summary: Audit events of one request, oldest first
   *     description: Own requests only; admins see every request.
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: Events
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardRequestEvent' } }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404: { $ref: '#/components/responses/DashboardNotFound' }
   */
  r.get('/requests/:id/events', wrap(async (req, res) => {
    res.json({ data: await requests.listEvents(dashboardActor(req, res), String(req.params.id)) });
  }));

  /**
   * @swagger
   * /dashboard/api/requests/{id}/cancel:
   *   post:
   *     summary: Cancel a request that is queued, waiting for its host or retrieving
   *     description: Owner or admin. Cancels the queue job, then marks the request cancelled.
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: The cancelled request
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardFileRequest' }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404: { $ref: '#/components/responses/DashboardNotFound' }
   *       409:
   *         description: "Status is not cancellable ({ error }), or the queue job could not be cancelled, probably finished meanwhile (code not_cancellable; the request is re-synced)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   */
  r.post('/requests/:id/cancel', wrap(async (req, res) => {
    res.json(await requests.cancelRequest(dashboardActor(req, res), String(req.params.id)));
  }));

  /**
   * @swagger
   * /dashboard/api/requests/{id}/download:
   *   get:
   *     summary: Download the retrieved file as a password-protected ZIP (records who downloaded)
   *     description: "Owner or admin, status ready only. The stored content (the console's archive, fetched without a console-side password) is wrapped in a ZipCrypto-encrypted ZIP (one stored entry named like the stored file) with the password DOWNLOAD_ARCHIVE_PASSWORD (default infected); the UI shows that password from download.archivePassword of GET /dashboard/api/me and /status. Content-Type application/zip, Content-Disposition attachment with the stored name (<base>.zip; .zip appended when missing) as filename and filename* (UTF-8). With DOWNLOAD_ARCHIVE_PASSWORD set to \"\" the content is served as stored (application/zip for the console archive, else the stored type or application/octet-stream). Records a downloaded event and bumps downloadCount. With ?dl=<token> (16-32 letters or digits; the dashboard's Download button, which loads the URL in a hidden iframe) on a request from the dashboard's own iframe (Sec-Fetch-Site same-origin, Sec-Fetch-Dest iframe, Origin/Referer of this host when sent), every response of this route, the file or any error, sets the cookie bdh_dl_<dls> (one of 4 fixed names; Path=/dashboard, SameSite=Lax, readable by the page, Secure on https, Max-Age 60) to <token>.ok or <token>.<status>:<url-encoded error text> (none on a redirect), so the page knows when the browser received the response; such a response may also be framed by the dashboard (frame-ancestors 'self', X-Frame-Options SAMEORIGIN). Otherwise (no or invalid token or slot, cross-site or non-iframe request) the file is served without a cookie."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *       - { in: query, name: dl, required: false, schema: { type: string, pattern: '^[A-Za-z0-9]{16,32}$' }, description: "Download start signal token, echoed as the value of the signal cookie (ignored when it does not match the pattern)" }
   *       - { in: query, name: dls, required: false, schema: { type: integer, minimum: 0, maximum: 3, default: 0 }, description: "Signal cookie slot: the cookie is bdh_dl_<dls>" }
   *     responses:
   *       200:
   *         description: The file
   *         headers:
   *           Content-Disposition: { schema: { type: string }, description: "attachment; filename=\"<name>.zip\"; filename*=UTF-8''<name>.zip" }
   *           Content-Length: { schema: { type: integer } }
   *           Set-Cookie: { schema: { type: string }, description: "Only with ?dl=<token> from the dashboard's iframe: bdh_dl_<dls>=<token>.ok (error responses: <token>.<status>:<url-encoded error text>); Path=/dashboard; Max-Age=60; SameSite=Lax[; Secure]" }
   *         content:
   *           application/zip:
   *             schema: { type: string, format: binary }
   *           application/octet-stream:
   *             schema: { type: string, format: binary }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404: { $ref: '#/components/responses/DashboardNotFound' }
   *       409:
   *         description: Request is not ready
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       410:
   *         description: "Content no longer available: evicted by the storage policy or deleted (code content_evicted), or gone from the queue"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   */
  r.get('/requests/:id/download', wrap(async (req, res) => {
    const dl = await requests.prepareDownload(dashboardActor(req, res), String(req.params.id));
    res.setHeader('Content-Type', dl.contentType);
    res.setHeader('Content-Disposition', contentDisposition(dl.fileName));
    res.setHeader('Content-Length', String(dl.body.length));
    res.end(dl.body);
  }));

  /**
   * @swagger
   * /dashboard/api/requests/{id}/content:
   *   delete:
   *     summary: Delete the retrieved content now (owner or admin; status becomes evicted, reason manual)
   *     description: Only ready requests. Records a content_deleted event.
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: The request, now evicted (evictReason manual, contentEvictedAt set, contentExpiresAt null)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardFileRequest' }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   *       404: { $ref: '#/components/responses/DashboardNotFound' }
   *       409:
   *         description: "Not ready (code not_ready), or the content was already gone (code already_evicted; the request is re-synced)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       501:
   *         description: "The queue connection cannot delete content (code not_supported)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   */
  r.delete('/requests/:id/content', wrap(async (req, res) => {
    res.json(await requests.deleteContent(dashboardActor(req, res), String(req.params.id)));
  }));

  /**
   * @swagger
   * /dashboard/api/audit:
   *   get:
   *     summary: Audit log of every request event, newest first (admin group only)
   *     description: "Admin group only (DASHBOARD_ADMIN_GROUP; direct access counts as admin). page and per_page are clamped to their ranges."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, maximum: 100000, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 200, default: 50 } }
   *     responses:
   *       200:
   *         description: One page of events
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                 filters:
   *                   type: object
   *                   properties:
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardAuditEntry' } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   */
  r.get('/audit', requireAdmin(), wrap(async (req, res) => {
    res.json(await requests.listAudit(dashboardActor(req, res), { page: req.query.page, perPage: req.query.per_page }));
  }));

  /**
   * @swagger
   * /dashboard/api/status:
   *   get:
   *     summary: Status page data (build, console login, remote shell, queue, storage, inventory, health, mail, per-request progress)
   *     description: "Admins (scope all) see every active/recent request, other users (scope mine) only their own; the other blocks are global. The console session probe is cached (default 15 s); every source is best effort (null or an error string when it fails). mail is the full mail status for admins and { enabled } for everyone else."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Status payload
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 generatedAt: { type: string, format: date-time }
   *                 scope: { type: string, enum: [all, mine] }
   *                 server:
   *                   type: object
   *                   properties:
   *                     uptimeSec: { type: integer }
   *                     version: { type: string, description: "Running build version: <major>.<minor>.<commit count> for an image build, package.json version (with -dev without a git sha) otherwise" }
   *                     gitSha: { type: string, nullable: true, description: "Short (7) BDHELPER_GIT_SHA; null for a local build" }
   *                     buildDate: { type: string, nullable: true, description: BDHELPER_BUILD_DATE }
   *                     imageTag: { type: string, nullable: true, description: BDHELPER_IMAGE_TAG }
   *                     nodeVersion: { type: string }
   *                     startedAt: { type: string, format: date-time }
   *                 console:
   *                   type: object
   *                   properties:
   *                     baseUrl: { type: string, nullable: true, description: Console host only (no scheme or path) }
   *                     configured: { type: boolean, description: false = console credentials missing }
   *                     loginBlocked:
   *                       type: object
   *                       nullable: true
   *                       description: Automatic logins blocked after a credentials rejection (lockout protection)
   *                       properties:
   *                         since: { type: string, format: date-time }
   *                         reason: { type: string }
   *                     bootLogin:
   *                       type: object
   *                       nullable: true
   *                       description: Result of the boot login (scheduled work starts after one valid session)
   *                       properties:
   *                         at: { type: string, format: date-time }
   *                         ok: { type: boolean }
   *                         error: { type: string, nullable: true }
   *                         trigger: { type: string }
   *                         pending: { type: boolean }
   *                         backgroundStarted: { type: boolean }
   *                     session: { type: string, enum: [none, pending2fa, ok] }
   *                     sessionCheckedAt: { type: string, format: date-time }
   *                     error: { type: string, description: Session probe error (only when the probe failed) }
   *                     lastAuthAt: { type: string, format: date-time, nullable: true }
   *                 remoteShell:
   *                   type: object
   *                   nullable: true
   *                   description: "Remote-shell gate: the last websocket readiness probe plus enforced, or { checked: false, enforced } before the first probe; null without a gate"
   *                   properties:
   *                     ok: { type: boolean }
   *                     checked: { type: boolean, description: "Only false, before the first probe" }
   *                     enforced: { type: boolean, description: "While enforced and not ok, new file requests get 503 remote_shell_unavailable and queue workers pause" }
   *                     checkedAt: { type: string, format: date-time }
   *                     host: { type: string, nullable: true }
   *                     connectMs: { type: integer, nullable: true }
   *                     reason: { type: string, enum: [ok, not-logged-in, no-ws-url, connect-failed, auth-rejected, unknown] }
   *                     error: { type: string, nullable: true }
   *                     serverError: { type: object, nullable: true, properties: { message: { type: string }, code: { oneOf: [{ type: integer }, { type: string }] } } }
   *                     durationMs: { type: integer }
   *                 queue:
   *                   type: object
   *                   description: Counts are null when the queue stats are unavailable
   *                   properties:
   *                     pending: { type: integer, nullable: true }
   *                     processing: { type: integer, nullable: true }
   *                     waitingForHost: { type: integer, nullable: true, description: Dashboard requests in waiting_for_host (all requesters) }
   *                     completed: { type: integer, nullable: true }
   *                     storedInConsole: { type: integer, nullable: true }
   *                     failed: { type: integer, nullable: true }
   *                     expired: { type: integer, nullable: true }
   *                     cancelled: { type: integer, nullable: true }
   *                     workerRunning: { type: boolean, nullable: true }
   *                     workerPaused: { type: string, nullable: true, description: Why the worker is paused (e.g. remote shell unavailable) }
   *                     cycleInProgress: { type: boolean, nullable: true }
   *                     intervalMs: { type: integer, nullable: true }
   *                     lastCycleAt: { type: string, format: date-time, nullable: true }
   *                     nextCycleAt: { type: string, format: date-time, nullable: true }
   *                 storage:
   *                   type: object
   *                   nullable: true
   *                   description: Retrieved-content storage (STORAGE_QUOTA_BYTES / STORAGE_RETENTION_DAYS)
   *                   properties:
   *                     usedBytes: { type: integer }
   *                     quotaBytes: { type: integer }
   *                     percent: { type: number }
   *                     retentionDays: { type: integer }
   *                     jobsWithContent: { type: integer }
   *                     oldestContentAt: { type: string, format: date-time, nullable: true }
   *                     evictedCount: { type: object, additionalProperties: { type: integer }, description: "Per reason (quota, retention, manual)" }
   *                     lastSweepAt: { type: string, format: date-time, nullable: true }
   *                 inventory: { type: object, nullable: true, description: "Hostname index status (as GET /api/inventory/status); null when unavailable" }
   *                 quarantine:
   *                   type: object
   *                   nullable: true
   *                   description: "Quarantine lane (background read of the Quarantine tab's last 30 days into QUARANTINE_DB_PATH, every QUARANTINE_SYNC_INTERVAL_SEC); null without the Quarantine tab"
   *                   properties:
   *                     enabled: { type: boolean, description: "false while QUARANTINE_SYNC_INTERVAL_SEC=0 (the tab reads on demand)" }
   *                     intervalSec: { type: integer }
   *                     active: { type: boolean, description: "The lane's scheduler ticked in the last 45 s (false before the first console session)" }
   *                     running: { type: boolean }
   *                     lastStartedAt: { type: string, format: date-time, nullable: true }
   *                     lastFinishedAt: { type: string, format: date-time, nullable: true }
   *                     lastOkAt: { type: string, format: date-time, nullable: true }
   *                     lastError: { type: string, nullable: true }
   *                     lastMs: { type: integer, nullable: true }
   *                     nextRunAt: { type: string, format: date-time, nullable: true }
   *                     consecutiveFailures: { type: integer }
   *                     records: { type: integer, nullable: true, description: Records in the stored list }
   *                     fetchedAt: { type: string, format: date-time, nullable: true, description: When the stored list was read }
   *                     window: { type: object, nullable: true, properties: { from: { type: string }, to: { type: string } } }
   *                     truncated: { type: boolean, nullable: true }
   *                     consoleTotal: { type: integer, nullable: true }
   *                 health: { $ref: '#/components/schemas/DashboardHealth' }
   *                 download: { $ref: '#/components/schemas/DashboardDownloadInfo' }
   *                 mail:
   *                   oneOf:
   *                     - $ref: '#/components/schemas/DashboardMailStatus'
   *                     - type: object
   *                       properties:
   *                         enabled: { type: boolean }
   *                 active:
   *                   type: array
   *                   description: Requests not finished yet, oldest first (max 100)
   *                   items:
   *                     type: object
   *                     properties:
   *                       id: { type: string }
   *                       hostname: { type: string }
   *                       filePath: { type: string }
   *                       requester: { type: string, description: "Display name, else username" }
   *                       requesterUsername: { type: string }
   *                       status: { type: string, enum: [queued, waiting_for_host, retrieving] }
   *                       stage: { type: integer, description: "0 queued, 1 waiting for host, 2 retrieving, 3 finished" }
   *                       stageLabel: { type: string }
   *                       percent: { type: integer, description: "queued 10, waiting 25, retrieving 40 to 95 by bytes received, ready 100" }
   *                       animated: { type: boolean }
   *                       tone: { type: string, enum: [brand, success, danger, muted] }
   *                       attempts: { type: integer }
   *                       maxAttempts: { type: integer, nullable: true }
   *                       nextAttemptAt: { type: string, format: date-time, nullable: true }
   *                       lastError: { type: string, nullable: true }
   *                       isHostOnline: { type: boolean, nullable: true }
   *                       createdAt: { type: string, format: date-time }
   *                       progress: { type: object, description: "Transfer progress of the queue job (receivedBytes, totalBytes, ...), only while known" }
   *                 recent:
   *                   type: array
   *                   description: The 10 most recently finished requests, newest first
   *                   items:
   *                     type: object
   *                     properties:
   *                       id: { type: string }
   *                       hostname: { type: string }
   *                       filePath: { type: string }
   *                       requester: { type: string }
   *                       status: { type: string, enum: [ready, failed, cancelled, expired, evicted] }
   *                       stage: { type: integer }
   *                       percent: { type: integer }
   *                       tone: { type: string, enum: [brand, success, danger, muted] }
   *                       createdAt: { type: string, format: date-time }
   *                       finishedAt: { type: string, format: date-time }
   *                       durationSec: { type: integer, nullable: true }
   *                       fileSize: { type: integer, nullable: true }
   *                       lastError: { type: string, nullable: true }
   *                       evictReason: { type: string, nullable: true, description: evicted only }
   *                       contentEvictedAt: { type: string, nullable: true, description: evicted only }
   *                       reason: { type: string, enum: [File not found], description: Only when the path did not exist on the endpoint }
   *                       pathExists: { type: boolean, enum: [false], description: Only when the path did not exist on the endpoint }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/status', wrap(async (_req, res) => {
    const user = currentUser(res);
    const [payload, inventory] = await Promise.all([
      buildStatus({ store, port, sources: statusSources, probe, owner: isAdmin(user) ? null : actorName(user) }),
      statusSources.inventory ? statusSources.inventory().catch(() => null) : Promise.resolve(null),
    ]);
    const health = computeHealth({ ...payload, inventory }, (statusSources.now ?? Date.now)());
    const mail = isAdmin(user) ? mailer.status() : { enabled: mailer.enabled };
    res.json({ ...payload, inventory, health, download: { archivePassword, retentionDays }, mail });
  }));

  /**
   * @swagger
   * /dashboard/api/health:
   *   get:
   *     summary: Health summary for the navbar dot (ok, warning, critical with one-line reasons)
   *     description: "Same summary as health on GET /dashboard/api/status, from local state and the cached (default 15 s) console session probe; no probe of its own. critical: console not configured; login blocked; boot login failed (not while pending); console unreachable (session probe error); remote shell unavailable while enforced; queue worker not running with pending jobs (not while the boot login is pending); storage >= 95 %. warning: console session stuck at 2FA; remote shell not checked yet, or unavailable but not enforced; hostname index stale; storage >= 80 %; queue worker stalled (tick overdue, or no new cycle for 30 min). Available to every dashboard user."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Health summary
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/DashboardHealth'
   *                 - type: object
   *                   properties:
   *                     checkedAt: { type: string, format: date-time }
   *       403: { $ref: '#/components/responses/DashboardForbidden' }
   */
  r.get('/health', wrap(async (_req, res) => {
    const now = statusSources.now ?? Date.now;
    const health = computeHealth(await collectHealthFacts(statusSources, probe), now());
    res.json({ ...health, checkedAt: new Date(now()).toISOString() });
  }));

  /**
   * @swagger
   * /dashboard/api/network:
   *   get:
   *     summary: Firewall check (admin group only) - which GravityZone destinations this container can reach, plus a ready-made firewall request
   *     description: "Admin group only (DASHBOARD_ADMIN_GROUP; direct access counts as admin); shown on the Status page. No login: targets come from the running configuration and the anonymous getSsoDomain / getProductInfo RPCs (3 s budget): console (BITDEFENDER_BASE_URL), sso (getSsoDomain host), websocket (getProductInfo microservicesUrl, else BITDEFENDER_WS_URL), api (BITDEFENDER_API_URL / ENRICHER_BITDEFENDER_URL when set; reported via proxy when HTTPS_PROXY applies and NO_PROXY does not exclude it), proxy (HTTPS_PROXY, TCP only). Console, SSO and websocket are always checked direct. Each target: DNS, TCP connect (5 s), TLS handshake, GET /; all in parallel, the run capped at 8 s. 12 runs/min per IP. The report is redacted with every secret the process knows."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Firewall check report
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardNetworkReport' }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       429:
   *         description: "Rate limited: { error, retryAfterSeconds } with a Retry-After header"
   *         headers:
   *           Retry-After: { schema: { type: integer } }
   *       500:
   *         description: "The check itself failed ({ error: Internal error })"
   */
  r.get('/network', requireAdmin(), ...networkCheckHandlers({ logPrefix: '[dashboard]', ...deps.network }));

  /**
   * @swagger
   * /dashboard/api/mail:
   *   get:
   *     summary: Mail notification settings and the last send result (admin group only)
   *     description: "Admin group only (DASHBOARD_ADMIN_GROUP; direct access counts as admin). No secrets: relay host/port, implicit TLS, from address, link base (MAIL_BASE_URL), whether MAIL_BCC is set, and the last send of this process."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Mail status
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardMailStatus' }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   */
  r.get('/mail', requireAdmin(), (_req, res) => {
    res.json(mailer.status());
  });

  /**
   * @swagger
   * /dashboard/api/mail/test:
   *   post:
   *     summary: Send a test mail through the relay (admin group only)
   *     description: "Admin group only. Works whenever SMTP_SERVER is set, also with MAIL_ENABLED=false (check the relay before switching notifications on). Recipient: body to (one plain address), else the caller's X-Authentik-Email. No MAIL_BCC copy. Rate limited per admin (default 5 per 10 minutes). Logged to the console (who, recipient, result)."
   *     tags:
   *       - Dashboard
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               to: { type: string, maxLength: 254, description: "One plain address (no display name, no list); empty = your own" }
   *     responses:
   *       200:
   *         description: Sent
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardMailTestResult' }
   *       400:
   *         description: "No recipient: no body to and the session has no email address (code no_email), or to is not one plain address (code invalid_recipient)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       409:
   *         description: "SMTP_SERVER is not set (code mail_not_configured)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       429:
   *         description: "Too many test mails (code rate_limited); Retry-After header"
   *         headers:
   *           Retry-After: { schema: { type: integer } }
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardError' }
   *       502:
   *         description: "The relay refused or could not be reached: same body with ok false and error"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/DashboardMailTestResult' }
   */
  const mailTestLimiter = new RateLimiter(deps.mailTestRateLimit?.max ?? 5, deps.mailTestRateLimit?.windowMs ?? 10 * 60_000);
  r.post('/mail/test', requireAdmin(), wrap(async (req, res) => {
    const user = currentUser(res);
    const who = user ? user.username : `${DIRECT_ACCESS_USER} (direct access)`;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { to?: unknown };
    if (body.to !== undefined && body.to !== null && typeof body.to !== 'string') {
      throw new HttpError(400, 'to must be a string', {}, 'invalid_recipient');
    }
    const requested = typeof body.to === 'string' ? body.to.trim() : '';
    const to = requested || (user?.email || '').trim();
    if (!to) {
      console.warn(`[mail] test mail by ${who} refused: no recipient (no address entered and the session has no X-Authentik-Email)`);
      throw new HttpError(400, 'No recipient: enter an address (your session has no X-Authentik-Email)', {}, 'no_email');
    }
    if (!isPlainEmail(to)) {
      console.warn(`[mail] test mail by ${who} refused: recipient is not one plain address (${to.length} chars)`);
      throw new HttpError(400, 'Enter one plain address such as name@example.org (no display name, no list)', {}, 'invalid_recipient');
    }
    if (!mailer.configured) {
      console.warn(`[mail] test mail by ${who} to ${to} refused: SMTP_SERVER is not set in this container's environment, so there is no relay to send through`);
      throw new HttpError(409, 'SMTP_SERVER is not set: no relay to send through', {}, 'mail_not_configured');
    }
    const wait = mailTestLimiter.check(user ? `u:${user.username}` : `ip:${req.ip || 'unknown'}`);
    if (wait > 0) {
      const sec = Math.ceil(wait / 1000);
      res.setHeader('Retry-After', String(sec));
      console.warn(`[mail] test mail by ${who} refused: rate limit (retry in ${sec} s)`);
      throw new HttpError(429, `Too many test mails: try again in ${sec} s`, {}, 'rate_limited');
    }
    const c = mailer.config;
    const when = new Date().toISOString();
    const state = mailer.enabled ? 'ON' : 'OFF (MAIL_ENABLED=false)';
    const relay = `${c.host || 'injected transport'}:${c.port}`;
    const lines: Array<[string, string]> = [
      ['Relay', relay], ['Authentication', c.authentication], ['STARTTLS', c.secure ? 'implicit TLS' : c.startTlsAuto ? 'auto' : 'off'],
      ['EHLO name', c.domain || '(default)'], ['From', c.from], ['Requested by', who], ['Sent at', when], ['Request notifications', state],
    ];
    console.log(`[mail] test mail by ${who} to ${to} via ${relay} (auth ${c.authentication}, from ${addressOf(c.from)})`);
    const t0 = Date.now();
    const result = await mailer.send({
      to,
      subject: 'Test mail',
      text: `This is a test mail from ${BRAND_NAME}: the relay accepted it, so mail delivery works.\n\n${lines.map(([k, v]) => `${k}: ${v}`).join('\n')}\n`,
      html: `${mailBrandHeaderHtml()}<p>This is a test mail from ${BRAND_NAME}: the relay accepted it, so mail delivery works.</p><table>${lines.map(([k, v]) => `<tr><td style="padding:2px 12px 2px 0;color:#666">${escapeHtml(k)}</td><td>${escapeHtml(v)}</td></tr>`).join('')}</table>`,
    }, { verbose: true }); // a test mail always logs its SMTP conversation
    const durationMs = Date.now() - t0;
    const hint = mailErrorHint(result, c);
    if (result.ok) {
      console.log(`[mail] test mail by ${who} to ${to}: accepted in ${durationMs} ms${result.response ? ` (${result.response})` : ''}${result.messageId ? ` ${result.messageId}` : ''}`);
    } else {
      const tag = [result.code, result.originalCode, result.command].filter(Boolean).join('/');
      console.warn(`[mail] test mail by ${who} to ${to}: FAILED after ${durationMs} ms${tag ? ` [${tag}]` : ''}: ${result.error}${hint ? ` | hint: ${hint}` : ''}`);
    }
    res.status(result.ok ? 200 : 502).json({ ...result, hint, to, from: c.from, durationMs, notificationsOn: mailer.enabled, mail: mailer.status() });
  }));

  r.use((_req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  r.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (isServiceError(err)) {
      if (debugEnabled() && Object.keys(err.log).length > 0) {
        console.debug(`[dashboard] ${err.httpStatus} ${err.message}`, new Redactor(environmentSecrets()).redact(err.log));
      }
      if (err.retryAfterSec !== undefined) res.setHeader('Retry-After', String(err.retryAfterSec));
      res.status(err.httpStatus).json(serviceErrorBody(err));
      return;
    }
    if (err instanceof HttpError) {
      if (debugEnabled() && Object.keys(err.extra).length > 0) {
        console.debug(`[dashboard] ${err.status} ${err.message}`, new Redactor(environmentSecrets()).redact(err.extra));
      }
      res.status(err.status).json({
        error: err.message,
        ...(err.code ? { code: err.code } : {}),
        ...(err.fields ? { fields: err.fields } : {}),
        ...(err.body ?? {}),
      });
      return;
    }
    const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status: unknown }).status) : 500;
    if (status === 400 || status === 413) {
      res.status(status).json({ error: status === 413 ? 'Request body too large' : 'Invalid request body' });
      return;
    }
    console.error(`[dashboard] internal error: ${err instanceof Error ? err.message : String(err)}`);
    res.status(500).json({ error: 'Internal error' });
  });

  return r;
}
