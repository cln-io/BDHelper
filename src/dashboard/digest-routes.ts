/**
 * /dashboard/api/digest (admins): the daily SOC digest's settings and stored state, and the Status card's
 * "Preview" / "Send now" button. The routes only read and write digest.db: a POST stores a request that the digest
 * lane (src/notify/digest-lane.ts, on the shared scheduler) runs at its next tick; the page polls the request.
 * They never read the console themselves and never log in.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { authentikMiddleware, currentUser, requireAdmin, requireUserGroup, DIRECT_ACCESS_USER } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import type { DigestStore, DigestRequest } from '../notify/digest-store.js';
import type { DigestConfig } from '../notify/digest-config.js';
import { digestStatus } from '../notify/digest-lane.js';
import { RateLimiter } from '../diagnostics/security.js';
import { redactForLog } from '../server/log-safe.js';

export interface DigestRouteDeps {
  store: DigestStore;
  config: DigestConfig;
  mailConfigured: () => boolean;
  now?: () => number;
  /** Previews per admin (default 10 per 10 minutes); sends are limited by DIGEST_SENDS_PER_HOUR rows in digest.db. */
  previewRateLimit?: { max: number; windowMs: number };
  /** Send-now requests per admin per hour (default 3), counted in digest.db (survives restarts). */
  sendsPerHour?: number;
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

const REQUEST_ID = /^[0-9a-f-]{36}$/;

/** A request without its HTML (the poll answer). */
function view(r: DigestRequest): Omit<DigestRequest, 'html'> & { hasHtml: boolean } {
  const { html, ...rest } = r;
  return { ...rest, hasHtml: !!html };
}

/** The preview document's own policy: inline styles of the mail only, no script, framed by the dashboard only. */
export const PREVIEW_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox";

export function createDigestRouter(deps: DigestRouteDeps): express.Router {
  const { store, config } = deps;
  const now = deps.now ?? Date.now;
  const previewLimiter = new RateLimiter(deps.previewRateLimit?.max ?? 10, deps.previewRateLimit?.windowMs ?? 10 * 60_000);
  const sendsPerHour = deps.sendsPerHour ?? 3;
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());
  r.use(requireAdmin());
  r.use(express.json({ limit: '1kb' }));
  r.use((_req, _res, next) => { store.ready.then(() => next(), next); });

  /**
   * @swagger
   * /dashboard/api/digest:
   *   get:
   *     summary: Daily SOC digest settings and state (admin group only)
   *     description: "Admin group only. The DIGEST_* settings (recipients counted, never listed), configuration warnings, whether the digest lane ticks, the next due time (DIGEST_TIMEZONE wall clock as ISO UTC), today's and the last 7 days' outcome (state claimed | sending | sent | notice_sent | failed | gave_up | skipped | interrupted, attempts, reason) and the latest preview / send-now request (with its plain text). Read from digest.db only: no console request."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: Digest status
   *         content:
   *           application/json:
   *             schema: { type: object }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   */
  r.get('/', wrap(async (_req, res) => {
    res.json(await digestStatus(store, config, deps.mailConfigured(), now()));
  }));

  /**
   * @swagger
   * /dashboard/api/digest/run:
   *   post:
   *     summary: Build a digest preview, or send the digest now (admin group only)
   *     description: "Admin group only. Stores a request that the digest lane runs at its next tick (within about 15 s, later while an index sweep runs); poll GET /dashboard/api/digest/requests/{id}. mode preview builds the last 24 h digest and keeps its text and HTML (nothing is sent); mode send builds it and mails it to DIGEST_RECIPIENTS only (the request cannot name recipients; it does not count as the day's scheduled digest). One request at a time (409 busy). Limits: previews 10 per admin per 10 minutes, sends 3 per admin per hour. Logged to the console (who, mode, outcome; never addresses)."
   *     tags:
   *       - Dashboard
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [mode]
   *             properties:
   *               mode: { type: string, enum: [preview, send] }
   *     responses:
   *       202: { description: "Accepted: { request }" }
   *       400: { description: "mode is not preview or send (code invalid_mode)" }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       409: { description: "A request is still running (code busy), or sending is not possible: no valid DIGEST_RECIPIENTS (code no_recipients), SMTP_SERVER not set (code mail_not_configured)" }
   *       429: { description: "Too many requests (code rate_limited); Retry-After header" }
   */
  r.post('/run', wrap(async (req, res) => {
    const user = currentUser(res);
    const who = user ? user.username : `${DIRECT_ACCESS_USER} (direct access)`;
    const mode = (req.body && typeof req.body === 'object' ? (req.body as { mode?: unknown }).mode : undefined);
    const refuse = (status: number, code: string, error: string, retryAfterSec?: number): void => {
      console.warn(`[digest] ${typeof mode === 'string' ? mode : 'run'} request by ${who} refused (${code}): ${error}`);
      if (retryAfterSec !== undefined) res.setHeader('Retry-After', String(retryAfterSec));
      res.status(status).json({ error, code });
    };
    if (mode !== 'preview' && mode !== 'send') return refuse(400, 'invalid_mode', 'mode must be preview or send');
    const hourAgo = new Date(now() - 3_600_000).toISOString();
    const sendLimited = async (): Promise<boolean> => (await store.countSendsSince(who, hourAgo)) >= sendsPerHour;
    if (mode === 'send') {
      if (!config.recipients.length) return refuse(409, 'no_recipients', 'DIGEST_RECIPIENTS has no valid address: there is nobody to send the digest to');
      if (!deps.mailConfigured()) return refuse(409, 'mail_not_configured', 'SMTP_SERVER is not set: no relay to send through');
      if (await sendLimited()) return refuse(429, 'rate_limited', `At most ${sendsPerHour} digests per hour per admin: try again later`, 600);
    } else {
      // Previews cost console reads only (no mail): a per-process limit is enough
      const wait = previewLimiter.check(`u:${who}`);
      if (wait > 0) return refuse(429, 'rate_limited', `Too many previews: try again in ${Math.ceil(wait / 1000)} s`, Math.ceil(wait / 1000));
    }
    // One statement admits the request: no other open request, and (sends) the hourly limit, also across replicas
    const created = await store.createRequest(mode, who, new Date(now()).toISOString(), mode === 'send' ? { max: sendsPerHour, sinceIso: hourAgo } : undefined);
    if (!created) {
      if (mode === 'send' && !(await store.hasOpenRequest()) && (await sendLimited())) return refuse(429, 'rate_limited', `At most ${sendsPerHour} digests per hour per admin: try again later`, 600);
      return refuse(409, 'busy', 'A digest preview or send is still running: wait for it to finish');
    }
    console.log(`[digest] ${mode === 'send' ? 'send-now' : 'preview'} requested by ${who} (request ${created.id}; the digest lane runs it at its next tick)`);
    res.status(202).json({ request: view(created) });
  }));

  /**
   * @swagger
   * /dashboard/api/digest/requests/{id}:
   *   get:
   *     summary: One preview / send-now request (admin group only)
   *     description: "state pending | running | sending | done | failed, error, subject, the plain text and hasHtml (the HTML is served by /dashboard/api/digest/requests/{id}/preview.html)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f-]{36}$' } }
   *     responses:
   *       200: { description: "{ request }" }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       404: { description: Unknown request }
   * /dashboard/api/digest/requests/{id}/preview.html:
   *   get:
   *     summary: The HTML of a built digest (admin group only)
   *     description: "The mail's HTML part as built for the request, with a policy of its own (inline styles only, no script; framed only by the dashboard) for the Status card's preview frame."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f-]{36}$' } }
   *     responses:
   *       200: { description: The HTML, content: { text/html: { schema: { type: string } } } }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   *       404: { description: Unknown request or no HTML yet }
   */
  r.get('/requests/:id', wrap(async (req, res) => {
    const id = String(req.params.id);
    const found = REQUEST_ID.test(id) ? await store.getRequest(id) : null;
    if (!found) { res.status(404).json({ error: 'Unknown digest request', code: 'not_found' }); return; }
    res.json({ request: view(found) });
  }));

  r.get('/requests/:id/preview.html', wrap(async (req, res) => {
    const id = String(req.params.id);
    const found = REQUEST_ID.test(id) ? await store.getRequest(id) : null;
    if (!found?.html) { res.status(404).json({ error: 'No digest HTML for this request', code: 'not_found' }); return; }
    // Replaces the dashboard's page policy for this one document: the mail's inline styles, framed by the Status card
    res.setHeader('Content-Security-Policy', PREVIEW_CSP);
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.type('html').send(found.html);
  }));

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });
  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status: unknown }).status) : 500;
    if (status === 400 || status === 413) {
      // The body itself is never logged
      console.warn(`[digest] ${req.method} ${req.baseUrl}${req.path} refused: ${status === 413 ? 'request body too large' : 'invalid request body'}`);
      res.status(status).json({ error: status === 413 ? 'Request body too large' : 'Invalid request body' });
      return;
    }
    console.error(`[digest] internal error: ${redactForLog(err instanceof Error ? err.message : String(err))}`);
    res.status(500).json({ error: 'Internal error' });
  });
  return r;
}
