/**
 * Pending write actions on the dashboard (/dashboard/api/actions): the only place an MCP proposal can be approved.
 *
 * Gates: the dashboard's same-origin check, the Authentik identity, DASHBOARD_USER_GROUP. Who sees and decides what
 * is src/actions/identity.ts (owner by Authentik uid = token sub, or a dashboard admin; anyone else: not_found).
 *
 * Approve / reject are POSTs that also need (confirmGuard): the header X-Bdhelper-Confirm: 1 and a JSON body (a cross-site
 * form cannot send either without a CORS preflight, which this service never allows), Sec-Fetch-Site same-origin
 * when the browser sends it, an Origin equal to the host when sent, and the action id repeated in the body. There
 * is no GET that changes anything: the confirmation URL an assistant hands out only shows the action.
 *
 * Every error answer is printed by the HTTP error logger (src/server/error-log.ts); the service prints one
 * `[actions]` line per state change and per refusal.
 */
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { authentikMiddleware, currentUser, requireUserGroup, sendJsonQuiet } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import { ActionError, type ActionService } from '../actions/service.js';
import { redactForLog } from '../server/log-safe.js';
import { ERROR_LOG_EXPECTED } from '../server/error-log.js';

export const CONFIRM_HEADER = 'x-bdhelper-confirm';

function forwardedHost(req: Request): string | undefined {
  const fwd = req.headers['x-forwarded-host'];
  return (Array.isArray(fwd) ? fwd[0] : fwd)?.split(',')[0].trim() || req.headers.host;
}

/** The extra checks of a state-changing request (on top of sameOriginOnly). */
export function confirmGuard(req: Request, res: Response, next: NextFunction): void {
  const refuse = (why: string): void => {
    console.warn(`[actions] ${req.method} ${req.baseUrl}${req.path} refused: ${why}`);
    sendJsonQuiet(res, 403, { error: 'forbidden', message: `Refused: ${why}. Approve or reject from the dashboard page.` });
  };
  if (req.headers[CONFIRM_HEADER] !== '1') return refuse('missing confirmation header');
  if (!req.is('application/json')) return refuse('not a JSON request');
  const site = req.headers['sec-fetch-site'];
  if (site !== undefined && site !== 'same-origin') return refuse(`Sec-Fetch-Site is ${String(site).slice(0, 20)}`);
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let h = '';
    try { h = new URL(String(origin)).host; } catch { h = ''; }
    if (!h || h !== forwardedHost(req)) return refuse('cross-origin request');
  }
  const body = req.body as { id?: unknown } | undefined;
  if (!body || body.id !== req.params.id) return refuse('the body does not name this action');
  next();
}

export function createActionsRouter(service: ActionService): express.Router {
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());
  r.use(express.json({ limit: '4kb' }));

  const fail = (res: Response, e: unknown): void => {
    if (e instanceof ActionError) {
      if (e.retryAfterSec) res.setHeader('Retry-After', String(e.retryAfterSec));
      // Write actions switched off on this server: an expected state, not an error (console line only)
      if (e.status === 404 && e.code === 'disabled' && res.locals) res.locals[ERROR_LOG_EXPECTED] = true;
      res.status(e.status).json({ error: e.code, message: e.message });
      return;
    }
    const msg = redactForLog(e instanceof Error ? e.message : String(e));
    console.error(`[actions] request failed: ${msg}`);
    res.status(500).json({ error: 'internal_error', message: `The action could not be processed: ${msg}` });
  };

  /**
   * @swagger
   * /dashboard/api/actions:
   *   get:
   *     summary: "MCP write actions waiting for (or past) a person's approval"
   *     description: "The viewer's own proposals (owner = the Authentik uid, which equals the MCP token's sub); dashboard admins see every user's. Newest first. 404 {error: disabled} when MCP_WRITE_ACTIONS_ENABLED is not true."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: status, schema: { type: string, enum: [pending, executing, done, failed, unknown, rejected, expired] } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1 } }
   *     responses:
   *       200: { description: "{actions, total, page, perPage, all}" }
   *       404: { description: Write actions are off }
   */
  r.get('/', (req, res) => {
    const page = parseInt(String(req.query.page ?? '1'), 10) || 1;
    service.list(currentUser(res), { status: typeof req.query.status === 'string' ? req.query.status : null, page })
      .then(out => res.json({ ...out, ttlMin: service.settings.ttlMin }), e => fail(res, e));
  });

  /**
   * @swagger
   * /dashboard/api/actions/{id}:
   *   get:
   *     summary: "One MCP write action, with the exact console request approving it would send"
   *     description: "Another user's action answers the same 404 as an unknown id."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, format: uuid } }
   *     responses:
   *       200: { description: The action }
   *       404: { description: Unknown, not yours, or write actions are off }
   */
  r.get('/:id', (req, res) => {
    service.get(currentUser(res), req.params.id).then(a => res.json(a), e => fail(res, e));
  });

  /**
   * @swagger
   * /dashboard/api/actions/{id}/approve:
   *   post:
   *     summary: "Approve an MCP write action: sends its ONE console request now (never retried)"
   *     description: "Owner or dashboard admin, signed in through Authentik (response actions: administrators only, and the body must also carry confirm: <the host name> as shown on the page; 400 confirm_mismatch otherwise, nothing sent). Needs header X-Bdhelper-Confirm: 1 and body {id: <the same id>}; when the request carries console text (notes, status / assignee changes) also shown: <requestSha256 of the page> (409 preview_changed if the request would differ from what the page showed, nothing sent). Atomic: only one approval can win (409 already_decided / expired otherwise). The answer is the action with its outcome: done, failed (refused or not sent) or unknown (no answer: check the console)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, format: uuid } }
   *     responses:
   *       200: { description: The action after the attempt }
   *       403: { description: Not allowed, or the confirmation checks failed }
   *       404: { description: Unknown or not yours }
   *       400: { description: "confirm_mismatch: the typed host name does not match (response actions); still pending" }
   *       409: { description: Already decided or expired }
   *       503: { description: No console session; the action stays pending }
   * /dashboard/api/actions/{id}/reject:
   *   post:
   *     summary: "Reject an MCP write action (nothing is sent)"
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, format: uuid } }
   *     responses:
   *       200: { description: The rejected action }
   *       403: { description: Not allowed, or the confirmation checks failed }
   *       404: { description: Unknown or not yours }
   *       409: { description: Already decided or expired }
   */
  r.post('/:id/approve', confirmGuard, (req, res) => {
    const body = req.body as { confirm?: unknown; shown?: unknown };
    service.approve(currentUser(res), req.params.id, { confirm: body.confirm, shown: body.shown }).then(a => res.json(a), e => fail(res, e));
  });
  r.post('/:id/reject', confirmGuard, (req, res) => {
    service.reject(currentUser(res), req.params.id).then(a => res.json(a), e => fail(res, e));
  });
  return r;
}
