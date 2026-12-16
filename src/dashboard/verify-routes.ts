/**
 * GET /dashboard/api/verify (admins): the verification report of verify.ts, as JSON or (?format=text) as plain
 * text for pasting into a chat. Read-only and passive: no console request, no login, no lane start. Same gates as
 * the error log (same-origin check, Authentik identity, DASHBOARD_USER_GROUP, DASHBOARD_ADMIN_GROUP).
 */
import express from 'express';
import type { Request, Response } from 'express';
import { authentikMiddleware, currentUser, requireAdmin, requireUserGroup } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import { buildVerifyReport, formatVerifyText, STATUSES, type VerifySources } from './verify.js';
import { redactForLog } from '../server/log-safe.js';

export function createVerifyRouter(sources: () => VerifySources): express.Router {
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

  /**
   * @swagger
   * /dashboard/api/verify:
   *   get:
   *     summary: Verification report after a deploy (admin group only; passive, no console request)
   *     description: "Admin group only. One read-only report of what the running process already knows, to confirm after a deploy that the features work: build (git sha, image tag, build date, Node, uptime), data (DATA_DIR as /app/data, . or custom; every database's file name or 'outside DATA_DIR', exists / size / writable / WAL, free space; never a full path), console session (stored boot login state, login block, login mode, restart guard; NO session probe), remote-shell readiness, inventory (sweep, details coverage, presence lane), presence-history move, quarantine lane, console activity lane (backfill, halved windows, page size, refused access, session logs by state), queue (counts, oldest pending, failure shapes), storage, error log (open groups, top 5), mail, recent warn/error lines and the non-secret settings. It never logs in, never sends a console request and never starts a lane, so it can be run any number of times. Each check has status ok | warn | fail | pending | off and a hint when not ok; verdict is the worst status (fail > warn > pending > ok). Meant to be pasted to a third party: no user names, e-mail addresses, IPs, endpoint host names, requested paths, transcript text, tokens or credentials (free texts are scrubbed of the personal values the stores hold and of addresses, paths and host names). format=text returns a compact plain-text version."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: format, schema: { type: string, enum: [json, text], default: json } }
   *     responses:
   *       200:
   *         description: The report
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 format: { type: string, enum: [bdhelper-verify] }
   *                 version: { type: integer }
   *                 generatedAt: { type: string, format: date-time }
   *                 verdict: { type: string, enum: [ok, warn, fail, pending] }
   *                 counts: { type: object, additionalProperties: { type: integer } }
   *                 checks:
   *                   type: array
   *                   items:
   *                     type: object
   *                     properties:
   *                       id: { type: string }
   *                       area: { type: string }
   *                       status: { type: string, enum: [ok, warn, fail, pending, off] }
   *                       summary: { type: string }
   *                       facts: { type: object }
   *                       hint: { type: string, nullable: true }
   *                 logs: { type: array, items: { type: object, properties: { ts: { type: string }, level: { type: string }, msg: { type: string } } } }
   *           text/plain: { schema: { type: string } }
   *       400: { description: "Unknown format (code invalid_format)" }
   *       403: { $ref: '#/components/responses/DashboardAdminForbidden' }
   */
  r.get('/', (req: Request, res: Response) => {
    const format = typeof req.query.format === 'string' && req.query.format ? req.query.format : 'json';
    if (format !== 'json' && format !== 'text') {
      res.status(400).json({ error: 'format must be json or text', code: 'invalid_format' });
      return;
    }
    const user = currentUser(res);
    const who = user ? user.username : 'anonymous (direct access)';
    const t0 = Date.now();
    const src = sources();
    // The caller's own identity is scrubbed as well (it may sit in a log line of the ring buffer)
    const own = user ? [user.username, user.name, user.email].filter((v): v is string => typeof v === 'string' && v !== '') : [];
    const identities = src.identities;
    buildVerifyReport({ ...src, identities: async () => [...own, ...(identities ? await identities() : [])] }).then(report => {
      const counts = STATUSES.map(s => `${s} ${report.counts[s]}`).join(', ');
      console.log(`[verify] verification report by ${who}: ${report.verdict.toUpperCase()} (${counts}) in ${Date.now() - t0} ms`);
      if (format === 'text') {
        res.type('text/plain; charset=utf-8').send(formatVerifyText(report));
        return;
      }
      res.json(report);
    }).catch(e => {
      const msg = redactForLog(e instanceof Error ? e.message : String(e));
      console.error(`[verify] verification report by ${who} failed: ${msg}`);
      res.status(500).json({ error: 'The verification report could not be built (see the [verify] line of the service log)' });
    });
  });
  return r;
}
