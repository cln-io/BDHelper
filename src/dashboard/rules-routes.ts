/**
 * /dashboard/api/rules: the Rules page's API (page /dashboard/rules, navbar Rules). Every signed-in dashboard user
 * (the DASHBOARD_USER_GROUP gate of the Quarantine and Console activity pages, same-origin protection), not
 * admin-only. Reads rules.db only, which the rules lane (rules-sync.ts) fills; no route here calls the console, and
 * nothing creates, changes, enables or deletes a rule.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { authentikMiddleware, requireUserGroup } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import type { RulesStore } from './rules-store.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { dashboardActor, isServiceError, serviceErrorBody } from '../services/actor.js';
import type { RulesService } from '../services/rules.js';

export interface RulesRouteDeps {
  store: RulesStore;
  service: RulesService;
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

function redact(s: string): string { return new Redactor(environmentSecrets()).redactString(s).slice(0, 600); }

export function createRulesRouter(deps: RulesRouteDeps): express.Router {
  const { store, service } = deps;
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());
  r.use(express.json({ limit: '1kb' }));
  r.use((_req, _res, next) => { store.ready.then(() => next(), next); });

  /**
   * @swagger
   * components:
   *   schemas:
   *     DashboardRuleSync:
   *       type: object
   *       description: "State of the rules lane: the rule list (source console = DetectionRules.readRecords, public-api = getCustomRulesList) and the incident link scan."
   *       properties:
   *         enabled: { type: boolean }
   *         source: { type: string, enum: [console, public-api] }
   *         windowDays: { type: integer, description: "RULES_INCIDENT_WINDOW_DAYS: incidents (by last update) the counts cover" }
   *         rules:
   *           type: object
   *           properties:
   *             state: { type: string, nullable: true, enum: [ok, not_configured, not_enabled, waiting_session, failing, off], description: "not_enabled: the Public API key lacks the Incidents API (message says what to enable)" }
   *             message: { type: string, nullable: true }
   *             fetchedAt: { type: string, format: date-time, nullable: true }
   *             error: { type: string, nullable: true }
   *             stored: { type: integer, nullable: true }
   *         links:
   *           type: object
   *           properties:
   *             state: { type: string, nullable: true }
   *             message: { type: string, nullable: true }
   *             scannedAt: { type: string, format: date-time, nullable: true }
   *             error: { type: string, nullable: true }
   *             complete: { type: boolean, description: "The last scan reached the window's start (false: only the newest RULES_INCIDENT_MAX_PAGES pages)" }
   *             incidents: { type: integer }
   *             scanned: { type: integer }
   *             pending: { type: integer }
   *         refreshing: { type: boolean }
   *         note: { type: string, description: "How incidents are linked (the console's per-rule filter, verified live; alert fields, not yet)" }
   *     DashboardRule:
   *       type: object
   *       description: "A custom detection rule, normalised from either source. Console times without offset as the console sends them."
   *       properties:
   *         id: { type: string }
   *         name: { type: string }
   *         description: { type: string, nullable: true }
   *         enabled: { type: boolean, nullable: true }
   *         severity: { type: integer, nullable: true, description: "1 low, 2 medium, 3 high (other values as sent)" }
   *         severityLabel: { type: string, nullable: true }
   *         kind: { type: string, nullable: true, enum: [basic, yara, advanced] }
   *         kindLabel: { type: string, nullable: true }
   *         target: { type: string, nullable: true, description: "What a Basic rule watches (file, process, connection, registry, ...)" }
   *         tags: { type: array, items: { type: string } }
   *         owner: { type: string, nullable: true }
   *         created: { type: string, nullable: true }
   *         lastModified: { type: string, nullable: true }
   *         automaticActionsEnabled: { type: boolean, nullable: true }
   *         counts:
   *           type: object
   *           properties:
   *             open: { type: integer, description: "Linked incidents open or under investigation" }
   *             total: { type: integer }
   *             lastHit: { type: string, nullable: true, description: "Newest linked alert (else the incident's last update)" }
   */

  /**
   * @swagger
   * /dashboard/api/rules:
   *   get:
   *     summary: Custom detection rules with their incident counts (stored list)
   *     description: "Dashboard user group. The list the rules lane stored (RULES_SYNC_INTERVAL_SEC, default 900 s; RULES_SOURCE console or public-api), filtered, sorted and paged in SQL, with per rule the incidents linked to it in the last RULES_INCIDENT_WINDOW_DAYS (open and total, last hit). Read-only: no console call."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: q, schema: { type: string, maxLength: 200 }, description: "Text in name, description, owner, tags, target or criteria" }
   *       - { in: query, name: enabled, schema: { type: string, enum: ['on', 'off'] } }
   *       - { in: query, name: severity, schema: { type: integer } }
   *       - { in: query, name: kind, schema: { type: string, enum: [basic, yara, advanced] } }
   *       - { in: query, name: hits, schema: { type: string, enum: ['1'] }, description: "Only rules with linked incidents in the window" }
   *       - { in: query, name: sort, schema: { type: string, enum: [name, severity, enabled, kind, open, total, hit, modified, created], default: name } }
   *       - { in: query, name: dir, schema: { type: string, enum: [asc, desc] } }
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
   *                 data: { type: array, items: { $ref: '#/components/schemas/DashboardRule' } }
   *                 facets: { type: object, description: "Counts of the whole list per kind, severity and on / off" }
   *                 sync: { $ref: '#/components/schemas/DashboardRuleSync' }
   *       400:
   *         description: "Invalid filter (code invalid_param, param)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/', wrap(async (req, res) => {
    res.json(await service.list(dashboardActor(req, res), req.query));
  }));

  /**
   * @swagger
   * /dashboard/api/rules/refresh:
   *   post:
   *     summary: Ask the rules lane for a re-read now
   *     description: "Dashboard user group. Stamps a request in rules.db; the lane reads the rule list and scans the incident window within about 15 s. No console call in this request."
   *     tags:
   *       - Dashboard
   *     responses:
   *       202: { description: "Requested", content: { application/json: { schema: { type: object, properties: { requested: { type: boolean } } } } } }
   */
  r.post('/refresh', wrap(async (req, res) => {
    res.status(202).json(await service.requestRefresh(dashboardActor(req, res)));
  }));

  /**
   * @swagger
   * /dashboard/api/rules/{id}:
   *   get:
   *     summary: One custom detection rule with its linked incidents
   *     description: "Dashboard user group. The stored rule (criteria, EDRQL / YARA / advanced query text, automatic actions, targets) and the incidents of the window linked to it (the console's per-rule incident filter, or alerts naming it), newest alert first, with the matched criteria the newest alert carried (criteriaState unavailable when the console's value did not decode). A rule id the alerts name but the list no longer has answers rule null, removed true. The per-rule filter link is verified live; linking from alert fields is not yet (sync.note)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-fA-F]{24}$' } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1, default: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 200, default: 50 } }
   *     responses:
   *       200:
   *         description: The rule
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 rule: { type: object, nullable: true, description: "DashboardRule plus criteria [{field, relation, values, operator}], edrql, yara, advancedQuery, alertName, automaticActions [{type, label, enabled}], targetCompanies, targetTags, generateRca, criteriaModified, source" }
   *                 removed: { type: boolean }
   *                 name: { type: string, nullable: true }
   *                 counts: { type: object }
   *                 incidents:
   *                   type: object
   *                   properties:
   *                     meta: { $ref: '#/components/schemas/DashboardPageMeta' }
   *                     data: { type: array, items: { type: object, description: "id, number, consoleUrl (the incident in the GravityZone console, null without BITDEFENDER_BASE_URL), status, statusLabel, open, score, host, endpointId, created, lastUpdated, alerts, firstAt, lastAt, ruleName, criteria, criteriaState, alertsPartial" } }
   *                 sync: { $ref: '#/components/schemas/DashboardRuleSync' }
   *       400:
   *         description: "Malformed id (code invalid_id)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   *       404:
   *         description: "Not in the stored list and not named by any linked alert (code not_found)"
   *         content: { application/json: { schema: { $ref: '#/components/schemas/DashboardError' } } }
   */
  r.get('/:id', wrap(async (req, res) => {
    res.json(await service.get(dashboardActor(req, res), String(req.params.id), req.query));
  }));

  r.use((_req, res) => { res.status(404).json({ error: 'Not found' }); });

  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const where = `${req.method} /dashboard/api/rules${req.path === '/' ? '' : req.path}`;
    if (isServiceError(err)) {
      if (err.httpStatus >= 500 || err.code === 'invalid_param') console.error(`[rules] ${where}: ${err.httpStatus} ${err.message}`);
      if (err.retryAfterSec !== undefined) res.setHeader('Retry-After', String(err.retryAfterSec));
      res.status(err.httpStatus).json(serviceErrorBody(err));
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    console.error(`[rules] ${where} failed: ${redact(message)}`);
    res.status(500).json({ error: 'Internal error' });
  });

  return r;
}
