/**
 * Bulk tag editor API, mounted at /dashboard/api/tags by registerDashboard (same-origin check, Authentik identity,
 * DASHBOARD_USER_GROUP like the rest of /dashboard/api). Everything but GET /write-status is admin only (the same
 * requireAdmin as the error log: DASHBOARD_ADMIN_GROUP, direct access counts as admin): the operations list who
 * changed what. Write routes are rate limited per user and answer 403 tags_write_disabled while
 * TAGS_WRITE_ENABLED=false. These routes never log in to the console: without a session a console step answers
 * 503 console_unavailable. Every error answer is also logged ([tags], codes and counts only, no host or tag names).
 */
import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { authentikMiddleware, requireAdmin, requireUserGroup } from '../dashboard/authentik.js';
import { sameOriginOnly } from '../dashboard/routes.js';
import { redactForLog } from '../server/log-safe.js';
import type { TagsConfig } from './config.js';
import { PreviewError } from './preview.js';
import type { TagOpsStore } from './store.js';
import type { TagAudit, TagConsolePort, TagEngine } from './engine.js';
import { dashboardActor, isServiceError } from '../services/actor.js';
import { createTagService, type TagIndexRoutesPort, type TagService } from '../services/tags.js';

// Moved to the service layer (src/services/tags.ts); re-exported for existing importers.
export { operationSummary, type TagIndexRoutesPort } from '../services/tags.js';

export interface TagRoutesDeps {
  store: TagOpsStore;
  engine: TagEngine | null;
  index: TagIndexRoutesPort;
  console: TagConsolePort;
  audit: TagAudit;
  config: TagsConfig;
  /** The hostname index is stale (no good sweep, or older than 2 x the interval). */
  isStale?: () => Promise<boolean>;
  /** Write routes per user (default 30 per 10 minutes). */
  rateLimit?: { max: number; windowMs: number };
  now?: () => number;
  /** Tag service shared with the MCP tools (default: one over these deps). */
  service?: TagService;
}

type AsyncHandler = (req: Request, res: Response) => Promise<void>;
const wrap = (fn: AsyncHandler): RequestHandler => (req, res, next) => { fn(req, res).catch(next); };

export function createTagsRouter(deps: TagRoutesDeps): express.Router {
  const svc = deps.service ?? createTagService(deps);
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly, authentikMiddleware, requireUserGroup(), express.json({ limit: '256kb' }));

  // Admin role (requireAdmin's 403 with the user's groups); the service checks it again, plus the write gate
  // (TAGS_WRITE_ENABLED, per-user change limit) on every change.
  const admin = requireAdmin();

  /**
   * @swagger
   * components:
   *   schemas:
   *     TagRef:
   *       type: object
   *       properties:
   *         id: { type: string, nullable: true, description: "null for a tag the operation creates (new: true)" }
   *         name: { type: string, nullable: true }
   *         type: { type: integer, nullable: true, description: "0 = custom, 1 = automatic (automatic tags are shown, never written)" }
   *         new: { type: boolean }
   *     TagHostPreviewRow:
   *       type: object
   *       properties:
   *         protectedEntityId: { type: string }
   *         name: { type: string, nullable: true }
   *         before: { type: array, items: { $ref: '#/components/schemas/TagRef' } }
   *         after: { type: array, items: { $ref: '#/components/schemas/TagRef' } }
   *         adds: { type: array, items: { $ref: '#/components/schemas/TagRef' } }
   *         removes: { type: array, items: { $ref: '#/components/schemas/TagRef' } }
   *         change: { type: boolean }
   *         skipped: { type: string, nullable: true, description: "Only in the full preview host list: the skip reason" }
   *     TagPreview:
   *       type: object
   *       properties:
   *         previewToken: { type: string, description: "Signed; binds the user, the host set, the tags and the counts; 10 minutes" }
   *         expiresAt: { type: string, format: date-time }
   *         kind: { type: string, enum: [add, remove, mixed, revert] }
   *         confirmCount: { type: integer, description: "Hosts the operation will work on (= totals.targets); POST /operations must echo it" }
   *         totals:
   *           type: object
   *           properties:
   *             selected: { type: integer }
   *             targets: { type: integer }
   *             willChange: { type: integer }
   *             unchanged: { type: integer }
   *             skipped: { type: integer }
   *             perTag:
   *               type: array
   *               items:
   *                 type: object
   *                 properties:
   *                   tag: { $ref: '#/components/schemas/TagRef' }
   *                   action: { type: string, enum: [add, remove] }
   *                   willGain: { type: integer }
   *                   alreadyHas: { type: integer }
   *                   willLose: { type: integer }
   *                   doesNotHave: { type: integer }
   *         skipped:
   *           type: object
   *           properties:
   *             total: { type: integer }
   *             byReason: { type: object, properties: { unmanaged: { type: integer }, appliance: { type: integer }, not_in_index: { type: integer }, wrong_type: { type: integer }, other_company: { type: integer } } }
   *             sample: { type: array, items: { type: object, properties: { protectedEntityId: { type: string }, name: { type: string, nullable: true }, reason: { type: string } } } }
   *         newTags: { type: array, items: { type: object, properties: { name: { type: string }, description: { type: string, nullable: true } } } }
   *         capacity: { type: object, properties: { maxTags: { type: integer }, usedTags: { type: integer }, newTags: { type: integer }, remainingAfter: { type: integer } } }
   *         policyNotice: { type: boolean, enum: [true], description: "Console policy assignment rules can match on tags: a tag change can change a host's policy" }
   *         sample: { type: array, items: { $ref: '#/components/schemas/TagHostPreviewRow' }, description: First 50 target hosts }
   *         index: { type: object, properties: { lastSyncAt: { type: string, nullable: true }, stale: { type: boolean, nullable: true } } }
   *     TagOperation:
   *       type: object
   *       properties:
   *         id: { type: string }
   *         kind: { type: string, enum: [add, remove, mixed, revert, rename, delete] }
   *         state: { type: string, enum: [queued, running, verifying, done, stopped, cancelled, failed, preview-expired] }
   *         requestedBy: { type: string, description: Omitted in write-status }
   *         createdAt: { type: string, format: date-time }
   *         startedAt: { type: string, format: date-time, nullable: true }
   *         finishedAt: { type: string, format: date-time, nullable: true }
   *         updatedAt: { type: string, format: date-time }
   *         cancelRequested: { type: boolean }
   *         stopReason: { type: string, nullable: true, description: "mismatch, canary_mismatch, verify_timeout, canary_timeout, restart_unverified, tag_changed, new_tag_unresolved, console_write_failed, console_read_failed, tag_limit_reached, tag_name_taken, guard_refused, internal_error, cancelled" }
   *         stopMessage: { type: string, nullable: true }
   *         stopDetail: { type: object, nullable: true, description: "The host that stopped it: {protectedEntityId, name, expected: TagRef[], observed: TagRef[]}" }
   *         counts: { type: object, properties: { hosts: { type: integer }, pending: { type: integer }, ok: { type: integer }, skipped: { type: integer }, mismatch: { type: integer }, failed: { type: integer } } }
   *         batches: { type: object, properties: { size: { type: integer }, done: { type: integer } } }
   *         canaryVerified: { type: boolean }
   *         nextTryAt: { type: string, format: date-time, nullable: true }
   *         waitingForSession: { type: boolean }
   *         parameters: { type: object }
   *         policyNotice: { type: boolean }
   *         warnings:
   *           type: array
   *           description: "Non-fatal problems of the run (the operation still finished): new_tag_description_not_set = a tag the operation created exists, its description could not be set"
   *           items: { type: object, properties: { code: { type: string, enum: [new_tag_description_not_set] }, tagId: { type: string }, name: { type: string }, message: { type: string }, at: { type: string, format: date-time } } }
   *     TagError:
   *       type: object
   *       properties:
   *         error: { type: string }
   *         code: { type: string, description: "tags_write_disabled, host_list_too_large, operation_running, preview_expired, confirm_mismatch, tag_limit_reached, tag_name_taken, tag_in_use, automatic_tag_readonly, too_many_hosts, unknown_tag, invalid_request, invalid_preview, preview_not_yours, nothing_selected, not_found, operation_finished, not_revertible, console_unavailable, console_error, rate_limited" }
   * /dashboard/api/tags/write-status:
   *   get:
   *     summary: Can tags be changed here (any dashboard user; no personal data)
   *     tags: [Dashboard]
   *     responses:
   *       200:
   *         description: Kill switch, admin flag, limits and the running operation (without requestedBy)
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 enabled: { type: boolean }
   *                 isAdmin: { type: boolean }
   *                 consoleSession: { type: boolean }
   *                 limits: { type: object, properties: { maxHosts: { type: integer }, batchSize: { type: integer }, maxTags: { type: integer }, usedTags: { type: integer }, nameMax: { type: integer }, descriptionMax: { type: integer }, verifyTimeoutSec: { type: integer } } }
   *                 running: { allOf: [{ $ref: '#/components/schemas/TagOperation' }], nullable: true }
   */
  r.get('/write-status', wrap(async (req, res) => {
    res.json(await svc.writeStatus(dashboardActor(req, res)));
  }));

  r.use(admin);

  /**
   * @swagger
   * /dashboard/api/tags/operations/preview:
   *   post:
   *     summary: Preview a bulk tag change (admin; local index, no console call)
   *     description: "hosts = {ids:[protected entity ids]} (up to TAGS_MAX_HOSTS_PER_OPERATION) or {filter:{...}} (the GET /api/inventory/hosts parameters q, online, os, state, seen_within, not_seen_for, details, group, user, remote, agent, name, fqdn, ip, tag, untagged; resolved now and frozen). add / remove = custom tag ids; addNew = [{name, description?}] new custom tags (created by the first write). Answers per host before -> after, totals, skipped hosts by reason, capacity, policyNotice and a signed preview token (10 minutes)."
   *     tags: [Dashboard]
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [hosts]
   *             properties:
   *               hosts: { type: object, properties: { ids: { type: array, items: { type: string } }, filter: { type: object } } }
   *               add: { type: array, items: { type: string } }
   *               addNew: { type: array, items: { type: object, properties: { name: { type: string, maxLength: 40 }, description: { type: string, maxLength: 100 } } } }
   *               remove: { type: array, items: { type: string } }
   *     responses:
   *       200: { description: The preview, content: { application/json: { schema: { $ref: '#/components/schemas/TagPreview' } } } }
   *       400: { description: "invalid_request", content: { application/json: { schema: { $ref: '#/components/schemas/TagError' } } } }
   *       403: { description: "Not an admin, or tags_write_disabled" }
   *       409: { description: "tag_name_taken" }
   *       422: { description: "automatic_tag_readonly, unknown_tag, too_many_hosts, tag_limit_reached, nothing_selected" }
   *       429: { description: rate_limited }
   */
  r.post('/operations/preview', wrap(async (req, res) => {
    res.json(await svc.preview(dashboardActor(req, res), req.body));
  }));

  /**
   * @swagger
   * /dashboard/api/tags/host-list/validate:
   *   post:
   *     summary: Resolve a pasted host list against the local host index (admin; no console call, nothing written)
   *     description: "lines = the pasted text, one host per line (a line may also hold several, separated by commas, semicolons or tabs; parts are trimmed and unquoted; blank lines and lines starting with # are left out); text = the same as one string. Matching is exact and case-insensitive on the host name or FQDN; when nothing matches exactly, an FQDN matches a host stored by its short name (FQDN unknown or without a domain) and a short name matches a host whose name or FQDN is that name plus a domain; an IPv4 / IPv6 address matches the host's IP. MAC addresses are not in the index (invalid, reason mac_address). Per entry: matched, not_found, ambiguous (candidates to pick from), duplicate (duplicateOf = the earlier line), not_eligible (reason = the preview's skip reason: unmanaged, appliance, wrong_type) or invalid. hostIds = the matched hosts, for POST /dashboard/api/tags/operations/preview {hosts: {ids}}, which checks everything again (also the company). At most 200,000 characters, 4,096 per line and max(5,000, 2 x TAGS_MAX_HOSTS_PER_OPERATION) entries; tooMany = more matched hosts than one operation may hold. Rate limited with the other tag write routes; audited as tags_hostlist_validated (counts only)."
   *     tags: [Dashboard]
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               lines: { type: array, items: { type: string, maxLength: 4096 } }
   *               text: { type: string }
   *     responses:
   *       200:
   *         description: "{summary: {lines, ignoredLines, entries, matched, notFound, ambiguous, duplicates, notEligible, invalid, hosts}, hostIds, limits: {maxHosts, maxEntries, maxChars}, tooMany, results: [{line, input, status, via (name, fqdn, ip, short_name, domain_name), host, candidates, moreCandidates, duplicateOf, reason}], index: {lastSyncAt, stale}}; host / candidates: {protectedEntityId, name, fqdn, ip, group, online, osFamily, lastSync, skipReason, listedOnLine}"
   *       400: { description: invalid_request }
   *       403: { description: "Not an admin, or tags_write_disabled" }
   *       413: { description: host_list_too_large }
   *       422: { description: "nothing_selected (no entry in the list)" }
   *       429: { description: rate_limited }
   */
  r.post('/host-list/validate', wrap(async (req, res) => {
    res.json(await svc.validateHostList(dashboardActor(req, res), req.body));
  }));

  /**
   * @swagger
   * /dashboard/api/tags/operations/preview/{token}/hosts:
   *   get:
   *     summary: Every host of a preview, page by page (admin)
   *     tags: [Dashboard]
   *     parameters:
   *       - { in: path, name: token, required: true, schema: { type: string } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 500, default: 100 } }
   *       - { in: query, name: skipped, schema: { type: string, enum: ['true', 'false'] }, description: "true = only skipped hosts, false = only targets; absent = targets first, then skipped" }
   *     responses:
   *       200: { description: "{meta, data: TagHostPreviewRow[]}" }
   *       400: { description: invalid_preview }
   *       403: { description: preview_not_yours }
   *       410: { description: preview_expired }
   */
  r.get('/operations/preview/:token/hosts', wrap(async (req, res) => {
    res.json(await svc.previewHosts(dashboardActor(req, res), req.params.token, { page: req.query.page, perPage: req.query.per_page, skipped: req.query.skipped }));
  }));

  /**
   * @swagger
   * /dashboard/api/tags/operations:
   *   post:
   *     summary: Start an operation from a preview (admin)
   *     description: "One operation at a time. The job engine works through the hosts in batches (the first batch is ONE host, the canary), re-reading every host on the console right before writing and reading it back after; a mismatch or timeout stops the operation."
   *     tags: [Dashboard]
   *     requestBody:
   *       required: true
   *       content: { application/json: { schema: { type: object, required: [previewToken, confirmCount], properties: { previewToken: { type: string }, confirmCount: { type: integer } } } } }
   *     responses:
   *       202: { description: "{operation: TagOperation}" }
   *       400: { description: invalid_preview }
   *       403: { description: "preview_not_yours, tags_write_disabled or not an admin" }
   *       409: { description: operation_running }
   *       410: { description: preview_expired }
   *       422: { description: confirm_mismatch }
   *   get:
   *     summary: Tag operations, newest first (admin)
   *     tags: [Dashboard]
   *     parameters:
   *       - { in: query, name: page, schema: { type: integer, minimum: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 200, default: 50 } }
   *     responses:
   *       200: { description: "{meta, data: TagOperation[]}" }
   */
  r.post('/operations', wrap(async (req, res) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    res.status(202).json(await svc.startOperation(dashboardActor(req, res), { previewToken: body.previewToken, confirmCount: body.confirmCount }));
  }));

  r.get('/operations', wrap(async (req, res) => {
    res.json(await svc.listOperations(dashboardActor(req, res), { page: req.query.page, perPage: req.query.per_page }));
  }));

  /**
   * @swagger
   * /dashboard/api/tags/operations/{id}:
   *   get:
   *     summary: One tag operation (admin)
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: id, required: true, schema: { type: string } }]
   *     responses:
   *       200: { description: "{operation: TagOperation}" }
   *       404: { description: not_found }
   * /dashboard/api/tags/operations/{id}/hosts:
   *   get:
   *     summary: The hosts of an operation with their results (admin)
   *     tags: [Dashboard]
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string } }
   *       - { in: query, name: result, schema: { type: string, enum: [pending, ok, skipped, mismatch, failed] } }
   *       - { in: query, name: page, schema: { type: integer, minimum: 1 } }
   *       - { in: query, name: per_page, schema: { type: integer, minimum: 1, maximum: 500, default: 100 } }
   *     responses:
   *       200: { description: "{meta, data: [{protectedEntityId, name, batch, result, skipReason, errorClass, adds, removes, before, expected, observed, writtenAt, verifiedAt}]}" }
   *       400: { description: invalid_request (result) }
   *       404: { description: not_found }
   * /dashboard/api/tags/operations/{id}/report.csv:
   *   get:
   *     summary: The per-host report of an operation as CSV (admin)
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: id, required: true, schema: { type: string } }]
   *     responses:
   *       200: { description: "text/csv: protected_entity_id, name, batch, result, skip_reason, error_class, adds, removes, before, expected, observed (tag names, ; separated)" }
   *       404: { description: not_found }
   * /dashboard/api/tags/operations/{id}/cancel:
   *   post:
   *     summary: Cancel an operation (admin; takes effect between batches)
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: id, required: true, schema: { type: string } }]
   *     responses:
   *       202: { description: "{operation: TagOperation}" }
   *       404: { description: not_found }
   *       409: { description: operation_finished }
   * /dashboard/api/tags/operations/{id}/revert/preview:
   *   post:
   *     summary: Preview the revert of a finished operation (admin)
   *     description: "Per host the inverse of what the operation changed (from its stored before-state), compared with the current state; start it with POST /dashboard/api/tags/operations like any preview."
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: id, required: true, schema: { type: string } }]
   *     responses:
   *       200: { description: The preview (kind revert), content: { application/json: { schema: { $ref: '#/components/schemas/TagPreview' } } } }
   *       404: { description: not_found }
   *       409: { description: not_revertible }
   */
  r.get('/operations/:id', wrap(async (req, res) => {
    res.json(await svc.getOperation(dashboardActor(req, res), req.params.id));
  }));

  r.get('/operations/:id/hosts', wrap(async (req, res) => {
    const result = typeof req.query.result === 'string' && req.query.result ? req.query.result : null;
    res.json(await svc.operationHosts(dashboardActor(req, res), req.params.id, { result, page: req.query.page, perPage: req.query.per_page }));
  }));

  r.get('/operations/:id/report.csv', wrap(async (req, res) => {
    const report = await svc.operationReport(dashboardActor(req, res), req.params.id);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${report.fileName}"`);
    res.send(report.csv);
  }));

  r.post('/operations/:id/cancel', wrap(async (req, res) => {
    res.status(202).json(await svc.cancelOperation(dashboardActor(req, res), req.params.id));
  }));

  r.post('/operations/:id/revert/preview', wrap(async (req, res) => {
    res.json(await svc.revertPreview(dashboardActor(req, res), req.params.id));
  }));

  // ------------------------------------------------------------------ tag management

  /**
   * @swagger
   * /dashboard/api/tags/{tagId}:
   *   patch:
   *     summary: Rename a custom tag or change its description (admin)
   *     description: "Checks on the console first: the tag exists and is custom (GzTags.getTagById), a new name is unique (case-insensitive in the local catalogue, then GzTags.checkIfTagNameIsUnique), then GzTags.updateRecords. Tag ids stay the same."
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: tagId, required: true, schema: { type: string } }]
   *     requestBody:
   *       required: true
   *       content: { application/json: { schema: { type: object, properties: { name: { type: string, maxLength: 40 }, description: { type: string, maxLength: 100, nullable: true } } } } }
   *     responses:
   *       200: { description: "{tag: {id, name, description, type}}" }
   *       400: { description: invalid_request }
   *       404: { description: unknown_tag }
   *       409: { description: tag_name_taken }
   *       422: { description: automatic_tag_readonly }
   *       502: { description: console_error }
   *       503: { description: console_unavailable }
   *   delete:
   *     summary: Delete a custom tag no host carries (admin)
   *     description: "Refused with 409 tag_in_use when any host carries it, by the local index OR a fresh console read (readRecordsNirvana with the gzTags filter); 409 operation_running while an operation runs. Then GzTags.removeRecords."
   *     tags: [Dashboard]
   *     parameters: [{ in: path, name: tagId, required: true, schema: { type: string } }]
   *     responses:
   *       200: { description: "{deleted: true, id}" }
   *       404: { description: unknown_tag }
   *       409: { description: "tag_in_use {hosts, source: console|index} or operation_running" }
   *       422: { description: automatic_tag_readonly }
   *       502: { description: console_error }
   *       503: { description: console_unavailable }
   */
  r.patch('/:tagId', wrap(async (req, res) => {
    res.json(await svc.editTag(dashboardActor(req, res), req.params.tagId, req.body));
  }));

  r.delete('/:tagId', wrap(async (req, res) => {
    res.json(await svc.deleteTag(dashboardActor(req, res), req.params.tagId));
  }));

  // Errors: JSON {error, code, ...}; every one logged ([tags], status and code; no names)
  r.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    let e: { status: number; code: string; message: string; extra: Record<string, unknown> };
    if (isServiceError(err)) {
      e = { status: err.httpStatus, code: err.code, message: err.message, extra: err.details };
      if (err.retryAfterSec !== undefined) res.setHeader('Retry-After', String(err.retryAfterSec));
    } else if (err instanceof PreviewError) e = { status: err.status, code: err.code, message: err.message, extra: err.extra };
    else {
      const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status: unknown }).status) : 500;
      if (status === 400 || status === 413 || status === 415) e = { status, code: 'invalid_request', message: status === 413 ? 'Request body too large' : 'Invalid request body', extra: {} };
      else e = { status: 500, code: 'internal_error', message: 'Internal error', extra: {} };
    }
    const route = `${req.method} ${req.baseUrl}${req.route?.path ?? req.path.replace(/\/[A-Za-z0-9_.-]{20,}/g, '/:id')}`;
    const line = `[tags] ${route} -> ${e.status} ${e.code}${e.status >= 500 ? `: ${redactForLog(err instanceof Error ? err.message : String(err)).slice(0, 300)}` : ''}`;
    if (e.status >= 500) console.error(line);
    else console.warn(line);
    res.status(e.status).json({ error: e.message, code: e.code, ...e.extra });
  });
  return r;
}
