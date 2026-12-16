/**
 * Bulk tag editor: catalogue and tag reads, write status, previews (signed token bound to the user, the
 * host set and the tag sets), starting a preview as an operation (confirmCount must match), operation reads,
 * cancel, revert preview, host-list validation, tag edit / delete.
 * Used by /dashboard/api/tags (src/tags/routes.ts) and the MCP tools. docs/services.md.
 *
 * Every change goes through writeGate: TAGS_WRITE_ENABLED (403 tags_write_disabled) and a per-user rate
 * limit (default 30 per 10 minutes). Everything except writeStatus, catalogue and tagDetail is admin only.
 */
import crypto from 'crypto';
import type { CatalogueTag, TagUsage } from '../inventory/store.js';
import { tagDetailData, tagListData, type TagDetail, type TagDetailStore, type TagListStore } from '../inventory/tag-views.js';
import type { TagsConfig } from '../tags/config.js';
import {
  claimsFor, parsePreviewBody, PreviewError, previewFromInput, previewRevert, previewRow, readPreviewToken, signPreviewToken,
  type PreviewComputation, type PreviewIndex, type TagRef,
} from '../tags/preview.js';
import { parseValidateBody, validateHostList as validateList, type HostListIndex } from '../tags/hostlist.js';
import { checkTagName, CUSTOM_TAG_TYPE, TAG_DESCRIPTION_MAX, TAG_NAME_MAX, TagPayloadGuardError } from '../tags/payload.js';
import { hostSetHash, HOST_RESULTS, type HostResultClass, type OperationHostRow, type OperationRow, type TagOpsStore } from '../tags/store.js';
import {
  isPlaceholder, PLACEHOLDER_PREFIX, STOP_MESSAGES, TAGS_HOSTLIST_EVENT_PREFIX, TAGS_OP_EVENT_PREFIX, TAGS_TAG_EVENT_PREFIX,
  type TagAudit, type TagConsolePort, type TagEngine,
} from '../tags/engine.js';
import { csvCell } from '../errorlog/routes.js';
import { redactForLog } from '../server/log-safe.js';
import { RateLimiter } from '../diagnostics/security.js';
import { actorIsAdmin, intInput, requireAdminRole, requireUserRole, ServiceError, who, withVia, type Actor } from './actor.js';

const TAG_ID = /^[A-Za-z0-9_-]{1,64}$/;
const OP_ID = /^[0-9a-f-]{36}$/;

export interface TagIndexRoutesPort extends PreviewIndex, Pick<HostListIndex, 'hostListLookup'> {
  getTag(id: string): Promise<CatalogueTag | null>;
  tagUsage(id: string): Promise<TagUsage>;
  updateCatalogueTag(id: string, name: string, description: string | null, at: string): Promise<void>;
  removeCatalogueTag(id: string): Promise<void>;
  /** Catalogue reads of the service (InventoryStore has them; absent = catalogue / tagDetail answer not_supported). */
  tagOverview?: TagListStore['tagOverview'];
  tagCooccurrence?: TagDetailStore['tagCooccurrence'];
}

export interface TagServiceDeps {
  store: TagOpsStore;
  engine: TagEngine | null;
  index: TagIndexRoutesPort;
  console: TagConsolePort;
  /** Audit writer (the dashboard store's addEvent). */
  audit: TagAudit;
  config: TagsConfig;
  /** Hostname index staleness (shown with previews). */
  isStale?: () => Promise<boolean>;
  /** Changes per user (default 30 per 10 minutes). */
  rateLimit?: { max: number; windowMs: number };
  now?: () => number;
}

function terr(status: number, code: string, message: string, details: Record<string, unknown> = {}, retryAfterSec?: number): ServiceError {
  return new ServiceError(code, status, message, { details, retryAfterSec });
}

/** The tag helpers' PreviewError as a ServiceError (same status, code, message and extra fields). */
function asServiceError(e: unknown): unknown {
  return e instanceof PreviewError ? terr(e.status, e.code, e.message, e.extra) : e;
}

async function guarded<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    throw asServiceError(e);
  }
}

function consoleFailure(e: unknown, what: string): unknown {
  if (e instanceof ServiceError || e instanceof PreviewError) return asServiceError(e);
  const name = e && typeof e === 'object' ? (e as { name?: string }).name : undefined;
  if (name === 'ConsoleSessionUnavailableError') return terr(503, 'console_unavailable', 'No console session right now (the tag editor never logs in): try again after the next login');
  if (e instanceof TagPayloadGuardError) return terr(e.code === 'unknown_tag' ? 404 : 422, e.code, e.message);
  return terr(502, 'console_error', `The console failed ${what}: ${redactForLog(e instanceof Error ? e.message : String(e)).slice(0, 300)}`);
}

function pageOf(input: { page?: unknown; perPage?: unknown }, defPer = 50, maxPer = 500): { page: number; perPage: number; offset: number } {
  const page = intInput(input.page, 1, 1, 1_000_000);
  const perPage = intInput(input.perPage, defPer, 1, maxPer);
  return { page, perPage, offset: (page - 1) * perPage };
}

const meta = (page: number, perPage: number, total: number) => ({ page, per_page: perPage, total, total_pages: Math.max(1, Math.ceil(total / perPage)) });

function refs(cat: Map<string, CatalogueTag>, names: Record<string, string> | undefined, ids: string[] | null): TagRef[] | null {
  if (!ids) return null;
  return ids.map(id => {
    if (isPlaceholder(id)) return { id: null, name: id.slice(PLACEHOLDER_PREFIX.length), type: CUSTOM_TAG_TYPE, new: true as const };
    const t = cat.get(id);
    return { id, name: t?.name ?? names?.[id] ?? null, type: t?.type ?? null };
  });
}

/** An operation as the API answers it (tag ids resolved to names from the catalogue or the operation's own names). */
export function operationSummary(op: OperationRow, cat: Map<string, CatalogueTag>, opts: { omitUser?: boolean; waitingForSession?: boolean } = {}): Record<string, unknown> {
  const names = op.parameters.tagNames ?? {};
  const d = op.stopDetail;
  const stopDetail = d && typeof d === 'object' && typeof d.protectedEntityId === 'string'
    ? {
      protectedEntityId: d.protectedEntityId, name: (d.name as string | null) ?? null,
      expected: refs(cat, names, Array.isArray(d.expected) ? d.expected.map(String) : []),
      observed: refs(cat, names, Array.isArray(d.observed) ? d.observed.map(String) : null),
    }
    : d ? { ...d } : null;
  return {
    id: op.id, kind: op.kind, state: op.state, ...(opts.omitUser ? {} : { requestedBy: op.requestedBy }),
    createdAt: op.createdAt, startedAt: op.startedAt, finishedAt: op.finishedAt, updatedAt: op.updatedAt,
    cancelRequested: op.cancelRequested, stopReason: op.stopReason,
    stopMessage: op.stopMessage ?? (op.stopReason ? STOP_MESSAGES[op.stopReason] ?? null : null), stopDetail,
    counts: op.counts, batches: { size: op.batchSize, done: op.batchesDone }, canaryVerified: op.canaryVerified,
    nextTryAt: op.nextTryAt, waitingForSession: !!opts.waitingForSession && ['queued', 'running', 'verifying'].includes(op.state),
    parameters: {
      add: refs(cat, names, op.parameters.add), remove: refs(cat, names, op.parameters.remove),
      addNew: op.parameters.addNew.map(n => ({ name: n.name, description: n.description ?? null, id: n.id ?? null })),
      selection: op.parameters.selection, revertOf: op.revertOf,
    },
    policyNotice: true,
    warnings: (op.parameters.warnings ?? []).map(w => ({ code: w.code, tagId: w.tagId, name: w.name, message: w.message, at: w.at })),
  };
}

function hostRow(h: OperationHostRow, cat: Map<string, CatalogueTag>, names: Record<string, string> | undefined): Record<string, unknown> {
  const skipped = h.result.startsWith('skipped:');
  return {
    protectedEntityId: h.protectedEntityId, name: h.name, batch: h.batch,
    result: skipped ? 'skipped' : h.result, skipReason: skipped ? h.result.slice('skipped:'.length) : null, errorClass: h.errorClass,
    // The intent (what the operation asked for this host); before / expected / observed show what actually changed
    adds: refs(cat, names, h.adds), removes: refs(cat, names, h.removes),
    before: refs(cat, names, h.beforeIds), expected: refs(cat, names, h.expectedIds), observed: refs(cat, names, h.observedIds),
    writtenAt: h.writtenAt, verifiedAt: h.verifiedAt,
  };
}

export function createTagService(deps: TagServiceDeps) {
  const { store, config, index } = deps;
  const now = deps.now ?? Date.now;
  const limiter = new RateLimiter(deps.rateLimit?.max ?? 30, deps.rateLimit?.windowMs ?? 10 * 60_000);

  const catalogueMap = async (): Promise<Map<string, CatalogueTag>> => new Map((await index.tagCatalogue()).map(t => [t.id, t]));

  /** Admin role (DASHBOARD_ADMIN_GROUP). */
  function admin(actor: Actor): void {
    requireUserRole(actor);
    requireAdminRole(actor);
  }

  /** Admin, TAGS_WRITE_ENABLED, then the per-user change limit (keyed by username, `anonymous` on direct access). */
  function writeGate(actor: Actor): void {
    admin(actor);
    if (!config.writeEnabled) throw terr(403, 'tags_write_disabled', 'Tag changes are switched off on this server (TAGS_WRITE_ENABLED=false)', {}, undefined);
    const wait = limiter.check(who(actor));
    if (wait > 0) throw terr(429, 'rate_limited', 'Too many tag changes: try again later', {}, Math.ceil(wait / 1000));
  }

  async function audit(requestId: string, type: Parameters<TagAudit>[1], actor: Actor, detail: Record<string, unknown>, what: string): Promise<void> {
    try {
      await deps.audit(requestId, type, who(actor), withVia(actor, detail));
    } catch (e) {
      console.error(`[tags] writing the audit event for ${what} failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** R, user: whether changes are on, the caller's admin flag, limits and the running operation. */
  async function writeStatus(actor: Actor) {
    requireUserRole(actor);
    const [catalogue, tagsLane, active] = await Promise.all([index.tagCatalogue(), index.getState('tags'), store.activeOperation()]);
    const max = typeof tagsLane.stats?.maxAllowed === 'number' ? tagsLane.stats.maxAllowed : 100;
    const cat = new Map(catalogue.map(t => [t.id, t]));
    return {
      enabled: config.writeEnabled,
      isAdmin: actorIsAdmin(actor),
      consoleSession: deps.console.hasSession(),
      limits: { maxHosts: config.maxHosts, batchSize: config.batchSize, maxTags: max, usedTags: catalogue.length, nameMax: TAG_NAME_MAX, descriptionMax: TAG_DESCRIPTION_MAX, verifyTimeoutSec: config.verifyTimeoutSec },
      running: active ? operationSummary(active, cat, { omitUser: true, waitingForSession: deps.engine?.waitingForSession }) : null,
    };
  }

  /** R, user: the tag catalogue with host counts (as GET /api/inventory/tags; index.stale from the staleness check). */
  async function catalogue(actor: Actor, input: { q?: unknown; type?: unknown }) {
    requireUserRole(actor);
    if (!index.tagOverview) throw terr(501, 'not_supported', 'This tag index cannot list the catalogue');
    if (input.q !== undefined && input.q !== '' && typeof input.q !== 'string') throw terr(400, 'invalid_request', 'q must be given once');
    const q = (typeof input.q === 'string' ? input.q.trim() : '').toLowerCase();
    if (q.length > 256) throw terr(400, 'invalid_request', 'q must be at most 256 characters');
    let type: number | null = null;
    if (input.type !== undefined && input.type !== '' && input.type !== null) {
      const raw = typeof input.type === 'number' ? String(input.type) : input.type;
      const t = typeof raw === 'string' && /^[0-9]{1,2}$/.test(raw) ? Number(raw) : NaN;
      if (!Number.isFinite(t)) throw terr(400, 'invalid_request', 'type must be a number from 0 to 99');
      type = t;
    }
    const { data, unknown, summary, limits, endpoints, tagsLane } = await tagListData({ tagOverview: () => index.tagOverview!(), getState: l => index.getState(l as 'endpoints' | 'tags') }, q, type);
    const stale = deps.isStale ? await deps.isStale().catch(() => null) : null;
    return { data, unknown, summary, limits, index: { stale, lastSyncAt: endpoints.lastOkAt, tagsRefreshedAt: tagsLane.lastOkAt } };
  }

  /** R, user: one tag with usage and co-occurring tags (404 unknown_tag when neither catalogued nor used). */
  async function tagDetail(actor: Actor, tagId: unknown): Promise<TagDetail> {
    requireUserRole(actor);
    const id = String(tagId ?? '').trim();
    if (!TAG_ID.test(id)) throw terr(400, 'invalid_request', 'id must be a tag id (letters, digits, _ or -, at most 64 characters)');
    if (!index.tagCooccurrence) throw terr(501, 'not_supported', 'This tag index cannot read tag details');
    const detail = await tagDetailData({
      getTag: x => index.getTag(x), tagUsage: x => index.tagUsage(x), tagCooccurrence: (x, n) => index.tagCooccurrence!(x, n), tagCatalogue: () => index.tagCatalogue(),
    }, id);
    if (!detail) throw terr(404, 'unknown_tag', 'This tag is neither in the tag catalogue nor on any indexed host');
    return detail;
  }

  async function answerPreview(comp: PreviewComputation, user: string, revertOf: string | null): Promise<Record<string, unknown>> {
    const createdAt = new Date(now()).toISOString();
    const expiresMs = now() + config.previewTtlMs;
    const op = await store.createPreview({
      id: crypto.randomUUID(), kind: comp.result.kind, requestedBy: user, createdAt, expiresAt: new Date(expiresMs).toISOString(),
      parameters: comp.parameters, batchSize: config.batchSize, revertOf,
    }, comp.hosts);
    const targets = comp.hosts.filter(h => h.skipped === null).map(h => h.protectedEntityId);
    const token = signPreviewToken(await store.secret(), claimsFor(op, targets, comp.result.confirmCount, expiresMs));
    const stale = deps.isStale ? await deps.isStale().catch(() => null) : null;
    console.log(`[tags] preview ${op.id.slice(0, 8)} (${comp.result.kind}) by ${user}: ${comp.result.totals.selected} selected, ${comp.result.totals.targets} target(s), ${comp.result.totals.willChange} would change, ${comp.result.skipped.total} skipped`);
    return { previewToken: token, expiresAt: new Date(expiresMs).toISOString(), ...comp.result, index: { ...comp.result.index, stale } };
  }

  /**
   * W (no console write), admin, write gate: computes what an operation would change and returns a signed
   * preview token bound to the caller, the target host set and the tag sets (expires after previewTtlMs).
   */
  async function preview(actor: Actor, body: unknown) {
    writeGate(actor);
    return guarded(async () => {
      const input = parsePreviewBody(body, config);
      return answerPreview(await previewFromInput(index, config, input), who(actor), null);
    });
  }

  /** W (audited), admin, write gate: matches a pasted host list against the index. Audit: tags_hostlist_validated (counts only). */
  async function validateHostList(actor: Actor, body: unknown) {
    writeGate(actor);
    return guarded(async () => {
      const parsed = parseValidateBody(body, config.maxHosts);
      const v = await validateList(index, parsed, config.maxHosts);
      const stale = deps.isStale ? await deps.isStale().catch(() => null) : null;
      const user = who(actor);
      const s = v.summary;
      const counts = { lines: s.lines, entries: s.entries, matched: s.matched, notFound: s.notFound, ambiguous: s.ambiguous, duplicates: s.duplicates, notEligible: s.notEligible, invalid: s.invalid, tooMany: v.tooMany };
      await audit(TAGS_HOSTLIST_EVENT_PREFIX + crypto.randomUUID(), 'tags_hostlist_validated', actor, counts, 'a host-list validation');
      console.log(`[tags] host list validated by ${user}: ${s.entries} entries, ${s.matched} matched, ${s.notFound} not found, ${s.ambiguous} ambiguous, ${s.duplicates} duplicate, ${s.notEligible} not eligible, ${s.invalid} invalid${v.tooMany ? ` (more than ${config.maxHosts} hosts)` : ''}`);
      return { ...v, index: { ...v.index, stale } };
    });
  }

  /** R, admin, own previews only: one page of a preview's hosts (skipped: 'true' | 'false' filters). */
  async function previewHosts(actor: Actor, token: unknown, input: { page?: unknown; perPage?: unknown; skipped?: unknown }) {
    admin(actor);
    return guarded(async () => {
      const claims = readPreviewToken(await store.secret(), token);
      if (claims.u !== who(actor)) throw terr(403, 'preview_not_yours', 'This preview belongs to another user');
      const op = await store.getOperation(claims.p);
      if (!op || op.state !== 'preview' || claims.e <= now()) throw terr(410, 'preview_expired', 'This preview expired or was already started: preview again');
      const { page, perPage, offset } = pageOf(input, 100, 500);
      const sk = typeof input.skipped === 'string' ? input.skipped : typeof input.skipped === 'boolean' ? String(input.skipped) : '';
      const all = await store.allHosts(op.id);
      const filtered = sk === 'true' ? all.filter(h => h.result.startsWith('skipped:')) : sk === 'false' ? all.filter(h => !h.result.startsWith('skipped:'))
        : [...all.filter(h => !h.result.startsWith('skipped:')), ...all.filter(h => h.result.startsWith('skipped:'))];
      const cat = await catalogueMap();
      return {
        meta: meta(page, perPage, filtered.length),
        data: filtered.slice(offset, offset + perPage).map(h => ({
          ...previewRow(cat, h.protectedEntityId, h.name, h.previewBefore ?? [], h.adds, h.removes),
          skipped: h.result.startsWith('skipped:') ? h.result.slice('skipped:'.length) : null,
        })),
      };
    });
  }

  /**
   * W, admin, write gate: starts the caller's own preview as an operation. The token must match the stored
   * preview (host set hash, tag sets, user) and confirmCount must equal the token's count and the number of
   * target hosts (422 confirm_mismatch); one operation at a time (409 operation_running).
   * Audit: tags_operation_started.
   */
  async function startOperation(actor: Actor, input: { previewToken?: unknown; confirmCount?: unknown }) {
    writeGate(actor);
    return guarded(async () => {
      const user = who(actor);
      const claims = readPreviewToken(await store.secret(), input.previewToken);
      if (claims.u !== user) throw terr(403, 'preview_not_yours', 'This preview belongs to another user');
      if (claims.e <= now()) throw terr(410, 'preview_expired', 'This preview expired: preview again');
      const op = await store.getOperation(claims.p);
      if (!op || op.state !== 'preview') throw terr(410, 'preview_expired', 'This preview expired or was already started: preview again');
      const targets = (await store.allHosts(op.id)).filter(h => !h.result.startsWith('skipped:')).map(h => h.protectedEntityId);
      const want = claimsFor(op, targets, claims.c, claims.e);
      if (hostSetHash(targets) !== claims.h || op.hostsHash !== claims.h || op.requestedBy !== claims.u
        || JSON.stringify([want.a, want.r, want.n]) !== JSON.stringify([claims.a, claims.r, claims.n])) {
        throw terr(400, 'invalid_preview', 'The preview token does not match the stored preview');
      }
      if (typeof input.confirmCount !== 'number' || input.confirmCount !== claims.c || claims.c !== targets.length) {
        throw terr(422, 'confirm_mismatch', `Confirm the number of hosts: this preview works on ${claims.c} host(s)`, { confirmCount: claims.c });
      }
      const started = await store.startPreview(op.id, new Date(now()).toISOString());
      if (!started.ok) {
        if (started.reason === 'operation_running') throw terr(409, 'operation_running', 'Another tag operation is queued or running: wait for it or cancel it', { running: started.running?.id ?? null });
        throw terr(410, 'preview_expired', 'This preview expired or was already started: preview again');
      }
      const s = started.op;
      await audit(TAGS_OP_EVENT_PREFIX + s.id, 'tags_operation_started', actor, {
        operationId: s.id, kind: s.kind, hosts: s.counts.hosts - s.counts.skipped, add: s.parameters.add.length, remove: s.parameters.remove.length,
        addNew: s.parameters.addNew.length, revertOf: s.revertOf, tagNames: s.parameters.tagNames, newTagNames: s.parameters.addNew.map(n => n.name),
      }, `operation ${s.id.slice(0, 8)}`);
      console.log(`[tags] operation ${s.id.slice(0, 8)} preview -> queued (by ${user}; ${s.kind}; hosts=${s.counts.hosts - s.counts.skipped} skipped=${s.counts.skipped}; +${s.parameters.add.length + s.parameters.addNew.length} -${s.parameters.remove.length} tag(s), ${s.parameters.addNew.length} new)`);
      deps.engine?.kick();
      return { operation: operationSummary(s, await catalogueMap()) };
    });
  }

  /** R, admin: operations, newest first. */
  async function listOperations(actor: Actor, input: { page?: unknown; perPage?: unknown }) {
    admin(actor);
    const { page, perPage, offset } = pageOf(input, 50, 200);
    const [{ rows, total }, cat] = await Promise.all([store.listOperations(perPage, offset), catalogueMap()]);
    return { meta: meta(page, perPage, total), data: rows.map(o => operationSummary(o, cat, { waitingForSession: deps.engine?.waitingForSession })) };
  }

  async function opOf(id: unknown): Promise<OperationRow> {
    const s = String(id || '');
    if (!OP_ID.test(s)) throw terr(404, 'not_found', 'No such tag operation');
    const op = await store.getOperation(s);
    if (!op || op.state === 'preview') throw terr(404, 'not_found', 'No such tag operation');
    return op;
  }

  /** R, admin: one operation (state, counts, stop reason). */
  async function getOperation(actor: Actor, id: unknown) {
    admin(actor);
    const op = await opOf(id);
    return { operation: operationSummary(op, await catalogueMap(), { waitingForSession: deps.engine?.waitingForSession }) };
  }

  /** R, admin: one page of an operation's hosts (result filter: one of HOST_RESULTS). */
  async function operationHosts(actor: Actor, id: unknown, input: { result?: unknown; page?: unknown; perPage?: unknown }) {
    admin(actor);
    const op = await opOf(id);
    const result = typeof input.result === 'string' && input.result ? input.result : null;
    if (result && !(HOST_RESULTS as readonly string[]).includes(result)) throw terr(400, 'invalid_request', `result must be one of ${HOST_RESULTS.join(', ')}`);
    const { page, perPage, offset } = pageOf(input, 100, 500);
    const [{ rows, total }, cat] = await Promise.all([store.listHosts(op.id, { result: result as HostResultClass | null, limit: perPage, offset }), catalogueMap()]);
    return { meta: meta(page, perPage, total), data: rows.map(h => hostRow(h, cat, op.parameters.tagNames)) };
  }

  /** R, admin: the per-host report of an operation as CSV. */
  async function operationReport(actor: Actor, id: unknown): Promise<{ fileName: string; csv: string }> {
    admin(actor);
    const op = await opOf(id);
    const [rows, cat] = await Promise.all([store.allHosts(op.id), catalogueMap()]);
    const names = (list: unknown) => (Array.isArray(list) ? (list as TagRef[]).map(t => t.name ?? t.id ?? '').join(';') : '');
    const lines = ['protected_entity_id,name,batch,result,skip_reason,error_class,adds,removes,before,expected,observed'];
    for (const h of rows) {
      const x = hostRow(h, cat, op.parameters.tagNames);
      lines.push([x.protectedEntityId, x.name, x.batch, x.result, x.skipReason, x.errorClass, names(x.adds), names(x.removes), names(x.before), names(x.expected), names(x.observed)].map(csvCell).join(','));
    }
    return { fileName: `tag-operation-${op.id}.csv`, csv: lines.join('\r\n') + '\r\n' };
  }

  /** W, admin, write gate: cancels a queued operation at once, a running one between batches. Audit: tags_operation_cancel. */
  async function cancelOperation(actor: Actor, id: unknown) {
    writeGate(actor);
    const op = await opOf(id);
    const user = who(actor);
    const at = new Date(now()).toISOString();
    if (!['queued', 'running', 'verifying'].includes(op.state)) throw terr(409, 'operation_finished', `The operation is already ${op.state}`);
    if (op.state === 'queued') {
      await store.updateOperation(op.id, { state: 'cancelled', cancelRequested: true, finishedAt: at, stopReason: 'cancelled', stopMessage: STOP_MESSAGES.cancelled }, at, ['queued']);
    } else {
      await store.updateOperation(op.id, { cancelRequested: true }, at, ['running', 'verifying']);
    }
    const next = (await store.getOperation(op.id))!;
    try {
      await deps.audit(TAGS_OP_EVENT_PREFIX + op.id, 'tags_operation_cancel', user, withVia(actor, { operationId: op.id, state: op.state }));
      if (next.state === 'cancelled') await deps.audit(TAGS_OP_EVENT_PREFIX + op.id, 'tags_operation_state', 'system', { operationId: op.id, from: op.state, to: 'cancelled', counts: next.counts, reason: 'cancelled', kind: next.kind });
    } catch (e) {
      console.error(`[tags] writing the audit event for operation ${op.id.slice(0, 8)} failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    console.log(`[tags] operation ${op.id.slice(0, 8)} cancel requested by ${user} (was ${op.state}${next.state === 'cancelled' ? ', cancelled at once' : ', takes effect between batches'})`);
    if (next.state !== 'cancelled') deps.engine?.kick();
    return { operation: operationSummary(next, await catalogueMap()) };
  }

  /** W (no console write), admin, write gate: a preview that undoes an add / remove operation (signed token as preview). */
  async function revertPreview(actor: Actor, id: unknown) {
    writeGate(actor);
    return guarded(async () => {
      const op = await opOf(id);
      if (op.kind === 'rename' || op.kind === 'delete') throw terr(409, 'not_revertible', 'A rename or delete cannot be reverted here');
      const comp = await previewRevert(index, config, op, await store.allHosts(op.id));
      return answerPreview(comp, who(actor), op.id);
    });
  }

  function tagIdOf(tagId: unknown): string {
    const id = String(tagId || '');
    if (!TAG_ID.test(id)) throw terr(404, 'unknown_tag', 'No such tag');
    return id;
  }

  const consoleTag = async (id: string) => {
    if (!deps.console.hasSession()) throw consoleFailure({ name: 'ConsoleSessionUnavailableError' }, '');
    let t;
    try {
      t = await deps.console.getTagById(id);
    } catch (e) {
      throw consoleFailure(e, 'reading the tag');
    }
    if (!t) throw terr(404, 'unknown_tag', 'The console has no tag with this id');
    if (t.type !== CUSTOM_TAG_TYPE) throw terr(422, 'automatic_tag_readonly', 'Only custom tags can be edited or deleted here (automatic tags come from the console rules)');
    return t;
  };

  const instant = async (kind: 'rename' | 'delete', user: string, tagId: string, names: Record<string, string>): Promise<void> => {
    const at = new Date(now()).toISOString();
    await store.recordInstant({ id: crypto.randomUUID(), kind, state: 'done', requestedBy: user, at, parameters: { add: [], remove: [tagId], addNew: [], selection: { type: 'ids', count: 0 }, tagNames: names } })
      .catch(e => console.error(`[tags] recording the ${kind} in the operations list failed: ${e instanceof Error ? e.message : String(e)}`));
  };

  /** W, admin, write gate: renames a custom tag and / or changes its description on the console. Audit: tags_tag_edited. */
  async function editTag(actor: Actor, tagId: unknown, body: unknown) {
    writeGate(actor);
    const id = tagIdOf(tagId);
    const b = (body && typeof body === 'object' && !Array.isArray(body) ? body : null) as Record<string, unknown> | null;
    if (!b || (b.name === undefined && b.description === undefined)) throw terr(400, 'invalid_request', 'Give name and/or description');
    let name: string | undefined;
    if (b.name !== undefined) {
      try {
        name = checkTagName(b.name);
      } catch (e) {
        throw terr(400, 'invalid_request', e instanceof Error ? e.message.replace(/^tag write refused before sending: /, '') : 'invalid name');
      }
    }
    let description: string | null | undefined;
    if (b.description !== undefined) {
      if (b.description !== null && typeof b.description !== 'string') throw terr(400, 'invalid_request', 'description must be text or null');
      description = typeof b.description === 'string' ? b.description.trim() : '';
      if (description.length > TAG_DESCRIPTION_MAX) throw terr(400, 'invalid_request', `A description has at most ${TAG_DESCRIPTION_MAX} characters`);
    }
    const user = who(actor);
    const cur = await consoleTag(id);
    const newName = name ?? String(cur.name ?? '');
    const newDesc = description !== undefined ? description : (typeof cur.description === 'string' ? cur.description : '');
    const nameChanged = name !== undefined && name !== cur.name;
    if (nameChanged) {
      const clash = (await index.tagCatalogue()).find(t => t.id !== id && t.name.toLowerCase() === newName.toLowerCase());
      if (clash) throw terr(409, 'tag_name_taken', 'Another tag already has this name (names are compared without case)');
      let unique: boolean;
      try {
        unique = await deps.console.checkTagNameUnique(newName, id);
      } catch (e) {
        throw consoleFailure(e, 'checking the name');
      }
      if (!unique) throw terr(409, 'tag_name_taken', 'The console reports this name as already used in the company');
    }
    try {
      await deps.console.updateTag({ _id: id, name: newName, description: newDesc ?? '' });
    } catch (e) {
      throw consoleFailure(e, 'saving the tag');
    }
    const at = new Date(now()).toISOString();
    await index.updateCatalogueTag(id, newName, newDesc || null, at).catch(e => console.error(`[tags] updating the local catalogue after an edit failed: ${e instanceof Error ? e.message : String(e)}`));
    const descriptionChanged = description !== undefined && (description || '') !== (cur.description || '');
    await audit(TAGS_TAG_EVENT_PREFIX + id, 'tags_tag_edited', actor, { tagId: id, nameChanged, descriptionChanged, oldName: cur.name ?? null, newName }, 'a tag edit');
    await instant('rename', user, id, { [id]: newName });
    console.log(`[tags] tag ${id.slice(0, 8)} edited by ${user} (name changed ${nameChanged ? 'yes' : 'no'}, description changed ${descriptionChanged ? 'yes' : 'no'})`);
    return { tag: { id, name: newName, description: newDesc || null, type: CUSTOM_TAG_TYPE } };
  }

  /** W, admin, write gate: deletes a custom tag no host carries (local index and console checked). Audit: tags_tag_deleted. */
  async function deleteTag(actor: Actor, tagId: unknown) {
    writeGate(actor);
    const id = tagIdOf(tagId);
    const user = who(actor);
    const active = await store.activeOperation();
    if (active) throw terr(409, 'operation_running', 'A tag operation is running: delete tags after it finished', { running: active.id });
    const cur = await consoleTag(id);
    const local = await index.tagUsage(id);
    if (local.hosts > 0) throw terr(409, 'tag_in_use', `${local.hosts} host(s) carry this tag (local index): remove it from them first`, { hosts: local.hosts, source: 'index' });
    let onConsole: { data: unknown[]; total: number };
    try {
      onConsole = await deps.console.readEntities([{ property: 'gzTags', value: [id] }], 1, 10);
    } catch (e) {
      throw consoleFailure(e, 'checking which hosts carry the tag');
    }
    const n = Math.max(onConsole.total, onConsole.data.length);
    if (n > 0) throw terr(409, 'tag_in_use', `${n} host(s) carry this tag on the console: remove it from them first`, { hosts: n, source: 'console' });
    try {
      await deps.console.removeTag(id);
    } catch (e) {
      throw consoleFailure(e, 'deleting the tag');
    }
    await index.removeCatalogueTag(id).catch(e => console.error(`[tags] removing a deleted tag from the local catalogue failed: ${e instanceof Error ? e.message : String(e)}`));
    await audit(TAGS_TAG_EVENT_PREFIX + id, 'tags_tag_deleted', actor, { tagId: id, name: cur.name ?? null }, 'a tag delete');
    await instant('delete', user, id, { [id]: String(cur.name ?? '') });
    console.log(`[tags] tag ${id.slice(0, 8)} deleted by ${user}`);
    return { deleted: true as const, id };
  }

  return {
    writeStatus, catalogue, tagDetail, preview, validateHostList, previewHosts, startOperation, listOperations, getOperation,
    operationHosts, operationReport, cancelOperation, revertPreview, editTag, deleteTag,
  };
}

export type TagService = ReturnType<typeof createTagService>;
