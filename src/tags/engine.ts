/**
 * Bulk tag editor job engine: a lane on the inventory scheduler (InventorySync ticks it every 15 s, see
 * attachExtraLane in src/inventory/sync.ts). It works on ONE operation at a time (tags_engine claim + the
 * single-active-operation rule of TagOpsStore.startPreview) and meets the web side only in tags.db.
 *
 * Per batch (the first one is a single host, the canary; then TAGS_BATCH_SIZE hosts):
 *  1. fresh catalogue read (GzTags.readRecords): every tag id the batch writes must exist and be CUSTOM (type 0)
 *     right now, else the operation stops (tag_changed). Before the first write that creates tags: the tag limit
 *     (catalogue + new <= getMaxAllowedCompanyTagsForCompany) and the names (not in the catalogue, case-insensitive,
 *     and GzTags.checkIfTagNameIsUnique) are checked; a failure ends the operation before anything is written.
 *  2. fresh read of the batch's hosts from the console (readRecordsNirvana, name filter, matched by id): never
 *     written from the local index. Per host the delta actually needed (adds not present, removes present); a host
 *     already in the target state is skipped (no write), a host that is no longer a managed endpoint is skipped.
 *  3. the before-set, expected after-set (before + adds - removes; automatic tags untouched) and written_at are
 *     stored BEFORE the call is sent (a crash after this point is verified on restart, never written again).
 *     assignTags / unassignTags per distinct delta through the payload guard (src/tags/payload.ts). New tags go in
 *     the first assignTags only (newTags, the captured path).
 *  4. read-back: first after verifyPollSec (5 s), then every 5 s up to TAGS_VERIFY_TIMEOUT_SEC: new tag ids resolved
 *     from the catalogue by exact name (case-insensitive, unique); a host is ok when its full tag set equals the
 *     expected set. A set that is neither the before-set nor on the way to the expected set (a tag that should have
 *     stayed is gone, or one that nobody asked for appeared) is a mismatch at once; still not equal at the timeout is
 *     a timeout. Either STOPS the operation (state stopped, the reason and the observed set stored): nothing else is
 *     written, a write is never retried automatically. Verified hosts update endpoint_tags right away.
 * Cancel takes effect between batches. A console read error before a write backs off (30 s doubling, at most 10 min;
 * the 10th in a row fails the operation); without a console session the engine waits (it never logs in).
 */
import crypto from 'crypto';
import type { GzTagRecord, ProtectedEntityRecord } from '../types/index.js';
import type { TagInput } from '../inventory/store.js';
import { redactForLog } from '../server/log-safe.js';
import { errorLog } from '../errorlog/recorder.js';
import type { TagsConfig } from './config.js';
import {
  buildAssignPayload, buildUnassignPayload, CUSTOM_TAG_TYPE, recordGuardReason,
  type AssignTagsPayload, type TagTargetRecord, type TagWriteRef, type UnassignTagsPayload,
} from './payload.js';
import { ACTIVE_STATES, type OperationHostRow, type OperationRow, type OperationState, type TagOpsStore } from './store.js';

/** The console calls the engine and the tag routes make. Production: EDRClient with noLogin (never logs in). */
export interface TagConsolePort {
  hasSession(): boolean;
  listTags(page: number, limit: number): Promise<{ data: GzTagRecord[]; total?: number }>;
  maxAllowedTags(): Promise<number>;
  /** readRecordsNirvana under the root with an explicit filter. */
  readEntities(filter: Array<{ property: string; value: unknown }>, page: number, limit: number): Promise<{ data: ProtectedEntityRecord[]; total: number }>;
  assignTags(p: AssignTagsPayload): Promise<void>;
  unassignTags(p: UnassignTagsPayload): Promise<void>;
  checkTagNameUnique(name: string, tagId: string | null): Promise<boolean>;
  getTagById(id: string): Promise<GzTagRecord | null>;
  updateTag(t: { _id: string; name: string; description: string | null }): Promise<void>;
  removeTag(id: string): Promise<void>;
}

/** The local index calls (InventoryStore). */
export interface TagIndexPort {
  setHostTags(peId: string, tagIds: string[]): Promise<void>;
  upsertCatalogueTags(tags: TagInput[], at: string): Promise<void>;
}

/** bdhelper's own audit trail (DashboardStore.addEvent). */
export type TagAudit = (requestId: string, type: TagAuditType, actor: string | null, detail: Record<string, unknown>) => Promise<void>;
export const TAG_AUDIT_TYPES = ['tags_operation_started', 'tags_operation_state', 'tags_operation_cancel', 'tags_tag_edited', 'tags_tag_deleted', 'tags_hostlist_validated'] as const;
export type TagAuditType = typeof TAG_AUDIT_TYPES[number];
export const TAGS_OP_EVENT_PREFIX = 'tags:op:';
export const TAGS_TAG_EVENT_PREFIX = 'tags:tag:';
/** Host-list validations (one event each; counts only, never the pasted names). */
export const TAGS_HOSTLIST_EVENT_PREFIX = 'tags:hostlist:';

export const PLACEHOLDER_PREFIX = 'new:';
export const isPlaceholder = (id: string): boolean => id.startsWith(PLACEHOLDER_PREFIX);

const MAX_CONSECUTIVE_ERRORS = 10;
const BACKOFF_MIN_MS = 30_000;
const BACKOFF_MAX_MS = 10 * 60_000;
const CLAIM_STALE_MS = 5 * 60_000;
const HEARTBEAT_MS = 30_000;
/** Pages of the name-filtered read searched for one host (the name filter is a prefix match). */
const HOST_READ_PAGES = 5;
const HOST_READ_CONCURRENCY = 4;
const CATALOGUE_PAGES = 20;

export const STOP_MESSAGES: Record<string, string> = {
  mismatch: 'The console read-back did not match the expected tags: the operation stopped, nothing after it was written.',
  canary_mismatch: 'The first host (canary) did not end up with the expected tags: the operation stopped before any other host was written.',
  verify_timeout: 'The console did not show the expected tags within the read-back timeout: the operation stopped, nothing after it was written.',
  canary_timeout: 'The first host (canary) did not show the expected tags within the read-back timeout: no other host was written.',
  restart_unverified: 'After a restart the last written batch could not be confirmed on the console: the operation stopped.',
  tag_changed: 'A tag of this operation no longer exists on the console or is no longer a custom tag: the operation stopped.',
  new_tag_unresolved: 'A tag created by this operation could not be found by its name in the console catalogue: the operation stopped.',
  console_write_failed: 'The console refused or failed a tag write: the operation ended; writes are never retried automatically.',
  console_read_failed: 'The console could not be read repeatedly: the operation ended before writing more.',
  tag_limit_reached: 'The company tag limit would be exceeded by the new tags: nothing was written.',
  tag_name_taken: 'A new tag name already exists on the console: nothing was written.',
  guard_refused: 'A write was refused by the safety checks before sending (only custom tags on managed endpoints of one company are written).',
  internal_error: 'Internal error in the tag operation engine: the operation ended.',
  cancelled: 'Cancelled by a user.',
};

/** A host as the fresh console read answered it. */
export interface FreshHost extends TagTargetRecord {
  tagIds: string[];
}

export function freshFromRecord(r: ProtectedEntityRecord): FreshHost {
  const s = (r.specifics ?? {}) as ProtectedEntityRecord['specifics'];
  const ids = Array.isArray(s.gzTagIds) ? [...new Set(s.gzTagIds.filter((v: unknown): v is string => typeof v === 'string' && v.length > 0))] : [];
  return {
    _id: String(r._id), name: String(r.name ?? ''), type: typeof r.type === 'number' ? r.type : NaN,
    companyId: typeof r.company?.id === 'string' ? r.company.id : '',
    isManaged: typeof s.isManaged === 'boolean' ? s.isManaged : null,
    isSva: s.isSva === true, isNsva: s.isNsva === true, tagIds: ids,
  };
}

const setEq = (a: Iterable<string>, b: Iterable<string>): boolean => {
  const x = new Set(a);
  const y = new Set(b);
  if (x.size !== y.size) return false;
  for (const v of x) if (!y.has(v)) return false;
  return true;
};

/**
 * Is `observed` on the way from `before` to `expected`? Everything both keep must be there, and nothing outside
 * before ∪ expected may appear. Placeholders in `expected` (a new tag not resolved yet) allow ids outside the
 * catalogue snapshot `known` to appear.
 */
export function inTransition(before: string[], expected: string[], observed: string[], known?: ReadonlySet<string>): boolean {
  const b = new Set(before);
  const e = new Set(expected);
  const o = new Set(observed);
  for (const id of b) if (e.has(id) && !o.has(id)) return false;
  const pending = expected.some(isPlaceholder);
  for (const id of o) {
    if (b.has(id) || e.has(id)) continue;
    // A new tag not resolved yet: an id the catalogue did not have before the write (unknown snapshot: any id)
    if (pending && (!known || !known.has(id))) continue;
    return false;
  }
  return true;
}

export interface TagEngineOptions {
  config: TagsConfig;
  audit?: TagAudit;
  log?: (line: string) => void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  owner?: string;
}

const realSleep = (ms: number): Promise<void> => new Promise(resolve => {
  const t = setTimeout(resolve, ms);
  t.unref?.();
});

function errClass(e: unknown): string {
  if (e && typeof e === 'object') {
    const x = e as { exceptionType?: unknown; name?: unknown };
    if (typeof x.exceptionType === 'string' && x.exceptionType) return x.exceptionType.slice(0, 120);
    if (typeof x.name === 'string' && x.name) return x.name.slice(0, 120);
  }
  return 'Error';
}
const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

class Stop extends Error {
  constructor(readonly state: 'stopped' | 'failed', readonly reason: string, readonly detail: Record<string, unknown> | null = null, message?: string) {
    super(message ?? STOP_MESSAGES[reason] ?? reason);
  }
}
class Backoff extends Error {
  constructor(readonly inner: unknown) {
    super(errMsg(inner));
  }
}
class Pause extends Error {}

type Catalogue = Map<string, GzTagRecord>;

export class TagEngine {
  readonly owner: string;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly log: (line: string) => void;
  private running: Promise<void> | null = null;
  private stopping = false;
  /** Waiting for a console session (for write-status / the operation view). */
  waitingForSession = false;
  private pausedLogged = false;
  private lastPurgeMs = 0;

  constructor(private readonly store: TagOpsStore, private readonly con: TagConsolePort, private readonly index: TagIndexPort | null, private readonly opts: TagEngineOptions) {
    this.owner = opts.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = opts.now ?? Date.now;
    this.sleep = opts.sleep ?? realSleep;
    this.log = opts.log ?? (l => console.log(l));
  }

  /** Wire the audit trail after construction (the dashboard store is created later than the engine). */
  setAudit(audit: TagAudit): void {
    this.opts.audit = audit;
  }

  get config(): TagsConfig {
    return this.opts.config;
  }

  private iso(ms: number = this.now()): string {
    return new Date(ms).toISOString();
  }

  isRunning(): boolean {
    return this.running !== null;
  }

  /** Start a pass in the background unless one runs (the scheduler tick and the start route call this). */
  kick(): void {
    if (this.running || this.stopping) return;
    this.running = this.runOnce()
      .catch(e => this.error(`engine pass failed: ${errMsg(e)}`, e))
      .finally(() => { this.running = null; });
  }

  /** Wait for the current pass (tests). */
  async idle(): Promise<void> {
    while (this.running) await this.running;
  }

  async stop(): Promise<void> {
    this.stopping = true;
    await this.running?.catch(() => undefined);
  }

  private error(line: string, e?: unknown, context: Record<string, unknown> = {}): void {
    console.error(`[tags] ${redactForLog(line)}`);
    try {
      errorLog.record({ source: 'inventory', severity: 'error', kind: 'tags', message: `tags: ${line}`, stack: e instanceof Error ? e.stack ?? null : null, context });
    } catch { /* never throw */ }
  }

  private async audit(opId: string, type: 'tags_operation_state', detail: Record<string, unknown>): Promise<void> {
    if (!this.opts.audit) return;
    try {
      await this.opts.audit(TAGS_OP_EVENT_PREFIX + opId, type, 'system', { operationId: opId, ...detail });
    } catch (e) {
      this.error(`writing the audit event for operation ${opId} failed: ${errMsg(e)}`, e);
    }
  }

  /** One state change: stored (compare-and-set), one [tags] console line, and an audit event (not for running⇄verifying). */
  private async setState(op: OperationRow, to: OperationState, extra: Partial<Parameters<TagOpsStore['updateOperation']>[1]> = {}): Promise<OperationRow> {
    const now = this.iso();
    const terminal = to === 'done' || to === 'stopped' || to === 'cancelled' || to === 'failed';
    const ok = await this.store.updateOperation(op.id, { ...extra, state: to, ...(terminal ? { finishedAt: now, nextTryAt: null } : {}), ...(to === 'running' && !op.startedAt ? { startedAt: now } : {}) }, now, ACTIVE_STATES);
    const next = (await this.store.getOperation(op.id))!;
    if (!ok) return next;
    const c = next.counts;
    const reason = extra.stopReason ? ` reason=${extra.stopReason}` : '';
    this.log(`[tags] operation ${op.id.slice(0, 8)} ${op.state} -> ${to} (by ${next.requestedBy}; hosts=${c.hosts} ok=${c.ok} skipped=${c.skipped} mismatch=${c.mismatch} failed=${c.failed} pending=${c.pending}; batches=${next.batchesDone})${reason}`);
    const flip = (op.state === 'running' && to === 'verifying') || (op.state === 'verifying' && to === 'running');
    if (!flip) await this.audit(op.id, 'tags_operation_state', { from: op.state, to, counts: c, reason: extra.stopReason ?? null, kind: next.kind });
    if (to === 'stopped' || to === 'failed') {
      this.error(`operation ${op.id.slice(0, 8)} ${to}: ${extra.stopReason ?? 'unknown'} (hosts=${c.hosts} ok=${c.ok} mismatch=${c.mismatch} failed=${c.failed})`, undefined, { operationId: op.id, reason: extra.stopReason ?? null });
    }
    return next;
  }

  private async finish(op: OperationRow, s: Stop): Promise<OperationRow> {
    return this.setState(op, s.state, { stopReason: s.reason, stopMessage: s.message, stopDetail: s.detail });
  }

  /** One engine pass: housekeeping, then the active operation as far as it goes. */
  async runOnce(): Promise<void> {
    const nowMs = this.now();
    await this.store.expirePreviews(this.iso(nowMs)).catch(e => this.error(`expiring previews failed: ${errMsg(e)}`, e));
    if (this.config.retentionDays > 0 && nowMs - this.lastPurgeMs > 3_600_000) {
      this.lastPurgeMs = nowMs;
      const n = await this.store.purgeFinishedBefore(nowMs - this.config.retentionDays * 86_400_000, nowMs)
        .catch(e => { this.error(`pruning old tag operations failed: ${errMsg(e)}`, e); return 0; });
      if (n > 0) this.log(`[tags] ${n} finished tag operation(s) older than ${this.config.retentionDays} day(s) removed (TAGS_OPERATION_RETENTION_DAYS)`);
    }
    let op = await this.store.activeOperation();
    if (!op) return;
    if (!this.config.writeEnabled) {
      if (!this.pausedLogged) this.log(`[tags] operation ${op.id.slice(0, 8)} waits: TAGS_WRITE_ENABLED=false (nothing is written while the kill switch is off)`);
      this.pausedLogged = true;
      return;
    }
    this.pausedLogged = false;
    if (op.state === 'queued' && op.cancelRequested) {
      await this.setState(op, 'cancelled', { stopReason: 'cancelled', stopMessage: STOP_MESSAGES.cancelled });
      return;
    }
    if (!this.con.hasSession()) {
      if (!this.waitingForSession) this.log(`[tags] operation ${op.id.slice(0, 8)} waits for a console session (the tag lane never logs in)`);
      this.waitingForSession = true;
      return;
    }
    this.waitingForSession = false;
    if (op.nextTryAt && Date.parse(op.nextTryAt) > nowMs) return;
    if (!(await this.store.claimEngine(this.owner, this.iso(nowMs), this.iso(nowMs - CLAIM_STALE_MS)))) return;
    const hb = setInterval(() => {
      this.store.claimEngine(this.owner, this.iso(), this.iso(this.now() - CLAIM_STALE_MS)).catch(e => this.error(`engine heartbeat failed: ${errMsg(e)}`, e));
    }, HEARTBEAT_MS);
    hb.unref?.();
    try {
      if (op.state === 'queued') op = await this.setState(op, 'running');
      await this.process(op);
    } finally {
      clearInterval(hb);
      await this.store.releaseEngine(this.owner).catch(e => this.error(`releasing the engine claim failed: ${errMsg(e)}`, e));
    }
  }

  private async process(start: OperationRow): Promise<void> {
    let op = start;
    try {
      for (;;) {
        op = (await this.store.getOperation(op.id))!;
        if (!op || !ACTIVE_STATES.includes(op.state)) return;
        if (this.stopping) return;
        // A batch written before a restart is verified first (never written again)
        const unverified = await this.store.writtenUnverified(op.id);
        if (unverified.length > 0) {
          if (op.state !== 'verifying') op = await this.setState(op, 'verifying');
          await this.verify(op, unverified, true);
          op = await this.afterBatch(op);
          continue;
        }
        if (op.cancelRequested) {
          await this.setState(op, 'cancelled', { stopReason: 'cancelled', stopMessage: STOP_MESSAGES.cancelled });
          return;
        }
        if (op.state === 'verifying') op = await this.setState(op, 'running');
        const more = await this.batch(op);
        if (more === 'done') {
          await this.setState(op, 'done');
          return;
        }
        if (more === 'wrote') op = await this.afterBatch((await this.store.getOperation(op.id))!);
        if (op.consecutiveErrors > 0) await this.store.updateOperation(op.id, { consecutiveErrors: 0, nextTryAt: null, lastError: null }, this.iso());
      }
    } catch (e) {
      const cur = (await this.store.getOperation(op.id)) ?? op;
      if (e instanceof Stop) {
        await this.finish(cur, e);
        return;
      }
      if (e instanceof Pause) return;
      if (e instanceof Backoff) {
        const n = cur.consecutiveErrors + 1;
        if (n >= MAX_CONSECUTIVE_ERRORS) {
          await this.finish(cur, new Stop('failed', 'console_read_failed', { lastError: redactForLog(errMsg(e.inner)).slice(0, 300) }));
          return;
        }
        const wait = Math.min(BACKOFF_MIN_MS * 2 ** (n - 1), BACKOFF_MAX_MS);
        await this.store.updateOperation(cur.id, { consecutiveErrors: n, nextTryAt: this.iso(this.now() + wait), lastError: redactForLog(errMsg(e.inner)).slice(0, 500) }, this.iso());
        this.error(`operation ${cur.id.slice(0, 8)}: console read failed (${n} in a row), nothing written, next try in ${Math.round(wait / 1000)} s: ${errMsg(e.inner)}`, e.inner, { operationId: cur.id });
        return;
      }
      this.error(`operation ${cur.id.slice(0, 8)} failed internally: ${errMsg(e)}`, e, { operationId: cur.id });
      await this.finish(cur, new Stop('failed', 'internal_error', { error: redactForLog(errMsg(e)).slice(0, 300) }));
    }
  }

  private async afterBatch(op: OperationRow): Promise<OperationRow> {
    await this.store.updateOperation(op.id, { batchesDone: op.batchesDone + 1, canaryVerified: true }, this.iso());
    const next = (await this.store.getOperation(op.id))!;
    if (next.state === 'verifying') return this.setState(next, 'running');
    return next;
  }

  // ---------------------------------------------------------------- console reads

  private async readCatalogue(): Promise<Catalogue> {
    const out: Catalogue = new Map();
    for (let page = 1; page <= CATALOGUE_PAGES; page++) {
      const res = await this.con.listTags(page, 100);
      for (const t of res.data) if (t && typeof t._id === 'string') out.set(t._id, t);
      if (res.data.length < 100 || (typeof res.total === 'number' && out.size >= res.total)) break;
    }
    return out;
  }

  /** Fresh rows for hosts (by name filter, matched by id); a host not found maps to null. */
  async readHosts(hosts: Array<{ protectedEntityId: string; name: string | null }>): Promise<Map<string, FreshHost | null>> {
    const out = new Map<string, FreshHost | null>();
    let i = 0;
    const worker = async (): Promise<void> => {
      while (i < hosts.length) {
        const h = hosts[i++];
        if (!h.name) { out.set(h.protectedEntityId, null); continue; }
        let found: FreshHost | null = null;
        for (let page = 1; page <= HOST_READ_PAGES && !found; page++) {
          const res = await this.con.readEntities([{ property: 'name', value: h.name }], page, 100);
          const r = res.data.find(x => x && x._id === h.protectedEntityId);
          if (r) found = freshFromRecord(r);
          if (res.data.length < 100 || page * 100 >= res.total) break;
        }
        out.set(h.protectedEntityId, found);
      }
    };
    await Promise.all(Array.from({ length: Math.min(HOST_READ_CONCURRENCY, hosts.length) }, () => worker()));
    return out;
  }

  // ---------------------------------------------------------------- one batch

  /** Read, decide, write one batch. 'done' = nothing pending; 'skipped' = no write was needed; 'wrote' = written + verified. */
  private async batch(op: OperationRow): Promise<'done' | 'skipped' | 'wrote'> {
    const size = op.canaryVerified ? Math.min(Math.max(op.batchSize, 1), 100) : 1;
    const hosts = await this.store.nextPending(op.id, size);
    if (hosts.length === 0) return 'done';
    let catalogue: Catalogue;
    try {
      catalogue = await this.readCatalogue();
    } catch (e) {
      throw this.readError(e);
    }
    const newTags = op.parameters.addNew.filter(n => !n.id);
    if (newTags.length > 0 && !op.newTagsWrittenAt) await this.checkNewTags(newTags.map(n => n.name), catalogue);
    // Every existing tag id written must be a custom tag on the console right now
    for (const h of hosts) {
      for (const id of [...h.adds, ...h.removes]) {
        if (isPlaceholder(id)) continue;
        const t = catalogue.get(id);
        if (!t || t.type !== CUSTOM_TAG_TYPE) {
          throw new Stop('stopped', 'tag_changed', { tagId: id, found: !!t, type: t ? t.type ?? null : null });
        }
      }
    }
    let fresh: Map<string, FreshHost | null>;
    try {
      fresh = await this.readHosts(hosts);
    } catch (e) {
      throw this.readError(e);
    }
    const company = this.operationCompany(op, hosts, catalogue, fresh);
    const now = this.iso();
    const skips: Array<{ protectedEntityId: string; patch: Parameters<TagOpsStore['updateHosts']>[1][number]['patch'] }> = [];
    const writers: Array<{ host: OperationHostRow; fresh: FreshHost; add: string[]; remove: string[]; expected: string[] }> = [];
    for (const h of hosts) {
      const f = fresh.get(h.protectedEntityId) ?? null;
      if (!f) { skips.push({ protectedEntityId: h.protectedEntityId, patch: { result: 'skipped:not_found_on_console' } }); continue; }
      const why = recordGuardReason(f, true);
      if (why) { skips.push({ protectedEntityId: h.protectedEntityId, patch: { result: `skipped:${why}`, beforeIds: f.tagIds, observedIds: f.tagIds } }); continue; }
      if (!f.companyId || f.companyId !== company) { skips.push({ protectedEntityId: h.protectedEntityId, patch: { result: 'skipped:other_company', beforeIds: f.tagIds, observedIds: f.tagIds } }); continue; }
      const cur = new Set(f.tagIds);
      const add = h.adds.filter(id => !cur.has(id));
      const remove = h.removes.filter(id => cur.has(id) && !isPlaceholder(id));
      if (add.length === 0 && remove.length === 0) {
        skips.push({ protectedEntityId: h.protectedEntityId, patch: { result: 'skipped:already_in_target_state', beforeIds: f.tagIds, expectedIds: f.tagIds, observedIds: f.tagIds, verifiedAt: now } });
        continue;
      }
      const expected = [...f.tagIds.filter(id => !remove.includes(id)), ...add];
      writers.push({ host: h, fresh: f, add, remove, expected });
    }
    if (skips.length) {
      await this.store.updateHosts(op.id, skips, now);
      for (const s of skips) {
        if (s.patch.result === 'skipped:already_in_target_state' && s.patch.observedIds) await this.localTags(s.protectedEntityId, s.patch.observedIds as string[]);
      }
    }
    if (writers.length === 0) return 'skipped';
    // Stored BEFORE anything is sent: a crash from here on is verified on restart, never written twice.
    await this.assertClaim();
    const batchNo = op.batchesDone;
    await this.store.updateHosts(op.id, writers.map(w => ({ protectedEntityId: w.host.protectedEntityId, patch: { beforeIds: w.fresh.tagIds, expectedIds: w.expected, batch: batchNo, writtenAt: now } })), now);
    op = (await this.store.getOperation(op.id))!;
    op = await this.setState(op, 'verifying');
    this.log(`[tags] operation ${op.id.slice(0, 8)} batch ${batchNo}${op.canaryVerified ? '' : ' (canary)'}: writing ${writers.length} host(s), ${skips.length} skipped (by ${op.requestedBy})`);
    const written = await this.write(op, writers, catalogue, company);
    await this.verify(op, written, false, new Set(catalogue.keys()));
    return 'wrote';
  }

  /** Renew the engine claim; lost (another process took it over as stale) = Pause: this pass writes nothing more. */
  private async assertClaim(): Promise<void> {
    const ok = await this.store.claimEngine(this.owner, this.iso(), this.iso(this.now() - CLAIM_STALE_MS));
    if (!ok) {
      this.error('the tag engine claim was taken over by another process: this pass stops without writing');
      throw new Pause('claim lost');
    }
  }

  private readError(e: unknown): Error {
    if (e && typeof e === 'object' && (e as { name?: string }).name === 'ConsoleSessionUnavailableError') {
      this.waitingForSession = true;
      return new Pause('no console session');
    }
    return new Backoff(e);
  }

  /** The company of the operation: the one of its existing tags (console catalogue), else the first fresh host's. */
  private operationCompany(op: OperationRow, hosts: OperationHostRow[], catalogue: Catalogue, fresh: Map<string, FreshHost | null>): string {
    for (const id of [...op.parameters.add, ...op.parameters.remove, ...op.parameters.addNew.map(n => n.id ?? '')]) {
      const c = id ? catalogue.get(id)?.company?.id : undefined;
      if (typeof c === 'string' && c) return c;
    }
    for (const h of hosts) for (const id of [...h.adds, ...h.removes]) {
      const c = catalogue.get(id)?.company?.id;
      if (typeof c === 'string' && c) return c;
    }
    for (const f of fresh.values()) if (f && f.companyId && !recordGuardReason(f, true)) return f.companyId;
    return '';
  }

  /** Before the first write that creates tags: limit and names (case-insensitive, then the console's own check). */
  private async checkNewTags(names: string[], catalogue: Catalogue): Promise<void> {
    let max: number;
    try {
      max = await this.con.maxAllowedTags();
    } catch (e) {
      throw this.readError(e);
    }
    if (catalogue.size + names.length > max) throw new Stop('failed', 'tag_limit_reached', { maxTags: max, usedTags: catalogue.size, newTags: names.length });
    const lc = new Set([...catalogue.values()].map(t => String(t.name ?? '').toLowerCase()));
    for (const n of names) {
      if (lc.has(n.toLowerCase())) throw new Stop('failed', 'tag_name_taken', { name: n });
      let unique: boolean;
      try {
        unique = await this.con.checkTagNameUnique(n, null);
      } catch (e) {
        throw this.readError(e);
      }
      if (!unique) throw new Stop('failed', 'tag_name_taken', { name: n });
    }
  }

  /** Send the batch's writes (one call per distinct delta). A failed call ends the operation; hosts of unsent calls are un-marked. */
  private async write(op: OperationRow, writers: Array<{ host: OperationHostRow; fresh: FreshHost; add: string[]; remove: string[]; expected: string[] }>,
    catalogue: Catalogue, company: string): Promise<OperationHostRow[]> {
    type Call = { kind: 'assign' | 'unassign'; ids: string[]; hosts: typeof writers };
    const calls: Call[] = [];
    const group = (kind: 'assign' | 'unassign', pick: (w: typeof writers[number]) => string[]) => {
      const by = new Map<string, Call>();
      for (const w of writers) {
        const ids = pick(w);
        if (ids.length === 0) continue;
        const key = [...ids].sort().join(',');
        let c = by.get(key);
        if (!c) { c = { kind, ids: [...ids].sort(), hosts: [] }; by.set(key, c); calls.push(c); }
        c.hosts.push(w);
      }
    };
    group('assign', w => w.add);
    group('unassign', w => w.remove);
    const ref = (id: string): TagWriteRef => {
      const t = catalogue.get(id)!;
      return { _id: t._id, name: String(t.name ?? ''), type: t.type as number, company: { id: String(t.company?.id ?? ''), name: String(t.company?.name ?? '') } };
    };
    const sent = new Set<string>();
    let newTagsSent = !!op.newTagsWrittenAt;
    for (let ci = 0; ci < calls.length; ci++) {
      const c = calls[ci];
      const records: TagTargetRecord[] = c.hosts.map(w => ({ ...w.fresh, companyId: w.fresh.companyId }));
      // Fence: another process that took over a stale claim must never meet this one's writes
      if (ci > 0) await this.assertClaim().catch(async e => {
        const unsent = calls.slice(ci).flatMap(x => x.hosts.map(w => w.host.protectedEntityId)).filter(id => !sent.has(id));
        await this.store.updateHosts(op.id, [...new Set(unsent)].map(id => ({ protectedEntityId: id, patch: { writtenAt: null, batch: null } })), this.iso());
        throw e;
      });
      try {
        if (c.kind === 'assign') {
          const existing = c.ids.filter(id => !isPlaceholder(id)).map(ref);
          const placeholders = c.ids.filter(isPlaceholder);
          let names: string[] = [];
          if (placeholders.length > 0) {
            if (newTagsSent) throw new Stop('stopped', 'new_tag_unresolved', { reason: 'a created tag was not resolved before the next write' });
            names = placeholders.map(p => p.slice(PLACEHOLDER_PREFIX.length));
          }
          const payload = buildAssignPayload(records, existing, names);
          if (payload.records.some(r => r.companyId !== company)) throw new Stop('failed', 'guard_refused', { reason: 'company' });
          if (names.length > 0) {
            await this.store.updateOperation(op.id, { newTagsWrittenAt: this.iso() }, this.iso());
            newTagsSent = true;
          }
          await this.con.assignTags(payload);
        } else {
          await this.con.unassignTags(buildUnassignPayload(records, c.ids.map(ref)));
        }
        for (const w of c.hosts) sent.add(w.host.protectedEntityId);
      } catch (e) {
        if (e instanceof Stop) throw e;
        const guard = e instanceof Error && e.name === 'TagPayloadGuardError';
        const cls = errClass(e);
        const now = this.iso();
        // This call's hosts: failed (whether the console applied part of it is unknown). Later calls: never sent.
        const failedIds = new Set(c.hosts.map(w => w.host.protectedEntityId));
        const unsent = calls.slice(ci + 1).flatMap(x => x.hosts.map(w => w.host.protectedEntityId)).filter(id => !sent.has(id) && !failedIds.has(id));
        await this.store.updateHosts(op.id, [
          ...[...failedIds].map(id => ({ protectedEntityId: id, patch: { result: 'failed', errorClass: cls } })),
          ...[...new Set(unsent)].map(id => ({ protectedEntityId: id, patch: { writtenAt: null, batch: null } })),
        ], now);
        this.error(`operation ${op.id.slice(0, 8)}: ${c.kind === 'assign' ? 'assignTags' : 'unassignTags'} for ${c.hosts.length} host(s) failed (${cls}); no further write: ${errMsg(e)}`, e, { operationId: op.id });
        // Verify what was sent before the failure, so those hosts carry a true result, then end the operation.
        const sentRows = writers.filter(w => sent.has(w.host.protectedEntityId) && !failedIds.has(w.host.protectedEntityId)).map(w => w.host);
        if (sentRows.length) {
          const reread = await this.store.allHosts(op.id);
          await this.verify(op, reread.filter(r => sentRows.some(s => s.protectedEntityId === r.protectedEntityId)), false, new Set(catalogue.keys())).catch(err => {
            if (!(err instanceof Stop)) throw err;
          });
        }
        throw new Stop('failed', guard ? 'guard_refused' : 'console_write_failed', { errorClass: cls, hosts: c.hosts.length });
      }
    }
    const rows = await this.store.allHosts(op.id);
    return rows.filter(r => sent.has(r.protectedEntityId));
  }

  /**
   * Poll the console until every host equals its expected set. Mismatch / timeout → Stop (stopped). Resolves new tag
   * placeholders by name from the catalogue on the way.
   */
  private async verify(op: OperationRow, hosts: OperationHostRow[], resumed: boolean, known?: ReadonlySet<string>): Promise<void> {
    const cfg = this.config;
    const deadline = this.now() + cfg.verifyTimeoutSec * 1000;
    const canary = !op.canaryVerified;
    let pending = new Map(hosts.map(h => [h.protectedEntityId, h]));
    const lastObserved = new Map<string, string[]>();
    let first = true;
    while (pending.size > 0) {
      if (!first && this.now() >= deadline) break;
      await this.sleep(cfg.verifyPollSec * 1000);
      first = false;
      if (this.stopping) throw new Pause('stopping');
      op = (await this.store.getOperation(op.id))!;
      // New tags: find their ids by exact name (case-insensitive, unique) in the catalogue
      const unresolved = op.parameters.addNew.filter(n => !n.id);
      const needsResolve = unresolved.length > 0 && [...pending.values()].some(h => (h.expectedIds ?? []).some(isPlaceholder));
      if (needsResolve) {
        try {
          await this.resolveNewTags(op, await this.readCatalogue());
        } catch (e) {
          if (e instanceof Stop) throw e;
          this.log(`[tags] operation ${op.id.slice(0, 8)}: catalogue read during the read-back failed (retried): ${redactForLog(errMsg(e))}`);
          continue;
        }
        const fresh = await this.store.allHosts(op.id);
        pending = new Map(fresh.filter(r => pending.has(r.protectedEntityId)).map(r => [r.protectedEntityId, r]));
      }
      let obs: Map<string, FreshHost | null>;
      try {
        obs = await this.readHosts([...pending.values()]);
      } catch (e) {
        this.log(`[tags] operation ${op.id.slice(0, 8)}: read-back failed (retried until the timeout): ${redactForLog(errMsg(e))}`);
        continue;
      }
      const now = this.iso();
      const ok: Array<{ protectedEntityId: string; observed: string[] }> = [];
      for (const h of pending.values()) {
        const f = obs.get(h.protectedEntityId);
        if (!f) continue;
        lastObserved.set(h.protectedEntityId, f.tagIds);
        const expected = h.expectedIds ?? [];
        const before = h.beforeIds ?? [];
        if (!expected.some(isPlaceholder) && setEq(f.tagIds, expected)) { ok.push({ protectedEntityId: h.protectedEntityId, observed: f.tagIds }); continue; }
        if (!inTransition(before, expected, f.tagIds, known)) {
          await this.markOk(op, ok, now);
          await this.store.updateHosts(op.id, [{ protectedEntityId: h.protectedEntityId, patch: { result: 'mismatch', observedIds: f.tagIds, errorClass: 'readback_mismatch' } }], now);
          await this.markUnverified(op, [...pending.keys()].filter(id => id !== h.protectedEntityId && !ok.some(o => o.protectedEntityId === id)), now);
          throw new Stop('stopped', canary ? 'canary_mismatch' : 'mismatch', { protectedEntityId: h.protectedEntityId, name: h.name, expected, observed: f.tagIds, before });
        }
      }
      await this.markOk(op, ok, now);
      for (const o of ok) pending.delete(o.protectedEntityId);
    }
    if (pending.size === 0) return;
    // Timeout
    const now = this.iso();
    const [firstId, h] = [...pending.entries()][0];
    const observed = lastObserved.get(firstId) ?? null;
    await this.store.updateHosts(op.id, [...pending.values()].map(p => ({ protectedEntityId: p.protectedEntityId, patch: { result: 'mismatch', observedIds: lastObserved.get(p.protectedEntityId) ?? null, errorClass: 'readback_timeout' } })), now);
    const restartNeverLanded = resumed && observed !== null && setEq(observed, h.beforeIds ?? []);
    throw new Stop('stopped', restartNeverLanded ? 'restart_unverified' : canary ? 'canary_timeout' : 'verify_timeout',
      { protectedEntityId: firstId, name: h.name, expected: h.expectedIds ?? [], observed, before: h.beforeIds ?? [], hostsUnverified: pending.size });
  }

  private async markOk(op: OperationRow, ok: Array<{ protectedEntityId: string; observed: string[] }>, now: string): Promise<void> {
    if (ok.length === 0) return;
    await this.store.updateHosts(op.id, ok.map(o => ({ protectedEntityId: o.protectedEntityId, patch: { result: 'ok', observedIds: o.observed, verifiedAt: now } })), now);
    for (const o of ok) await this.localTags(o.protectedEntityId, o.observed);
  }

  private async markUnverified(op: OperationRow, ids: string[], now: string): Promise<void> {
    if (ids.length === 0) return;
    await this.store.updateHosts(op.id, ids.map(id => ({ protectedEntityId: id, patch: { errorClass: 'not_verified_operation_stopped' } })), now);
  }

  private async localTags(peId: string, ids: string[]): Promise<void> {
    if (!this.index) return;
    await this.index.setHostTags(peId, ids).catch(e => this.error(`updating the local tags of a verified host failed: ${errMsg(e)}`, e));
  }

  /**
   * Resolve `new:<name>` placeholders from a catalogue read; a duplicate match stops the operation. Order: the
   * resolved ids are stored (host rows, then the operation's parameters) BEFORE the description is sent to the
   * console, and a failed description is stored as a warning right after: a crash or a hanging description call
   * never leaves a created tag whose id the operation does not know.
   */
  private async resolveNewTags(op: OperationRow, cat: Catalogue): Promise<void> {
    const params = { ...op.parameters, addNew: op.parameters.addNew.map(n => ({ ...n })) };
    let changed = false;
    const created: TagInput[] = [];
    const describe: Array<{ id: string; name: string; description: string }> = [];
    for (const n of params.addNew) {
      if (n.id) continue;
      const matches = [...cat.values()].filter(t => String(t.name ?? '').toLowerCase() === n.name.toLowerCase());
      if (matches.length > 1) throw new Stop('stopped', 'new_tag_unresolved', { name: n.name, matches: matches.length });
      if (matches.length === 0) continue;
      const t = matches[0];
      if (t.type !== CUSTOM_TAG_TYPE) throw new Stop('stopped', 'new_tag_unresolved', { name: n.name, type: t.type ?? null });
      n.id = t._id;
      changed = true;
      await this.store.resolvePlaceholder(op.id, PLACEHOLDER_PREFIX + n.name, t._id, this.iso());
      created.push({ id: t._id, name: String(t.name), type: 0, description: typeof t.description === 'string' && t.description ? t.description : null, created: t.created ?? null, lastModified: t.lastModified ?? null });
      this.log(`[tags] operation ${op.id.slice(0, 8)}: a created tag was found in the catalogue (id ${t._id.slice(0, 8)}…)`);
      if (n.description) describe.push({ id: t._id, name: String(t.name), description: n.description });
    }
    if (!changed) return;
    await this.store.updateOperation(op.id, { parameters: params }, this.iso());
    if (this.index) await this.index.upsertCatalogueTags(created, this.iso()).catch(e => this.error(`storing a created tag in the local catalogue failed: ${errMsg(e)}`, e));
    for (const d of describe) {
      try {
        await this.con.updateTag({ _id: d.id, name: d.name, description: d.description });
      } catch (e) {
        this.error(`operation ${op.id.slice(0, 8)}: setting the description of a created tag failed (not retried; the tag is kept): ${errMsg(e)}`, e, { operationId: op.id });
        params.warnings = [...(params.warnings ?? []), {
          code: 'new_tag_description_not_set', tagId: d.id, name: d.name, at: this.iso(),
          message: 'Tag created, description not set: the console refused or failed the description update (not retried). Set it on the Tags page.',
        }];
        // Stored at once (not after the other descriptions): a later hang or crash cannot lose this warning
        await this.store.updateOperation(op.id, { parameters: params }, this.iso());
      }
    }
  }
}
