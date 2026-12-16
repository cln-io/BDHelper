/**
 * Hostname index background lanes (a cache of the Bitdefender console's endpoint list).
 *
 *  - `endpoints` (every INVENTORY_REFRESH_MIN, default 60; also the presence sample): FULL SWEEP of
 *    ProtectedEntitiesEPS.readRecordsNirvana under the company root (the Network page's
 *    request, `filter: []`), page by page with INVENTORY_PAGE_DELAY_MS between pages and
 *    a hard cap of INVENTORY_MAX_PAGES × INVENTORY_PAGE_SIZE. Every row is upserted with
 *    `last_seen = sweep start`. Rows not re-seen are deleted ONLY when the walk observed
 *    the whole list: a page error, the page cap, an empty page 1 or a list that changed
 *    size mid-walk all make the sweep partial and nothing is pruned. On a drifted (but
 *    otherwise complete) walk the two-strike rule applies: only rows absent since the
 *    previous complete walk are pruned. A failure never wipes the index.
 *    Each sweep is also the presence tracker's sample of every host (weekday-hour buckets).
 *  - `details` (every INVENTORY_DETAILS_REFRESH_MIN, default 5): backfills up to
 *    INVENTORY_DETAILS_PER_SYNC rows (and at most INVENTORY_DETAILS_BUDGET_SEC of wall clock)
 *    with ProtectedEntities.getEntityInfo, never-fetched rows first, then rows older than
 *    INVENTORY_DETAILS_TTL_MIN (default 7 days); rebuilds the logged-users token index.
 *    Nothing due = no console call.
 *  - `presence` (every INVENTORY_PRESENCE_REFRESH_MIN, default 30; 0 = off): live online state
 *    (getEntityInfo, one per host) for at most INVENTORY_PRESENCE_MAX_HOSTS hosts that have
 *    waiting queue requests (the watch list the server provides), least recently observed
 *    first. Updates the row's online flag and the presence state/transitions, not the buckets.
 *    No watched host = no console call. The captured console traffic offers no cheaper
 *    fleet-wide online sample: readRecordsNirvana has no column selection or online filter.
 *  - `tags` (right after every successful sweep, else every INVENTORY_REFRESH_MIN; also on demand): the tag
 *    catalogue, GzTags.readRecords page by page (+ getMaxAllowedCompanyTagsForCompany). It never logs in: the
 *    source's calls are made with noLogin and the lane does not start without a console session (no failure
 *    counted). The per-host tags come with the sweep (specifics.gzTagIds, stored in the page's transaction).
 *    A read that did not reach every tag stores what it read and removes nothing.
 *
 * Single-flight: each lane is claimed in inventory_state (claim_owner + heartbeat) so
 * two replicas sharing the file cannot sync the same lane at once; a holder that stops
 * heart-beating for CLAIM_STALE_MS loses the claim.
 *
 * Sessions: the lanes call the console through the shared EDRClient (makeModelRequest
 * logs in on demand). When the login or a lane fails the loop backs off (30 s doubling
 * up to the lane interval) and the index keeps serving what it has (`stale` once the
 * last good sweep is older than 2 × INVENTORY_REFRESH_MIN).
 */
import { redactForLog } from '../server/log-safe.js';
import { errorLog } from '../errorlog/recorder.js';
import crypto from 'crypto';
import type { EntityInfoResult, GzTagRecord, ProtectedEntityRecord } from '../types/index.js';
import { recordUsers, type DetailsInput, type EndpointRowInput, type InventoryLane, type InventoryStore, type LaneState, type TagInput } from './store.js';
import type { PresenceHistoryStatus } from './presence-history.js';

/** Where the index comes from: the console's internal RPCs (web session) or the Public API (API key). */
export type InventorySourceKind = 'console' | 'public-api';

/**
 * One page of the endpoint list: console list records (`data`, mapped by the store), or rows
 * the source already mapped (`rows`, null = an item that is not an endpoint; it still counts
 * as observed). `pagesCount` when the source knows it (its page size may differ from ours).
 */
export type InventoryPage =
  | { data: ProtectedEntityRecord[]; total: number; pagesCount?: number }
  | { rows: Array<EndpointRowInput | null>; total: number; pagesCount?: number; seenIds?: string[] };

/** What the lanes need from a source (DeviceResolver / Public API in production, a fake in tests). */
export interface InventorySource {
  /** Default 'console'. */
  kind?: InventorySourceKind;
  /** One page (1-based) of the full endpoint list. */
  listPage(page: number, limit: number): Promise<InventoryPage>;
  /** getEntityInfo for one protected entity (null = the console has no such entity). Used when `details` is absent. */
  entityInfo?(protectedEntityId: string): Promise<EntityInfoResult | null>;
  /** Details for one row, already compacted (null = the source has no such endpoint). */
  details?(row: { protectedEntityId: string; endpointId: string | null; name: string }): Promise<DetailsInput | null>;
  /** Make sure a console session exists before a lane starts (optional). */
  ensureSession?(): Promise<void>;
  /** Called before each sweep (per-sweep fallback state). */
  beginSweep?(): void;
  /** Why this sweep cannot be a complete observation (e.g. a fallback listing), or null. */
  degraded?(): string | null;
  /** Per-sweep counters merged into the lane stats (mode, api calls, …). */
  sweepStats?(): Record<string, unknown>;
  /**
   * One page (1-based) of the tag catalogue (GzTags.readRecords, every type). Must never log in: without a
   * session it throws (ConsoleSessionUnavailableError). Absent = the source has no tags: the tags lane is off.
   */
  listTags?(page: number, limit: number): Promise<{ data: GzTagRecord[]; total?: number }>;
  /** The company's tag limit (GzTags.getMaxAllowedCompanyTagsForCompany), same no-login rule. */
  maxAllowedTags?(): Promise<number>;
  /** A console session exists right now (the tags lane waits without one instead of logging in). */
  hasSession?(): boolean;
}

/** Tags read per GzTags.readRecords page (the console UI asks 100) and the most pages one refresh reads. */
export const TAG_PAGE_SIZE = 100;
export const TAG_MAX_PAGES = 50;

/** A GzTags.readRecords row → what the catalogue stores (null without an id or name). */
export function tagRecordToInput(t: GzTagRecord): TagInput | null {
  if (!t || typeof t._id !== 'string' || !t._id || t._id.length > 64) return null;
  const name = typeof t.name === 'string' ? t.name : '';
  if (!name) return null;
  const s = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);
  return {
    id: t._id, name: name.slice(0, 512), type: typeof t.type === 'number' && Number.isFinite(t.type) ? t.type : null,
    description: s(t.description)?.slice(0, 2000) ?? null, created: s(t.created), lastModified: s(t.lastModified),
  };
}

export interface InventoryConfig {
  enabled: boolean;
  refreshMin: number;
  detailsRefreshMin: number;
  detailsPerSync: number;
  detailsTtlMin: number;
  /** Wall-clock budget of one details run (seconds); the batch stops before the next call once spent. */
  detailsBudgetSec: number;
  /** Presence lane interval (minutes); 0 = off. */
  presenceRefreshMin: number;
  /** Watched hosts sampled per presence run. */
  presenceMaxHosts: number;
  pageDelayMs: number;
  pageSize: number;
  maxPages: number;
}

function envInt(name: string, def: number, min: number, max: number): number {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) ? Math.min(Math.max(n, min), max) : def;
}

export function readInventoryConfig(): InventoryConfig {
  return {
    enabled: (process.env.INVENTORY_ENABLED || 'true').trim().toLowerCase() !== 'false',
    refreshMin: envInt('INVENTORY_REFRESH_MIN', 60, 1, 10080),
    detailsRefreshMin: envInt('INVENTORY_DETAILS_REFRESH_MIN', 5, 1, 1440),
    detailsPerSync: envInt('INVENTORY_DETAILS_PER_SYNC', 50, 0, 5000),
    detailsTtlMin: envInt('INVENTORY_DETAILS_TTL_MIN', 10080, 1, 525600),
    detailsBudgetSec: envInt('INVENTORY_DETAILS_BUDGET_SEC', 120, 1, 3600),
    presenceRefreshMin: envInt('INVENTORY_PRESENCE_REFRESH_MIN', 30, 0, 1440),
    presenceMaxHosts: envInt('INVENTORY_PRESENCE_MAX_HOSTS', 50, 0, 1000),
    pageDelayMs: envInt('INVENTORY_PAGE_DELAY_MS', 150, 0, 60000),
    pageSize: envInt('INVENTORY_PAGE_SIZE', 100, 1, 100),
    maxPages: envInt('INVENTORY_MAX_PAGES', 500, 1, 10000),
  };
}

/** The lane's claim was taken over (stale heartbeat) while it was still running. */
export class ClaimLostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClaimLostError';
  }
}

export const CLAIM_STALE_MS = 5 * 60_000;
export const HEARTBEAT_MS = 30_000;
const TICK_MS = 15_000;
const BACKOFF_MIN_MS = 30_000;

export interface LaneResult {
  lane: InventoryLane;
  ran: boolean;
  alreadyRunning?: boolean;
  ok?: boolean;
  pages?: number;
  upserted?: number;
  pruned?: number;
  partial?: boolean;
  reason?: string;
  fetched?: number;
  failed?: number;
  /** presence: hosts on the watch list / sampled / online among them. */
  watched?: number;
  sampled?: number;
  online?: number;
  /** details: stopped early because INVENTORY_DETAILS_BUDGET_SEC was spent. */
  budgetHit?: boolean;
  error?: string;
}

/** Keys (protected entity ids, endpoint ids or host names) of the hosts the presence lane samples. */
export type WatchedHostsProvider = () => Promise<string[]>;

const sleep = (ms: number): Promise<void> => new Promise(resolve => {
  const t = setTimeout(resolve, ms);
  t.unref?.();
});

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

/**
 * getEntityInfo protectedEntity.activePolicy / assignedPolicy (HAR-validated shape: policyId, policyName, enforced,
 * confirmed, inheritedFrom {id, name, type}, lastModified, ownerId, ownerUserName) → the facts kept, or null.
 * inheritedFrom = the group the policy is inherited from (null ids = assigned directly); enforced = the console's
 * "force inheritance" flag. ownerId / ownerUserName (a console user) are not kept.
 */
function entityPolicy(p: unknown): { id: string | null; name: string | null; enforced: boolean | null; inheritedFrom: string | null; lastModified: string | null; confirmed: boolean | null } | null {
  if (!p || typeof p !== 'object') return null;
  const o = p as Record<string, unknown>;
  const inh = o.inheritedFrom && typeof o.inheritedFrom === 'object' ? o.inheritedFrom as Record<string, unknown> : null;
  return {
    id: str(o.policyId),
    name: str(o.policyName),
    enforced: typeof o.enforced === 'boolean' ? o.enforced : null,
    inheritedFrom: inh && str(inh.id) ? str(inh.name) ?? str(inh.id) : null,
    lastModified: str(o.lastModified),
    confirmed: typeof o.confirmed === 'boolean' ? o.confirmed : null,
  };
}

/**
 * getEntityInfo endpoint.features (HAR-validated: one entry per protection module, e.g. edr, atc, sandbox, firewall,
 * deviceControl, networkMonitor, hyperDetect, each {installed, enabled, registrationStatus}) → {module: {installed,
 * enabled}}, or null. The whole object is ~2 KB, just over the per-member limit of the `endpoint` copy, so it is
 * kept here; registrationStatus (meaning not known) is dropped. At most 40 modules.
 */
function endpointFeatures(f: unknown): Record<string, { installed: boolean | null; enabled: boolean | null }> | null {
  if (!f || typeof f !== 'object' || Array.isArray(f)) return null;
  const out: Record<string, { installed: boolean | null; enabled: boolean | null }> = {};
  for (const [k, v] of Object.entries(f as Record<string, unknown>).slice(0, 40)) {
    if (!v || typeof v !== 'object' || k.length > 64) continue;
    const o = v as Record<string, unknown>;
    out[k] = {
      installed: typeof o.installed === 'boolean' ? o.installed : null,
      enabled: typeof o.enabled === 'boolean' ? o.enabled : null,
    };
  }
  return Object.keys(out).length ? out : null;
}

/**
 * The part of getEntityInfo kept per endpoint (the full result is ~25 KB, mostly tag
 * rule definitions): users, parent group, policy, tags, and the `endpoint` object with
 * oversized members dropped.
 */
export function compactDetails(info: EntityInfoResult): { users: string[]; groupPath: string | null; data: Record<string, unknown> } {
  const pe = info.protectedEntity;
  const s = (pe?.specifics || {}) as ProtectedEntityRecord['specifics'];
  const group = info.group && typeof info.group === 'object' ? info.group as Record<string, unknown> : null;
  const endpoint: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(info.endpoint || {})) {
    // Kept normalised below (features), not twice
    if (k === 'features') continue;
    const size = JSON.stringify(v ?? null).length;
    if (size <= 2048) endpoint[k] = v;
  }
  const tags = Array.isArray(s.gzTags) ? s.gzTags.map((t: { name?: unknown }) => t?.name).filter((n: unknown) => typeof n === 'string') : [];
  const policy = entityPolicy(pe?.activePolicy);
  const assigned = entityPolicy(pe?.assignedPolicy);
  const endpointSpecifics = (info.endpoint?.specifics && typeof info.endpoint.specifics === 'object' ? info.endpoint.specifics : {}) as Record<string, unknown>;
  const agentVersion = [endpoint.productVersion, endpoint.agentVersion, endpoint.version, s.productVersion, s.agentVersion]
    .find(v => typeof v === 'string' && v.length > 0) ?? null;
  const groupName = typeof group?.name === 'string' ? group.name : null;
  return {
    users: recordUsers(pe),
    groupPath: groupName,
    data: {
      source: 'getEntityInfo',
      group: group ? { id: group._id ?? null, name: groupName } : null,
      company: pe?.company ?? null,
      os: s.operatingSystemVersion ?? null,
      agentVersion,
      policy,
      // Kept only when both ids are known and differ (likely a policy rule replacing the group's assignment)
      assignedPolicy: assigned?.id && policy?.id && assigned.id !== policy.id ? { id: assigned.id, name: assigned.name } : null,
      clientPolicy: s.clientPolicy ?? null,
      tags,
      usersLastUpdate: s.endpointUsers?.lastUpdate ?? null,
      lastSignaturesUpdate: s.issues?.lastSignaturesUpdate ?? null,
      lastInfectionDate: s.issues?.lastInfectionDate ?? null,
      hasSecurityIssues: pe?.hasSecurityIssues ?? null,
      companyMAStatus: info.companyMAStatus ?? null,
      features: endpointFeatures(info.endpoint?.features),
      hasLiveSearch: typeof endpointSpecifics.hasLiveSearch === 'boolean' ? endpointSpecifics.hasLiveSearch : null,
      endpoint,
    },
  };
}

export interface InventorySyncOptions {
  config?: Partial<InventoryConfig>;
  /** Claim owner id (default: random per process). */
  owner?: string;
  now?: () => number;
  log?: (msg: string) => void;
  /** Watch list for the presence lane (default: none, the lane does nothing). */
  watchedHosts?: WatchedHostsProvider;
}

export class InventorySync {
  readonly config: InventoryConfig;
  readonly owner: string;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = true;
  /** Set by stop(): no lane may start afterwards (the store is about to close). */
  private closed = false;
  private running: Partial<Record<InventoryLane, Promise<LaneResult>>> = {};
  private loop: Promise<void> | null = null;
  private failures: Record<InventoryLane, number> = { endpoints: 0, details: 0, presence: 0, tags: 0 };
  private watchedHosts: WatchedHostsProvider | null;
  private extraLanes: Array<{ name: string; kick: () => void }> = [];

  constructor(private readonly store: InventoryStore, private readonly source: InventorySource, opts: InventorySyncOptions = {}) {
    this.config = { ...readInventoryConfig(), ...(opts.config || {}) };
    this.owner = opts.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? ((m: string) => console.log(m));
    this.watchedHosts = opts.watchedHosts ?? null;
  }

  /**
   * Lanes owned elsewhere that ride on this scheduler (the bulk tag editor's job engine, src/tags/engine.ts): kicked
   * once per tick after the index lanes, never awaited (an operation can run for many minutes; the sweep must not wait
   * for it). The lane keeps its own single-flight and claim; a throw of kick() is logged, never breaks the tick.
   */
  attachExtraLane(name: string, kick: () => void): void {
    this.extraLanes.push({ name, kick });
  }

  /** Set (or clear) the presence lane's watch list (the server wires the queues' waiting jobs). */
  setWatchedHosts(provider: WatchedHostsProvider | null): void {
    this.watchedHosts = provider;
  }

  /** Keys of the hosts with waiting requests (the watch list), or null when no queue is wired. */
  watchedKeys(): Promise<string[]> | null {
    return this.watchedHosts ? this.watchedHosts() : null;
  }

  private iso(ms: number = this.now()): string {
    return new Date(ms).toISOString();
  }

  laneIntervalMs(lane: InventoryLane): number {
    // tags: after every sweep; the interval is only the fallback (a sweep that keeps failing).
    const min = lane === 'endpoints' || lane === 'tags' ? this.config.refreshMin : lane === 'details' ? this.config.detailsRefreshMin : this.config.presenceRefreshMin;
    // presence 0 = off; the interval only matters for backoff caps and status then.
    return Math.max(min, 1) * 60_000;
  }

  /** Does the scheduler run this lane at all? */
  laneEnabled(lane: InventoryLane): boolean {
    if (lane === 'details') return this.config.detailsPerSync > 0;
    if (lane === 'presence') return this.config.presenceRefreshMin > 0 && this.config.presenceMaxHosts > 0 && this.watchedHosts !== null;
    if (lane === 'tags') return typeof this.source.listTags === 'function';
    return true;
  }

  isRunning(lane: InventoryLane): boolean {
    return !!this.running[lane];
  }

  /** Run one lane now (single-flight in-process and across processes via the claim). */
  runLane(lane: InventoryLane): Promise<LaneResult> {
    if (this.running[lane]) return Promise.resolve({ lane, ran: false, alreadyRunning: true });
    if (this.closed) return Promise.resolve({ lane, ran: false, reason: 'stopped' });
    const run = (lane === 'endpoints' ? this.sweepEndpoints() : lane === 'details' ? this.backfillDetails() : lane === 'tags' ? this.refreshTags() : this.samplePresence())
      .then(res => { this.recordLane(res); return res; }, (e: unknown) => {
        this.recordLaneError(lane, 'run', e);
        throw e;
      });
    const p = run.finally(() => {
      delete this.running[lane];
    });
    this.running[lane] = p;
    return p;
  }

  /**
   * Lane outcomes in the error log (the lane lines are console.log): a failed run is `error`, a run that
   * worked but lost some hosts (details / presence per-host failures) `warn`, with the lane's counters.
   */
  private recordLane(res: LaneResult): void {
    try {
      if (!res.ran) return;
      const failedHosts = res.failed ?? 0;
      if (res.ok !== false && failedHosts === 0) return;
      const counters = Object.fromEntries(Object.entries({
        pages: res.pages, upserted: res.upserted, fetched: res.fetched, failed: res.failed, watched: res.watched,
        sampled: res.sampled, partial: res.partial, budgetHit: res.budgetHit,
      }).filter(([, v]) => v !== undefined));
      errorLog.record({
        source: 'inventory', severity: res.ok === false ? 'error' : 'warn', kind: res.lane, route: this.sourceKind,
        message: res.ok === false
          ? `inventory ${res.lane} run failed: ${res.error ?? 'unknown error'}`
          : `inventory ${res.lane}: ${failedHosts} host(s) failed${res.error ? `, last error: ${res.error}` : ''}`,
        context: { lane: res.lane, source: this.sourceKind, ...counters },
      });
    } catch { /* the error log must never break a sweep */ }
  }

  private recordLaneError(lane: string, what: string, e: unknown): void {
    try {
      errorLog.record({
        source: 'inventory', severity: 'error', kind: lane, route: this.sourceKind,
        message: `inventory ${lane} ${what} failed: ${errMsg(e)}`, stack: e instanceof Error ? e.stack ?? null : null,
        context: { lane, source: this.sourceKind, what },
      });
    } catch { /* never throw */ }
  }

  private startHeartbeat(lane: InventoryLane): () => void {
    const t = setInterval(() => {
      this.store.heartbeat(lane, this.owner, this.iso()).then(ok => {
        if (!ok) {
          clearInterval(t);
          this.log(`[inventory] ${lane}: claim was taken over while this sync was running, heartbeat stopped`);
        }
      }, e => this.log(`[inventory] ${lane}: claim heartbeat failed: ${redactForLog(errMsg(e))}`));
    }, HEARTBEAT_MS);
    t.unref?.();
    return () => clearInterval(t);
  }

  /**
   * Fence: re-stamp the claim and throw when it is no longer ours (taken over as stale by
   * another replica). Called before every write batch and before the prune, so a holder
   * that lost its lease stops instead of overwriting the new holder's results.
   */
  private async assertOwner(lane: InventoryLane): Promise<void> {
    if (!(await this.store.heartbeat(lane, this.owner, this.iso()))) {
      throw new ClaimLostError(`${lane} claim was taken over by another process`);
    }
  }

  private async withClaim(lane: InventoryLane, body: () => Promise<LaneResult>): Promise<LaneResult> {
    const won = await this.store.claim(lane, this.owner, this.iso(), this.iso(this.now() - CLAIM_STALE_MS));
    if (!won) return { lane, ran: false, alreadyRunning: true };
    const stop = this.startHeartbeat(lane);
    try {
      return await body();
    } finally {
      stop();
    }
  }

  /** Full sweep of the endpoint list. Never throws; the outcome is recorded on the lane. */
  async sweepEndpoints(): Promise<LaneResult> {
    const lane: InventoryLane = 'endpoints';
    return this.withClaim(lane, async () => {
      const { pageSize, maxPages, pageDelayMs } = this.config;
      const prev = await this.store.getState(lane);
      const sweepStart = this.iso();
      let pages = 0;
      let upserted = 0;
      let observed = 0;
      // Console rows with / without specifics.gzTagIds (a row without it is stored as "no tags").
      let tagField = 0;
      let tagFieldMissing = 0;
      const items = (p: InventoryPage): number => ('rows' in p ? p.rows.length : p.data.length);
      const upsert = async (p: InventoryPage): Promise<number> => {
        // Rows are stamped (and presence-sampled) at the sweep start; the page's own read time only
        // bounds how far in the future an agent sync on it may lie (later pages are read minutes later).
        const pageAt = this.iso();
        if (!('rows' in p)) {
          for (const r of p.data) {
            if (Array.isArray(r?.specifics?.gzTagIds)) tagField++;
            else tagFieldMissing++;
          }
          return this.store.upsertRecords(p.data, sweepStart, pageAt);
        }
        // Listed but unmappable items (seenIds) were still seen: a complete walk must not prune their rows.
        if (p.seenIds?.length) await this.store.touchSeen(p.seenIds, sweepStart);
        return this.store.upsertRows(p.rows, sweepStart, pageAt);
      };
      try {
        this.source.beginSweep?.();
        if (this.source.ensureSession) await this.source.ensureSession();
        const first = await this.source.listPage(1, pageSize);
        pages++;
        const firstItems = items(first);
        observed += firstItems;
        await this.assertOwner(lane);
        upserted += await upsert(first);
        const firstTotal = Number.isFinite(first.total) ? first.total : 0;
        const pagesCount = typeof first.pagesCount === 'number' && Number.isFinite(first.pagesCount) && first.pagesCount > 0
          ? first.pagesCount
          : Math.ceil(firstTotal / pageSize);
        const lastPage = Math.min(pagesCount, maxPages);
        let lastTotal = firstTotal;
        for (let page = 2; page <= lastPage; page++) {
          if (pageDelayMs > 0) await sleep(pageDelayMs);
          const p = await this.source.listPage(page, pageSize);
          pages++;
          observed += items(p);
          lastTotal = Number.isFinite(p.total) ? p.total : lastTotal;
          await this.assertOwner(lane);
          upserted += await upsert(p);
          if (items(p) === 0) break;
        }

        const emptyReply = firstItems === 0;
        // Rows but no usable total: the list's extent is unknown, so nothing may be pruned.
        const totalUnknown = !emptyReply && !(firstTotal > 0 && firstTotal >= firstItems);
        const pageCapped = !totalUnknown && pagesCount > maxPages;
        // A fallback listing (Public API: flat default container) never sees the whole fleet.
        const degraded = this.source.degraded?.() ?? null;
        const complete = !emptyReply && !totalUnknown && !pageCapped && !degraded;
        const drifted = complete && (lastTotal !== firstTotal || observed !== firstTotal);
        let pruned = 0;
        let reason: string | undefined;
        if (emptyReply) reason = 'empty page 1 (not evidence of an empty fleet)';
        else if (totalUnknown) reason = `page 1 carried ${firstItems} row(s) but total=${String(first.total)} (extent unknown)`;
        else if (pageCapped) reason = `page cap ${maxPages} reached (console reports ${pagesCount} pages)`;
        else if (degraded) reason = degraded;
        if (complete) await this.assertOwner(lane);
        if (complete && !drifted) {
          pruned = await this.store.deleteNotSeenSince(sweepStart);
        } else if (complete && drifted) {
          // Two-strike: a row skipped by an offset shift this walk was seen by the previous complete walk.
          pruned = prev.lastFullSweepAt ? await this.store.deleteNotSeenSince(prev.lastFullSweepAt) : 0;
          reason = `list changed during the walk (total ${firstTotal} -> ${lastTotal}, observed ${observed})`;
        }
        const partial = !complete || drifted;
        // Sort / filter keys a replica on an older build wrote around (it updates ip / last_sync only)
        const repaired = await this.store.repairDerivedKeys().catch(e => {
          this.log(`[inventory] derived sort keys repair failed: ${errMsg(e)}`);
          return 0;
        });
        if (repaired > 0) this.log(`[inventory] derived sort keys repaired on ${repaired} row(s)`);
        const tagStats = tagField + tagFieldMissing > 0 ? { tagField, tagFieldMissing } : {};
        if (tagFieldMissing > 0) this.log(`[tags] ${tagFieldMissing} of ${tagField + tagFieldMissing} swept row(s) carried no gzTagIds field: stored as hosts without tags`);
        const stats = { source: this.sourceKind, total: firstTotal, observed, upserted, pruned, partial, ...(reason ? { reason } : {}), sweepStart, ...tagStats, ...(this.source.sweepStats?.() ?? {}) };
        await this.store.release(lane, this.owner, {
          ok: true, at: this.iso(), rowsSeen: observed, pages, stats, fullSweepAt: complete ? sweepStart : null,
        });
        this.log(`[inventory] endpoints sweep: pages=${pages} upserted=${upserted} pruned=${pruned}${partial ? ` (partial: ${reason})` : ''}`);
        return { lane, ran: true, ok: true, pages, upserted, pruned, partial, ...(reason ? { reason } : {}) };
      } catch (e) {
        // Half-observed list: what was upserted stays, nothing is pruned, last_ok_at is kept.
        const error = errMsg(e);
        await this.store.release(lane, this.owner, {
          ok: false, at: this.iso(), error, pages, stats: { source: this.sourceKind, observed, upserted, pruned: 0, partial: true, sweepStart, ...(this.source.sweepStats?.() ?? {}) },
        }).catch(re => this.log(`[inventory] endpoints: could not record the failed sweep in the lane state: ${errMsg(re)}`));
        this.log(`[inventory] endpoints sweep failed after ${pages} page(s): ${error}`);
        return { lane, ran: true, ok: false, pages, upserted, pruned: 0, partial: true, error };
      }
    });
  }

  /** Details backfill for up to detailsPerSync rows. Never throws. */
  async backfillDetails(): Promise<LaneResult> {
    const lane: InventoryLane = 'details';
    return this.withClaim(lane, async () => {
      const { detailsPerSync, detailsTtlMin, detailsBudgetSec, pageDelayMs } = this.config;
      const startedMs = this.now();
      let fetched = 0;
      let failed = 0;
      let budgetHit = false;
      let lastError: string | null = null;
      try {
        const due = await this.store.dueForDetails(detailsPerSync, this.iso(startedMs - detailsTtlMin * 60_000));
        if (due.length > 0 && this.source.ensureSession) await this.source.ensureSession();
        for (let i = 0; i < due.length; i++) {
          if (i > 0 && pageDelayMs > 0) await sleep(pageDelayMs);
          // Per-cycle time budget: never start another call once it is spent (the rest waits for the next run).
          if (i > 0 && this.now() - startedMs >= detailsBudgetSec * 1000) { budgetHit = true; break; }
          const row = due[i];
          await this.assertOwner(lane);
          try {
            const details = await this.fetchDetails(row);
            if (details) {
              await this.store.saveDetails(row.protectedEntityId, details, this.iso());
              fetched++;
            } else {
              const why = this.source.details ? 'getManagedEndpointDetails returned no endpoint' : 'getEntityInfo returned no protectedEntity';
              await this.store.markDetailsFailed(row.protectedEntityId, why, this.iso());
              this.log(`[inventory] details for ${row.name || row.protectedEntityId} (${row.protectedEntityId}): ${why}`);
              failed++;
            }
          } catch (e) {
            failed++;
            lastError = errMsg(e);
            this.log(`[inventory] details for ${row.name || row.protectedEntityId} (${row.protectedEntityId}) failed: ${redactForLog(lastError)}`);
            await this.store.markDetailsFailed(row.protectedEntityId, lastError, this.iso());
            // Two failures in a row with nothing fetched: the console is likely down; stop this batch.
            if (fetched === 0 && failed >= 2) break;
          }
        }
        const ok = !(fetched === 0 && failed > 0 && lastError !== null);
        await this.store.release(lane, this.owner, {
          ok, at: this.iso(), error: ok ? null : lastError, rowsSeen: due.length,
          stats: { due: due.length, fetched, failed, budgetHit, ms: this.now() - startedMs, perSync: detailsPerSync, budgetSec: detailsBudgetSec, ttlMin: detailsTtlMin },
        });
        if (due.length > 0) this.log(`[inventory] details backfill: fetched=${fetched} failed=${failed}${budgetHit ? ` (time budget ${detailsBudgetSec}s spent, ${due.length - fetched - failed} left for the next run)` : ''}`);
        return { lane, ran: true, ok, fetched, failed, budgetHit, ...(lastError ? { error: lastError } : {}) };
      } catch (e) {
        const error = errMsg(e);
        await this.store.release(lane, this.owner, { ok: false, at: this.iso(), error, stats: { fetched, failed } }).catch(re => this.log(`[inventory] details: could not record the failed run in the lane state: ${errMsg(re)}`));
        this.log(`[inventory] details backfill failed: ${error}`);
        return { lane, ran: true, ok: false, fetched, failed, error };
      }
    });
  }

  /**
   * Tags lane: the tag catalogue (GzTags.readRecords, every page) and the tag limit. Never throws, never logs in:
   * without a console session it does not start (ran: false, no failure counted). Logs counts only, never names.
   */
  async refreshTags(): Promise<LaneResult> {
    const lane: InventoryLane = 'tags';
    const listTags = this.source.listTags?.bind(this.source);
    if (!listTags) return { lane, ran: false, reason: 'the source has no tags' };
    if (this.source.hasSession && !this.source.hasSession()) return { lane, ran: false, reason: 'no console session (waits for the shared login)' };
    return this.withClaim(lane, async () => {
      const startedMs = this.now();
      const seenAt = this.iso(startedMs);
      const tags: TagInput[] = [];
      let pages = 0;
      let skipped = 0;
      try {
        let total: number | undefined;
        let firstTotal: number | undefined;
        let read = 0;
        let exhausted = false;
        for (let page = 1; page <= TAG_MAX_PAGES; page++) {
          if (page > 1 && this.config.pageDelayMs > 0) await sleep(this.config.pageDelayMs);
          await this.assertOwner(lane);
          const res = await listTags(page, TAG_PAGE_SIZE);
          pages++;
          if (typeof res.total === 'number' && Number.isFinite(res.total)) {
            if (page === 1) firstTotal = res.total;
            total = res.total;
          }
          read += res.data.length;
          for (const t of res.data) {
            const input = tagRecordToInput(t);
            if (input) tags.push(input);
            else skipped++;
          }
          if (res.data.length < TAG_PAGE_SIZE || (total !== undefined && read >= total)) { exhausted = true; break; }
        }
        // Complete (the only case that removes tags) = the walk ended on its own, the console's count was there on
        // page 1 and did not change during the walk, and exactly that many usable rows were read.
        const complete = exhausted && total !== undefined && firstTotal === total && read === total && skipped === 0;
        let maxAllowed: number | null = null;
        if (this.source.maxAllowedTags) {
          maxAllowed = await this.source.maxAllowedTags().catch(e => {
            this.log(`[tags] reading the tag limit failed (the catalogue is still stored): ${redactForLog(errMsg(e))}`);
            return null;
          });
        }
        await this.assertOwner(lane);
        const { removed } = await this.store.saveTagCatalogue(tags, seenAt, complete);
        const byType: Record<string, number> = {};
        for (const t of tags) { const k = t.type === null ? 'unknown' : String(t.type); byType[k] = (byType[k] ?? 0) + 1; }
        const stats = { total: total ?? null, read, stored: tags.length, skipped, removed, complete, byType, maxAllowed, pages, ms: this.now() - startedMs };
        await this.store.release(lane, this.owner, { ok: true, at: this.iso(), rowsSeen: tags.length, pages, stats });
        this.log(`[tags] catalogue refreshed: tags=${tags.length} ${Object.entries(byType).map(([k, n]) => `type${k}=${n}`).join(' ')} removed=${removed}${maxAllowed !== null ? ` limit=${maxAllowed}` : ''}${complete ? '' : ` (incomplete: read ${read} of ${total ?? '?'}${skipped ? `, ${skipped} unusable row(s)` : ''}; nothing removed)`}`);
        return { lane, ran: true, ok: true, pages, upserted: tags.length, pruned: removed, partial: !complete };
      } catch (e) {
        const error = errMsg(e);
        await this.store.release(lane, this.owner, { ok: false, at: this.iso(), error, pages, stats: { read: tags.length, pages } })
          .catch(re => this.log(`[tags] could not record the failed catalogue refresh in the lane state: ${errMsg(re)}`));
        this.log(`[tags] catalogue refresh failed after ${pages} page(s): ${redactForLog(error)}`);
        return { lane, ran: true, ok: false, pages, error };
      }
    });
  }

  /**
   * Presence lane: live online state for the watched hosts (waiting queue requests). Never throws.
   * The watch list is read before the claim is taken (it reads the queue databases).
   */
  async samplePresence(): Promise<LaneResult> {
    const lane: InventoryLane = 'presence';
    let keys: string[] = [];
    try {
      keys = this.watchedHosts ? await this.watchedHosts() : [];
    } catch (e) {
      this.log(`[inventory] presence: watch list unavailable: ${errMsg(e)}`);
      return { lane, ran: false, reason: 'watch list unavailable' };
    }
    return this.withClaim(lane, async () => {
      const { presenceMaxHosts, pageDelayMs } = this.config;
      let sampled = 0;
      let online = 0;
      let failed = 0;
      let lastError: string | null = null;
      let watched = 0;
      try {
        const rows = await this.store.presenceWatchRows(keys, presenceMaxHosts);
        watched = rows.length;
        if (rows.length > 0 && this.source.ensureSession) await this.source.ensureSession();
        const observations: Array<{ protectedEntityId: string; online: boolean; lastSync?: string | null }> = [];
        for (let i = 0; i < rows.length; i++) {
          if (i > 0 && pageDelayMs > 0) await sleep(pageDelayMs);
          await this.assertOwner(lane);
          try {
            const obs = await this.observeOnline(rows[i]);
            if (obs) {
              observations.push({ protectedEntityId: rows[i].protectedEntityId, ...obs });
              sampled++;
              if (obs.online) online++;
            }
          } catch (e) {
            failed++;
            lastError = errMsg(e);
            this.log(`[inventory] presence: online check for ${rows[i].name || rows[i].protectedEntityId} (${rows[i].protectedEntityId}) failed: ${redactForLog(lastError)}`);
            if (sampled === 0 && failed >= 2) break;
          }
        }
        if (observations.length > 0) {
          await this.assertOwner(lane);
          await this.store.recordObservations(observations, this.iso());
        }
        const ok = !(sampled === 0 && failed > 0);
        await this.store.release(lane, this.owner, {
          ok, at: this.iso(), error: ok ? null : lastError, rowsSeen: watched,
          stats: { watchKeys: keys.length, watched, sampled, online, failed },
        });
        if (watched > 0) this.log(`[inventory] presence sample: watched=${watched} sampled=${sampled} online=${online} failed=${failed}`);
        return { lane, ran: true, ok, watched, sampled, online, failed, ...(lastError ? { error: lastError } : {}) };
      } catch (e) {
        const error = errMsg(e);
        await this.store.release(lane, this.owner, { ok: false, at: this.iso(), error, stats: { watched, sampled, online, failed } }).catch(re => this.log(`[inventory] presence: could not record the failed run in the lane state: ${errMsg(re)}`));
        this.log(`[inventory] presence sample failed: ${error}`);
        return { lane, ran: true, ok: false, watched, sampled, online, failed, error };
      }
    });
  }

  /** Live online flag of one row: getEntityInfo (console) or the details' live state (Public API). null = no answer. */
  private async observeOnline(row: { protectedEntityId: string; endpointId: string | null; name: string }): Promise<{ online: boolean; lastSync: string | null } | null> {
    if (this.source.entityInfo) {
      const s = (await this.source.entityInfo(row.protectedEntityId))?.protectedEntity?.specifics;
      if (!s || typeof s.isOnline !== 'boolean') return null;
      return { online: s.isOnline, lastSync: typeof s.lastSync === 'string' && s.lastSync ? s.lastSync : null };
    }
    if (this.source.details) {
      const live = (await this.source.details(row))?.live;
      if (!live || typeof live.isOnline !== 'boolean') return null;
      return { online: live.isOnline, lastSync: live.lastSync ?? null };
    }
    return null;
  }

  private async fetchDetails(row: { protectedEntityId: string; endpointId: string | null; name: string }): Promise<DetailsInput | null> {
    if (this.source.details) return this.source.details(row);
    if (!this.source.entityInfo) return null;
    const info = await this.source.entityInfo(row.protectedEntityId);
    return info?.protectedEntity ? compactDetails(info) : null;
  }

  get sourceKind(): InventorySourceKind {
    return this.source.kind ?? 'console';
  }

  /** When a lane should next run, from its persisted state (restart-safe cadence). */
  async nextDue(lane: InventoryLane, state?: LaneState): Promise<number> {
    const st = state ?? await this.store.getState(lane);
    if (st.nextRunAt) {
      // A schedule persisted under a longer interval (config changed since) is pulled in to
      // the last run + the current interval; backoff schedules are always shorter than that.
      const next = Date.parse(st.nextRunAt);
      const cap = st.lastFinishedAt ? Date.parse(st.lastFinishedAt) + this.laneIntervalMs(lane) : NaN;
      return Number.isFinite(cap) && cap < next ? cap : next;
    }
    // Never synced: run now. This holds for the details lane too: without it a fresh index never
    // gets a first details run (no schedule and no last run means "now + interval" on every tick).
    // tick() runs the sweep first, so the first details batch follows the first sweep directly.
    if (!st.lastOkAt) return this.now();
    const base = st.lastOkAt ? Date.parse(st.lastOkAt) : this.now();
    return base + this.laneIntervalMs(lane);
  }

  /** Run every lane that is due, then persist each lane's next run (with backoff on failure). */
  async tick(): Promise<void> {
    // Extra lanes first too: a long sweep must not hold the tag engine back (kick() is a no-op while it runs).
    this.kickExtraLanes();
    let swept = false;
    for (const lane of ['endpoints', 'tags', 'details', 'presence'] as InventoryLane[]) {
      if (!this.laneEnabled(lane)) continue;
      // The catalogue follows every good sweep (names / types for the tag ids the sweep just stored).
      const due = lane === 'tags' && swept ? this.now() : await this.nextDue(lane);
      if (due > this.now()) continue;
      const res = await this.runLane(lane);
      if (lane === 'endpoints' && res.ran && res.ok) swept = true;
      // Held elsewhere (another replica or a manual kick): its holder sets the next run.
      if (res.alreadyRunning) continue;
      if (!res.ran) {
        // Not started (e.g. the watch list could not be read): try again at the next interval's backoff floor.
        await this.store.setNextRun(lane, this.iso(this.now() + Math.min(BACKOFF_MIN_MS, this.laneIntervalMs(lane))));
        continue;
      }
      if (res.ok) {
        this.failures[lane] = 0;
        await this.store.setNextRun(lane, this.iso(this.now() + this.laneIntervalMs(lane)));
      } else {
        this.failures[lane]++;
        const backoff = Math.min(BACKOFF_MIN_MS * 2 ** (this.failures[lane] - 1), this.laneIntervalMs(lane));
        await this.store.setNextRun(lane, this.iso(this.now() + backoff));
      }
    }
    this.kickExtraLanes();
  }

  private kickExtraLanes(): void {
    for (const x of this.extraLanes) {
      if (this.closed) break;
      try {
        x.kick();
      } catch (e) {
        this.log(`[inventory] kicking the ${x.name} lane failed: ${errMsg(e)}`);
        this.recordLaneError(x.name, 'kick', e);
      }
    }
  }

  /** Kick a lane now: clears its schedule and runs it in the background. */
  kick(lane: InventoryLane): { accepted: boolean; alreadyRunning: boolean } {
    if (this.isRunning(lane)) return { accepted: false, alreadyRunning: true };
    if (this.closed) return { accepted: false, alreadyRunning: false };
    // runLane registers the lane as running synchronously: a second kick gets 409, stop() waits for it.
    void this.runLane(lane).then(async res => {
      if (res.ran) {
        const next = res.ok ? this.now() + this.laneIntervalMs(lane) : this.now() + BACKOFF_MIN_MS;
        await this.store.setNextRun(lane, this.iso(next));
      }
    }).catch(e => this.log(`[inventory] manual ${lane} sync failed: ${errMsg(e)}`));
    // (a throw of the run itself is recorded by runLane)
    return { accepted: true, alreadyRunning: false };
  }

  start(): void {
    // closed: stop() ran (the store is closing). A start() that arrives later (InventoryService.startSync()
    // waits for store.ready, which can resolve after a quick shutdown) must not run a tick on the closed store.
    if (!this.config.enabled || !this.stopped || this.closed) return;
    this.stopped = false;
    const loop = async (): Promise<void> => {
      if (this.stopped) return;
      try {
        await this.tick();
      } catch (e) {
        this.log(`[inventory] sync tick failed: ${errMsg(e)}`);
        this.recordLaneError('tick', 'sync tick', e);
      }
      if (this.stopped) return;
      this.timer = setTimeout(() => { this.loop = loop(); }, TICK_MS);
      this.timer.unref?.();
    };
    this.loop = loop();
    const c = this.config;
    const presence = this.laneEnabled('presence') ? `${c.presenceMaxHosts} watched hosts per ${c.presenceRefreshMin} min` : 'off';
    this.log(`[inventory] hostname index sync started (sweep every ${c.refreshMin} min, details ${c.detailsPerSync} per ${c.detailsRefreshMin} min / ${c.detailsBudgetSec} s, TTL ${c.detailsTtlMin} min, presence ${presence})`);
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    // An in-flight lane finishes its current page and releases its claim.
    await Promise.allSettled([this.loop, ...Object.values(this.running)]);
    this.loop = null;
  }

  /** No good sweep yet, or the last one is older than 2 × INVENTORY_REFRESH_MIN. */
  staleFrom(endpoints: LaneState): boolean {
    const lastOk = endpoints.lastOkAt ? Date.parse(endpoints.lastOkAt) : null;
    return lastOk === null || this.now() - lastOk > 2 * this.laneIntervalMs('endpoints');
  }

  async isStale(): Promise<boolean> {
    return this.staleFrom(await this.store.getState('endpoints'));
  }

  /** Lane states + counts for GET /api/inventory/status and the dashboard card. */
  async getStatus(): Promise<InventoryStatus> {
    const [endpoints, details, presence, tagsLane, counts, presenceHistory, tagCounts] = await Promise.all([
      this.store.getState('endpoints'), this.store.getState('details'), this.store.getState('presence'), this.store.getState('tags'), this.store.counts(),
      this.store.presenceHistoryStatus(), this.store.tagCounts(),
    ]);
    const stale = this.staleFrom(endpoints);
    const lane = (st: LaneState) => ({
      lastStartedAt: st.lastStartedAt,
      lastFinishedAt: st.lastFinishedAt,
      lastOkAt: st.lastOkAt,
      lastError: st.lastError,
      rowsSeen: st.rowsSeen,
      pages: st.pages,
      running: this.isRunning(st.lane) || st.claimOwner !== null,
      nextRunAt: st.nextRunAt,
      stats: st.stats,
      consecutiveFailures: this.failures[st.lane],
    });
    return {
      enabled: this.config.enabled,
      source: this.sourceKind,
      stale,
      lastSyncAt: endpoints.lastOkAt,
      counts: {
        ...counts,
        detailsCoveragePct: counts.total > 0 ? Math.round((counts.withDetails / counts.total) * 1000) / 10 : 0,
      },
      lanes: {
        endpoints: lane(endpoints), details: lane(details), presence: { ...lane(presence), enabled: this.laneEnabled('presence') },
        tags: { ...lane(tagsLane), enabled: this.laneEnabled('tags') },
      },
      tags: {
        enabled: this.laneEnabled('tags'),
        ...tagCounts,
        maxAllowed: typeof tagsLane.stats?.maxAllowed === 'number' ? tagsLane.stats.maxAllowed : null,
        byType: tagsLane.stats?.byType && typeof tagsLane.stats.byType === 'object' ? tagsLane.stats.byType as Record<string, number> : {},
        lastRefreshAt: tagsLane.lastOkAt,
        lastError: tagsLane.lastError,
        sweepRowsWithoutTagField: typeof endpoints.stats?.tagFieldMissing === 'number' ? endpoints.stats.tagFieldMissing : null,
      },
      presenceHistory,
      config: { ...this.config },
    };
  }
}

export interface InventoryStatus {
  enabled: boolean;
  /** 'public-api' (GravityZone Public API, API key) or 'console' (internal RPCs, web session). */
  source: InventorySourceKind;
  /** "Public API host (BITDEFENDER_API_KEY)" / "console RPCs (web session)" (set by Inventory). */
  sourceDetail?: string;
  /** Why the source cannot run, or why the Public API was not picked (set by Inventory). */
  sourceProblem?: string | null;
  /** The lanes never start (no usable source) (set by Inventory). */
  idle?: boolean;
  stale: boolean;
  lastSyncAt: string | null;
  counts: {
    total: number; online: number; offline: number; unknown: number; byOsFamily: Record<string, number>;
    withDetails: number; userTokens: number; detailsCoveragePct: number;
  };
  lanes: Record<InventoryLane, {
    lastStartedAt: string | null; lastFinishedAt: string | null; lastOkAt: string | null; lastError: string | null;
    rowsSeen: number | null; pages: number | null; running: boolean; nextRunAt: string | null; stats: Record<string, unknown> | null;
    /** Failed runs in a row in this process (drives the backoff); 0 after a good run. */
    consecutiveFailures: number;
    /** presence only: false while INVENTORY_PRESENCE_REFRESH_MIN=0 or no watch list is wired; tags: false when the source has no tags. */
    enabled?: boolean;
  }>;
  /** Tag sync facts (counts only). */
  tags: {
    enabled: boolean;
    /** Tags in the catalogue (gz_tags). */
    catalogue: number;
    /** Hosts with at least one tag, tag assignments, tag ids on hosts missing from the catalogue. */
    hostsTagged: number;
    assignments: number;
    unknownIds: number;
    /** The company's tag limit as of the last catalogue read (null = not read). */
    maxAllowed: number | null;
    byType: Record<string, number>;
    lastRefreshAt: string | null;
    lastError: string | null;
    /** Rows of the last sweep without a gzTagIds field (stored as "no tags"); null = not a console sweep. */
    sweepRowsWithoutTagField: number | null;
  };
  /** Presence history file (PRESENCE_DB_PATH): open or why not, the one-time move out of inventory.db, row counts. */
  presenceHistory: PresenceHistoryStatus;
  config: InventoryConfig;
}
