/**
 * Hostname index wiring: one InventoryStore (INVENTORY_DB_PATH), the background lanes
 * (InventorySync) fed by one SOURCE, and the index-first lookup DeviceResolver.resolve()
 * consults before calling the console.
 *
 * Source (INVENTORY_SOURCE=auto|public-api|console, default auto):
 *  - public-api: the GravityZone Public API with an API key (./public-api-source.ts).
 *    `auto` picks it whenever BITDEFENDER_API_KEY (or its ENRICHER_ alias) is set. It runs
 *    even when the console credentials are missing: the Hosts tab works before the console
 *    login does.
 *  - console: the console's internal RPCs through the shared DeviceResolver / EDRClient
 *    (web-session login); idle while the console is not configured.
 *
 * EDRAPIServer creates one `Inventory` in its constructor (which attaches the index to
 * the resolver) and calls registerInventoryRoutes() in setupRoutes().
 */
import { toDeviceSummary, type DeviceResolver, type DeviceIndexLookup } from '../server/device-resolver.js';
import { isRpcError } from '../server/route-errors.js';
import type { DeviceMatchType, EntityInfoResult, ResolvedDevice } from '../types/index.js';
import { readPublicApiConfig, type PublicApiClientOptions, type PublicApiEnvResult } from './public-api-client.js';
import { createPublicApiSource } from './public-api-source.js';
import { InventoryStore, type InventoryHost } from './store.js';
import { PresenceStats } from './presence.js';
import { InventorySync, type InventoryConfig, type InventorySource, type InventorySourceKind, type InventoryStatus, type WatchedHostsProvider } from './sync.js';
import { databasePath } from '../server/data-dir.js';

export { InventoryStore } from './store.js';
export { InventorySync } from './sync.js';
export { registerInventoryRoutes } from './routes.js';
export { PresenceStats } from './presence.js';

/** Delay between server construction and the first lane tick (lets the server start listening). */
const START_DELAY_MS = 5_000;

export function defaultInventoryDbPath(): string {
  return databasePath('INVENTORY_DB_PATH');
}

export type InventorySourceMode = 'auto' | 'public-api' | 'console';

export interface InventorySourceSelection {
  mode: InventorySourceMode;
  kind: InventorySourceKind;
  publicApi: PublicApiEnvResult;
  /** One line for the log / status card (host and variable names only, never the key). */
  detail: string;
  /** Explicit INVENTORY_SOURCE=public-api without a usable key/URL, or a key set but unusable. */
  problem: string | null;
}

/** INVENTORY_SOURCE → which source the lanes use (auto = public-api when the key is set). */
export function selectInventorySource(env: NodeJS.ProcessEnv = process.env): InventorySourceSelection {
  const raw = (env.INVENTORY_SOURCE || 'auto').trim().toLowerCase();
  const mode: InventorySourceMode = raw === 'public-api' || raw === 'publicapi' || raw === 'api' ? 'public-api' : raw === 'console' ? 'console' : 'auto';
  const publicApi = readPublicApiConfig(env);
  const consoleSel = { mode, kind: 'console' as const, publicApi, detail: 'console RPCs (web session)' };
  if (mode === 'console') return { ...consoleSel, problem: null };
  if (publicApi.configured) {
    const host = new URL(publicApi.config.baseUrl).host;
    return { mode, kind: 'public-api', publicApi, detail: `Public API ${host} (${publicApi.source.apiKey}${publicApi.source.apiKeyFromPath ? ' -> file' : ''})`, problem: null };
  }
  if (mode === 'public-api') return { mode, kind: 'public-api', publicApi, detail: 'Public API (not configured)', problem: `INVENTORY_SOURCE=public-api but ${publicApi.message}: the hostname index stays idle` };
  // auto without a key: the console. A key that is set but unusable is worth a warning.
  return { ...consoleSel, problem: publicApi.reason === 'no_key' ? null : `Public API not used (${publicApi.message}); the index uses the console RPCs` };
}

/** Lane source over the shared resolver (same RPC shapes as /api/devices and getEntityInfo). */
export function resolverSource(resolver: Pick<DeviceResolver, 'searchProtectedEntities' | 'getEntityInfo'>, ensureSession?: () => Promise<void>, tags?: InventoryTagSource): InventorySource {
  return {
    kind: 'console',
    listPage: (page, limit) => resolver.searchProtectedEntities({ page, limit }),
    entityInfo: id => resolver.getEntityInfo(id),
    ...(ensureSession ? { ensureSession } : {}),
    ...(tags ? { listTags: tags.listTags, maxAllowedTags: tags.maxAllowedTags, hasSession: tags.hasSession } : {}),
  };
}

/** The tags lane's console calls (EDRClient with noLogin in production): never log in. */
export type InventoryTagSource = Required<Pick<InventorySource, 'listTags' | 'maxAllowedTags' | 'hasSession'>>;

export function hostToResolved(h: InventoryHost, matchedBy: DeviceMatchType): ResolvedDevice {
  return {
    protectedEntityId: h.protectedEntityId,
    endpointId: h.endpointId as string,
    name: h.name,
    fqdn: h.fqdn,
    ip: h.ip,
    os: h.os,
    isOnline: h.isOnline,
    lastSync: h.lastSync,
    powerState: h.powerState,
    remoteAccessCapable: h.remoteAccessCapable,
    matchedBy,
    source: 'index',
  };
}

/** Live getEntityInfo for a candidate (null = no answer / RPC error → fall back to live resolution). */
export type LiveConfirm = (protectedEntityId: string) => Promise<EntityInfoResult | null>;

/**
 * Live confirmation for rows keyed by a Public API id: the id is tried as a protected entity
 * id (getEntityInfo), then as an endpoint id (getProtectedEntityDetailsByEndpointId →
 * getEntityInfo), since which console id it equals is not documented. RPC exceptions mean
 * "not this kind of id"; transport errors propagate (the lookup then falls back to live).
 */
export function anyIdConfirm(resolver: Pick<DeviceResolver, 'getEntityInfo' | 'getEndpointDetails'>): LiveConfirm {
  const soft = async <T>(fn: () => Promise<T | null>): Promise<T | null> => {
    try {
      return await fn();
    } catch (e) {
      if (isRpcError(e)) return null;
      throw e;
    }
  };
  return async id => {
    const info = await soft(() => resolver.getEntityInfo(id));
    if (info?.protectedEntity) return info;
    const det = await soft(() => resolver.getEndpointDetails(id));
    if (!det?._id) return null;
    return soft(() => resolver.getEntityInfo(det._id));
  };
}

/** Does the live entity still answer to `ref` (lowercased): name, FQDN, protected entity id or endpoint id? */
export function liveMatchesRef(info: EntityInfoResult, ref: string): boolean {
  const pe = info.protectedEntity;
  const s = pe?.specifics || ({} as Record<string, unknown>);
  return [pe?.name, s.fqdn, s.dnsHostName, pe?._id, s.endpointId]
    .some(v => typeof v === 'string' && v.toLowerCase() === ref);
}

/**
 * Index-first resolution. Answers only when the index is FRESH (last good sweep within
 * 2 × INVENTORY_REFRESH_MIN) and unambiguous; everything else (stale index, miss,
 * duplicates, no endpoint id) returns null so the resolver falls back to the live RPC:
 *  - id (endpoint id / protected entity id): one row → endpointId / protectedEntityId
 *  - exact name or FQDN (case-insensitive): one row → exact
 *  - not exactOnly: one IP match → ip, else one name/FQDN prefix → prefix
 *
 * exactOnly (state-changing callers: exec, upload, download, queue submit/execute) never
 * trusts the index alone: the candidate is confirmed with a live getEntityInfo whose
 * name/FQDN/id must still match `ref` (a re-imaged machine reusing a hostname gets a new
 * entity). The result is built from the LIVE record (`source: 'index+live'`, live
 * isOnline); a mismatch, an empty answer or an error falls through to live resolution.
 * Without exactOnly the index row is returned as is (`isOnline` as of the last sweep,
 * display/search only).
 *
 * `authoritative` (Public API source while the console is NOT configured, so nothing can
 * confirm): an exactOnly hit is returned from the index as is (`source: 'index'`) instead
 * of falling through to a console that cannot answer.
 */
export function createIndexLookup(store: InventoryStore, isFresh: () => Promise<boolean>, confirm?: LiveConfirm, authoritative?: () => boolean): DeviceIndexLookup {
  return {
    async resolve(ref, options = {}) {
      const q = ref.trim().toLowerCase();
      if (!q || !(await isFresh())) return null;
      const { byId, exact, ip, prefix } = await store.lookup(q);
      const usable = (h: InventoryHost) => typeof h.endpointId === 'string' && h.endpointId.length > 0;
      let hit: { host: InventoryHost; matchedBy: DeviceMatchType } | null = null;
      if (byId.length > 0) {
        if (byId.length !== 1 || !usable(byId[0])) return null;
        hit = { host: byId[0], matchedBy: byId[0].endpointId === q && byId[0].protectedEntityId !== q ? 'endpointId' : 'protectedEntityId' };
      } else if (exact.length > 0) {
        if (exact.length !== 1 || !usable(exact[0])) return null;
        hit = { host: exact[0], matchedBy: 'exact' };
      } else if (options.exactOnly) {
        return null;
      } else if (ip.length > 0) {
        return ip.length === 1 && usable(ip[0]) ? hostToResolved(ip[0], 'ip') : null;
      } else if (prefix.length === 1 && usable(prefix[0])) {
        return hostToResolved(prefix[0], 'prefix');
      }
      if (!hit) return null;
      if (!options.exactOnly) return hostToResolved(hit.host, hit.matchedBy);
      if (!confirm) return authoritative?.() ? hostToResolved(hit.host, hit.matchedBy) : null;
      let info: EntityInfoResult | null;
      try {
        info = await confirm(hit.host.protectedEntityId);
      } catch {
        return null;
      }
      if (!info?.protectedEntity || !liveMatchesRef(info, q)) return null;
      const live = toDeviceSummary(info.protectedEntity);
      if (!live.endpointId) return null;
      return { ...live, matchedBy: hit.matchedBy, source: 'index+live' };
    },
  };
}

export interface InventoryOptions {
  /** Console configured? false: the console source stays idle and nothing can live-confirm an index hit. */
  isConfigured?: () => boolean;
  dbPath?: string;
  config?: Partial<InventoryConfig>;
  /** Explicit source (tests); default: selectInventorySource(env). */
  source?: InventorySource;
  env?: NodeJS.ProcessEnv;
  /** Public API client overrides (tests: a fake transport). */
  publicApi?: PublicApiClientOptions;
  /** The tags lane's console calls (console source only; without them the tags lane is off). */
  tags?: InventoryTagSource;
  /** Start the lanes (default: true unless NODE_ENV=test). */
  autoStart?: boolean;
}

export class Inventory {
  readonly store: InventoryStore;
  readonly sync: InventorySync;
  /** Host presence tracker stats (./presence.ts) over the same store. */
  readonly presence: PresenceStats;
  readonly sourceKind: InventorySourceKind;
  /** Source line for the status card / log (host and variable names only). */
  readonly sourceDetail: string;
  /** Why the selected source cannot run (or why the Public API was not picked), or null. */
  readonly sourceProblem: string | null;
  /** The lanes can run (a usable source); false = the index stays idle. */
  readonly runnable: boolean;
  private startTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(resolver: DeviceResolver, ensureSession?: () => Promise<void>, opts: InventoryOptions = {}) {
    this.store = new InventoryStore(opts.dbPath ?? defaultInventoryDbPath());
    this.store.ready.catch(e => console.error(`[inventory] database initialisation failed: ${e instanceof Error ? e.message : String(e)}`));
    this.presence = new PresenceStats(this.store);
    const consoleConfigured = opts.isConfigured ?? (() => true);
    let source: InventorySource;
    if (opts.source) {
      source = opts.source;
      this.sourceDetail = source.kind === 'public-api' ? 'Public API' : 'console RPCs (web session)';
      this.sourceProblem = null;
      this.runnable = source.kind === 'public-api' || consoleConfigured();
    } else {
      const sel = selectInventorySource(opts.env ?? process.env);
      this.sourceDetail = sel.detail;
      this.sourceProblem = sel.problem;
      if (sel.kind === 'public-api' && sel.publicApi.configured) {
        source = createPublicApiSource(sel.publicApi.config, opts.publicApi);
        this.runnable = true;
      } else if (sel.kind === 'public-api') {
        // Explicit INVENTORY_SOURCE=public-api without a usable key: idle, and say why.
        source = { ...resolverSource(resolver, ensureSession), kind: 'public-api' };
        this.runnable = false;
      } else {
        source = resolverSource(resolver, ensureSession, opts.tags);
        this.runnable = consoleConfigured();
      }
      if (sel.problem) console.warn(`[inventory] ${sel.problem}`);
      else console.log(`[inventory] hostname index source: ${sel.detail}`);
    }
    this.sourceKind = source.kind ?? 'console';
    this.sync = new InventorySync(this.store, source, { config: opts.config });
    // Live confirmation always asks the console (when configured); a Public API index without
    // a console is authoritative for exactOnly lookups (source: 'index').
    const confirm: LiveConfirm | undefined = !consoleConfigured()
      ? undefined
      : this.sourceKind === 'public-api' ? anyIdConfirm(resolver) : id => resolver.getEntityInfo(id);
    resolver.useIndex(createIndexLookup(this.store, async () => !(await this.sync.isStale()), confirm, () => this.sourceKind === 'public-api'));
    const autoStart = opts.autoStart ?? process.env.NODE_ENV !== 'test';
    // Without a usable source every sweep would just fail; the index stays idle until a restart with secrets.
    // The server passes autoStart:false and calls startSync() only after a valid console session at boot.
    if (autoStart && this.sync.config.enabled && this.runnable) {
      this.startTimer = setTimeout(() => {
        this.startTimer = null;
        this.store.ready.then(() => this.sync.start(), () => undefined);
      }, START_DELAY_MS);
      this.startTimer.unref?.();
    }
  }

  /**
   * The presence lane's watch list: keys (protected entity ids, endpoint ids or host names) of the
   * hosts with waiting requests. The server wires the queues' pending jobs; without it the lane is off.
   */
  watchHosts(provider: WatchedHostsProvider | null): void {
    this.sync.setWatchedHosts(provider);
  }

  /** Start the background lanes now (the server calls this after the first successful console login). */
  startSync(): void {
    if (this.startTimer) { clearTimeout(this.startTimer); this.startTimer = null; }
    if (!this.sync.config.enabled || !this.runnable) return;
    this.store.ready.then(() => this.sync.start(), () => undefined);
  }

  async getStatus(): Promise<InventoryStatus> {
    return { ...(await this.sync.getStatus()), sourceDetail: this.sourceDetail, sourceProblem: this.sourceProblem, idle: !this.runnable };
  }

  async stop(): Promise<void> {
    if (this.startTimer) clearTimeout(this.startTimer);
    await this.sync.stop();
    await this.store.close();
  }
}
