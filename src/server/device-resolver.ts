/**
 * Device lookup, HAR-validated (search_device_in_network, browse_to_the_device,
 * "console…Archive [25-07-23 15-48-15]").
 *
 * UI flow: ProtectedEntitiesEPS.getRoot (CCORE) → ProtectedEntitiesEPS.readRecordsNirvana
 * (CEPS, name filter) → row `_id` (protected entity id) + `specifics.endpointId`.
 * One search row carries everything callers need, including `specifics.isOnline`.
 *
 * resolve(ref) first asks the local hostname index (src/inventory, attached with
 * useIndex) and only calls the console when the index has no unambiguous answer;
 * the result carries `source: 'index' | 'live'`.
 *
 * The live path accepts a hostname or a 24-hex Mongo id (endpoint id or protected
 * entity id) and picks the lookup order from the shape of the input:
 *  - hostname: 1 RPC (+ getRoot once per resolver). Exact name match
 *    (case-insensitive), then a unique prefix match. The server's name filter is
 *    a prefix match (A15-48 #160-#168).
 *  - Mongo id: getProtectedEntityDetailsByEndpointId (endpoint id, 1 RPC) then the
 *    name search to read `specifics`; if that is not an endpoint id,
 *    getEntityInfo (protected entity id, 1 RPC, carries `specifics`).
 */
import type { EDRClient } from '../client/edr-client.js';
import type {
  DeviceSummary,
  EndpointDetails,
  EntityInfoResult,
  NodeChildrenResult,
  ProtectedEntityRecord,
  ResolvedDevice
} from '../types/index.js';
import { HttpError, isRpcError } from './route-errors.js';

const MONGO_ID = /^[0-9a-f]{24}$/i;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/** HAR additionalFilters used by the Network page (search_device_in_network #2/#5) */
export const DEFAULT_ADDITIONAL_FILTERS = {
  depth: 1,
  type: ['computers', 'virtualMachines'],
  managedNetworkV2: 1,
  unmanagedNetworkV2: 1,
  roleNetworkV2: ['endpoint']
};

export interface SearchOptions {
  nodeId?: string;
  search?: string;
  /**
   * GravityZone tag ids: filter [{property:'gzTags', value:[ids]}] (search_tags capture, Network view search by tag).
   * The capture shows one id only: whether several ids mean AND or OR is NOT known. Not combined with `search`.
   */
  tagIds?: string[];
  page?: number;
  limit?: number;
  additionalFilters?: Record<string, unknown>;
}

export function toDeviceSummary(pe: ProtectedEntityRecord): DeviceSummary {
  const s = pe.specifics || ({} as ProtectedEntityRecord['specifics']);
  return {
    protectedEntityId: pe._id,
    endpointId: s.endpointId,
    name: pe.name,
    fqdn: s.fqdn ?? null,
    ip: s.ip ?? null,
    os: s.operatingSystemVersion ?? null,
    isOnline: typeof s.isOnline === 'boolean' ? s.isOnline : null,
    lastSync: s.lastSync ?? null,
    powerState: typeof s.powerState === 'number' ? s.powerState : null,
    remoteAccessCapable: typeof s.hasRemoteAccess === 'boolean' ? s.hasRemoteAccess : null
  };
}

/** What the job queues need from the resolver (lets tests pass a fake). */
export type DeviceStatusSource = Pick<DeviceResolver, 'resolve' | 'isOnline'>;

/**
 * Index-first lookup (src/inventory): returns a device only when the local hostname
 * index is unambiguous, null to fall back to the live RPCs.
 */
export interface DeviceIndexLookup {
  resolve(ref: string, options?: { exactOnly?: boolean }): Promise<ResolvedDevice | null>;
}

export function isMongoId(ref: string): boolean {
  return MONGO_ID.test(ref);
}

export class DeviceResolver {
  private rootId: string | null = null;
  private index: DeviceIndexLookup | null = null;

  constructor(private readonly edrClient: EDRClient) {}

  /** Consult this index before the console in resolve() (null detaches it). */
  useIndex(index: DeviceIndexLookup | null): void {
    this.index = index;
  }

  /** ProtectedEntitiesEPS.getRoot (CCORE) → company root node; cached per resolver */
  async getRootId(): Promise<string> {
    if (this.rootId) return this.rootId;
    const response = await this.edrClient.makeModelRequest('CCORE', 'ProtectedEntitiesEPS', 'getRoot', {});
    const id = response?.result?._id;
    if (!id) {
      throw new HttpError(502, 'ProtectedEntitiesEPS.getRoot returned no root node id');
    }
    this.rootId = id;
    return id;
  }

  /** ProtectedEntitiesEPS.readRecordsNirvana (CEPS) — request shape copied from the HAR */
  async searchProtectedEntities(opts: SearchOptions = {}): Promise<{ data: ProtectedEntityRecord[]; total: number }> {
    const nodeId = opts.nodeId || (await this.getRootId());
    const response = await this.edrClient.makeModelRequest('CEPS', 'ProtectedEntitiesEPS', 'readRecordsNirvana', {
      page: opts.page || 1,
      limit: opts.limit || 100,
      viewType: 10,
      nodeId,
      additionalFilters: opts.additionalFilters || DEFAULT_ADDITIONAL_FILTERS,
      filter: opts.tagIds && opts.tagIds.length > 0
        ? [{ property: 'gzTags', value: [...opts.tagIds] }]
        : opts.search ? [{ property: 'name', value: opts.search }] : [],
      paginationType: 0
    });
    const result = response?.result;
    return { data: Array.isArray(result?.data) ? result.data : [], total: Number(result?.total) || 0 };
  }

  /**
   * Hosts carrying tag(s) `tagIds`, read on the console itself (readRecordsNirvana with the gzTags filter; read only).
   * The read-back check for tag writes: the local index answers the overview without it. Semantics of several ids
   * (AND / OR) unknown, see SearchOptions.tagIds.
   */
  async hostsByTags(tagIds: string[], page: number = 1, limit: number = 100): Promise<{ data: ProtectedEntityRecord[]; total: number }> {
    const ids = tagIds.filter(id => typeof id === 'string' && id.length > 0);
    if (ids.length === 0) throw new HttpError(400, 'at least one tag id is required');
    return this.searchProtectedEntities({ tagIds: ids, page, limit });
  }

  /** ProtectedEntitiesEPS.getNodeChildrenNirvana (CCORE) {node, viewType:10, page} (page is 0-based) */
  async getNodeChildren(nodeId?: string, page: number = 0): Promise<NodeChildrenResult> {
    const node = nodeId || (await this.getRootId());
    const response = await this.edrClient.makeModelRequest('CCORE', 'ProtectedEntitiesEPS', 'getNodeChildrenNirvana', {
      node,
      viewType: 10,
      page
    });
    const result = response?.result || {};
    return {
      data: Array.isArray(result.data) ? result.data : [],
      page: typeof result.page === 'number' ? result.page : page,
      hasMoreChildNodes: Boolean(result.hasMoreChildNodes),
      realNode: result.realNode
    };
  }

  /** ProtectedEntities.getEntityInfo {protectedEntityId} (CCORE) */
  async getEntityInfo(protectedEntityId: string): Promise<EntityInfoResult | null> {
    const response = await this.edrClient.makeModelRequest('CCORE', 'ProtectedEntities', 'getEntityInfo', { protectedEntityId });
    return response?.result?.protectedEntity ? response.result : null;
  }

  /** ProtectedEntities.getProtectedEntityDetailsByEndpointId {endpointId} (CCORE) */
  async getEndpointDetails(endpointId: string): Promise<EndpointDetails | null> {
    const response = await this.edrClient.makeModelRequest('CCORE', 'ProtectedEntities', 'getProtectedEntityDetailsByEndpointId', { endpointId });
    return response?.result?._id ? response.result : null;
  }

  /**
   * Name search. Returns exact (case-insensitive name or FQDN) matches and the
   * prefix matches the server returned. Reads further pages (max 5) while the
   * server reports more rows and either no exact match was found yet or the page
   * ended on an exact match (a duplicate may continue on the next page).
   */
  async findByName(name: string): Promise<{ exact: ProtectedEntityRecord[]; prefix: ProtectedEntityRecord[] }> {
    const wanted = name.trim().toLowerCase();
    // A FQDN never prefix-matches the short name: search the host label, match the FQDN.
    const searchTerm = !IPV4.test(wanted) && wanted.includes('.') ? wanted.split('.')[0] : wanted;
    const isExact = (pe: ProtectedEntityRecord): boolean =>
      (pe.name || '').toLowerCase() === wanted || (pe.specifics?.fqdn || '').toLowerCase() === wanted;
    // Prefix candidates: the FULL input must prefix the name or FQDN. The shortened
    // label is only the server-side search term (web01.corp.local must not match web01-staging).
    const isPrefix = (pe: ProtectedEntityRecord): boolean =>
      (pe.name || '').toLowerCase().startsWith(wanted) || (pe.specifics?.fqdn || '').toLowerCase().startsWith(wanted);
    const rows: ProtectedEntityRecord[] = [];
    let exact: ProtectedEntityRecord[] = [];
    for (let page = 1; page <= 5; page++) {
      const { data, total } = await this.searchProtectedEntities({ search: searchTerm, page, limit: 100 });
      rows.push(...data);
      exact = rows.filter(isExact);
      if (data.length === 0 || rows.length >= total) break;
      if (exact.length > 0 && !isExact(data[data.length - 1])) break;
    }
    return { exact, prefix: rows.filter(isPrefix) };
  }

  /**
   * Resolve a hostname / endpoint id / protected entity id.
   * Throws HttpError 404 (not found, or several prefix candidates without an exact
   * match: `candidates` lists them) or 409 (more than one exact match).
   */
  async resolve(ref: string, options: { exactOnly?: boolean } = {}): Promise<ResolvedDevice> {
    const input = (ref || '').trim();
    if (!input) throw new HttpError(400, 'Device reference is required');

    if (this.index) {
      try {
        const hit = await this.index.resolve(input, options);
        if (hit) return { ...hit, source: hit.source ?? 'index' };
      } catch (error) {
        // A broken index must never break resolution: fall back to the console.
        console.warn(`[resolver] hostname index lookup failed, using the console: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    return { ...(await this.resolveLive(input, options)), source: 'live' };
  }

  /** Console-only resolution (the behaviour before the hostname index existed). */
  async resolveLive(input: string, options: { exactOnly?: boolean } = {}): Promise<ResolvedDevice> {
    if (isMongoId(input)) {
      const byId = await this.resolveById(input);
      if (byId) return byId;
      // A 24-hex hostname is unlikely but possible: fall through to the name search.
    }

    const { exact, prefix } = await this.findByName(input);
    if (exact.length === 1) return { ...toDeviceSummary(exact[0]), matchedBy: 'exact' };
    if (exact.length > 1) {
      throw new HttpError(409, `Multiple devices are named "${input}"`, { candidates: exact.map(toDeviceSummary) });
    }
    if (!options.exactOnly && prefix.length === 1) {
      return { ...toDeviceSummary(prefix[0]), matchedBy: 'prefix' };
    }
    throw new HttpError(404, `Device "${input}" not found`, prefix.length > 0 ? { candidates: prefix.map(toDeviceSummary) } : undefined);
  }

  /**
   * Live online flag by protected entity id (getEntityInfo, 1 RPC; browse_to_the_device #131).
   * null when the console gave no answer for this id.
   */
  async isOnline(protectedEntityId: string): Promise<boolean | null> {
    const info = await this.tryLookup(() => this.getEntityInfo(protectedEntityId));
    return info ? toDeviceSummary(info.protectedEntity).isOnline : null;
  }

  /** Every device whose name starts with `name` (server-side prefix search), exact matches first */
  async search(name: string): Promise<{ exact: DeviceSummary[]; prefix: DeviceSummary[] }> {
    const { exact, prefix } = await this.findByName(name);
    return { exact: exact.map(toDeviceSummary), prefix: prefix.map(toDeviceSummary) };
  }

  private async resolveById(id: string): Promise<ResolvedDevice | null> {
    // 1) endpoint id (what /api/devices/resolve hands out)
    const details = await this.tryLookup(() => this.getEndpointDetails(id));
    if (details) {
      const { exact } = await this.findByName(details.name);
      const pe = exact.find(r => r._id === details._id || r.specifics?.endpointId === id);
      if (pe) return { ...toDeviceSummary(pe), matchedBy: 'endpointId' };
      const info = await this.tryLookup(() => this.getEntityInfo(details._id));
      if (info) return { ...toDeviceSummary(info.protectedEntity), matchedBy: 'endpointId' };
      // No specifics reachable: return what the details call gives (online state unknown)
      return {
        protectedEntityId: details._id,
        endpointId: details.endpointId || id,
        name: details.name,
        fqdn: null,
        ip: details.ip ?? null,
        os: null,
        isOnline: null,
        lastSync: null,
        powerState: null,
        remoteAccessCapable: typeof details.features?.remoteAccess === 'boolean' ? details.features.remoteAccess : null,
        matchedBy: 'endpointId'
      };
    }
    // 2) protected entity id (what the console uses)
    const info = await this.tryLookup(() => this.getEntityInfo(id));
    if (info) return { ...toDeviceSummary(info.protectedEntity), matchedBy: 'protectedEntityId' };
    return null;
  }

  /**
   * Wrong-kind ids are not covered by any HAR: the server may answer null or an
   * exception. Treat RPC exceptions as "not this kind"; let transport errors through.
   */
  private async tryLookup<T>(fn: () => Promise<T | null>): Promise<T | null> {
    try {
      return await fn();
    } catch (error) {
      if (isRpcError(error)) return null;
      throw error;
    }
  }
}
