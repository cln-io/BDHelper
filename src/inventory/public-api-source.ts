/**
 * Hostname index source over the GravityZone Public API (API key, ./public-api-client.ts),
 * the preferred alternative to the console's internal RPCs: no web-session login involved.
 *
 * Endpoints lane (a full pager over network.getEndpointsList):
 *  - PRIMARY: network.getNetworkInventoryItems with filters.type.computers +
 *    filters.depth.allItemsRecursively: every endpoint of the whole group tree in one flat
 *    paged list (perPage ≤ 100). A console that rejects perPage alongside these filters
 *    (-32602) is retried once without it (the console's default page size; `pagesCount`
 *    from the reply then drives the walk).
 *  - FALLBACK (page 1 only): network.getEndpointsList. Without parentId it lists the DEFAULT
 *    root container only, so such a sweep is `degraded`: upsert-only, never pruned. A failure
 *    after page 1 never switches listings mid-walk; it fails the sweep (nothing pruned).
 * Item → row: protected_entity_id = endpoint_id = item.id (the Public API has one id per
 * endpoint), name (label as fallback), fqdn, ip, OS, isManaged; the list carries no online
 * flag, so the row keeps the is_online / last_sync the details lane stored
 * (`preserveLiveState`). `raw` is the API item as received.
 *
 * Details lane: network.getManagedEndpointDetails {endpointId, options.includeLastLoggedUsers}
 * → users (lastLoggedUsers), group name, policy, agent, malware status, modules, plus the
 * live state (state 1 online / 2 offline, lastSeen, operatingSystem, ip). -32602 (not a
 * fetchable endpoint, e.g. an unmanaged item) answers null: the row is marked and retried
 * only after INVENTORY_DETAILS_TTL_MIN.
 */
import { redactForLog } from '../server/log-safe.js';
import type { DetailsInput, EndpointRowInput } from './store.js';
import { osFamily } from './store.js';
import type { InventoryPage, InventorySource } from './sync.js';
import {
  PublicApiClient, PublicApiError,
  type GzEndpointDetails, type GzInventoryItem, type GzPage, type PublicApiConfig, type PublicApiClientOptions,
} from './public-api-client.js';

type Obj = Record<string, unknown>;

function pickString(...vals: unknown[]): string | null {
  for (const v of vals) if (typeof v === 'string' && v.length > 0) return v;
  return null;
}

function pickBoolInt(...vals: unknown[]): number | null {
  for (const v of vals) {
    if (typeof v === 'boolean') return v ? 1 : 0;
    if (typeof v === 'number' && (v === 0 || v === 1)) return v;
  }
  return null;
}

/** Details/list `state`: 1 online, 2 offline, 3 suspended (offline for us), 0/other unknown. */
export function stateToOnline(state: unknown): boolean | null {
  if (state === 1) return true;
  if (state === 2 || state === 3) return false;
  return null;
}

/**
 * One getNetworkInventoryItems / getEndpointsList item → index row, or null when the item
 * cannot be an endpoint (no id / no name: a container that slipped past the computers filter).
 * Endpoint fields are read from the top level first, then from `details` (console versions
 * disagree about the nesting).
 */
export function publicApiItemToRow(item: GzInventoryItem): EndpointRowInput | null {
  if (!item || typeof item !== 'object') return null;
  const d: Obj = item.details && typeof item.details === 'object' ? item.details : {};
  const top = item as unknown as Obj;
  const id = pickString(item.id, d.id);
  const name = pickString(item.name, d.name, item.label, d.label, item.fqdn, d.fqdn);
  if (!id || !name) return null;
  const os = pickString(item.operatingSystemVersion, d.operatingSystemVersion, top.operatingSystem, d.operatingSystem);
  const online = stateToOnline(top.state ?? d.state);
  return {
    protectedEntityId: id,
    endpointId: id,
    name,
    fqdn: pickString(item.fqdn, d.fqdn)?.toLowerCase() ?? null,
    ip: pickString(item.ip, d.ip),
    os,
    osFamily: osFamily(os),
    isOnline: online === null ? null : online ? 1 : 0,
    lastSync: pickString(top.lastSeen, d.lastSeen),
    powerState: null,
    hasRemoteAccess: null,
    isManaged: pickBoolInt(item.isManaged, d.isManaged),
    users: [],
    raw: JSON.stringify(item),
    preserveLiveState: true,
  };
}

/** lastLoggedUsers entries as names (strings, or objects carrying a user name). */
export function loggedUserNames(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const u of list) {
    if (typeof u === 'string' && u.trim()) out.push(u.trim());
    else if (u && typeof u === 'object') {
      const o = u as Obj;
      const n = pickString(o.userName, o.username, o.name, o.user, o.accountName);
      if (n) out.push(n.trim());
    }
  }
  return [...new Set(out)];
}

/** getManagedEndpointDetails → what the details lane stores (no scan logs, bounded objects). */
export function publicApiDetailsToInput(d: GzEndpointDetails): DetailsInput {
  const users = loggedUserNames(d.lastLoggedUsers);
  const group = d.group && typeof d.group === 'object' ? d.group : null;
  const groupName = pickString(group?.name);
  const policy = d.policy && typeof d.policy === 'object' ? d.policy : null;
  return {
    users,
    groupPath: groupName,
    data: {
      source: 'getManagedEndpointDetails',
      group: group ? { id: pickString(group.id), name: groupName } : null,
      company: pickString(d.companyId),
      os: pickString(d.operatingSystem),
      agentVersion: pickString(d.agent?.productVersion),
      policy: policy ? { id: pickString(policy.id), name: pickString(policy.name), applied: typeof policy.applied === 'boolean' ? policy.applied : null } : null,
      state: typeof d.state === 'number' ? d.state : null,
      lastSeen: pickString(d.lastSeen),
      label: pickString(d.label),
      machineType: typeof d.machineType === 'number' ? d.machineType : null,
      agent: d.agent ? {
        productVersion: d.agent.productVersion ?? null,
        engineVersion: d.agent.engineVersion ?? null,
        lastUpdate: d.agent.lastUpdate ?? null,
        productOutdated: d.agent.productOutdated ?? null,
        signatureOutdated: d.agent.signatureOutdated ?? null,
        licensed: d.agent.licensed ?? null,
      } : null,
      malwareStatus: d.malwareStatus ?? null,
      modules: d.modules ?? null,
      managedWithBest: typeof d.managedWithBest === 'boolean' ? d.managedWithBest : null,
    },
    live: {
      isOnline: stateToOnline(d.state),
      lastSync: pickString(d.lastSeen),
      os: pickString(d.operatingSystem),
      ip: pickString(d.ip),
    },
  };
}

/** The part of PublicApiClient the source uses (tests pass a fake). */
export type PublicApiReader = Pick<PublicApiClient, 'getRecursiveComputers' | 'getEndpointsList' | 'getManagedEndpointDetails'> & { calls?: number };

export interface PublicApiSourceOptions {
  log?: (msg: string) => void;
}

export class PublicApiInventorySource implements InventorySource {
  readonly kind = 'public-api' as const;
  private perPage: number | null = 100;
  private flat = false;
  private perPageRejected = false;
  private startCalls = 0;
  private readonly log: (msg: string) => void;

  constructor(private readonly client: PublicApiReader, opts: PublicApiSourceOptions = {}) {
    this.log = opts.log ?? ((m: string) => console.warn(m));
  }

  beginSweep(): void {
    this.flat = false;
    this.perPageRejected = false;
    this.perPage = 100;
    this.startCalls = this.client.calls ?? 0;
  }

  degraded(): string | null {
    return this.flat ? 'flat getEndpointsList fallback (default root container only; nothing pruned)' : null;
  }

  sweepStats(): Record<string, unknown> {
    return {
      mode: this.flat ? 'flat-fallback' : 'recursive',
      ...(this.perPageRejected ? { perPageRejected: true } : {}),
      ...(typeof this.client.calls === 'number' ? { apiCalls: this.client.calls - this.startCalls } : {}),
    };
  }

  private toPage(p: GzPage<GzInventoryItem>): InventoryPage {
    const items = Array.isArray(p?.items) ? p.items : [];
    const rows = items.map(publicApiItemToRow);
    const seenIds = items.filter((it, i) => rows[i] === null && it && typeof it.id === 'string' && it.id).map(it => it.id);
    return {
      rows,
      ...(seenIds.length ? { seenIds } : {}),
      total: Number(p?.total) || 0,
      ...(typeof p?.pagesCount === 'number' ? { pagesCount: p.pagesCount } : {}),
    };
  }

  private async fetchFlat(page: number, limit: number): Promise<InventoryPage> {
    return this.toPage(await this.client.getEndpointsList(page, limit) as GzPage<GzInventoryItem>);
  }

  async listPage(page: number, limit: number): Promise<InventoryPage> {
    if (this.flat) return this.fetchFlat(page, limit);
    const perPage = this.perPage === null ? null : Math.min(limit, 100);
    try {
      return this.toPage(await this.client.getRecursiveComputers(page, perPage));
    } catch (err) {
      if (perPage !== null && err instanceof PublicApiError && err.invalidParams) {
        this.log(`[inventory] public API: perPage rejected with the recursive filters (${err.message}); retrying without it`);
        this.perPage = null;
        this.perPageRejected = true;
        try {
          return this.toPage(await this.client.getRecursiveComputers(page, null));
        } catch (retryErr) {
          if (page !== 1) throw retryErr;
          this.log(`[inventory] public API: recursive listing unavailable (${retryErr instanceof Error ? retryErr.message : String(retryErr)}); falling back to getEndpointsList (root container only)`);
        }
      } else {
        // 401/403 are about the key: the fallback would fail the same way, report it as is.
        if (page !== 1 || (err instanceof PublicApiError && err.credentialRejected)) throw err;
        this.log(`[inventory] public API: recursive listing failed on page 1 (${err instanceof Error ? err.message : String(err)}); falling back to getEndpointsList (root container only)`);
      }
      this.flat = true;
      return this.fetchFlat(page, limit);
    }
  }

  async details(row: { protectedEntityId: string; endpointId: string | null }): Promise<DetailsInput | null> {
    try {
      const d = await this.client.getManagedEndpointDetails(row.endpointId || row.protectedEntityId);
      return d && typeof d === 'object' ? publicApiDetailsToInput(d) : null;
    } catch (e) {
      if (e instanceof PublicApiError && e.invalidParams) {
        // Stored as "returned no endpoint"; the console's own words only go here.
        console.warn(`[inventory] Public API getManagedEndpointDetails refused ${row.endpointId || row.protectedEntityId} as invalid params: ${redactForLog(e.message)}`);
        return null;
      }
      throw e;
    }
  }
}

export function createPublicApiSource(config: PublicApiConfig, opts: PublicApiClientOptions & PublicApiSourceOptions = {}): PublicApiInventorySource {
  return new PublicApiInventorySource(new PublicApiClient(config, opts), { log: opts.log });
}
