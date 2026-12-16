/**
 * Host (managed endpoint) lookup for the dashboard's host search box.
 *
 * Default implementation calls the public routes over HTTP:
 *   GET /api/inventory/hosts?q=<q>     (local hostname index: fuzzy, no console call)
 *   GET /api/devices?search=<q>        (rich records, live prefix search)
 *   GET /api/devices/resolve?hostname= (fallback: ids + hostname only)
 * The integration pass may pass an in-process `deviceLookup` instead.
 */
import type { CompactPresence } from '../inventory/presence.js';

export interface HostSummary {
  id: string;
  endpointId: string;
  name: string;
  fqdn: string | null;
  ip: string | null;
  os: string | null;
  isOnline: boolean | null;
  lastSeen: string | null;
  /** Last logged-in user (hostname index only). */
  lastUser?: string | null;
  /** How the hostname index matched the query (exact, prefix, substring, fqdn, ip, user, …). */
  matchedBy?: string;
  /** Host presence tracker summary (GET /dashboard/api/hosts adds it; null = no samples). */
  presence?: CompactPresence | null;
}

export type DeviceLookup = (query: string) => Promise<HostSummary[]>;

type Json = Record<string, unknown>;

function isObj(v: unknown): v is Json {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function pickStr(...vals: unknown[]): string | null {
  for (const v of vals) {
    if (typeof v === 'string' && v.length > 0) return v;
    if (typeof v === 'number') return String(v);
  }
  return null;
}

function pickBool(...vals: unknown[]): boolean | null {
  for (const v of vals) {
    if (typeof v === 'boolean') return v;
  }
  return null;
}

/** Normalise a GravityZone device record (shape varies by RPC) to HostSummary. */
export function normalizeDevice(raw: unknown): HostSummary | null {
  if (!isObj(raw)) return null;
  const s = isObj(raw.specifics) ? raw.specifics : {};
  const id = pickStr(raw._id, raw.id, raw.deviceId, s.endpointId, raw.endpointId);
  if (!id) return null;
  const name = pickStr(raw.name, raw.hostname, s.name, s.fqdn, raw.fqdn) || id;
  let isOnline = pickBool(raw.isOnline, s.isOnline, raw.online);
  if (isOnline === null) {
    const st = raw.status ?? s.status;
    if (typeof st === 'string') isOnline = /^online$/i.test(st) ? true : /^offline$/i.test(st) ? false : null;
  }
  return {
    id,
    endpointId: pickStr(s.endpointId, raw.endpointId) || id,
    name,
    fqdn: pickStr(raw.fqdn, s.fqdn),
    ip: pickStr(raw.ip, s.ip, raw.ipAddress, s.ipAddress),
    os: pickStr(raw.operatingSystem, raw.operatingSystemVersion, s.operatingSystemVersion, s.operatingSystem, raw.os),
    isOnline,
    lastSeen: pickStr(raw.lastSeen, s.lastSeen, raw.lastSeenAt),
  };
}

/** GET /api/inventory/hosts row → HostSummary (null when it has no usable ids). */
export function hostFromInventory(raw: unknown): HostSummary | null {
  if (!isObj(raw)) return null;
  const id = pickStr(raw.protectedEntityId);
  const endpointId = pickStr(raw.endpointId);
  if (!id || !endpointId) return null;
  return {
    id,
    endpointId,
    name: pickStr(raw.name) || id,
    fqdn: pickStr(raw.fqdn),
    ip: pickStr(raw.ip),
    os: pickStr(raw.os),
    isOnline: pickBool(raw.isOnline),
    lastSeen: pickStr(raw.lastSync),
    lastUser: pickStr(raw.lastUser),
    ...(typeof raw.matchedBy === 'string' ? { matchedBy: raw.matchedBy } : {}),
  };
}

export function createHttpDeviceLookup(baseUrl: string, timeoutMs: number = 15000): DeviceLookup {
  const base = baseUrl.replace(/\/+$/, '');

  async function getJson(url: string): Promise<{ status: number; body: unknown }> {
    const resp = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    let body: unknown = null;
    try {
      body = await resp.json();
    } catch {
      body = null;
    }
    return { status: resp.status, body };
  }

  return async (query: string) => {
    const q = encodeURIComponent(query);
    // Hostname index first; an empty or failing index falls back to the live routes below.
    try {
      const idx = await getJson(`${base}/api/inventory/hosts?q=${q}&per_page=25`);
      if (idx.status < 300 && isObj(idx.body) && Array.isArray(idx.body.data) && idx.body.data.length > 0) {
        const hosts = idx.body.data.map(hostFromInventory).filter((h): h is HostSummary => h !== null);
        if (hosts.length > 0) return hosts;
      }
    } catch {
      // index unreachable: live lookup
    }
    const list = await getJson(`${base}/api/devices?search=${q}&per_page=25`);
    if (list.status < 300 && isObj(list.body)) {
      const arr = list.body.devices ?? list.body.data;
      if (Array.isArray(arr) && arr.length > 0) {
        return arr.map(normalizeDevice).filter((h): h is HostSummary => h !== null);
      }
    }
    // Fallback: resolver returns {id, hostname} (200) or {matches:[{id,hostname}]} (409)
    const res = await getJson(`${base}/api/devices/resolve?hostname=${q}`);
    if (!isObj(res.body)) return [];
    const matches = Array.isArray(res.body.matches) ? res.body.matches : res.status < 300 ? [res.body] : [];
    return matches
      .map(m => (isObj(m) ? normalizeDevice({ id: m.id ?? m.endpointId, endpointId: m.endpointId ?? m.id, name: m.hostname }) : null))
      .filter((h): h is HostSummary => h !== null);
  };
}
