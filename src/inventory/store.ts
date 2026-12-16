/**
 * Hostname index: local SQLite inventory of every managed endpoint (INVENTORY_DB_PATH,
 * default ./inventory.db), filled by the background lanes in ./sync.ts.
 *
 * Tables
 *  - endpoints: one row per protected entity (the console's network-tree row). Typed
 *    columns for what we query (name, FQDN, IP, OS, online, last sync, users) plus the
 *    full list record as JSON in `raw` and a compact getEntityInfo subset in `details`.
 *    `last_seen` is the start time of the last full sweep that listed the row; the sweep
 *    deletes rows with an older `last_seen` only when it observed the whole list.
 *  - endpoint_users: (token, protected_entity_id) reverse index of logged-in users.
 *  - inventory_state: one row per lane: outcome timestamps, counters, and the
 *    single-flight claim (claim_owner + claim_heartbeat_at) so two replicas sharing
 *    the file never sync the same lane at once.
 *  - host_presence_state: the presence tracker's current state per host (./presence.ts), written
 *    in the same transaction as each sweep page. The presence HISTORY (weekday-hour buckets,
 *    transitions) lives in its own file (PRESENCE_DB_PATH, ./presence-history.ts), written right
 *    after that transaction commits (see writeHistory for the order). The presence lane's targeted
 *    observations (recordObservations) update the state and transitions only, never the buckets.
 *    Builds before the split kept the history here: migratePresenceHistory moves it once.
 *  - endpoint_tags: (protected_entity_id, tag_id) GravityZone tags per host, from the sweep rows'
 *    specifics.gzTagIds (custom AND automatic tags), rewritten (as a diff) in the same transaction as the page's
 *    host upsert and pruned with the host. A source whose rows carry no tag list (Public API) leaves it alone.
 *  - gz_tags: the tag catalogue (GzTags.readRecords: id, name, type, description, created, lastModified),
 *    refreshed by the `tags` lane after each sweep. Tag ids on hosts that the catalogue lacks are "unknown"
 *    (deleted on the console since, or a catalogue not read yet). Together they answer "what would change on
 *    host X if tag T were added / removed" locally (the bulk editor's preview).
 *
 * Same pattern as src/dashboard/store.ts: `db.exec` schema, guarded ALTER migrations,
 * a `ready` promise. Writes that span statements run through `tx()`, which serialises
 * transactions on the one connection.
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import net from 'net';
import path from 'path';
import type { ProtectedEntityRecord } from '../types/index.js';
import {
  bucketOf, lastSyncEffect, lastSyncZone, parseConsoleTime, priorOf, readPresenceConfig, validLastSync, type PresenceConfig, type PresenceData,
} from './presence.js';
import {
  defaultPresenceDbPath, PresenceHistoryStore, type PresenceHistoryBatch, type PresenceHistoryStatus, type LegacyHourlyRow, type LegacyTransitionRow,
} from './presence-history.js';

export type OsFamily = 'windows' | 'linux' | 'mac' | 'other';
export const OS_FAMILIES: readonly OsFamily[] = ['windows', 'linux', 'mac', 'other'];
export type InventoryLane = 'endpoints' | 'details' | 'presence' | 'tags';
export const INVENTORY_LANES: readonly InventoryLane[] = ['endpoints', 'details', 'presence', 'tags'];

/** GzTags type values (console bundle Constants.GZ_TAGS: GZ_TAG_TYPE_CUSTOM 0, GZ_TAG_TYPE_AUTOMATIC 1). */
export const TAG_TYPE_LABELS: Readonly<Record<number, string>> = { 0: 'Custom', 1: 'Automatic' };
/** "Custom" / "Automatic" / "Type N" (a value the console bundle did not name) / "Unknown type". */
export function tagTypeLabel(type: number | null | undefined): string {
  if (type === null || type === undefined || !Number.isFinite(type)) return 'Unknown type';
  return TAG_TYPE_LABELS[type] ?? `Type ${type}`;
}

/** One host's tag as the host rows carry it (name / type from the catalogue; null = not in it). */
export interface HostTag {
  id: string;
  name: string | null;
  type: number | null;
}

/** One catalogue tag (GzTags.readRecords row) as the tags lane stores it. */
export interface TagInput {
  id: string;
  name: string;
  type: number | null;
  description: string | null;
  created: string | null;
  lastModified: string | null;
}

export interface CatalogueTag extends TagInput {
  typeLabel: string;
  firstSeen: string;
  lastSeen: string;
}

/** A stored host as the tag editor's host-list validation shows it (InventoryStore.hostListLookup). */
export interface HostRefRow {
  protectedEntityId: string;
  name: string;
  fqdn: string | null;
  ip: string | null;
  group: string | null;
  online: boolean | null;
  osFamily: string | null;
  lastSync: string | null;
}

export interface TagUsage {
  hosts: number;
  online: number;
  offline: number;
  byOsFamily: Record<OsFamily, number>;
}

export interface TagOverviewRow extends CatalogueTag, TagUsage {}

/** A tag id found on hosts but missing from the catalogue (name: as a host row carried it, when it did). */
export interface UnknownTag extends TagUsage {
  id: string;
  name: string | null;
}

export interface TagOverview {
  tags: TagOverviewRow[];
  unknown: UnknownTag[];
  summary: {
    hostsTotal: number;
    hostsTagged: number;
    hostsUntagged: number;
    assignments: number;
    catalogue: number;
    byType: Record<string, number>;
    tagsUsed: number;
    tagsUnused: number;
    unknownIds: number;
  };
}

/** How a search row matched `q` (rank order: exact > prefix > substring > fqdn > ip > user). */
export type InventoryMatch = 'endpointId' | 'protectedEntityId' | 'exact' | 'prefix' | 'substring' | 'fqdn' | 'ip' | 'user';

export interface InventoryHost {
  protectedEntityId: string;
  endpointId: string | null;
  name: string;
  fqdn: string | null;
  ip: string | null;
  os: string | null;
  osFamily: OsFamily | null;
  isOnline: boolean | null;
  lastSync: string | null;
  powerState: number | null;
  remoteAccessCapable: boolean | null;
  isManaged: boolean | null;
  groupPath: string | null;
  /** First logged-in user the console reports (specifics.endpointUsers.userNames[0]). */
  lastUser: string | null;
  users: string[];
  /** Agent / product version from the details lane (null until details were fetched). */
  agentVersion: string | null;
  firstSeen: string;
  lastSeen: string;
  detailsFetchedAt: string | null;
}

export interface InventoryHostFull extends InventoryHost {
  tags: HostTag[];
  raw: Record<string, unknown> | null;
  details: Record<string, unknown> | null;
  detailsError: string | null;
}

export interface LaneState {
  lane: InventoryLane;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  rowsSeen: number | null;
  pages: number | null;
  claimOwner: string | null;
  claimHeartbeatAt: string | null;
  nextRunAt: string | null;
  /** Start of the last sweep that reached every page (two-strike prune anchor). */
  lastFullSweepAt: string | null;
  stats: Record<string, unknown> | null;
}

/** Sort keys of search() (whitelist: each maps to a fixed SQL expression in SORT_SQL). */
export const HOST_SORT_KEYS = ['name', 'fqdn', 'ip', 'os', 'group', 'user', 'online', 'last_seen', 'agent', 'remote'] as const;
export type HostSortKey = typeof HOST_SORT_KEYS[number];
export type SortDir = 'asc' | 'desc';
export const HOST_STATES = ['online', 'offline', 'unknown'] as const;
export type HostState = typeof HOST_STATES[number];
export const DETAILS_STATES = ['ok', 'failed', 'pending'] as const;
export type DetailsState = typeof DETAILS_STATES[number];

export interface SearchFilter {
  q?: string | null;
  online?: boolean | null;
  /** online / offline / unknown (no online flag); combines with `online` (AND). */
  state?: HostState | null;
  os?: OsFamily | null;
  /** Agent last sync at or after now - seenWithinMs (hosts without a parseable last sync never match). */
  seenWithinMs?: number | null;
  /** Agent last sync before now - notSeenForMs (hosts without a parseable last sync never match). */
  notSeenForMs?: number | null;
  /** Reference time for seenWithinMs / notSeenForMs (default Date.now()). */
  now?: number;
  /** ok = details fetched, failed = the last details fetch failed, pending = never fetched. */
  details?: DetailsState | null;
  /** Group name/path prefix, case-insensitive. */
  group?: string | null;
  /** Logged-in user token prefix (endpoint_users), case-insensitive. */
  user?: string | null;
  /** Host name contains this text, case-insensitive (the Name column's own filter; % and _ are literal). */
  name?: string | null;
  /** FQDN contains this text, case-insensitive. */
  fqdn?: string | null;
  /** IP contains this text (e.g. "10.22." for a prefix), case-insensitive. */
  ip?: string | null;
  /** Remote access capable: true = yes, false = no; hosts with no stored value (shown as "—") match neither. */
  remote?: boolean | null;
  /** Exact agent / product version (agent_version, as the Agent column shows it). */
  agent?: string | null;
  /** Hosts carrying EVERY one of these tag ids (endpoint_tags); null / [] = no tag filter. */
  tags?: string[] | null;
  /** Hosts without any tag (true); combines with the other filters (with `tags` it matches nothing). */
  untagged?: boolean | null;
  /** Only hosts named by these keys (protected entity id, endpoint id or exact host name); [] = none. */
  keys?: string[] | null;
  /** Explicit order; absent = relevance (with q), then online first, then name (the historical order). */
  sort?: HostSortKey | null;
  dir?: SortDir | null;
  limit: number;
  offset: number;
}

/** Facet counts under the other filters of a search (each facet ignores its own dimension). */
export interface SearchFacets {
  state: Record<HostState, number>;
  os: Record<OsFamily, number>;
  /** Remote access capable yes / no / no stored value. */
  remote: { yes: number; no: number; unknown: number };
  /** Agent versions with their host counts, newest first (agent_version_key), at most AGENT_FACET_MAX. */
  agent: Array<{ version: string; count: number }>;
  /**
   * Tags on the matching hosts with their counts, most used first (at most TAG_FACET_MAX). Unlike the other facets
   * this one keeps its own dimension: tags combine with AND, so the counts say how far each tag narrows the list
   * further; `untagged` = matching hosts without any tag (under the other filters, the tag filter left out).
   */
  tags: Array<{ id: string; count: number }>;
  untagged: number;
}

/** Most tags the facet lists (a company allows ~100 custom tags; automatic ones come on top). */
export const TAG_FACET_MAX = 500;
/** Most tag ids one filter takes (each is a bound parameter). */
export const MAX_TAG_FILTER = 20;

/** Most agent versions the facet lists (a fleet runs a handful; the cap only bounds a pathological index). */
export const AGENT_FACET_MAX = 200;

type FacetDim = 'state' | 'os' | 'remote' | 'agent' | 'tags';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS endpoints (
  protected_entity_id TEXT PRIMARY KEY,
  endpoint_id TEXT,
  name TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  fqdn TEXT,
  ip TEXT,
  os TEXT,
  os_family TEXT,
  is_online INTEGER,
  last_sync TEXT,
  power_state INTEGER,
  has_remote_access INTEGER,
  group_path TEXT,
  raw TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  details_fetched_at TEXT,
  details TEXT,
  users_tokens TEXT
);
CREATE INDEX IF NOT EXISTS idx_inv_name ON endpoints(name_lc);
CREATE INDEX IF NOT EXISTS idx_inv_fqdn ON endpoints(fqdn);
CREATE INDEX IF NOT EXISTS idx_inv_ip ON endpoints(ip);
CREATE INDEX IF NOT EXISTS idx_inv_endpoint ON endpoints(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_inv_online ON endpoints(is_online);
CREATE INDEX IF NOT EXISTS idx_inv_last_seen ON endpoints(last_seen);
CREATE TABLE IF NOT EXISTS endpoint_users (
  token TEXT NOT NULL,
  protected_entity_id TEXT NOT NULL,
  PRIMARY KEY (token, protected_entity_id)
);
CREATE INDEX IF NOT EXISTS idx_inv_users_pe ON endpoint_users(protected_entity_id);
CREATE TABLE IF NOT EXISTS inventory_state (
  lane TEXT PRIMARY KEY,
  last_started_at TEXT,
  last_finished_at TEXT,
  last_ok_at TEXT,
  last_error TEXT,
  rows_seen INTEGER,
  pages INTEGER,
  claim_owner TEXT,
  claim_heartbeat_at TEXT,
  next_run_at TEXT
);
CREATE TABLE IF NOT EXISTS host_presence_state (
  protected_entity_id TEXT PRIMARY KEY,
  first_seen_at TEXT NOT NULL,
  last_sample_at TEXT NOT NULL,
  last_state INTEGER,
  last_online_at TEXT,
  last_offline_at TEXT,
  samples INTEGER NOT NULL DEFAULT 0,
  transitions INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS endpoint_tags (
  protected_entity_id TEXT NOT NULL,
  tag_id TEXT NOT NULL,
  PRIMARY KEY (protected_entity_id, tag_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_inv_tags_tag ON endpoint_tags(tag_id, protected_entity_id);
CREATE TABLE IF NOT EXISTS gz_tags (
  tag_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  name_lc TEXT NOT NULL,
  type INTEGER,
  description TEXT,
  created TEXT,
  last_modified TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
) WITHOUT ROWID;
`;

/** Pairs per multi-row endpoint_tags statement (2 parameters each). */
const TAG_CHUNK = 400;

/** Rows per multi-row presence statement (8 parameters each, far below SQLite's variable limit). */
const PRESENCE_CHUNK = 200;

/** The history tables builds before the presence.db split kept in inventory.db. */
const LEGACY_HISTORY_TABLES = ['host_presence_hourly', 'host_presence_transitions'] as const;
/** Rows read from inventory.db and written to presence.db per transaction during the one-time move. */
const MIGRATION_BATCH = 5000;

/** Columns added after the first schema (ALTER TABLE … ADD COLUMN when missing). */
const ADDED_COLUMNS: Array<{ table: string; name: string; ddl: string }> = [
  { table: 'endpoints', name: 'is_managed', ddl: 'is_managed INTEGER' },
  { table: 'endpoints', name: 'last_user', ddl: 'last_user TEXT' },
  { table: 'endpoints', name: 'details_error', ddl: 'details_error TEXT' },
  { table: 'inventory_state', name: 'last_full_sweep_at', ddl: 'last_full_sweep_at TEXT' },
  { table: 'inventory_state', name: 'stats', ddl: 'stats TEXT' },
  // Sort / filter keys derived at write time (see ipSortKey, versionSortKey, lastSyncMs); kept in step by repairDerivedKeys().
  { table: 'endpoints', name: 'ip_key', ddl: 'ip_key TEXT' },
  { table: 'endpoints', name: 'last_sync_ms', ddl: 'last_sync_ms INTEGER' },
  { table: 'endpoints', name: 'agent_version', ddl: 'agent_version TEXT' },
  { table: 'endpoints', name: 'agent_version_key', ddl: 'agent_version_key TEXT' },
];

/**
 * Indexes on columns ADDED_COLUMNS may have just created (so not in SCHEMA). Sort indexes only where
 * they pay for themselves: IP and last sync (also the range of the last-seen filters); name and FQDN
 * use idx_inv_name / idx_inv_fqdn. Measured over a synthetic 20,000-row index (tests/inventory/search-perf.test.ts):
 * the other keys sort a page in 10-40 ms by a scan, while an index per key doubled the sweep's
 * upsert cost (every upsert rewrites every index on the columns it sets).
 */
const ADDED_INDEXES = [
  'CREATE INDEX IF NOT EXISTS idx_inv_ip_key ON endpoints(ip_key, name_lc)',
  'CREATE INDEX IF NOT EXISTS idx_inv_last_sync_ms ON endpoints(last_sync_ms, name_lc)',
];


/**
 * ORDER BY expression per sort key. Only these fixed strings ever reach the SQL: the key is
 * looked up here, the direction is mapped to ASC/DESC in orderBy(); request input never is.
 */
const SORT_SQL: Record<HostSortKey, string> = {
  name: 'name_lc',
  fqdn: 'fqdn',
  ip: 'ip_key',
  os: 'os COLLATE NOCASE',
  group: 'group_path COLLATE NOCASE',
  user: 'last_user COLLATE NOCASE',
  online: 'is_online',
  last_seen: 'last_sync_ms',
  agent: 'agent_version_key',
  remote: 'has_remote_access',
};

type Row = Record<string, unknown>;

// ---------------------------------------------------------------- derivation

/** windows / linux / mac / other from the console's OS string (operatingSystemVersion). */
export function osFamily(os: string | null | undefined): OsFamily | null {
  if (!os) return null;
  const s = os.toLowerCase();
  if (s.includes('windows')) return 'windows';
  if (/mac ?os|os ?x|darwin|macintosh/.test(s)) return 'mac';
  if (/linux|ubuntu|debian|red ?hat|rhel|centos|suse|fedora|rocky|alma|oracle|amazon|kali|mint/.test(s)) return 'linux';
  return 'other';
}

/**
 * Lowercased search tokens for logged-in user names: the full name, the account part
 * (before `@`, after `DOMAIN\`) and its `.`/`_`/`-` separated pieces of 3+ characters.
 */
export function userTokens(names: readonly string[]): string[] {
  const out = new Set<string>();
  for (const raw of names) {
    const full = String(raw || '').trim().toLowerCase();
    if (!full) continue;
    out.add(full);
    let account = full.includes('\\') ? full.slice(full.lastIndexOf('\\') + 1) : full;
    if (account.includes('@')) account = account.slice(0, account.indexOf('@'));
    if (account) out.add(account);
    for (const part of account.split(/[._\-\s]+/)) if (part.length >= 3) out.add(part);
  }
  return [...out];
}

/** Expanded 32 hex digits of an IPv6 address (net.isIPv6 already true; zone id stripped). */
function expandIpv6(addr: string): string {
  let s = addr.toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const o = v4[1].split('.').map(Number);
    s = s.slice(0, -v4[1].length) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, tail] = s.includes('::') ? s.split('::') : [s, null];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.map(g => g.padStart(4, '0')).join('');
}

/**
 * Sort key of an IP column value (the first address when it lists several): IPv4 as '4' + 8 hex
 * digits (numeric order: 10.0.0.9 before 10.0.0.10), IPv6 as '6' + 32 hex digits, anything else
 * '9' + the lowercased text; null without a value. Plain text order of the key = IPv4, IPv6, other.
 */
export function ipSortKey(ip: string | null | undefined): string | null {
  const first = String(ip ?? '').trim().split(/[\s,;]+/)[0] ?? '';
  if (!first) return null;
  if (net.isIPv4(first)) return '4' + first.split('.').map(o => Number(o).toString(16).padStart(2, '0')).join('');
  const v6 = first.replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  if (net.isIPv6(v6)) return '6' + expandIpv6(v6);
  return '9' + first.toLowerCase();
}

/** Sort key of a version string: digit runs zero-padded to 10 (7.10 after 7.9), the rest lowercased. */
export function versionSortKey(v: string | null | undefined): string | null {
  const s = String(v ?? '').trim().toLowerCase();
  if (!s) return null;
  return s.replace(/\d+/g, d => d.replace(/^0+(?=\d)/, '').padStart(10, '0')).slice(0, 200);
}

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

function boolInt(v: unknown): number | null {
  return typeof v === 'boolean' ? (v ? 1 : 0) : null;
}

/** specifics.endpointUsers.userNames of a list row / getEntityInfo protectedEntity. */
export function recordUsers(pe: Pick<ProtectedEntityRecord, 'specifics'> | null | undefined): string[] {
  const names = pe?.specifics?.endpointUsers?.userNames;
  return Array.isArray(names) ? names.filter((n: unknown): n is string => typeof n === 'string' && n.length > 0) : [];
}

/** What the details lane stores for one row (compactDetails or the Public API mapping). */
export interface DetailsInput {
  users: string[];
  groupPath: string | null;
  data: Record<string, unknown>;
  /** Live state carried by the details answer (null/undefined = keep the stored value). */
  live?: { isOnline?: boolean | null; lastSync?: string | null; os?: string | null; ip?: string | null };
}

export interface EndpointRowInput {
  protectedEntityId: string;
  endpointId: string | null;
  name: string;
  fqdn: string | null;
  ip: string | null;
  os: string | null;
  osFamily: OsFamily | null;
  isOnline: number | null;
  lastSync: string | null;
  powerState: number | null;
  hasRemoteAccess: number | null;
  isManaged: number | null;
  users: string[];
  raw: string;
  /**
   * GravityZone tag ids of the host (specifics.gzTagIds). undefined = the source does not carry tags
   * (Public API): the stored tags stay. [] = no tags (also a console row without the field).
   */
  tagIds?: string[];
  /**
   * The source does not carry is_online / last_sync / power state / remote access in its list
   * (GravityZone Public API): keep the values the details lane stored instead of nulling them.
   */
  preserveLiveState?: boolean;
}

/** readRecordsNirvana row → typed columns (null when the row has no `_id` or name). */
export function recordToRow(pe: ProtectedEntityRecord): EndpointRowInput | null {
  if (!pe || typeof pe._id !== 'string' || !pe._id) return null;
  const s = (pe.specifics || {}) as ProtectedEntityRecord['specifics'];
  const name = str(pe.name) || str(s.dnsHostName) || str(s.fqdn);
  if (!name) return null;
  const os = str(s.operatingSystemVersion);
  return {
    protectedEntityId: pe._id,
    endpointId: str(s.endpointId),
    name,
    fqdn: str(s.fqdn)?.toLowerCase() ?? str(s.dnsHostName)?.toLowerCase() ?? null,
    ip: str(s.ip),
    os,
    osFamily: osFamily(os),
    isOnline: boolInt(s.isOnline),
    lastSync: str(s.lastSync),
    powerState: typeof s.powerState === 'number' ? s.powerState : null,
    hasRemoteAccess: boolInt(s.hasRemoteAccess),
    isManaged: boolInt(s.isManaged),
    users: recordUsers(pe),
    raw: JSON.stringify(pe),
    tagIds: recordTagIds(pe),
  };
}

/** specifics.gzTagIds of a list row: unique non-empty strings; a row without the field has no tags ([]). */
export function recordTagIds(pe: Pick<ProtectedEntityRecord, 'specifics'> | null | undefined): string[] {
  const ids = pe?.specifics?.gzTagIds;
  if (!Array.isArray(ids)) return [];
  return [...new Set(ids.filter((v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 64))];
}

function parseJson(v: unknown): Record<string, unknown> | null {
  if (typeof v !== 'string' || !v) return null;
  try {
    const p = JSON.parse(v);
    return typeof p === 'object' && p !== null && !Array.isArray(p) ? p : null;
  } catch {
    return null;
  }
}

function intBool(v: unknown): boolean | null {
  return v === null || v === undefined ? null : Number(v) === 1;
}

function numOrNull(v: unknown): number | null {
  return v === null || v === undefined ? null : Number(v);
}

function rowToHost(r: Row): InventoryHost {
  const raw = parseJson(r.raw);
  const details = parseJson(r.details);
  const detailUsers = Array.isArray(details?.users) ? (details!.users as unknown[]).filter((u): u is string => typeof u === 'string') : null;
  const users = detailUsers ?? recordUsers(raw as ProtectedEntityRecord | null);
  return {
    protectedEntityId: String(r.protected_entity_id),
    endpointId: (r.endpoint_id as string | null) ?? null,
    name: String(r.name),
    fqdn: (r.fqdn as string | null) ?? null,
    ip: (r.ip as string | null) ?? null,
    os: (r.os as string | null) ?? null,
    osFamily: (r.os_family as OsFamily | null) ?? null,
    isOnline: intBool(r.is_online),
    lastSync: (r.last_sync as string | null) ?? null,
    powerState: numOrNull(r.power_state),
    remoteAccessCapable: intBool(r.has_remote_access),
    isManaged: intBool(r.is_managed),
    groupPath: (r.group_path as string | null) ?? null,
    lastUser: (r.last_user as string | null) ?? users[0] ?? null,
    users,
    agentVersion: (r.agent_version as string | null) ?? null,
    firstSeen: String(r.first_seen),
    lastSeen: String(r.last_seen),
    detailsFetchedAt: (r.details_fetched_at as string | null) ?? null,
  };
}

function rowToState(lane: InventoryLane, r: Row | undefined): LaneState {
  return {
    lane,
    lastStartedAt: (r?.last_started_at as string | null) ?? null,
    lastFinishedAt: (r?.last_finished_at as string | null) ?? null,
    lastOkAt: (r?.last_ok_at as string | null) ?? null,
    lastError: (r?.last_error as string | null) ?? null,
    rowsSeen: numOrNull(r?.rows_seen),
    pages: numOrNull(r?.pages),
    claimOwner: (r?.claim_owner as string | null) ?? null,
    claimHeartbeatAt: (r?.claim_heartbeat_at as string | null) ?? null,
    nextRunAt: (r?.next_run_at as string | null) ?? null,
    lastFullSweepAt: (r?.last_full_sweep_at as string | null) ?? null,
    stats: parseJson(r?.stats),
  };
}

function rowToTag(r: Row): CatalogueTag {
  const type = r.type === null || r.type === undefined ? null : Number(r.type);
  return {
    id: String(r.tag_id), name: String(r.name), type, typeLabel: tagTypeLabel(type),
    description: (r.description as string | null) ?? null, created: (r.created as string | null) ?? null,
    lastModified: (r.last_modified as string | null) ?? null, firstSeen: String(r.first_seen), lastSeen: String(r.last_seen),
  };
}

function emptyUsage(): TagUsage {
  return { hosts: 0, online: 0, offline: 0, byOsFamily: { windows: 0, linux: 0, mac: 0, other: 0 } };
}

function addUsage(u: TagUsage, r: Row): void {
  const n = Number(r.n ?? 0);
  u.hosts += n;
  u.online += Number(r.online ?? 0);
  u.offline += Number(r.offline ?? 0);
  const f = (OS_FAMILIES as readonly string[]).includes(String(r.f)) ? String(r.f) as OsFamily : 'other';
  u.byOsFamily[f] += n;
}

/** Ranked search (lower = better); 9 = no match. `$q` is lowercased, `$n` its length. */
const RANK_SQL = `CASE
  WHEN protected_entity_id = $q THEN 0
  WHEN endpoint_id = $q THEN 0
  WHEN name_lc = $q THEN 1
  WHEN fqdn = $q THEN 1
  WHEN ip = $q THEN 1
  WHEN substr(name_lc, 1, $n) = $q THEN 2
  WHEN instr(name_lc, $q) > 0 THEN 3
  WHEN instr(IFNULL(fqdn, ''), $q) > 0 THEN 4
  WHEN substr(IFNULL(ip, ''), 1, $n) = $q THEN 5
  WHEN instr(' ' || IFNULL(users_tokens, ''), ' ' || $q) > 0 THEN 6
  ELSE 9 END`;

function matchedBy(rank: number, r: Row, q: string): InventoryMatch {
  switch (rank) {
    case 0: return r.endpoint_id === q && r.protected_entity_id !== q ? 'endpointId' : 'protectedEntityId';
    case 1: return r.name_lc === q || r.fqdn === q ? 'exact' : 'ip';
    case 2: return 'prefix';
    case 3: return 'substring';
    case 4: return 'fqdn';
    case 5: return 'ip';
    default: return 'user';
  }
}

export class InventoryStore {
  private db: sqlite3.Database;
  readonly ready: Promise<void>;
  private txChain: Promise<unknown> = Promise.resolve();
  /** PRESENCE_ENABLED / PRESENCE_TRANSITIONS_PER_HOST / PRESENCE_TIMEZONE (overridable for tests). */
  readonly presenceConfig: PresenceConfig;
  /** Presence history (buckets + transitions) in its own file (PRESENCE_DB_PATH). */
  readonly history: PresenceHistoryStore;
  /**
   * Resolves once the history file is usable for writes: open, and the one-time move out of
   * inventory.db finished (or failed / was not needed). Never rejects. The host index does not wait
   * for it (`ready` is independent); only history writes do, so a long move never blocks the Hosts list.
   */
  readonly historyReady: Promise<void>;
  /** Legacy history tables still in inventory.db: reads use them until the move has finished. */
  private legacyHistory = false;
  private migrationState: PresenceHistoryStatus['migration'] = 'none';
  private migrationError: string | null = null;
  private readonly ownsHistory: boolean;

  constructor(readonly dbPath: string, opts: { presence?: Partial<PresenceConfig>; presenceDbPath?: string; history?: PresenceHistoryStore } = {}) {
    this.presenceConfig = { ...readPresenceConfig(), ...(opts.presence || {}) };
    if (dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(dbPath));
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new sqlite3.Database(dbPath);
    this.ready = new Promise<void>((resolve, reject) => {
      this.db.exec(SCHEMA, err => (err ? reject(err) : resolve()));
    }).then(() => this.migrate());
    this.ownsHistory = !opts.history;
    // An in-memory index (tests, the dashboard harness) keeps its history in memory too.
    this.history = opts.history ?? new PresenceHistoryStore(opts.presenceDbPath ?? (dbPath === ':memory:' ? ':memory:' : defaultPresenceDbPath()));
    this.historyReady = this.ready.then(() => this.migratePresenceHistory()).catch(e => {
      this.migrationState = 'failed';
      this.migrationError = e instanceof Error ? e.message : String(e);
      console.error(`⚠️ [presence] moving the presence history from ${this.dbPath} to ${this.history.dbPath} failed: ${this.migrationError}; it is retried on the next start, the old rows stay in ${this.dbPath} until then`);
    });
  }

  /**
   * One-time move of the presence history out of inventory.db (builds before the presence.db split):
   *  1. copy host_presence_hourly / host_presence_transitions in keyset batches of MIGRATION_BATCH rows,
   *     one transaction on presence.db per batch. Buckets INSERT OR IGNORE by their primary key;
   *     transitions only when presence.db has no identical (host, at, online) row, in rowid order (so
   *     "newest first" ties keep their order; no rowid is carried over, nothing can collide with one).
   *  2. drop history of hosts neither the index nor the state table knows (a prune that ran while an
   *     earlier, interrupted copy had already copied the host).
   *  3. DROP both old tables in one inventory.db transaction; then note the move in presence_meta
   *     (informational: the Status page, nothing depends on it).
   * Idempotent: whatever interrupts 1 or 2, the old tables are still there and the next start copies
   * again, skipping rows already copied. Once 3 committed there is nothing left to move. Nothing in this
   * process writes the history until this has finished (writeHistory awaits historyReady), so a copy
   * never meets newer samples of the same bucket. Reads keep using the old tables until the DROP.
   * Not guarded against a SECOND process still on an older build writing the old tables during the copy
   * (its writes after a batch was read would be lost): the stack runs one replica, stopped before the new one starts.
   */
  private async migratePresenceHistory(): Promise<void> {
    const have = new Set((await this.all(`SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${LEGACY_HISTORY_TABLES.map(() => '?').join(',')})`,
      [...LEGACY_HISTORY_TABLES])).map(r => String(r.name)));
    await this.history.ready;
    if (have.size === 0) return;
    this.legacyHistory = true;
    if (!this.history.available) {
      this.migrationState = 'failed';
      this.migrationError = `presence history database not available: ${this.history.error}`;
      console.error(`⚠️ [presence] presence history left in ${this.dbPath}: ${this.migrationError}; stored stats stay readable, nothing new is recorded`);
      return;
    }
    this.migrationState = 'pending';
    const t0 = Date.now();
    let buckets = 0;
    let transitions = 0;
    // Several seconds for tens of thousands of hosts x 168 buckets + 40 transitions (measured): say it is running.
    console.log(`[presence] moving the presence history from ${this.dbPath} to ${this.history.dbPath} in the background (the host index is not blocked; new presence samples wait until it is done)`);
    if (have.has('host_presence_hourly')) {
      let after: [string, number, number] = ['', -1, -1];
      for (;;) {
        const rows = await this.all(`SELECT protected_entity_id, dow, hour, online_samples, total_samples, last_sample_at FROM host_presence_hourly
          WHERE (protected_entity_id, dow, hour) > (?, ?, ?) ORDER BY protected_entity_id, dow, hour LIMIT ?`, [...after, MIGRATION_BATCH]);
        if (rows.length === 0) break;
        await this.history.importHourly(rows.map((r): LegacyHourlyRow => ({
          peId: String(r.protected_entity_id), dow: Number(r.dow), hour: Number(r.hour), online: Number(r.online_samples),
          total: Number(r.total_samples), lastSampleAt: (r.last_sample_at as string | null) ?? null,
        })));
        buckets += rows.length;
        const last = rows[rows.length - 1];
        after = [String(last.protected_entity_id), Number(last.dow), Number(last.hour)];
        if (rows.length < MIGRATION_BATCH) break;
      }
    }
    if (have.has('host_presence_transitions')) {
      let after = 0;
      for (;;) {
        const rows = await this.all(`SELECT rowid AS rid, protected_entity_id, at, online FROM host_presence_transitions
          WHERE rowid > ? ORDER BY rowid LIMIT ?`, [after, MIGRATION_BATCH]);
        if (rows.length === 0) break;
        await this.history.importTransitions(rows.map((r): LegacyTransitionRow => ({
          peId: String(r.protected_entity_id), at: String(r.at), online: Number(r.online),
        })));
        transitions += rows.length;
        after = Number(rows[rows.length - 1].rid);
        if (rows.length < MIGRATION_BATCH) break;
      }
    }
    const known = new Set((await this.all(`SELECT protected_entity_id FROM endpoints UNION SELECT protected_entity_id FROM host_presence_state`))
      .map(r => String(r.protected_entity_id)));
    const orphans = (await this.history.hostIds()).filter(id => !known.has(id));
    if (orphans.length > 0) await this.history.deleteHosts(orphans);
    // Reads switch to presence.db before the tables go (no window in which neither has the rows).
    this.legacyHistory = false;
    await this.tx(async () => {
      for (const t of LEGACY_HISTORY_TABLES) await this.run(`DROP TABLE IF EXISTS ${t}`);
    });
    const ms = Date.now() - t0;
    await this.history.markMigrated({ at: new Date().toISOString(), buckets, transitions, ms }).catch(e => console.error(`[presence] noting the finished move in ${this.history.dbPath} failed: ${e instanceof Error ? e.message : String(e)}`));
    this.migrationState = 'done';
    console.log(`[presence] presence history moved from ${this.dbPath} to ${this.history.dbPath}: ${buckets} bucket rows, ${transitions} transitions in ${ms} ms`
      + (orphans.length ? ` (history of ${orphans.length} host(s) no longer in the index dropped)` : ''));
  }

  private async migrate(): Promise<void> {
    // Another process may hold the file during a sweep: wait instead of failing with SQLITE_BUSY.
    await this.run('PRAGMA busy_timeout = 5000');
    for (const table of ['endpoints', 'inventory_state']) {
      const have = new Set((await this.all(`PRAGMA table_info(${table})`)).map(c => String(c.name)));
      for (const col of ADDED_COLUMNS.filter(c => c.table === table)) {
        if (have.has(col.name)) continue;
        // A second replica starting at the same time may have added it between the check and here.
        await this.run(`ALTER TABLE ${table} ADD COLUMN ${col.ddl}`).catch((e: Error) => {
          if (!/duplicate column name/i.test(e.message)) throw e;
        });
      }
    }
    for (const sql of ADDED_INDEXES) await this.run(sql);
    await this.repairKeys();
    await this.backfillTags();
    for (const lane of INVENTORY_LANES) {
      await this.run('INSERT OR IGNORE INTO inventory_state (lane) VALUES (?)', [lane]);
    }
  }

  /**
   * endpoint_tags of an index written before the table existed: the stored list records already carry
   * specifics.gzTagIds, so the Tags page works right after the upgrade instead of after the next sweep.
   * Runs only while the table is empty (one scan of `raw`; a fleet without any tag repeats it per start).
   */
  private async backfillTags(): Promise<void> {
    const any = await this.get('SELECT 1 AS x FROM endpoint_tags LIMIT 1');
    if (any) return;
    await this.tx(async () => {
      await this.run(`INSERT OR IGNORE INTO endpoint_tags (protected_entity_id, tag_id)
        SELECT e.protected_entity_id, j.value FROM endpoints e, json_each(e.raw, '$.specifics.gzTagIds') j
        WHERE json_valid(e.raw) AND json_type(e.raw, '$.specifics.gzTagIds') = 'array'
          AND j.type = 'text' AND length(j.value) BETWEEN 1 AND 64`);
    });
  }

  /** Agent last sync as epoch ms (offset-less console times read in the presence last-sync zone). */
  private lastSyncMs(v: string | null | undefined): number | null {
    return parseConsoleTime(v ?? null, lastSyncZone(this.presenceConfig));
  }

  /**
   * Bring ip_key / last_sync_ms / agent_version(_key) in line with ip / last_sync / details where they
   * differ: rows written before those columns existed, and rows a replica on an older build updated
   * since (it writes the source columns only). Runs at start and after every endpoints sweep; reads
   * the index columns once (no JSON parse in JS) and updates only the rows that are off. Returns the count.
   */
  async repairDerivedKeys(): Promise<number> {
    await this.ready;
    return this.repairKeys();
  }

  private async repairKeys(): Promise<number> {
    const rows = await this.all(`SELECT protected_entity_id, ip, ip_key, last_sync, last_sync_ms, agent_version, agent_version_key,
      CASE WHEN json_valid(details) THEN json_extract(details, '$.agentVersion') END AS details_agent FROM endpoints`);
    const fix: unknown[][] = [];
    for (const r of rows) {
      const ipKey = ipSortKey(r.ip as string | null);
      const syncMs = this.lastSyncMs(r.last_sync as string | null);
      const agent = r.details_agent === undefined || r.details_agent === null ? (r.agent_version as string | null) ?? null : str(r.details_agent);
      const agentKey = versionSortKey(agent);
      const storedMs = r.last_sync_ms === null || r.last_sync_ms === undefined ? null : Number(r.last_sync_ms);
      if (ipKey !== (r.ip_key ?? null) || syncMs !== storedMs || agent !== (r.agent_version ?? null) || agentKey !== (r.agent_version_key ?? null)) {
        fix.push([ipKey, syncMs, agent, agentKey, r.protected_entity_id]);
      }
    }
    if (fix.length === 0) return 0;
    await this.tx(async () => {
      for (const f of fix) {
        await this.run('UPDATE endpoints SET ip_key = ?, last_sync_ms = ?, agent_version = ?, agent_version_key = ? WHERE protected_entity_id = ?', f);
      }
    });
    return fix.length;
  }

  private run(sql: string, params: unknown = []): Promise<{ changes: number }> {
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (this: sqlite3.RunResult, err: Error | null) {
        if (err) reject(err);
        else resolve({ changes: this.changes });
      });
    });
  }

  private all(sql: string, params: unknown = []): Promise<Row[]> {
    return new Promise((resolve, reject) => {
      this.db.all(sql, params, (err: Error | null, rows: Row[]) => (err ? reject(err) : resolve(rows || [])));
    });
  }

  private async get(sql: string, params: unknown = []): Promise<Row | undefined> {
    return (await this.all(sql, params))[0];
  }

  /**
   * Every write on this connection runs through one queue: a transaction is one queued
   * unit, so a single-statement write (claim, heartbeat, release, …) can never land in
   * the middle of another caller's open transaction (and be rolled back with it).
   */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.txChain.then(fn);
    this.txChain = next.catch(() => undefined);
    return next;
  }

  /** Single-statement write, queued behind any open transaction. */
  private write(sql: string, params: unknown = []): Promise<{ changes: number }> {
    return this.exclusive(() => this.run(sql, params));
  }

  /** One transaction at a time on this connection (BEGIN cannot nest). */
  private tx<T>(fn: () => Promise<T>): Promise<T> {
    return this.exclusive(async () => {
      await this.run('BEGIN IMMEDIATE');
      try {
        const out = await fn();
        await this.run('COMMIT');
        return out;
      } catch (e) {
        await this.run('ROLLBACK').catch(() => undefined);
        throw e;
      }
    });
  }

  private async writeUsers(peId: string, names: string[]): Promise<string> {
    const tokens = userTokens(names);
    await this.run('DELETE FROM endpoint_users WHERE protected_entity_id = ?', [peId]);
    for (const t of tokens) {
      await this.run('INSERT OR IGNORE INTO endpoint_users (token, protected_entity_id) VALUES (?, ?)', [t, peId]);
    }
    return tokens.join(' ');
  }

  // ---------------------------------------------------------------- writes

  /**
   * Upsert one page of list records, stamping `last_seen = seenAt` (the sweep start).
   * Rows already backfilled by the details lane keep their details-derived users.
   * Returns the number of rows written.
   */
  async upsertRecords(records: ProtectedEntityRecord[], seenAt: string, readAt?: string): Promise<number> {
    return this.upsertRows(records.map(recordToRow), seenAt, readAt);
  }

  /**
   * upsertRecords for rows already mapped by the source (null entries are skipped). `readAt` = when
   * the page was read (default seenAt): the latest instant an agent sync on it can truthfully carry.
   */
  async upsertRows(input: Array<EndpointRowInput | null>, seenAt: string, readAt?: string): Promise<number> {
    await this.ready;
    const rows = input.filter((r): r is EndpointRowInput => r !== null);
    if (rows.length === 0) return 0;
    let history: PresenceHistoryBatch | null = null;
    const written = await this.tx(async () => {
      for (const r of rows) {
        const prev = await this.get('SELECT details_fetched_at, details_error FROM endpoints WHERE protected_entity_id = ?', [r.protectedEntityId]);
        const keepDetailUsers = !!prev?.details_fetched_at && !prev?.details_error;
        await this.run(`
          INSERT INTO endpoints (protected_entity_id, endpoint_id, name, name_lc, fqdn, ip, ip_key, os, os_family, is_online,
            last_sync, last_sync_ms, power_state, has_remote_access, is_managed, raw, first_seen, last_seen, last_user)
          VALUES ($pe, $ep, $name, $nameLc, $fqdn, $ip, $ipKey, $os, $fam, $online, $sync, $syncMs, $power, $remote, $managed, $raw, $seen, $seen, $user)
          ON CONFLICT(protected_entity_id) DO UPDATE SET
            endpoint_id = excluded.endpoint_id, name = excluded.name, name_lc = excluded.name_lc,
            fqdn = excluded.fqdn,${r.preserveLiveState
    ? ' ip = COALESCE(excluded.ip, ip), ip_key = CASE WHEN excluded.ip IS NULL THEN ip_key ELSE excluded.ip_key END,'
    : ' ip = excluded.ip, ip_key = excluded.ip_key, os = excluded.os, os_family = excluded.os_family,'}
            ${r.preserveLiveState
    ? `is_online = COALESCE(excluded.is_online, is_online), last_sync = COALESCE(excluded.last_sync, last_sync),
            last_sync_ms = CASE WHEN excluded.last_sync IS NULL THEN last_sync_ms ELSE excluded.last_sync_ms END,
            power_state = COALESCE(excluded.power_state, power_state), has_remote_access = COALESCE(excluded.has_remote_access, has_remote_access),
            os = COALESCE(excluded.os, os), os_family = COALESCE(excluded.os_family, os_family),`
    : `is_online = excluded.is_online, last_sync = excluded.last_sync, last_sync_ms = excluded.last_sync_ms,
            power_state = excluded.power_state, has_remote_access = excluded.has_remote_access,`}
            is_managed = excluded.is_managed,
            raw = excluded.raw, last_seen = excluded.last_seen
            ${keepDetailUsers ? '' : ', last_user = excluded.last_user'}`, {
          $pe: r.protectedEntityId, $ep: r.endpointId, $name: r.name, $nameLc: r.name.toLowerCase(),
          $fqdn: r.fqdn, $ip: r.ip, $ipKey: ipSortKey(r.ip), $os: r.os, $fam: r.osFamily, $online: r.isOnline,
          $sync: r.lastSync, $syncMs: this.lastSyncMs(r.lastSync),
          $power: r.powerState, $remote: r.hasRemoteAccess, $managed: r.isManaged, $raw: r.raw,
          $seen: seenAt, $user: r.users[0] ?? null,
        });
        if (!keepDetailUsers) {
          const tokens = await this.writeUsers(r.protectedEntityId, r.users);
          await this.run('UPDATE endpoints SET users_tokens = ? WHERE protected_entity_id = ?', [tokens || null, r.protectedEntityId]);
        }
      }
      await this.writeTags(rows);
      if (this.presenceConfig.enabled) history = await this.recordPresence(rows, seenAt, readAt);
      return rows.length;
    });
    if (history) await this.writeHistory(history);
    return written;
  }

  /**
   * endpoint_tags for a page (inside its transaction): per host the difference between the stored tag ids
   * and the row's, so an unchanged fleet costs one read per chunk and no write. Rows without `tagIds`
   * (a source that carries no tags) are left alone. A host listed twice on one page keeps its last row's tags.
   */
  private async writeTags(rows: EndpointRowInput[]): Promise<void> {
    const want = new Map<string, Set<string>>();
    for (const r of rows) if (r.tagIds !== undefined) want.set(r.protectedEntityId, new Set(r.tagIds));
    if (want.size === 0) return;
    const ids = [...want.keys()];
    const del: string[] = [];
    const add: string[] = [];
    for (let i = 0; i < ids.length; i += PRESENCE_CHUNK) {
      const chunk = ids.slice(i, i + PRESENCE_CHUNK);
      const have = new Map<string, Set<string>>();
      for (const r of await this.all(`SELECT protected_entity_id, tag_id FROM endpoint_tags WHERE protected_entity_id IN (${chunk.map(() => '?').join(',')})`, chunk)) {
        const pe = String(r.protected_entity_id);
        let set = have.get(pe);
        if (!set) { set = new Set(); have.set(pe, set); }
        set.add(String(r.tag_id));
      }
      for (const pe of chunk) {
        const w = want.get(pe)!;
        const h = have.get(pe) ?? new Set<string>();
        for (const t of h) if (!w.has(t)) del.push(pe, t);
        for (const t of w) if (!h.has(t)) add.push(pe, t);
      }
    }
    for (let i = 0; i < del.length; i += TAG_CHUNK * 2) {
      const part = del.slice(i, i + TAG_CHUNK * 2);
      await this.run(`DELETE FROM endpoint_tags WHERE (protected_entity_id, tag_id) IN (VALUES ${Array.from({ length: part.length / 2 }, () => '(?, ?)').join(',')})`, part);
    }
    for (let i = 0; i < add.length; i += TAG_CHUNK * 2) {
      const part = add.slice(i, i + TAG_CHUNK * 2);
      await this.run(`INSERT OR IGNORE INTO endpoint_tags (protected_entity_id, tag_id) VALUES ${Array.from({ length: part.length / 2 }, () => '(?, ?)').join(',')}`, part);
    }
  }

  /**
   * Store one complete or partial read of the tag catalogue (the tags lane), one transaction: every tag is
   * upserted with last_seen = `seenAt`; `complete` (every page read, the count matched) also deletes the
   * tags the read did not list. Returns the counts.
   */
  async saveTagCatalogue(tags: TagInput[], seenAt: string, complete: boolean): Promise<{ upserted: number; removed: number }> {
    await this.ready;
    return this.tx(async () => {
      let upserted = 0;
      for (const t of tags) {
        if (!t.id) continue;
        await this.run(`INSERT INTO gz_tags (tag_id, name, name_lc, type, description, created, last_modified, first_seen, last_seen)
          VALUES ($id, $name, $lc, $type, $desc, $created, $mod, $seen, $seen)
          ON CONFLICT(tag_id) DO UPDATE SET name = excluded.name, name_lc = excluded.name_lc, type = excluded.type,
            description = excluded.description, created = excluded.created, last_modified = excluded.last_modified, last_seen = excluded.last_seen`, {
          $id: t.id, $name: t.name, $lc: t.name.toLowerCase(), $type: t.type, $desc: t.description, $created: t.created, $mod: t.lastModified, $seen: seenAt,
        });
        upserted++;
      }
      const removed = complete ? (await this.run('DELETE FROM gz_tags WHERE last_seen < ?', [seenAt])).changes : 0;
      return { upserted, removed };
    });
  }

  /**
   * Write a sweep page's / observation batch's presence history to presence.db, AFTER the inventory
   * transaction (endpoint rows + host_presence_state) has committed. The two files cannot share one
   * transaction, so the order decides what a crash or a failed history write in between leaves:
   *  - state first (this order): the state already counts the sample / flip, the history misses one
   *    bucket sample and at most one transition row. The next sample compares against the committed
   *    state, so nothing is recorded twice; a lost sample only thins the weekday-hour ratio a little.
   *  - history first would, when the inventory transaction then fails (SQLITE_BUSY, crash), leave the
   *    old state behind: the next attempt of the same page records the same bucket sample and the same
   *    flip again (double counts), which is worse than a missing one.
   * A failed history write is logged ([presence]) and never fails the sweep or the presence lane.
   */
  private async writeHistory(batch: PresenceHistoryBatch): Promise<void> {
    await this.historyReady;
    if (this.migrationState === 'failed' || this.legacyHistory) return; // not moved yet: write nothing rather than into a half-moved file
    try {
      await this.history.write(batch);
    } catch (e) {
      console.error(`[presence] recording presence history in ${this.history.dbPath} failed (${batch.hourly.length} samples, ${batch.transitions.length} transitions lost): ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /**
   * One presence sample per host for this sweep (inside the page's transaction): rows with an
   * online flag only, each host once per `seenAt` (a host listed twice by a drifting walk is
   * not sampled twice). In inventory.db: one state read and one multi-row state upsert per chunk.
   * Returns the history the caller writes to presence.db after the commit (writeHistory): the
   * bucket samples, the transitions of hosts that flipped and the hosts past PRESENCE_TRANSITIONS_PER_HOST.
   *
   * The row's agent last sync (lastSync) sharpens offline observations (presence.ts
   * lastSyncEffect): last online time, the offline transition's time, missed online episodes.
   * It never adds bucket samples: buckets hold exactly one sample per host per sweep, taken at the
   * sweep time, so each weekday-hour ratio is an unbiased "how often was it online at this hour".
   * A lastSync-derived "online" would only ever add online samples (a sync is never evidence of
   * being offline), at hours chosen by the agent's sync timer rather than by the sweep, and would
   * double count hours a sweep already sampled; the ratios would drift upwards.
   */
  private async recordPresence(rows: EndpointRowInput[], seenAt: string, readAt?: string): Promise<PresenceHistoryBatch | null> {
    const seenMs = Date.parse(seenAt);
    if (!Number.isFinite(seenMs)) return null;
    const readMs = readAt !== undefined && Number.isFinite(Date.parse(readAt)) ? Math.max(Date.parse(readAt), seenMs) : seenMs;
    const obs = new Map<string, { online: boolean; lastSync: string | null }>();
    for (const r of rows) if (r.isOnline === 0 || r.isOnline === 1) obs.set(r.protectedEntityId, { online: r.isOnline === 1, lastSync: r.lastSync });
    if (obs.size === 0) return null;
    const lsZone = lastSyncZone(this.presenceConfig);
    const { dow, hour } = bucketOf(seenMs, this.presenceConfig.timeZone);
    const cap = this.presenceConfig.transitionsPerHost;
    const batch: PresenceHistoryBatch = { hourly: [], transitions: [], trim: [], cap };
    const ids = [...obs.keys()];
    for (let i = 0; i < ids.length; i += PRESENCE_CHUNK) {
      const chunk = ids.slice(i, i + PRESENCE_CHUNK);
      const prev = new Map((await this.all(`SELECT * FROM host_presence_state WHERE protected_entity_id IN (${chunk.map(() => '?').join(',')})`, chunk))
        .map(r => [String(r.protected_entity_id), r]));
      const state: unknown[] = [];
      let n = 0;
      for (const id of chunk) {
        const { online, lastSync } = obs.get(id)!;
        const p = prev.get(id);
        if (p && p.last_sample_at === seenAt) continue;
        n++;
        if (p && typeof p.last_sample_at === 'string' && p.last_sample_at > seenAt) {
          // A targeted observation (presence lane) is newer than this sweep page's start: the
          // bucket still gets the sweep's sample, the current state and transitions stay as they are.
          batch.hourly.push([id, dow, hour, online ? 1 : 0, seenAt]);
          state.push(id, p.first_seen_at ?? seenAt, p.last_sample_at, p.last_state ?? null, p.last_online_at ?? null,
            p.last_offline_at ?? null, Number(p.samples ?? 0) + 1, Number(p.transitions ?? 0));
          continue;
        }
        const flipped = !p || p.last_state === null || (Number(p.last_state) === 1) !== online;
        const eff = lastSyncEffect(priorOf(p), online, seenMs, online ? null : validLastSync(lastSync, seenMs, lsZone, readMs));
        let transitions = Number(p?.transitions ?? 0);
        if (flipped || eff.missedEpisode) {
          batch.transitions.push([id, eff.offlineAtMs !== null ? new Date(eff.offlineAtMs).toISOString() : seenAt, online ? 1 : 0]);
          transitions++;
        }
        // Also trims hosts left above a lowered PRESENCE_TRANSITIONS_PER_HOST on their next sample.
        if (transitions > cap) { batch.trim.push(id); transitions = cap; }
        batch.hourly.push([id, dow, hour, online ? 1 : 0, seenAt]);
        state.push(id, (p?.first_seen_at as string | undefined) ?? seenAt, seenAt, online ? 1 : 0,
          online ? seenAt : eff.lastOnlineMs !== null ? new Date(eff.lastOnlineMs).toISOString() : (p?.last_online_at ?? null),
          online ? (p?.last_offline_at ?? null) : seenAt,
          Number(p?.samples ?? 0) + 1, transitions);
      }
      if (n === 0) continue;
      await this.run(`INSERT INTO host_presence_state (protected_entity_id, first_seen_at, last_sample_at, last_state,
          last_online_at, last_offline_at, samples, transitions)
        VALUES ${Array.from({ length: n }, () => '(?, ?, ?, ?, ?, ?, ?, ?)').join(',')}
        ON CONFLICT(protected_entity_id) DO UPDATE SET last_sample_at = excluded.last_sample_at, last_state = excluded.last_state,
          last_online_at = excluded.last_online_at, last_offline_at = excluded.last_offline_at,
          samples = excluded.samples, transitions = excluded.transitions`, state);
    }
    return batch;
  }

  /**
   * Targeted live observations (presence lane: getEntityInfo for hosts with waiting requests).
   * Updates the row's online flag (and last sync when given) and, when presence is enabled, the
   * host's presence state (inventory.db) + transitions (presence.db, after the commit). The weekday-hour buckets are NOT touched: these hosts are
   * sampled because they are offline more than usual, which would bias their uptime pattern; the
   * buckets stay uniform full-sweep samples. The answer's lastSync sharpens offline observations
   * the same way as in a sweep (presence.ts lastSyncEffect). Returns the number of index rows updated.
   */
  async recordObservations(obs: Array<{ protectedEntityId: string; online: boolean; lastSync?: string | null }>, at: string): Promise<number> {
    await this.ready;
    if (obs.length === 0) return 0;
    const atMs = Date.parse(at);
    const lsZone = lastSyncZone(this.presenceConfig);
    const cap = this.presenceConfig.transitionsPerHost;
    const history: PresenceHistoryBatch = { hourly: [], transitions: [], trim: [], cap };
    const updated = await this.tx(async () => {
      let updated = 0;
      for (const o of obs) {
        updated += (await this.run(`UPDATE endpoints SET is_online = $online, last_sync = COALESCE($sync, last_sync),
          last_sync_ms = CASE WHEN $sync IS NULL THEN last_sync_ms ELSE $syncMs END WHERE protected_entity_id = $pe`,
        { $online: o.online ? 1 : 0, $sync: o.lastSync ?? null, $syncMs: this.lastSyncMs(o.lastSync), $pe: o.protectedEntityId })).changes;
        if (!this.presenceConfig.enabled) continue;
        const p = await this.get('SELECT * FROM host_presence_state WHERE protected_entity_id = ?', [o.protectedEntityId]);
        if (p && typeof p.last_sample_at === 'string' && p.last_sample_at >= at) continue;
        const flipped = !p || p.last_state === null || (Number(p.last_state) === 1) !== o.online;
        const eff = lastSyncEffect(priorOf(p), o.online, atMs, o.online ? null : validLastSync(o.lastSync, atMs, lsZone));
        let transitions = Number(p?.transitions ?? 0);
        if (flipped || eff.missedEpisode) {
          history.transitions.push([o.protectedEntityId, eff.offlineAtMs !== null ? new Date(eff.offlineAtMs).toISOString() : at, o.online ? 1 : 0]);
          transitions++;
          if (transitions > cap) {
            history.trim.push(o.protectedEntityId);
            transitions = cap;
          }
        }
        await this.run(`INSERT INTO host_presence_state (protected_entity_id, first_seen_at, last_sample_at, last_state,
            last_online_at, last_offline_at, samples, transitions)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(protected_entity_id) DO UPDATE SET last_sample_at = excluded.last_sample_at, last_state = excluded.last_state,
            last_online_at = excluded.last_online_at, last_offline_at = excluded.last_offline_at, transitions = excluded.transitions`,
        [o.protectedEntityId, (p?.first_seen_at as string | undefined) ?? at, at, o.online ? 1 : 0,
          o.online ? at : eff.lastOnlineMs !== null ? new Date(eff.lastOnlineMs).toISOString() : (p?.last_online_at ?? null),
          o.online ? (p?.last_offline_at ?? null) : at,
          Number(p?.samples ?? 0), transitions]);
      }
      return updated;
    });
    // History after the state commit: same order and reasoning as upsertRows (writeHistory).
    if (history.transitions.length > 0) await this.writeHistory(history);
    return updated;
  }

  /** Mark existing rows as listed by this sweep without changing them (items the source could not map). */
  async touchSeen(ids: string[], seenAt: string): Promise<void> {
    await this.ready;
    if (ids.length === 0) return;
    await this.tx(async () => {
      for (const id of ids) await this.run('UPDATE endpoints SET last_seen = ? WHERE protected_entity_id = ?', [seenAt, id]);
    });
  }

  /** Delete rows the sweep did not list (last_seen older than `seenBefore`). Returns the count. */
  async deleteNotSeenSince(seenBefore: string): Promise<number> {
    await this.ready;
    let gone: string[] = [];
    const deleted = await this.tx(async () => {
      gone = (await this.all('SELECT protected_entity_id FROM endpoints WHERE last_seen < ?', [seenBefore])).map(r => String(r.protected_entity_id));
      await this.run(`DELETE FROM endpoint_users WHERE protected_entity_id IN
        (SELECT protected_entity_id FROM endpoints WHERE last_seen < ?)`, [seenBefore]);
      await this.run(`DELETE FROM host_presence_state WHERE protected_entity_id IN (SELECT protected_entity_id FROM endpoints WHERE last_seen < ?)`, [seenBefore]);
      await this.run(`DELETE FROM endpoint_tags WHERE protected_entity_id IN (SELECT protected_entity_id FROM endpoints WHERE last_seen < ?)`, [seenBefore]);
      if (this.legacyHistory) {
        // History not moved out yet (move running, or presence.db unavailable): prune the old tables too.
        for (const t of LEGACY_HISTORY_TABLES) {
          await this.run(`DELETE FROM ${t} WHERE protected_entity_id IN (SELECT protected_entity_id FROM endpoints WHERE last_seen < ?)`, [seenBefore]);
        }
      }
      return (await this.run('DELETE FROM endpoints WHERE last_seen < ?', [seenBefore])).changes;
    });
    // Their presence history goes after the commit (other file). A crash in between leaves history rows
    // of hosts the index no longer has (never read: reads go by index id; a host that returns with the same
    // id picks its old history up again), never the other way round (history gone, host still indexed).
    if (gone.length > 0) {
      await this.historyReady;
      if (!this.legacyHistory) {
        await this.history.deleteHosts(gone).catch(e => console.error(`[presence] deleting the presence history of ${gone.length} pruned host(s) failed: ${e instanceof Error ? e.message : String(e)}`));
      }
    }
    return deleted;
  }

  /** Store a details backfill result (compact getEntityInfo subset) and rebuild the user tokens. */
  async saveDetails(peId: string, details: DetailsInput, at: string): Promise<boolean> {
    await this.ready;
    return this.tx(async () => {
      const exists = await this.get('SELECT 1 AS x FROM endpoints WHERE protected_entity_id = ?', [peId]);
      if (!exists) return false;
      const live = details.live;
      if (live) {
        // Sources whose list carries no live state (Public API) report it with the details.
        await this.run(`UPDATE endpoints SET is_online = COALESCE($online, is_online), last_sync = COALESCE($sync, last_sync),
          last_sync_ms = CASE WHEN $sync IS NULL THEN last_sync_ms ELSE $syncMs END,
          os = COALESCE($os, os), os_family = COALESCE($fam, os_family), ip = COALESCE($ip, ip),
          ip_key = CASE WHEN $ip IS NULL THEN ip_key ELSE $ipKey END WHERE protected_entity_id = $pe`, {
          $online: live.isOnline === undefined || live.isOnline === null ? null : live.isOnline ? 1 : 0,
          $sync: live.lastSync ?? null, $syncMs: this.lastSyncMs(live.lastSync),
          $os: live.os ?? null, $fam: live.os ? osFamily(live.os) : null, $ip: live.ip ?? null, $ipKey: ipSortKey(live.ip), $pe: peId,
        });
      }
      const tokens = await this.writeUsers(peId, details.users);
      const agent = str(details.data.agentVersion);
      await this.run(`UPDATE endpoints SET details = ?, details_fetched_at = ?, details_error = NULL,
        group_path = COALESCE(?, group_path), users_tokens = ?, last_user = ?, agent_version = ?, agent_version_key = ? WHERE protected_entity_id = ?`,
      [JSON.stringify({ ...details.data, users: details.users }), at, details.groupPath, tokens || null, details.users[0] ?? null,
        agent, versionSortKey(agent), peId]);
      return true;
    });
  }

  /** Record a details failure (the row is retried after the TTL, not on every sync). */
  async markDetailsFailed(peId: string, error: string, at: string): Promise<void> {
    await this.ready;
    await this.write('UPDATE endpoints SET details_fetched_at = ?, details_error = ? WHERE protected_entity_id = ?', [at, error.slice(0, 500), peId]);
  }

  // ---------------------------------------------------------------- reads

  /** Rows for the details lane: never fetched first, then the oldest past `staleBefore`. */
  async dueForDetails(limit: number, staleBefore: string): Promise<Array<{ protectedEntityId: string; endpointId: string | null; name: string }>> {
    await this.ready;
    const rows = await this.all(`SELECT protected_entity_id, endpoint_id, name FROM endpoints
      WHERE details_fetched_at IS NULL OR details_fetched_at < ?
      ORDER BY details_fetched_at IS NOT NULL, details_fetched_at, name_lc LIMIT ?`, [staleBefore, limit]);
    return rows.map(r => ({ protectedEntityId: String(r.protected_entity_id), endpointId: (r.endpoint_id as string | null) ?? null, name: String(r.name) }));
  }

  /**
   * WHERE terms + parameters of a search. Every term is a fixed string; filter values only ever
   * travel as bound parameters. `omit` leaves a facet's own dimension out (facets()).
   */
  private searchWhere(f: SearchFilter, omit: ReadonlySet<FacetDim> = new Set()): { where: string[]; params: Record<string, unknown>; q: string } {
    const q = (f.q || '').trim().toLowerCase();
    const where: string[] = [];
    const params: Record<string, unknown> = {};
    if (!omit.has('state')) {
      if (f.online === true || f.online === false) {
        where.push('is_online = $online');
        params.$online = f.online ? 1 : 0;
      }
      if (f.state === 'online') where.push('is_online = 1');
      else if (f.state === 'offline') where.push('is_online = 0');
      else if (f.state === 'unknown') where.push('is_online IS NULL');
    }
    if (f.os && !omit.has('os')) {
      where.push(f.os === 'other' ? "(os_family = 'other' OR os_family IS NULL)" : 'os_family = $os');
      if (f.os !== 'other') params.$os = f.os;
    }
    const now = f.now ?? Date.now();
    if (typeof f.seenWithinMs === 'number' && Number.isFinite(f.seenWithinMs)) {
      where.push('last_sync_ms >= $seenAfter');
      params.$seenAfter = now - f.seenWithinMs;
    }
    if (typeof f.notSeenForMs === 'number' && Number.isFinite(f.notSeenForMs)) {
      where.push('last_sync_ms < $seenBefore');
      params.$seenBefore = now - f.notSeenForMs;
    }
    if (f.details === 'ok') where.push('details_fetched_at IS NOT NULL AND details_error IS NULL');
    else if (f.details === 'failed') where.push('details_error IS NOT NULL');
    else if (f.details === 'pending') where.push('details_fetched_at IS NULL');
    const group = (f.group || '').trim().toLowerCase();
    if (group) {
      where.push('substr(lower(group_path), 1, $groupLen) = $group');
      params.$group = group;
      params.$groupLen = group.length;
    }
    const user = (f.user || '').trim().toLowerCase();
    if (user) {
      // Token prefix as an index range on endpoint_users(token, ...): [user, user + U+FFFF)
      where.push('protected_entity_id IN (SELECT protected_entity_id FROM endpoint_users WHERE token >= $user AND token < $userEnd)');
      params.$user = user;
      params.$userEnd = user + '￿';
    }
    // Per-column "contains" filters: LIKE with % / _ / \ escaped, so they match literally.
    for (const [key, col] of [['name', 'name'], ['fqdn', 'fqdn'], ['ip', 'ip']] as const) {
      const v = (f[key] || '').trim().toLowerCase();
      if (!v) continue;
      where.push(`lower(${col}) LIKE $${key}Like ESCAPE '\\'`);
      params[`$${key}Like`] = '%' + v.replace(/[\\%_]/g, m => '\\' + m) + '%';
    }
    if ((f.remote === true || f.remote === false) && !omit.has('remote')) {
      where.push('has_remote_access = $remote');
      params.$remote = f.remote ? 1 : 0;
    }
    const agent = (f.agent || '').trim();
    if (agent && !omit.has('agent')) {
      where.push('agent_version = $agent');
      params.$agent = agent;
    }
    if (!omit.has('tags')) {
      const tags = Array.isArray(f.tags) ? [...new Set(f.tags.filter(t => typeof t === 'string' && t.length > 0))].slice(0, MAX_TAG_FILTER) : [];
      // ALL of the tags: one primary-key probe per (host, tag) pair.
      tags.forEach((t, i) => {
        where.push(`EXISTS (SELECT 1 FROM endpoint_tags et WHERE et.protected_entity_id = endpoints.protected_entity_id AND et.tag_id = $tag${i})`);
        params[`$tag${i}`] = t;
      });
      if (f.untagged === true) where.push('NOT EXISTS (SELECT 1 FROM endpoint_tags et WHERE et.protected_entity_id = endpoints.protected_entity_id)');
    }
    if (Array.isArray(f.keys)) {
      if (f.keys.length === 0) where.push('0');
      else {
        where.push(`(protected_entity_id IN (SELECT value FROM json_each($keys)) OR endpoint_id IN (SELECT value FROM json_each($keys))
          OR name_lc IN (SELECT lower(value) FROM json_each($keys)))`);
        params.$keys = JSON.stringify(f.keys.slice(0, 5000));
      }
    }
    if (q) {
      where.push(`(${RANK_SQL}) < 9`);
      params.$q = q;
      params.$n = q.length;
    }
    return { where, params, q };
  }

  /** ORDER BY of a search: the sort key's fixed expression, nulls last either way, then name and id. */
  private static orderBy(f: SearchFilter, q: string): string {
    if (!f.sort || !Object.prototype.hasOwnProperty.call(SORT_SQL, f.sort)) {
      return `${q ? 'rank, ' : ''}(is_online IS NULL), is_online DESC, name_lc, protected_entity_id`;
    }
    const dir = f.dir === 'desc' ? 'DESC' : 'ASC';
    if (f.sort === 'name') return `name_lc ${dir}, protected_entity_id ${dir}`;
    return `${SORT_SQL[f.sort]} ${dir} NULLS LAST, name_lc, protected_entity_id`;
  }

  /**
   * Filtered, sorted page of the index. Two steps: the page's ids (WHERE + ORDER BY + LIMIT over
   * the index columns), then those rows in full, so the sort never drags every row's raw JSON through
   * the sorter.
   */
  async search(f: SearchFilter): Promise<{ rows: Array<InventoryHost & { matchedBy?: InventoryMatch; tags: HostTag[] }>; total: number }> {
    await this.ready;
    const { where, params, q } = this.searchWhere(f);
    const whereSql = where.length ? ` WHERE ${where.join(' AND ')}` : '';
    const countRow = await this.get(`SELECT COUNT(*) AS n FROM endpoints${whereSql}`, params);
    const page = await this.all(`SELECT protected_entity_id, ${q ? RANK_SQL : '0'} AS rank FROM endpoints${whereSql}
      ORDER BY ${InventoryStore.orderBy(f, q)} LIMIT $limit OFFSET $offset`, { ...params, $limit: f.limit, $offset: f.offset });
    const ids = page.map(r => String(r.protected_entity_id));
    const full = ids.length
      ? new Map((await this.all(`SELECT * FROM endpoints WHERE protected_entity_id IN (${ids.map(() => '?').join(',')})`, ids))
        .map(r => [String(r.protected_entity_id), r]))
      : new Map<string, Row>();
    const tags = await this.tagsForHosts(ids);
    const rows: Array<InventoryHost & { matchedBy?: InventoryMatch; tags: HostTag[] }> = [];
    for (const p of page) {
      const r = full.get(String(p.protected_entity_id));
      if (!r) continue; // deleted between the two reads
      const h = { ...rowToHost(r), tags: tags.get(String(p.protected_entity_id)) ?? [] };
      rows.push(q ? { ...h, matchedBy: matchedBy(Number(p.rank), r, q) } : h);
    }
    return { rows, total: Number(countRow?.n ?? 0) };
  }

  /**
   * Online state, OS family, remote access and agent version counts under the search's other filters
   * (each facet ignores its own dimension: state ignores online/state, os ignores os, ...), for the counts
   * next to the filter options. Each is one scan of the filtered rows (tens of thousands of rows: see search-perf.test.ts).
   */
  async facets(f: SearchFilter): Promise<SearchFacets> {
    await this.ready;
    const st = this.searchWhere(f, new Set(['state']));
    const os = this.searchWhere(f, new Set(['os']));
    const w = (x: { where: string[] }) => (x.where.length ? ` WHERE ${x.where.join(' AND ')}` : '');
    const rm = this.searchWhere(f, new Set(['remote']));
    const ag = this.searchWhere(f, new Set(['agent']));
    const all = this.searchWhere(f);
    const noTags = this.searchWhere(f, new Set(['tags']));
    const [s, o, r, a, tg, un] = await Promise.all([
      this.get(`SELECT SUM(CASE WHEN is_online = 1 THEN 1 ELSE 0 END) AS online, SUM(CASE WHEN is_online = 0 THEN 1 ELSE 0 END) AS offline,
        SUM(CASE WHEN is_online IS NULL THEN 1 ELSE 0 END) AS unknown FROM endpoints${w(st)}`, st.params),
      this.all(`SELECT IFNULL(os_family, 'other') AS f, COUNT(*) AS n FROM endpoints${w(os)} GROUP BY IFNULL(os_family, 'other')`, os.params),
      this.get(`SELECT SUM(CASE WHEN has_remote_access = 1 THEN 1 ELSE 0 END) AS yes, SUM(CASE WHEN has_remote_access = 0 THEN 1 ELSE 0 END) AS no,
        SUM(CASE WHEN has_remote_access IS NULL THEN 1 ELSE 0 END) AS unknown FROM endpoints${w(rm)}`, rm.params),
      this.all(`SELECT agent_version AS v, MAX(agent_version_key) AS k, COUNT(*) AS n FROM endpoints${w(ag)}${ag.where.length ? ' AND' : ' WHERE'}
        agent_version IS NOT NULL GROUP BY agent_version ORDER BY k DESC NULLS LAST, agent_version DESC LIMIT ${AGENT_FACET_MAX}`, ag.params),
      this.all(`SELECT et.tag_id AS id, COUNT(*) AS n FROM endpoint_tags et
        WHERE et.protected_entity_id IN (SELECT protected_entity_id FROM endpoints${w(all)})
        GROUP BY et.tag_id ORDER BY n DESC, et.tag_id LIMIT ${TAG_FACET_MAX}`, all.params),
      this.get(`SELECT COUNT(*) AS n FROM endpoints${w(noTags)}${noTags.where.length ? ' AND' : ' WHERE'}
        NOT EXISTS (SELECT 1 FROM endpoint_tags et WHERE et.protected_entity_id = endpoints.protected_entity_id)`, noTags.params),
    ]);
    const byOs: Record<OsFamily, number> = { windows: 0, linux: 0, mac: 0, other: 0 };
    for (const r of o) {
      const k = (OS_FAMILIES as readonly string[]).includes(String(r.f)) ? String(r.f) as OsFamily : 'other';
      byOs[k] += Number(r.n);
    }
    return {
      state: { online: Number(s?.online ?? 0), offline: Number(s?.offline ?? 0), unknown: Number(s?.unknown ?? 0) },
      os: byOs,
      remote: { yes: Number(r?.yes ?? 0), no: Number(r?.no ?? 0), unknown: Number(r?.unknown ?? 0) },
      agent: a.map(x => ({ version: String(x.v), count: Number(x.n) })),
      tags: tg.map(x => ({ id: String(x.id), count: Number(x.n) })),
      untagged: Number(un?.n ?? 0),
    };
  }

  /**
   * Index lookup for the resolver and GET /api/inventory/hosts/:ref: rows whose id,
   * name, FQDN or IP equals `ref` (case-insensitive), and rows whose name or FQDN
   * starts with it.
   */
  async lookup(ref: string): Promise<{ byId: InventoryHost[]; exact: InventoryHost[]; ip: InventoryHost[]; prefix: InventoryHost[] }> {
    await this.ready;
    const q = ref.trim().toLowerCase();
    const empty = { byId: [], exact: [], ip: [], prefix: [] };
    if (!q) return empty;
    // Exact matches (id, name, FQDN, IP) are read on their own: prefix matches must never push a second exact match out
    // of the limit (two hosts with one IP behind 200 names starting with that IP would look unique)
    const exactRows = await this.all(`SELECT * FROM endpoints WHERE protected_entity_id = $q OR endpoint_id = $q OR name_lc = $q
      OR fqdn = $q OR ip = $q ORDER BY name_lc LIMIT 200`, { $q: q });
    const prefixRows = await this.all(`SELECT * FROM endpoints WHERE (substr(name_lc, 1, $n) = $q OR substr(IFNULL(fqdn, ''), 1, $n) = $q)
      AND NOT (IFNULL(protected_entity_id, '') = $q OR IFNULL(endpoint_id, '') = $q OR IFNULL(name_lc, '') = $q OR IFNULL(fqdn, '') = $q OR IFNULL(ip, '') = $q)
      ORDER BY name_lc LIMIT 200`, { $q: q, $n: q.length });
    const rows = [...exactRows, ...prefixRows];
    const out: { byId: InventoryHost[]; exact: InventoryHost[]; ip: InventoryHost[]; prefix: InventoryHost[] } = { byId: [], exact: [], ip: [], prefix: [] };
    for (const r of rows) {
      const h = rowToHost(r);
      if (r.protected_entity_id === q || r.endpoint_id === q) out.byId.push(h);
      else if (r.name_lc === q || r.fqdn === q) out.exact.push(h);
      else if (r.ip === q) out.ip.push(h);
      else out.prefix.push(h);
    }
    return out;
  }

  async getFull(protectedEntityId: string): Promise<InventoryHostFull | null> {
    await this.ready;
    const r = await this.get('SELECT * FROM endpoints WHERE protected_entity_id = ?', [protectedEntityId]);
    if (!r) return null;
    const tags = (await this.tagsForHosts([protectedEntityId])).get(protectedEntityId) ?? [];
    return { ...rowToHost(r), tags, raw: parseJson(r.raw), details: parseJson(r.details), detailsError: (r.details_error as string | null) ?? null };
  }

  // ---------------------------------------------------------------- tags

  /** Tags per host (catalogue name / type when known), sorted by name (ids the catalogue lacks last, by id). */
  async tagsForHosts(peIds: string[]): Promise<Map<string, HostTag[]>> {
    await this.ready;
    const out = new Map<string, HostTag[]>();
    for (let i = 0; i < peIds.length; i += PRESENCE_CHUNK) {
      const chunk = peIds.slice(i, i + PRESENCE_CHUNK);
      if (chunk.length === 0) continue;
      const rows = await this.all(`SELECT et.protected_entity_id AS pe, et.tag_id AS id, t.name, t.type FROM endpoint_tags et
        LEFT JOIN gz_tags t ON t.tag_id = et.tag_id
        WHERE et.protected_entity_id IN (${chunk.map(() => '?').join(',')})
        ORDER BY et.protected_entity_id, t.name_lc IS NULL, t.name_lc, et.tag_id`, chunk);
      for (const r of rows) {
        const pe = String(r.pe);
        let list = out.get(pe);
        if (!list) { list = []; out.set(pe, list); }
        list.push({ id: String(r.id), name: (r.name as string | null) ?? null, type: r.type === null || r.type === undefined ? null : Number(r.type) });
      }
    }
    return out;
  }

  /** The catalogue (by name). */
  async tagCatalogue(): Promise<CatalogueTag[]> {
    await this.ready;
    return (await this.all('SELECT * FROM gz_tags ORDER BY name_lc, tag_id')).map(rowToTag);
  }

  /** One catalogue tag, or null. */
  async getTag(id: string): Promise<CatalogueTag | null> {
    await this.ready;
    const r = await this.get('SELECT * FROM gz_tags WHERE tag_id = ?', [id]);
    return r ? rowToTag(r) : null;
  }

  /** Host counts of tag `id` (total, online, offline, per OS family). */
  async tagUsage(id: string): Promise<TagUsage> {
    await this.ready;
    const rows = await this.all(`SELECT IFNULL(e.os_family, 'other') AS f, COUNT(*) AS n, SUM(CASE WHEN e.is_online = 1 THEN 1 ELSE 0 END) AS online,
      SUM(CASE WHEN e.is_online = 0 THEN 1 ELSE 0 END) AS offline
      FROM endpoint_tags et JOIN endpoints e ON e.protected_entity_id = et.protected_entity_id WHERE et.tag_id = ? GROUP BY IFNULL(e.os_family, 'other')`, [id]);
    const u = emptyUsage();
    for (const r of rows) addUsage(u, r);
    return u;
  }

  /**
   * The Tags page: every catalogue tag with its host counts, the tag ids hosts carry that the catalogue lacks
   * (with the name a host row carried, when it did), and the fleet summary. Grouped scans of endpoint_tags
   * joined with endpoints (tens of thousands of hosts x 3 tags: see tests/inventory/search-perf.test.ts).
   */
  async tagOverview(): Promise<TagOverview> {
    await this.ready;
    const [catalogue, usageRows, hostsRow, tagged] = await Promise.all([
      this.tagCatalogue(),
      this.all(`SELECT et.tag_id AS id, IFNULL(e.os_family, 'other') AS f, COUNT(*) AS n, SUM(CASE WHEN e.is_online = 1 THEN 1 ELSE 0 END) AS online,
        SUM(CASE WHEN e.is_online = 0 THEN 1 ELSE 0 END) AS offline
        FROM endpoint_tags et JOIN endpoints e ON e.protected_entity_id = et.protected_entity_id GROUP BY et.tag_id, IFNULL(e.os_family, 'other')`),
      this.get('SELECT COUNT(*) AS n FROM endpoints'),
      this.get(`SELECT COUNT(*) AS hosts, (SELECT COUNT(*) FROM endpoint_tags x JOIN endpoints y ON y.protected_entity_id = x.protected_entity_id) AS pairs
        FROM endpoints e WHERE EXISTS (SELECT 1 FROM endpoint_tags et WHERE et.protected_entity_id = e.protected_entity_id)`),
    ]);
    const usage = new Map<string, TagUsage>();
    for (const r of usageRows) {
      const id = String(r.id);
      let u = usage.get(id);
      if (!u) { u = emptyUsage(); usage.set(id, u); }
      addUsage(u, r);
    }
    const known = new Set(catalogue.map(t => t.id));
    const tags: TagOverviewRow[] = catalogue.map(t => ({ ...t, ...(usage.get(t.id) ?? emptyUsage()) }));
    const unknownIds = [...usage.keys()].filter(id => !known.has(id));
    const names = await this.hostTagNames(unknownIds.slice(0, 200));
    const unknown: UnknownTag[] = unknownIds
      .map(id => ({ id, name: names.get(id) ?? null, ...usage.get(id)! }))
      .sort((a, b) => b.hosts - a.hosts || a.id.localeCompare(b.id));
    const byType: Record<string, number> = {};
    for (const t of catalogue) {
      const k = t.type === null ? 'unknown' : String(t.type);
      byType[k] = (byType[k] ?? 0) + 1;
    }
    const hostsTotal = Number(hostsRow?.n ?? 0);
    const hostsTagged = Number(tagged?.hosts ?? 0);
    const tagsUsed = tags.filter(t => t.hosts > 0).length;
    return {
      tags,
      unknown,
      summary: {
        hostsTotal, hostsTagged, hostsUntagged: hostsTotal - hostsTagged, assignments: Number(tagged?.pairs ?? 0),
        catalogue: catalogue.length, byType, tagsUsed, tagsUnused: catalogue.length - tagsUsed, unknownIds: unknownIds.length,
      },
    };
  }

  /** Names the stored host rows carry for tag ids (specifics.gzTags [{id, name}] of one host per id). */
  private async hostTagNames(ids: string[]): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    for (const id of ids) {
      const r = await this.get(`SELECT json_extract(j.value, '$.name') AS name FROM endpoints e, json_each(e.raw, '$.specifics.gzTags') j
        WHERE e.protected_entity_id = (SELECT protected_entity_id FROM endpoint_tags WHERE tag_id = $id LIMIT 1)
          AND json_valid(e.raw) AND json_type(e.raw, '$.specifics.gzTags') = 'array' AND json_extract(j.value, '$.id') = $id LIMIT 1`, { $id: id })
        .catch(e => { console.error(`[tags] reading a tag name from the stored host rows failed: ${e instanceof Error ? e.message : String(e)}`); return undefined; });
      if (r && typeof r.name === 'string' && r.name) out.set(id, r.name);
    }
    return out;
  }

  /** Tags that share hosts with tag `id`, most shared first: [{id, hosts}] (at most `limit`). */
  async tagCooccurrence(id: string, limit: number = 20): Promise<Array<{ id: string; hosts: number }>> {
    await this.ready;
    const rows = await this.all(`SELECT b.tag_id AS id, COUNT(*) AS n FROM endpoint_tags a
      JOIN endpoint_tags b ON b.protected_entity_id = a.protected_entity_id AND b.tag_id <> a.tag_id
      WHERE a.tag_id = ? GROUP BY b.tag_id ORDER BY n DESC, b.tag_id LIMIT ?`, [id, limit]);
    return rows.map(r => ({ id: String(r.id), hosts: Number(r.n) }));
  }

  /** Tag counts for the Status page / verification report (counts only). */
  async tagCounts(): Promise<{ catalogue: number; hostsTagged: number; assignments: number; unknownIds: number }> {
    await this.ready;
    const r = await this.get(`SELECT (SELECT COUNT(*) FROM gz_tags) AS catalogue,
      (SELECT COUNT(DISTINCT protected_entity_id) FROM endpoint_tags) AS hosts,
      (SELECT COUNT(*) FROM endpoint_tags) AS pairs,
      (SELECT COUNT(DISTINCT tag_id) FROM endpoint_tags WHERE tag_id NOT IN (SELECT tag_id FROM gz_tags)) AS unknown`);
    return { catalogue: Number(r?.catalogue ?? 0), hostsTagged: Number(r?.hosts ?? 0), assignments: Number(r?.pairs ?? 0), unknownIds: Number(r?.unknown ?? 0) };
  }

  // ---------------------------------------------------------------- tag editor (src/tags) helpers

  /** Protected entity ids matching a Hosts-list filter (same WHERE as search()), in list order, at most `limit`. */
  async searchIds(f: SearchFilter, limit: number): Promise<string[]> {
    await this.ready;
    const { where, params, q } = this.searchWhere(f);
    const whereSql = where.length ? ` WHERE ${where.join(' AND ')}` : '';
    const rows = await this.all(`SELECT protected_entity_id, ${q ? RANK_SQL : '0'} AS rank FROM endpoints${whereSql}
      ORDER BY ${InventoryStore.orderBy(f, q)} LIMIT $limit`, { ...params, $limit: limit });
    return rows.map(r => String(r.protected_entity_id));
  }

  /**
   * What the tag editor's preview needs per host, from the stored list record (json_extract, no full parse):
   * record type, company, managed / appliance flags and the stored tag ids. Hosts not in the index are absent.
   */
  async tagTargets(peIds: string[]): Promise<Map<string, { protectedEntityId: string; name: string; type: number | null; companyId: string | null;
    isManaged: boolean | null; isSva: boolean; isNsva: boolean; tagIds: string[] }>> {
    await this.ready;
    const out = new Map<string, { protectedEntityId: string; name: string; type: number | null; companyId: string | null; isManaged: boolean | null; isSva: boolean; isNsva: boolean; tagIds: string[] }>();
    for (let i = 0; i < peIds.length; i += PRESENCE_CHUNK) {
      const chunk = peIds.slice(i, i + PRESENCE_CHUNK);
      if (chunk.length === 0) continue;
      const rows = await this.all(`SELECT protected_entity_id AS pe, name, is_managed,
        CASE WHEN json_valid(raw) THEN json_extract(raw, '$.type') END AS type,
        CASE WHEN json_valid(raw) THEN json_extract(raw, '$.company.id') END AS company,
        CASE WHEN json_valid(raw) THEN json_extract(raw, '$.specifics.isSva') END AS sva,
        CASE WHEN json_valid(raw) THEN json_extract(raw, '$.specifics.isNsva') END AS nsva
        FROM endpoints WHERE protected_entity_id IN (${chunk.map(() => '?').join(',')})`, chunk);
      for (const r of rows) {
        const pe = String(r.pe);
        out.set(pe, {
          protectedEntityId: pe, name: String(r.name), type: typeof r.type === 'number' ? r.type : r.type === null || r.type === undefined ? null : Number(r.type),
          companyId: typeof r.company === 'string' && r.company ? r.company : null,
          isManaged: r.is_managed === null || r.is_managed === undefined ? null : Number(r.is_managed) === 1,
          isSva: Number(r.sva) === 1, isNsva: Number(r.nsva) === 1, tagIds: [],
        });
      }
      const tags = await this.all(`SELECT protected_entity_id AS pe, tag_id FROM endpoint_tags WHERE protected_entity_id IN (${chunk.map(() => '?').join(',')}) ORDER BY tag_id`, chunk);
      for (const t of tags) out.get(String(t.pe))?.tagIds.push(String(t.tag_id));
    }
    return out;
  }

  /**
   * Host-list validation of the tag editor (src/tags/hostlist.ts): the stored hosts for pasted keys, all compared in
   * lower case and exactly (no fuzzy matching). Every key list is answered per key (a key without hosts is absent):
   *   exact  - name_lc = key OR fqdn = key
   *   short  - name_lc = key on a host whose FQDN is unknown or has no domain (an FQDN typed for a host stored by its
   *            short name; the caller passes the part before the first dot)
   *   prefix - name_lc or fqdn starts with key + '.' (a short name typed for a host stored by its FQDN); at most
   *            `perKey` rows per key
   *   ip     - ip = key (the one address the console lists per host)
   */
  async hostListLookup(keys: { exact: string[]; short: string[]; prefix: string[]; ip: string[] }, perKey = 26): Promise<{
    exact: Map<string, HostRefRow[]>; short: Map<string, HostRefRow[]>; prefix: Map<string, HostRefRow[]>; ip: Map<string, HostRefRow[]>;
  }> {
    await this.ready;
    const cols = 'protected_entity_id, name, name_lc, fqdn, ip, group_path, is_online, os_family, last_sync';
    const toRef = (r: Row): HostRefRow => ({
      protectedEntityId: String(r.protected_entity_id), name: String(r.name), fqdn: (r.fqdn as string | null) ?? null, ip: (r.ip as string | null) ?? null,
      group: (r.group_path as string | null) ?? null, online: intBool(r.is_online), osFamily: (r.os_family as string | null) ?? null, lastSync: (r.last_sync as string | null) ?? null,
    });
    const push = (m: Map<string, HostRefRow[]>, k: string, r: Row) => {
      const list = m.get(k) ?? [];
      if (list.length < perKey && !list.some(x => x.protectedEntityId === String(r.protected_entity_id))) list.push(toRef(r));
      m.set(k, list);
    };
    const order = 'ORDER BY name_lc, protected_entity_id';
    const out = { exact: new Map<string, HostRefRow[]>(), short: new Map<string, HostRefRow[]>(), prefix: new Map<string, HostRefRow[]>(), ip: new Map<string, HostRefRow[]>() };
    const chunks = (list: string[]) => {
      const u = [...new Set(list)];
      const res: string[][] = [];
      for (let i = 0; i < u.length; i += PRESENCE_CHUNK) res.push(u.slice(i, i + PRESENCE_CHUNK));
      return res;
    };
    for (const c of chunks(keys.exact)) {
      const set = new Set(c);
      const ph = c.map(() => '?').join(',');
      for (const r of await this.all(`SELECT ${cols} FROM endpoints WHERE name_lc IN (${ph}) OR fqdn IN (${ph}) ${order}`, [...c, ...c])) {
        if (set.has(String(r.name_lc))) push(out.exact, String(r.name_lc), r);
        if (typeof r.fqdn === 'string' && set.has(r.fqdn)) push(out.exact, r.fqdn, r);
      }
    }
    for (const c of chunks(keys.short)) {
      for (const r of await this.all(`SELECT ${cols} FROM endpoints WHERE name_lc IN (${c.map(() => '?').join(',')}) AND (fqdn IS NULL OR instr(fqdn, '.') = 0) ${order}`, c)) {
        push(out.short, String(r.name_lc), r);
      }
    }
    for (const k of [...new Set(keys.prefix)]) {
      // [k + '.', k + '/') is every text starting with k + '.' ('/' follows '.'): a range on idx_inv_name / idx_inv_fqdn
      const rows = await this.all(`SELECT ${cols} FROM endpoints WHERE (name_lc >= $lo AND name_lc < $hi) OR (fqdn >= $lo AND fqdn < $hi) ${order} LIMIT $lim`,
        { $lo: k + '.', $hi: k + '/', $lim: perKey });
      for (const r of rows) push(out.prefix, k, r);
    }
    // IPv4 has no case: idx_inv_ip; IPv6 is compared in lower case (the console's spelling may mix cases)
    const v4 = keys.ip.filter(k => !k.includes(':'));
    const v6 = keys.ip.filter(k => k.includes(':'));
    for (const [list, col] of [[v4, 'ip'], [v6, 'lower(ip)']] as const) {
      for (const c of chunks(list)) {
        const set = new Set(c);
        for (const r of await this.all(`SELECT ${cols} FROM endpoints WHERE ${col} IN (${c.map(() => '?').join(',')}) ${order}`, c)) {
          const k = String(r.ip).toLowerCase();
          if (set.has(k)) push(out.ip, k, r);
        }
      }
    }
    return out;
  }

  /**
   * Replace one host's endpoint_tags with a set the console just confirmed (tag editor read-back), so the Hosts list
   * is current before the next sweep. Also rewrites specifics.gzTagIds in the stored record (the backfill source).
   */
  async setHostTags(peId: string, tagIds: string[]): Promise<void> {
    await this.ready;
    const ids = [...new Set(tagIds.filter(t => typeof t === 'string' && t.length > 0 && t.length <= 64))];
    await this.tx(async () => {
      const exists = await this.get('SELECT 1 AS x FROM endpoints WHERE protected_entity_id = ?', [peId]);
      if (!exists) return;
      await this.run('DELETE FROM endpoint_tags WHERE protected_entity_id = ?', [peId]);
      for (const t of ids) await this.run('INSERT OR IGNORE INTO endpoint_tags (protected_entity_id, tag_id) VALUES (?, ?)', [peId, t]);
      await this.run(`UPDATE endpoints SET raw = json_set(raw, '$.specifics.gzTagIds', json(?)) WHERE protected_entity_id = ? AND json_valid(raw)
        AND json_type(raw, '$.specifics') = 'object'`, [JSON.stringify(ids), peId]);
    });
  }

  /** A catalogue row after a confirmed rename / description edit (the next catalogue read overwrites it anyway). */
  async updateCatalogueTag(id: string, name: string, description: string | null, at: string): Promise<void> {
    await this.ready;
    await this.write('UPDATE gz_tags SET name = ?, name_lc = ?, description = ?, last_seen = ? WHERE tag_id = ?', [name, name.toLowerCase(), description, at, id]);
  }

  /** Drop a catalogue row after a confirmed delete. */
  async removeCatalogueTag(id: string): Promise<void> {
    await this.ready;
    await this.write('DELETE FROM gz_tags WHERE tag_id = ?', [id]);
  }

  /** Insert / refresh catalogue rows the tag editor just read from the console (created inline tags). */
  async upsertCatalogueTags(tags: TagInput[], at: string): Promise<void> {
    await this.ready;
    if (tags.length === 0) return;
    await this.tx(async () => {
      for (const t of tags) {
        await this.run(`INSERT INTO gz_tags (tag_id, name, name_lc, type, description, created, last_modified, first_seen, last_seen)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(tag_id) DO UPDATE SET name = excluded.name, name_lc = excluded.name_lc, type = excluded.type,
          description = excluded.description, created = excluded.created, last_modified = excluded.last_modified, last_seen = excluded.last_seen`,
        [t.id, t.name, t.name.toLowerCase(), t.type, t.description, t.created, t.lastModified, at, at]);
      }
    });
  }


  /**
   * Index rows for the presence lane's watch list: keys are protected entity ids, endpoint ids or
   * exact host names (case-insensitive), as the queue jobs carry them. Unknown keys are dropped;
   * the result is the `limit` least recently observed hosts (never observed first), so a watch
   * list longer than the per-cycle cap is worked through round-robin.
   */
  async presenceWatchRows(keys: string[], limit: number): Promise<Array<{ protectedEntityId: string; endpointId: string | null; name: string }>> {
    await this.ready;
    const uniq = [...new Set(keys.filter(k => typeof k === 'string' && k.trim().length > 0).map(k => k.trim()))].slice(0, 2000);
    if (uniq.length === 0 || limit <= 0) return [];
    const found = new Map<string, { protectedEntityId: string; endpointId: string | null; name: string; lastSample: string | null }>();
    for (let i = 0; i < uniq.length; i += 300) {
      const chunk = uniq.slice(i, i + 300);
      const ph = chunk.map(() => '?').join(',');
      const rows = await this.all(`SELECT e.protected_entity_id, e.endpoint_id, e.name, s.last_sample_at FROM endpoints e
        LEFT JOIN host_presence_state s ON s.protected_entity_id = e.protected_entity_id
        WHERE e.protected_entity_id IN (${ph}) OR e.endpoint_id IN (${ph}) OR e.name_lc IN (${ph})`,
      [...chunk, ...chunk, ...chunk.map(k => k.toLowerCase())]);
      for (const r of rows) {
        found.set(String(r.protected_entity_id), {
          protectedEntityId: String(r.protected_entity_id), endpointId: (r.endpoint_id as string | null) ?? null,
          name: String(r.name), lastSample: (r.last_sample_at as string | null) ?? null,
        });
      }
    }
    return [...found.values()]
      .sort((a, b) => (a.lastSample ?? '').localeCompare(b.lastSample ?? '') || a.name.localeCompare(b.name))
      .slice(0, limit)
      .map(({ lastSample: _ls, ...row }) => row);
  }

  /**
   * Presence keys (protected entity id or endpoint id, as the dashboard has them) → the
   * protected entity id the presence tables use. Keys the index does not know are absent.
   */
  async resolvePresenceIds(keys: string[]): Promise<Map<string, string>> {
    await this.ready;
    const out = new Map<string, string>();
    for (let i = 0; i < keys.length; i += PRESENCE_CHUNK) {
      const chunk = keys.slice(i, i + PRESENCE_CHUNK);
      const ph = chunk.map(() => '?').join(',');
      const rows = await this.all(`SELECT protected_entity_id, endpoint_id FROM endpoints
        WHERE protected_entity_id IN (${ph}) OR endpoint_id IN (${ph})`, [...chunk, ...chunk]);
      const wanted = new Set(chunk);
      for (const r of rows) {
        const pe = String(r.protected_entity_id);
        if (wanted.has(pe)) out.set(pe, pe);
        const ep = r.endpoint_id as string | null;
        if (ep && wanted.has(ep) && !out.has(ep)) out.set(ep, pe);
      }
    }
    return out;
  }

  /**
   * Stored presence per protected entity id (hosts without any row are absent): the hourly
   * buckets and the newest `transitionLimit` transitions (newest first; `onlineOnly` = online
   * transitions only, what the compact ETA needs) from presence.db, the state row from inventory.db.
   * Two reads by id, no join across the files. Until the one-time move has finished the history
   * comes from the old tables in inventory.db.
   */
  async presenceData(peIds: string[], transitionLimit: number, onlineOnly: boolean = false): Promise<Map<string, PresenceData>> {
    await this.ready;
    const out = new Map<string, PresenceData>();
    const slot = (id: string): PresenceData => {
      let d = out.get(id);
      if (!d) { d = { buckets: [], transitions: [], state: null }; out.set(id, d); }
      return d;
    };
    const states: Row[] = [];
    for (let i = 0; i < peIds.length; i += PRESENCE_CHUNK) {
      const chunk = peIds.slice(i, i + PRESENCE_CHUNK);
      states.push(...await this.all(`SELECT * FROM host_presence_state WHERE protected_entity_id IN (${chunk.map(() => '?').join(',')})`, chunk));
    }
    const { buckets, transitions: trs } = this.legacyHistory
      ? await this.legacyHistoryRead(peIds, transitionLimit, onlineOnly)
      : await this.history.read(peIds, transitionLimit, onlineOnly);
    for (const s of states) {
      slot(String(s.protected_entity_id)).state = {
        firstSeenAt: (s.first_seen_at as string | null) ?? null,
        lastSampleAt: (s.last_sample_at as string | null) ?? null,
        lastOnlineAt: (s.last_online_at as string | null) ?? null,
        lastOfflineAt: (s.last_offline_at as string | null) ?? null,
        lastState: intBool(s.last_state),
        samples: Number(s.samples ?? 0),
      };
    }
    for (const b of buckets) {
      slot(String(b.protected_entity_id)).buckets.push({
        dow: Number(b.dow), hour: Number(b.hour), online: Number(b.online_samples), total: Number(b.total_samples),
        lastSampleAt: (b.last_sample_at as string | null) ?? null,
      });
    }
    for (const t of trs) slot(String(t.protected_entity_id)).transitions.push({ at: String(t.at), online: Number(t.online) === 1 });
    return out;
  }

  /** presenceData's history from the old tables in inventory.db (before / without the move to presence.db). */
  private async legacyHistoryRead(peIds: string[], transitionLimit: number, onlineOnly: boolean): Promise<{ buckets: Row[]; transitions: Row[] }> {
    const buckets: Row[] = [];
    const transitions: Row[] = [];
    try {
      for (let i = 0; i < peIds.length; i += PRESENCE_CHUNK) {
        const chunk = peIds.slice(i, i + PRESENCE_CHUNK);
        const ph = chunk.map(() => '?').join(',');
        buckets.push(...await this.all(`SELECT protected_entity_id, dow, hour, online_samples, total_samples, last_sample_at FROM host_presence_hourly
          WHERE protected_entity_id IN (${ph})`, chunk));
        transitions.push(...await this.all(`SELECT protected_entity_id, at, online FROM (
            SELECT protected_entity_id, at, online, ROW_NUMBER() OVER (PARTITION BY protected_entity_id ORDER BY at DESC, rowid DESC) AS rn
            FROM host_presence_transitions WHERE protected_entity_id IN (${ph})${onlineOnly ? ' AND online = 1' : ''})
          WHERE rn <= ? ORDER BY protected_entity_id, rn`, [...chunk, transitionLimit]));
      }
    } catch (e) {
      // The move dropped the tables between the flag check and the read: the next read uses presence.db.
      if (!/no such table/i.test(e instanceof Error ? e.message : String(e))) throw e;
      return this.history.read(peIds, transitionLimit, onlineOnly);
    }
    return { buckets, transitions };
  }

  /** Row counts of the presence data: hosts with a state (inventory.db), buckets and transitions (history). */
  async presenceCounts(): Promise<{ hosts: number; buckets: number; transitions: number }> {
    await this.ready;
    await this.historyReady;
    const r = await this.get('SELECT COUNT(*) AS hosts FROM host_presence_state');
    const h = this.legacyHistory
      ? await this.get('SELECT (SELECT COUNT(*) FROM host_presence_hourly) AS buckets, (SELECT COUNT(*) FROM host_presence_transitions) AS transitions')
        .then(x => ({ buckets: Number(x?.buckets ?? 0), transitions: Number(x?.transitions ?? 0) }))
      : await this.history.counts();
    return { hosts: Number(r?.hosts ?? 0), buckets: h?.buckets ?? 0, transitions: h?.transitions ?? 0 };
  }

  /** Presence history file state for the Status page / GET /api/inventory/status. */
  async presenceHistoryStatus(): Promise<PresenceHistoryStatus> {
    await this.history.ready;
    const settled = this.migrationState !== 'pending';
    const [migrated, counts] = settled
      ? await Promise.all([this.history.getMigration().catch(() => null), this.presenceCounts().catch(() => null)])
      : [null, null];
    return {
      dbPath: this.history.dbPath,
      available: this.history.available,
      error: this.history.error,
      migration: this.migrationState,
      migrationError: this.migrationError,
      migrated,
      counts,
    };
  }

  /** Protected entity ids whose logged-user tokens include `token` exactly. */
  async findByUserToken(token: string, limit: number = 50): Promise<string[]> {
    await this.ready;
    const rows = await this.all('SELECT protected_entity_id FROM endpoint_users WHERE token = ? LIMIT ?', [token.trim().toLowerCase(), limit]);
    return rows.map(r => String(r.protected_entity_id));
  }

  /**
   * The active policies the details lane stored on hosts (details.policy {id, name}: getEntityInfo activePolicy or the
   * Public API's policy), one row per id and name with the number of hosts, most used first. Only policies active on
   * at least one host whose details were read appear: get_policy resolves a policy name with it.
   */
  async activePolicies(limit: number = 500): Promise<Array<{ id: string; name: string | null; hosts: number }>> {
    await this.ready;
    // Aliases unlike the table's columns (GROUP BY name would group by endpoints.name)
    const rows = await this.all(`SELECT json_extract(details, '$.policy.id') AS pol_id, json_extract(details, '$.policy.name') AS pol_name, COUNT(*) AS n
      FROM endpoints WHERE details IS NOT NULL AND json_valid(details) AND json_type(details, '$.policy.id') = 'text'
      GROUP BY pol_id, pol_name ORDER BY n DESC, pol_id LIMIT ?`, [limit]);
    return rows.map(r => ({ id: String(r.pol_id), name: typeof r.pol_name === 'string' && r.pol_name ? r.pol_name : null, hosts: Number(r.n) }));
  }

  /** Host names, FQDNs, IPs and logged-in user tokens: the verification report scrubs them out of its texts. */
  async identityValues(limit: number = 20_000): Promise<string[]> {
    await this.ready;
    const hosts = await this.all('SELECT name, fqdn, ip FROM endpoints ORDER BY last_seen DESC LIMIT ?', [limit]);
    const users = await this.all('SELECT DISTINCT token FROM endpoint_users LIMIT ?', [limit]);
    const tags = await this.all('SELECT name FROM gz_tags LIMIT ?', [limit]);
    const out: string[] = [];
    for (const r of [...hosts, ...users, ...tags]) for (const v of Object.values(r)) if (typeof v === 'string' && v) out.push(v);
    return out;
  }

  async counts(): Promise<{ total: number; online: number; offline: number; unknown: number; byOsFamily: Record<string, number>; withDetails: number; userTokens: number }> {
    await this.ready;
    const c = await this.get(`SELECT COUNT(*) AS total,
      SUM(CASE WHEN is_online = 1 THEN 1 ELSE 0 END) AS online,
      SUM(CASE WHEN is_online = 0 THEN 1 ELSE 0 END) AS offline,
      SUM(CASE WHEN details_fetched_at IS NOT NULL AND details_error IS NULL THEN 1 ELSE 0 END) AS with_details
      FROM endpoints`);
    const fam = await this.all('SELECT IFNULL(os_family, \'other\') AS f, COUNT(*) AS n FROM endpoints GROUP BY IFNULL(os_family, \'other\')');
    const tok = await this.get('SELECT COUNT(DISTINCT token) AS n FROM endpoint_users');
    const byOsFamily: Record<string, number> = { windows: 0, linux: 0, mac: 0, other: 0 };
    for (const r of fam) byOsFamily[String(r.f)] = (byOsFamily[String(r.f)] ?? 0) + Number(r.n);
    const total = Number(c?.total ?? 0);
    const online = Number(c?.online ?? 0);
    const offline = Number(c?.offline ?? 0);
    return { total, online, offline, unknown: total - online - offline, byOsFamily, withDetails: Number(c?.with_details ?? 0), userTokens: Number(tok?.n ?? 0) };
  }

  // ---------------------------------------------------------------- lane state + claim

  async getState(lane: InventoryLane): Promise<LaneState> {
    await this.ready;
    return rowToState(lane, await this.get('SELECT * FROM inventory_state WHERE lane = ?', [lane]));
  }

  /**
   * Atomic single-flight claim: succeeds when nobody holds the lane or the holder's
   * heartbeat is older than `staleBefore` (a crashed process). Returns true when won.
   */
  async claim(lane: InventoryLane, owner: string, now: string, staleBefore: string): Promise<boolean> {
    await this.ready;
    const r = await this.write(`UPDATE inventory_state SET claim_owner = ?, claim_heartbeat_at = ?, last_started_at = ?
      WHERE lane = ? AND (claim_owner IS NULL OR claim_heartbeat_at IS NULL OR claim_heartbeat_at < ?)`,
    [owner, now, now, lane, staleBefore]);
    return r.changes > 0;
  }

  /** Re-stamp a held claim; false when it is no longer ours (stolen as stale). */
  async heartbeat(lane: InventoryLane, owner: string, now: string): Promise<boolean> {
    await this.ready;
    return (await this.write('UPDATE inventory_state SET claim_heartbeat_at = ? WHERE lane = ? AND claim_owner = ?', [now, lane, owner])).changes > 0;
  }

  /**
   * Release the claim with the outcome. A failure keeps last_ok_at (the index did not
   * regress) and records last_error. Fenced on `owner`: a superseded holder changes nothing.
   */
  async release(lane: InventoryLane, owner: string, outcome: {
    ok: boolean; at: string; error?: string | null; rowsSeen?: number; pages?: number;
    stats?: Record<string, unknown>; fullSweepAt?: string | null;
  }): Promise<boolean> {
    await this.ready;
    const r = await this.write(`UPDATE inventory_state SET claim_owner = NULL, claim_heartbeat_at = NULL,
      last_finished_at = $at, last_ok_at = CASE WHEN $ok = 1 THEN $at ELSE last_ok_at END,
      last_error = $error, rows_seen = COALESCE($rows, rows_seen), pages = COALESCE($pages, pages),
      stats = COALESCE($stats, stats), last_full_sweep_at = COALESCE($full, last_full_sweep_at)
      WHERE lane = $lane AND claim_owner = $owner`, {
      $at: outcome.at, $ok: outcome.ok ? 1 : 0, $error: outcome.ok ? null : (outcome.error ?? 'failed'),
      $rows: outcome.rowsSeen ?? null, $pages: outcome.pages ?? null,
      $stats: outcome.stats ? JSON.stringify(outcome.stats) : null, $full: outcome.fullSweepAt ?? null,
      $lane: lane, $owner: owner,
    });
    return r.changes > 0;
  }

  /** Record a failure without a claim (e.g. the console login failed before the lane started). */
  async recordError(lane: InventoryLane, error: string, at: string): Promise<void> {
    await this.ready;
    await this.write('UPDATE inventory_state SET last_error = ?, last_finished_at = ? WHERE lane = ?', [error.slice(0, 500), at, lane]);
  }

  async setNextRun(lane: InventoryLane, at: string | null): Promise<void> {
    await this.ready;
    await this.write('UPDATE inventory_state SET next_run_at = ? WHERE lane = ?', [at, lane]);
  }

  close(): Promise<void> {
    return this.ready.catch(() => undefined).then(() => this.historyReady).then(() => this.txChain).then(
      () => new Promise<void>((resolve, reject) => this.db.close(err => (err ? reject(err) : resolve())))
    ).then(() => (this.ownsHistory ? this.history.close() : undefined));
  }
}
