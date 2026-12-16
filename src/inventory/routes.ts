/**
 * /api/inventory: the local hostname index (src/inventory). Reads never call the console.
 * POST /api/inventory/sync is admin-only (DASHBOARD_ADMIN_GROUP via the Authentik headers,
 * same helper as the dashboard; direct access without a proxy counts as admin there too).
 */
import type express from 'express';
import { authentikMiddleware, requireAdmin } from '../dashboard/authentik.js';
import { buildPaginationMeta, HttpError, paginate, route } from '../server/http.js';
import {
  DETAILS_STATES, HOST_SORT_KEYS, HOST_STATES, MAX_TAG_FILTER, OS_FAMILIES,
  type DetailsState, type HostSortKey, type HostState, type InventoryHost, type InventoryLane, type InventoryMatch, type InventoryStore, type OsFamily,
  type SortDir,
} from './store.js';
import type { InventoryStatus, InventorySync } from './sync.js';
import { PresenceStats } from './presence.js';
import { tagDetailData, tagListData } from './tag-views.js';
import { consoleHostUrl } from '../services/console-links.js';

export interface InventoryRouteDeps {
  store: InventoryStore;
  sync: InventorySync;
  /** Status with the source details (Inventory.getStatus); default sync.getStatus. */
  getStatus?: () => Promise<InventoryStatus>;
  /** Host presence stats (default: over `store`). */
  presence?: PresenceStats;
}

function boolParam(v: unknown, name: string): boolean | null {
  if (v === undefined || v === '') return null;
  const s = String(v).toLowerCase();
  if (s === 'true' || s === '1' || s === 'online') return true;
  if (s === 'false' || s === '0' || s === 'offline') return false;
  throw new HttpError(400, `${name} must be true or false`);
}

function osParam(v: unknown): OsFamily | null {
  return enumParam(v, 'os', OS_FAMILIES);
}

/** One value of a fixed list (case-insensitive); absent / empty = null; anything else (also a repeated parameter) 400. */
function enumParam<T extends string>(v: unknown, name: string, allowed: readonly T[]): T | null {
  if (v === undefined || v === '') return null;
  const s = typeof v === 'string' ? v.trim().toLowerCase() : null;
  if (s !== null && (allowed as readonly string[]).includes(s)) return s as T;
  throw new HttpError(400, `${name} must be one of ${allowed.join(', ')}`);
}

/** Free-text filter value: trimmed, at most 256 characters; absent / empty = null. */
function textParam(v: unknown, name: string): string | null {
  if (v === undefined || v === '') return null;
  if (typeof v !== 'string') throw new HttpError(400, `${name} must be given once`);
  const s = v.trim();
  if (s.length > 256) throw new HttpError(400, `${name} must be at most 256 characters`);
  return s || null;
}

/** A tag id as the console uses them (24 hex digits in the captures; any short id-like text is accepted). */
const TAG_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** `tag` given once or repeated (?tag=a&tag=b): unique ids, at most MAX_TAG_FILTER; absent = []. */
export function tagParam(v: unknown): string[] {
  if (v === undefined || v === '') return [];
  const list = Array.isArray(v) ? v : [v];
  const out: string[] = [];
  for (const x of list) {
    if (typeof x !== 'string' || !TAG_ID.test(x.trim())) throw new HttpError(400, 'tag must be a tag id (letters, digits, _ or -, at most 64 characters)');
    if (!out.includes(x.trim())) out.push(x.trim());
  }
  if (out.length > MAX_TAG_FILTER) throw new HttpError(400, `at most ${MAX_TAG_FILTER} tag values`);
  return out;
}

const HOUR_MS = 3_600_000;
const MAX_DURATION_MS = 3650 * 24 * HOUR_MS;

/** `24h`, `7d`, `90d` (1 h to 3650 d) → ms; absent / empty = null. */
export function durationParam(v: unknown, name: string): number | null {
  if (v === undefined || v === '') return null;
  const m = typeof v === 'string' ? /^([0-9]{1,6})([hd])$/i.exec(v.trim()) : null;
  const ms = m ? Number(m[1]) * (m[2].toLowerCase() === 'h' ? HOUR_MS : 24 * HOUR_MS) : NaN;
  if (!m || ms < HOUR_MS || ms > MAX_DURATION_MS) throw new HttpError(400, `${name} must be a duration like 24h or 7d (1h to 3650d)`);
  return ms;
}

interface HostListParams {
  sort: HostSortKey | null;
  dir: SortDir | null;
  state: HostState | null;
  seenWithinMs: number | null;
  notSeenForMs: number | null;
  details: DetailsState | null;
  group: string | null;
  user: string | null;
  remote: boolean | null;
  agent: string | null;
  name: string | null;
  fqdn: string | null;
  ip: string | null;
  waiting: boolean;
  tags: string[];
  untagged: boolean;
  facets: boolean;
  /** What the answer's `filters` echoes. */
  echo: Record<string, unknown>;
}

/** The Hosts list parameters beyond q / online / os / paging (validated; see the @swagger block). */
function hostListParams(query: Record<string, unknown>): HostListParams {
  const sort = enumParam(query.sort, 'sort', HOST_SORT_KEYS);
  const dir = enumParam(query.dir, 'dir', ['asc', 'desc'] as const);
  const state = enumParam(query.state, 'state', HOST_STATES);
  const seenWithinMs = durationParam(query.seen_within, 'seen_within');
  const notSeenForMs = durationParam(query.not_seen_for, 'not_seen_for');
  const details = enumParam(query.details, 'details', DETAILS_STATES);
  const group = textParam(query.group, 'group');
  const user = textParam(query.user, 'user');
  const remoteVal = enumParam(query.remote, 'remote', ['yes', 'no'] as const);
  const remote = remoteVal === null ? null : remoteVal === 'yes';
  const agent = textParam(query.agent, 'agent');
  const name = textParam(query.name, 'name');
  const fqdn = textParam(query.fqdn, 'fqdn');
  const ip = textParam(query.ip, 'ip');
  const waiting = enumParam(query.waiting, 'waiting', ['true', '1'] as const) !== null;
  const tags = tagParam(query.tag);
  const untagged = enumParam(query.untagged, 'untagged', ['true', '1'] as const) !== null;
  if (untagged && tags.length > 0) throw new HttpError(400, 'untagged cannot be combined with tag');
  const facets = ['true', '1'].includes(enumParam(query.facets, 'facets', ['true', 'false', '1', '0'] as const) ?? '');
  const norm = (v: unknown, ms: number | null) => (ms === null ? null : String(v).trim().toLowerCase());
  return {
    sort, dir, state, seenWithinMs, notSeenForMs, details, group, user, remote, agent, name, fqdn, ip, waiting, tags, untagged, facets,
    echo: {
      sort, dir: sort ? (dir ?? 'asc') : null, state, seen_within: norm(query.seen_within, seenWithinMs),
      not_seen_for: norm(query.not_seen_for, notSeenForMs), details, group, user, remote: remoteVal, agent, name, fqdn, ip, waiting,
      tag: tags, untagged,
    },
  };
}

export function registerInventoryRoutes(app: express.Application, deps: InventoryRouteDeps): void {
  const { store, sync } = deps;
  const presence = deps.presence ?? new PresenceStats(store);

  /**
   * @swagger
   * components:
   *   schemas:
   *     InventoryHost:
   *       type: object
   *       description: One row of the local hostname index
   *       properties:
   *         protectedEntityId: { type: string }
   *         endpointId: { type: string, nullable: true }
   *         name: { type: string }
   *         fqdn: { type: string, nullable: true }
   *         ip: { type: string, nullable: true }
   *         os: { type: string, nullable: true }
   *         osFamily: { type: string, nullable: true, enum: [windows, linux, mac, other] }
   *         isOnline: { type: boolean, nullable: true, description: As of the last sweep }
   *         lastSync: { type: string, nullable: true }
   *         powerState: { type: integer, nullable: true }
   *         remoteAccessCapable: { type: boolean, nullable: true }
   *         isManaged: { type: boolean, nullable: true }
   *         groupPath: { type: string, nullable: true }
   *         lastUser: { type: string, nullable: true, description: First logged-in user the console reports }
   *         users: { type: array, items: { type: string } }
   *         agentVersion: { type: string, nullable: true, description: Agent / product version from the details lane }
   *         firstSeen: { type: string, format: date-time }
   *         lastSeen: { type: string, format: date-time }
   *         detailsFetchedAt: { type: string, format: date-time, nullable: true }
   *         tags:
   *           type: array
   *           description: "GravityZone tags on the host (custom and automatic) as of the last sweep, by name; name/type null = the id is not in the tag catalogue"
   *           items: { $ref: '#/components/schemas/InventoryHostTag' }
   *     InventoryHostTag:
   *       type: object
   *       properties:
   *         id: { type: string }
   *         name: { type: string, nullable: true }
   *         type: { type: integer, nullable: true, description: "0 = custom, 1 = automatic (console Constants.GZ_TAGS)" }
   *     InventoryTagUsage:
   *       type: object
   *       properties:
   *         hosts: { type: integer, description: Indexed hosts carrying the tag }
   *         online: { type: integer, description: Of those, online as of the last sweep }
   *         offline: { type: integer }
   *         byOsFamily: { type: object, properties: { windows: { type: integer }, linux: { type: integer }, mac: { type: integer }, other: { type: integer } } }
   *     InventoryTag:
   *       allOf:
   *         - $ref: '#/components/schemas/InventoryTagUsage'
   *         - type: object
   *           properties:
   *             id: { type: string }
   *             name: { type: string }
   *             type: { type: integer, nullable: true, description: "0 = custom, 1 = automatic (assigned by the console's tag rules); other values as the console sends them" }
   *             typeLabel: { type: string, example: Custom, description: "Custom, Automatic, or Type N for a value the console bundle does not name" }
   *             description: { type: string, nullable: true }
   *             created: { type: string, nullable: true, description: Console wall time without offset }
   *             lastModified: { type: string, nullable: true, description: Console wall time without offset }
   *             firstSeen: { type: string, format: date-time, description: First catalogue read that listed it }
   *             lastSeen: { type: string, format: date-time, description: Last catalogue read that listed it }
   *     InventoryNextLikelyOnline:
   *       type: object
   *       properties:
   *         at: { type: string, format: date-time, nullable: true, description: "Start of the predicted hour (now when it is the current hour); null for basis none" }
   *         confidence: { type: number, description: "0..1 (bucket: its online ratio; pooled: 0.8 x the pooled online ratio; transition: 0.5 x share of online transitions within 1 h of the median; none: 0)" }
   *         basis: { type: string, enum: [bucket, pooled, transition, none], description: "bucket = the weekday-hour's own samples; pooled = the same hour over Mon–Fri or Sat–Sun while the own bucket has fewer than 3 samples" }
   *         pool: { type: string, enum: [workdays, weekend], description: Only for basis pooled; the day class the hour was pooled over }
   *     InventoryCompactPresence:
   *       type: object
   *       description: Compact host presence carried by inventory host rows
   *       properties:
   *         currentState: { type: string, enum: [online, offline, unknown] }
   *         lastOnlineAt: { type: string, format: date-time, nullable: true }
   *         nextLikelyOnline: { $ref: '#/components/schemas/InventoryNextLikelyOnline' }
   *         typicalLabel: { type: string, nullable: true, example: "Mon–Fri 08:00–18:00" }
   *         typicalBasis: { $ref: '#/components/schemas/InventoryTypicalBasis' }
   *         samples: { type: integer }
   *         onlineRatio: { type: number, nullable: true }
   *         timeZone: { type: string, nullable: true, description: Zone of the weekday/hour buckets (PRESENCE_TIMEZONE; null = server local) }
   *     InventoryTypicalBasis:
   *       type: string
   *       nullable: true
   *       enum: [bucket, pooled, mixed, null]
   *       description: "Where the hours of typicalWindows come from: bucket = own weekday-hour samples only; pooled = every hour pooled over Mon–Fri / Sat–Sun; mixed = both; null = no windows"
   *     InventoryHostPresence:
   *       type: object
   *       properties:
   *         enabled: { type: boolean, description: PRESENCE_ENABLED }
   *         protectedEntityId: { type: string }
   *         samples: { type: integer, description: Total presence samples }
   *         firstSeenAt: { type: string, format: date-time, nullable: true, description: Tracked since }
   *         lastOnlineAt: { type: string, format: date-time, nullable: true, description: "Last online sample, or the agent's last sync when a later offline observation showed a newer one" }
   *         lastOfflineAt: { type: string, format: date-time, nullable: true }
   *         lastSampleAt: { type: string, format: date-time, nullable: true }
   *         onlineRatio: { type: number, nullable: true, description: "Online samples / samples (null without samples)" }
   *         currentState: { type: string, enum: [online, offline, unknown] }
   *         typicalWindows:
   *           type: array
   *           description: "Usual hours: consecutive hours of one weekday with online ratio >= 0.6 over >= 2 samples (the hour's own bucket when it has 2, else the same hour pooled over Mon–Fri or Sat–Sun), merged"
   *           items:
   *             type: object
   *             properties:
   *               dow: { type: integer, minimum: 0, maximum: 6, description: 0 = Sunday }
   *               fromHour: { type: integer, description: Inclusive start hour }
   *               toHour: { type: integer, description: "Exclusive end hour (24 = midnight)" }
   *               ratio: { type: number }
   *               pooledHours: { type: integer, description: Hours of the window that qualified through their day-class pool (Mon–Fri or Sat–Sun) instead of their own bucket }
   *         typicalLabel: { type: string, nullable: true, example: "Mon–Fri 08:00–18:00", description: Summary of typicalWindows (null = no pattern yet) }
   *         typicalBasis: { $ref: '#/components/schemas/InventoryTypicalBasis' }
   *         nextLikelyOnline: { $ref: '#/components/schemas/InventoryNextLikelyOnline' }
   *         uptimeByDow: { type: array, minItems: 7, maxItems: 7, items: { type: number }, description: "Online ratio per weekday (index 0 = Sunday; 0 without samples)" }
   *         samplesByDow: { type: array, minItems: 7, maxItems: 7, items: { type: integer }, description: Samples per weekday (index 0 = Sunday) }
   *         timeZone: { type: string, nullable: true }
   */

  /**
   * @swagger
   * /api/inventory/hosts:
   *   get:
   *     summary: Search the local hostname index (no console call)
   *     description: |
   *       Every managed endpoint from the background full sweep (console: ProtectedEntitiesEPS.readRecordsNirvana; Public API: getNetworkInventoryItems)
   *       plus the details lane (getEntityInfo / getManagedEndpointDetails: logged-in users, group, policy).
   *       `q` matches name, FQDN, IP and logged-in user tokens, case-insensitive, ranked
   *       exact id/name/FQDN/IP > name prefix > name substring > FQDN substring > IP prefix > user token;
   *       each row carries `matchedBy`. Without `sort`, rows are listed by that rank (with `q`), then online first, then by name.
   *       `sort` replaces that order: one key, `dir` asc (default) or desc, hosts without a value last in both directions,
   *       ties by name (then id). IP sorts numerically (IPv4, then IPv6, then other text); `last_seen` is the agent's last
   *       sync. Filters combine with AND. `seen_within` / `not_seen_for` compare the agent's last sync with now; hosts
   *       without a last sync match neither.
   *       Each row also carries `presence` (InventoryCompactPresence; null when the host has no presence data
   *       or the presence lookup failed). Answers while the console is not configured only with the Public API source
   *       (INVENTORY_SOURCE=public-api); otherwise the /api 503 applies.
   *     tags:
   *       - Inventory
   *     parameters:
   *       - in: query
   *         name: q
   *         schema:
   *           type: string
   *           maxLength: 256
   *       - in: query
   *         name: name
   *         schema:
   *           type: string
   *           maxLength: 256
   *         description: "Host name contains this text, case-insensitive (% and _ match literally); combines with q (AND)"
   *       - in: query
   *         name: fqdn
   *         schema:
   *           type: string
   *           maxLength: 256
   *         description: FQDN contains this text, case-insensitive
   *       - in: query
   *         name: ip
   *         schema:
   *           type: string
   *           maxLength: 256
   *           example: '10.22.'
   *         description: IP address contains this text (a leading part like 10.22. works as a prefix)
   *       - in: query
   *         name: online
   *         schema:
   *           type: string
   *           enum: ['true', 'false', '1', '0', online, offline]
   *       - in: query
   *         name: os
   *         schema:
   *           type: string
   *           enum: [windows, linux, mac, other]
   *         description: "`other` also matches hosts without an OS family"
   *       - in: query
   *         name: state
   *         schema:
   *           type: string
   *           enum: [online, offline, unknown]
   *         description: "`unknown` = the sweep carried no online flag; combines with `online` (AND)"
   *       - in: query
   *         name: seen_within
   *         schema:
   *           type: string
   *           pattern: '^[0-9]{1,6}[hd]$'
   *           example: 7d
   *         description: Agent last sync within this long (1h to 3650d)
   *       - in: query
   *         name: not_seen_for
   *         schema:
   *           type: string
   *           pattern: '^[0-9]{1,6}[hd]$'
   *           example: 30d
   *         description: Agent last sync longer ago than this (1h to 3650d)
   *       - in: query
   *         name: details
   *         schema:
   *           type: string
   *           enum: [ok, failed, pending]
   *         description: "Details lane: ok = fetched, failed = the last fetch failed, pending = never fetched"
   *       - in: query
   *         name: group
   *         schema:
   *           type: string
   *           maxLength: 256
   *         description: Group prefix, case-insensitive
   *       - in: query
   *         name: user
   *         schema:
   *           type: string
   *           maxLength: 256
   *         description: "Logged-in user token prefix (the account name or a part of it split at . _ -), case-insensitive"
   *       - in: query
   *         name: remote
   *         schema:
   *           type: string
   *           enum: ['yes', 'no']
   *         description: "Remote access capable (the Remote column); hosts without a stored value (shown as —) match neither"
   *       - in: query
   *         name: agent
   *         schema:
   *           type: string
   *           maxLength: 256
   *           example: 7.9.20.110
   *         description: Exact agent / product version (the Agent column; the values are in facets.agent)
   *       - in: query
   *         name: waiting
   *         schema:
   *           type: string
   *           enum: ['true', '1']
   *         description: Only hosts with waiting (pending) file or upload requests; 400 when no request queue is connected
   *       - in: query
   *         name: tag
   *         style: form
   *         explode: true
   *         schema:
   *           type: array
   *           maxItems: 20
   *           items: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' }
   *         description: "Tag id; repeat it (tag=a&tag=b) for hosts carrying ALL the given tags (the local index, as of the last sweep)"
   *       - in: query
   *         name: untagged
   *         schema:
   *           type: string
   *           enum: ['true', '1']
   *         description: Only hosts without any tag (cannot be combined with tag)
   *       - in: query
   *         name: sort
   *         schema:
   *           type: string
   *           enum: [name, fqdn, ip, os, group, user, online, last_seen, agent, remote]
   *         description: "Order (default: rank with q, then online first, then name). online: offline before online; remote: no before yes"
   *       - in: query
   *         name: dir
   *         schema:
   *           type: string
   *           enum: [asc, desc]
   *           default: asc
   *       - in: query
   *         name: facets
   *         schema:
   *           type: string
   *           enum: ['true', 'false', '1', '0']
   *         description: Also answer `facets` (online state, OS family, remote access and agent version counts under the other filters)
   *       - in: query
   *         name: page
   *         schema:
   *           type: integer
   *           default: 1
   *       - in: query
   *         name: per_page
   *         schema:
   *           type: integer
   *           default: 30
   *           maximum: 200
   *         description: "`limit` is accepted as an alias"
   *     responses:
   *       200:
   *         description: Matching index rows
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta: { type: object, description: Same pagination meta as DeviceList }
   *                 filters:
   *                   type: object
   *                   properties:
   *                     q: { type: string, nullable: true }
   *                     online: { type: boolean, nullable: true }
   *                     os: { type: string, nullable: true }
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                     sort: { type: string, nullable: true }
   *                     dir: { type: string, nullable: true, enum: [asc, desc, null] }
   *                     state: { type: string, nullable: true }
   *                     seen_within: { type: string, nullable: true }
   *                     not_seen_for: { type: string, nullable: true }
   *                     details: { type: string, nullable: true }
   *                     group: { type: string, nullable: true }
   *                     user: { type: string, nullable: true }
   *                     remote: { type: string, nullable: true, enum: ['yes', 'no', null] }
   *                     agent: { type: string, nullable: true }
   *                     name: { type: string, nullable: true }
   *                     fqdn: { type: string, nullable: true }
   *                     ip: { type: string, nullable: true }
   *                     waiting: { type: boolean }
   *                     tag: { type: array, items: { type: string } }
   *                     untagged: { type: boolean }
   *                 facets:
   *                   type: object
   *                   description: "Only with facets=true. Each facet counts under the other filters (state ignores online and state, os ignores os, remote ignores remote, agent ignores agent)"
   *                   properties:
   *                     state:
   *                       type: object
   *                       properties:
   *                         online: { type: integer }
   *                         offline: { type: integer }
   *                         unknown: { type: integer }
   *                     os:
   *                       type: object
   *                       properties:
   *                         windows: { type: integer }
   *                         linux: { type: integer }
   *                         mac: { type: integer }
   *                         other: { type: integer }
   *                     remote:
   *                       type: object
   *                       properties:
   *                         yes: { type: integer }
   *                         no: { type: integer }
   *                         unknown: { type: integer, description: No stored value }
   *                     agent:
   *                       type: array
   *                       description: Agent versions with host counts, newest first (numeric version order), at most 200
   *                       items:
   *                         type: object
   *                         properties:
   *                           version: { type: string }
   *                           count: { type: integer }
   *                     tags:
   *                       type: array
   *                       description: "Tags on the matching hosts with host counts, most used first (at most 500). Counted under ALL filters, the tag filter included: tags combine with AND, so each count is what adding that tag would leave"
   *                       items:
   *                         type: object
   *                         properties:
   *                           id: { type: string }
   *                           count: { type: integer }
   *                     untagged: { type: integer, description: "Hosts without any tag under the other filters (the tag filter left out)" }
   *                 index:
   *                   type: object
   *                   properties:
   *                     stale: { type: boolean, description: "No good sweep yet, or the last one is older than 2 x INVENTORY_REFRESH_MIN" }
   *                     lastSyncAt: { type: string, format: date-time, nullable: true }
   *                 data:
   *                   type: array
   *                   items:
   *                     allOf:
   *                       - $ref: '#/components/schemas/InventoryHost'
   *                       - type: object
   *                         properties:
   *                           matchedBy: { type: string, enum: [endpointId, protectedEntityId, exact, prefix, substring, fqdn, ip, user], description: Only with q }
   *                           presence:
   *                             allOf:
   *                               - $ref: '#/components/schemas/InventoryCompactPresence'
   *                             nullable: true
   *       400:
   *         description: "q, name, fqdn, ip, group, user or agent longer than 256 characters (or given twice); an invalid online, os, state, seen_within, not_seen_for, details, remote, waiting, untagged, sort, dir or facets value; a tag that is not an id or more than 20 tags; untagged with tag; waiting without a connected request queue"
   *       500:
   *         description: Index read failed
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/inventory/hosts', route('Failed to search the hostname index', async req => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    if (q.length > 256) throw new HttpError(400, 'q must be at most 256 characters');
    const online = boolParam(req.query.online, 'online');
    const os = osParam(req.query.os);
    const p = hostListParams(req.query as Record<string, unknown>);
    const { page, per_page, offset } = paginate(req, { defaultPerPage: 30, maxPerPage: 200 });
    let keys: string[] | null = null;
    if (p.waiting) {
      const watched = sync.watchedKeys();
      if (!watched) throw new HttpError(400, 'waiting is not available: no request queue is connected to the hostname index');
      keys = await watched;
    }
    const filter = {
      q: q || null, online, os, state: p.state, seenWithinMs: p.seenWithinMs, notSeenForMs: p.notSeenForMs, details: p.details,
      group: p.group, user: p.user, remote: p.remote, agent: p.agent, name: p.name, fqdn: p.fqdn, ip: p.ip, keys, sort: p.sort, dir: p.dir, now: Date.now(),
      tags: p.tags, untagged: p.untagged,
    };
    const [{ rows, total }, endpoints, facets] = await Promise.all([
      store.search({ ...filter, limit: per_page, offset }),
      store.getState('endpoints'),
      p.facets ? store.facets({ ...filter, limit: 0, offset: 0 }) : Promise.resolve(undefined),
    ]);
    const pres = await presence.compactFor(rows.map(r => r.protectedEntityId)).catch(e => {
      console.error('[inventory] presence lookup for the host list failed:', e);
      return {} as Record<string, never>;
    });
    return {
      meta: buildPaginationMeta(req, total, page, per_page),
      filters: { q: q || null, online, os, page, per_page, ...p.echo },
      index: { stale: sync.staleFrom(endpoints), lastSyncAt: endpoints.lastOkAt },
      ...(facets ? { facets } : {}),
      data: rows.map(r => ({ ...r, presence: pres[r.protectedEntityId] ?? null })),
    };
  }));

  /**
   * @swagger
   * /api/inventory/hosts/{id}/presence:
   *   get:
   *     summary: When is this host usually online (presence stats and next-online ETA)
   *     description: |
   *       From the presence samples the sweeps record (one per host per sweep, bucketed by weekday and hour
   *       in PRESENCE_TIMEZONE, default UTC) and the stored online/offline transitions. For hosts observed
   *       offline, the agent's last sync (read in PRESENCE_LASTSYNC_TIMEZONE) refines `lastOnlineAt` and the offline
   *       transition times; it never adds bucket samples.
   *       `id` is a protected entity id or an endpoint id (exact, case-sensitive). A host in the index without
   *       samples answers 200 with empty stats.
   *       Warm-up pooling: while a weekday-hour bucket has fewer samples than a rule needs, the same hour pooled over its
   *       day class (Mon–Fri together, Sat–Sun together) stands in; once the bucket has enough samples it alone decides,
   *       so a well-sampled bucket with a low ratio vetoes its pool.
   *       `typicalWindows` merges consecutive hours with an online ratio >= 0.6 (>= 2 samples) per weekday (0 = Sunday),
   *       `typicalLabel` summarises them ("Mon–Fri 08:00–18:00"), `typicalBasis` says whether pooled hours are in them.
   *       `nextLikelyOnline`: the first hour in the next 7 days that qualifies with ratio >= 0.5 over >= 3 samples, by its
   *       own bucket (basis `bucket`, confidence = ratio) or, while that is too thin, by its pool (basis `pooled`,
   *       confidence = 0.8 x the pooled ratio); else the median hour of the recent online transitions (basis
   *       `transition`); else basis `none`. `uptimeByDow`: ratio per weekday.
   *     tags:
   *       - Inventory
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *           maxLength: 256
   *     responses:
   *       200:
   *         description: Presence stats
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/InventoryHostPresence'
   *       400:
   *         description: id longer than 256 characters
   *       404:
   *         description: Neither in the index nor any presence data
   *       500:
   *         description: Index read failed
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/inventory/hosts/:id/presence', route('Failed to read the host presence', async req => {
    const id = String(req.params.id || '').trim();
    if (!id || id.length > 256) throw new HttpError(400, 'id is required (at most 256 characters)');
    const stats = await presence.forHost(id, Date.now());
    if (!stats) throw new HttpError(404, `Host "${id}" is not in the hostname index`);
    return { enabled: store.presenceConfig.enabled, ...stats };
  }));

  /**
   * @swagger
   * /api/inventory/hosts/{ref}:
   *   get:
   *     summary: One indexed host with its raw list record and details
   *     description: |
   *       `ref` is a hostname, FQDN, IP, endpoint id or protected entity id (case-insensitive).
   *       Order: id, then exact name/FQDN, then IP, then a unique name/FQDN prefix. 409 lists `candidates`
   *       when one of the first three is ambiguous; 404 lists up to 50 prefix `candidates` when there is no
   *       unique match. No `presence` field here (see /presence).
   *     tags:
   *       - Inventory
   *     parameters:
   *       - in: path
   *         name: ref
   *         required: true
   *         schema:
   *           type: string
   *           maxLength: 256
   *     responses:
   *       200:
   *         description: The indexed host with its stored list record and details
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/InventoryHost'
   *                 - type: object
   *                   properties:
   *                     matchedBy: { type: string, enum: [endpointId, protectedEntityId, exact, ip, prefix] }
   *                     tags: { type: array, items: { $ref: '#/components/schemas/InventoryHostTag' } }
   *                     raw: { type: object, nullable: true, description: Stored list record }
   *                     details: { type: object, nullable: true, description: Stored details-lane record }
   *                     detailsError: { type: string, nullable: true }
   *                     consoleUrl: { type: string, nullable: true, description: "The host's page in the GravityZone console ({console origin}/#!/network/endpoint/{protectedEntityId}, CONSOLE_HOST_URL overrides; route taken from the console's code, not a live address bar); null when the template uses {base} (the default does) and BITDEFENDER_BASE_URL is unset" }
   *       400:
   *         description: ref longer than 256 characters
   *       404:
   *         description: "Not in the index: {error, candidates?: InventoryHost[]}"
   *       409:
   *         description: "Several hosts match by id, exact name/FQDN or IP: {error, candidates: InventoryHost[]}"
   *       500:
   *         description: Index read failed
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/inventory/hosts/:ref', route('Failed to read the hostname index', async req => {
    const ref = String(req.params.ref || '').trim();
    if (!ref || ref.length > 256) throw new HttpError(400, 'ref is required (at most 256 characters)');
    const { byId, exact, ip, prefix } = await store.lookup(ref);
    const pick = async (h: InventoryHost, matchedBy: InventoryMatch) => ({ ...(await store.getFull(h.protectedEntityId)), matchedBy, consoleUrl: consoleHostUrl(h.protectedEntityId) });
    const lc = ref.toLowerCase();
    for (const [rows, kind] of [[byId, 'id'], [exact, 'exact'], [ip, 'ip']] as Array<[InventoryHost[], string]>) {
      if (rows.length === 1) {
        const m: InventoryMatch = kind === 'id' ? (rows[0].endpointId === lc && rows[0].protectedEntityId !== lc ? 'endpointId' : 'protectedEntityId') : kind === 'ip' ? 'ip' : 'exact';
        return pick(rows[0], m);
      }
      if (rows.length > 1) throw new HttpError(409, `Several indexed hosts match "${ref}"`, { candidates: rows });
    }
    if (prefix.length === 1) return pick(prefix[0], 'prefix');
    throw new HttpError(404, `Host "${ref}" is not in the hostname index`, prefix.length > 0 ? { candidates: prefix.slice(0, 50) } : undefined);
  }));

  /**
   * @swagger
   * /api/inventory/tags:
   *   get:
   *     summary: GravityZone tags with their host counts (local index, no console call)
   *     description: |
   *       The tag catalogue (GzTags.readRecords, refreshed by the tags lane after every sweep) joined with the tags each
   *       host carried in the last sweep (specifics.gzTagIds). `unknown` lists tag ids hosts carry that the catalogue
   *       lacks (deleted since, or the catalogue not read yet), with the name a host row carried when it did.
   *       `limits.maxAllowed` is the company's tag limit as of the last catalogue read. Optional `q` (name contains,
   *       case-insensitive) and `type` narrow `data` only; `summary` is always the whole fleet. Same access as the
   *       Hosts list.
   *     tags:
   *       - Inventory
   *     parameters:
   *       - in: query
   *         name: q
   *         schema: { type: string, maxLength: 256 }
   *       - in: query
   *         name: type
   *         schema: { type: integer, minimum: 0, maximum: 99 }
   *         description: "0 = custom, 1 = automatic"
   *     responses:
   *       200:
   *         description: Tags with usage
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 data: { type: array, items: { $ref: '#/components/schemas/InventoryTag' } }
   *                 unknown:
   *                   type: array
   *                   items:
   *                     allOf:
   *                       - $ref: '#/components/schemas/InventoryTagUsage'
   *                       - type: object
   *                         properties:
   *                           id: { type: string }
   *                           name: { type: string, nullable: true }
   *                 summary:
   *                   type: object
   *                   properties:
   *                     hostsTotal: { type: integer }
   *                     hostsTagged: { type: integer }
   *                     hostsUntagged: { type: integer }
   *                     assignments: { type: integer, description: "(host, tag) pairs" }
   *                     catalogue: { type: integer, description: Tags in the catalogue }
   *                     byType: { type: object, additionalProperties: { type: integer }, description: "Catalogue tags per type value (keys '0', '1', ...)" }
   *                     tagsUsed: { type: integer }
   *                     tagsUnused: { type: integer, description: Catalogue tags no indexed host carries }
   *                     unknownIds: { type: integer }
   *                 limits:
   *                   type: object
   *                   properties:
   *                     maxAllowed: { type: integer, nullable: true }
   *                 index:
   *                   type: object
   *                   properties:
   *                     stale: { type: boolean }
   *                     lastSyncAt: { type: string, format: date-time, nullable: true, description: Last good sweep (the per-host tags) }
   *                     tagsRefreshedAt: { type: string, format: date-time, nullable: true, description: Last good catalogue read }
   *                     tagsEnabled: { type: boolean, description: "false: the index source carries no tags (Public API)" }
   *       400:
   *         description: q longer than 256 characters or an invalid type
   *       500:
   *         description: Index read failed
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/inventory/tags', route('Failed to read the tags', async req => {
    const q = (textParam(req.query.q, 'q') ?? '').toLowerCase();
    let type: number | null = null;
    if (req.query.type !== undefined && req.query.type !== '') {
      const t = typeof req.query.type === 'string' && /^[0-9]{1,2}$/.test(req.query.type) ? Number(req.query.type) : NaN;
      if (!Number.isFinite(t)) throw new HttpError(400, 'type must be a number from 0 to 99');
      type = t;
    }
    const { data, unknown, summary, limits, endpoints, tagsLane } = await tagListData(store, q, type);
    return {
      data,
      unknown,
      summary,
      limits,
      index: { stale: sync.staleFrom(endpoints), lastSyncAt: endpoints.lastOkAt, tagsRefreshedAt: tagsLane.lastOkAt, tagsEnabled: sync.laneEnabled('tags') },
    };
  }));

  /**
   * @swagger
   * /api/inventory/tags/{id}:
   *   get:
   *     summary: One tag with its host counts and the tags that share its hosts (local index)
   *     description: |
   *       `id` is a tag id from the catalogue or one found on hosts (then `known` is false and name/type are null).
   *       `cooccurring`: the other tags on this tag's hosts, most shared first (at most 20). The hosts themselves:
   *       GET /api/inventory/hosts?tag={id}.
   *     tags:
   *       - Inventory
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' }
   *     responses:
   *       200:
   *         description: The tag
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/InventoryTagUsage'
   *                 - type: object
   *                   properties:
   *                     id: { type: string }
   *                     known: { type: boolean, description: In the catalogue }
   *                     name: { type: string, nullable: true }
   *                     type: { type: integer, nullable: true }
   *                     typeLabel: { type: string, nullable: true }
   *                     description: { type: string, nullable: true }
   *                     created: { type: string, nullable: true }
   *                     lastModified: { type: string, nullable: true }
   *                     cooccurring:
   *                       type: array
   *                       items:
   *                         type: object
   *                         properties:
   *                           id: { type: string }
   *                           name: { type: string, nullable: true }
   *                           hosts: { type: integer, description: Hosts carrying both tags }
   *       400:
   *         description: Not a tag id
   *       404:
   *         description: Neither in the catalogue nor on any indexed host
   *       500:
   *         description: Index read failed
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/inventory/tags/:id', route('Failed to read the tag', async req => {
    const id = String(req.params.id || '').trim();
    if (!TAG_ID.test(id)) throw new HttpError(400, 'id must be a tag id (letters, digits, _ or -, at most 64 characters)');
    const detail = await tagDetailData(store, id);
    if (!detail) throw new HttpError(404, 'This tag is neither in the tag catalogue nor on any indexed host');
    return detail;
  }));

  /**
   * @swagger
   * /api/inventory/status:
   *   get:
   *     summary: Hostname index health and fleet counts
   *     description: |
   *       Lanes (endpoints full sweep, details backfill, presence, tags catalogue) with last start/finish/ok, last error, next run;
   *       `tags`: tag sync facts (counts only: catalogue, hostsTagged, assignments, unknownIds, maxAllowed, byType, lastRefreshAt);
   *       counts (total, online, offline, unknown, byOsFamily, withDetails, detailsCoveragePct, userTokens);
   *       `stale` when there is no good sweep yet or the last one is older than 2 x INVENTORY_REFRESH_MIN.
   *       `source`: `public-api` (GravityZone Public API, API key) or `console` (internal RPCs, web session),
   *       with `sourceDetail` (host + variable name), `sourceProblem` and `idle` (no usable source).
   *       Exempt from the /api 503: answers while the console is not configured.
   *     tags:
   *       - Inventory
   *     responses:
   *       200:
   *         description: Index status
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 enabled: { type: boolean, description: INVENTORY_ENABLED }
   *                 source: { type: string, enum: [public-api, console] }
   *                 sourceDetail: { type: string }
   *                 sourceProblem: { type: string, nullable: true }
   *                 idle: { type: boolean }
   *                 stale: { type: boolean }
   *                 lastSyncAt: { type: string, format: date-time, nullable: true }
   *                 counts:
   *                   type: object
   *                   properties:
   *                     total: { type: integer }
   *                     online: { type: integer }
   *                     offline: { type: integer }
   *                     unknown: { type: integer }
   *                     byOsFamily: { type: object, additionalProperties: { type: integer } }
   *                     withDetails: { type: integer }
   *                     userTokens: { type: integer }
   *                     detailsCoveragePct: { type: number }
   *                 lanes:
   *                   type: object
   *                   description: "Keys endpoints, details, presence; each {lastStartedAt, lastFinishedAt, lastOkAt, lastError, rowsSeen, pages, running, nextRunAt, stats, consecutiveFailures}; presence also has enabled"
   *                   additionalProperties:
   *                     type: object
   *                 tags:
   *                   type: object
   *                   description: "{enabled, catalogue, hostsTagged, assignments, unknownIds, maxAllowed, byType, lastRefreshAt, lastError, sweepRowsWithoutTagField}"
   *                 presenceHistory:
   *                   type: object
   *                   description: "Presence history file (PRESENCE_DB_PATH): {dbPath, available, error, migration (none|pending|done|failed), migrationError, migrated {at, buckets, transitions, ms} or null, counts {hosts, buckets, transitions} or null}. available=false: the file could not be opened and presence history is not recorded."
   *                 config:
   *                   type: object
   *                   description: "Effective INVENTORY_* settings {enabled, refreshMin, detailsRefreshMin, detailsPerSync, detailsTtlMin, detailsBudgetSec, presenceRefreshMin, presenceMaxHosts, pageDelayMs, pageSize, maxPages}"
   *       500:
   *         description: Index read failed
   */
  app.get('/api/inventory/status', route('Failed to read the hostname index status', async () => (deps.getStatus ? deps.getStatus() : sync.getStatus())));

  /**
   * @swagger
   * /api/inventory/sync:
   *   post:
   *     summary: Run an index lane now (admin)
   *     description: |
   *       Starts the lane in the background and answers 202. Admin only: members of DASHBOARD_ADMIN_GROUP
   *       (X-Authentik-* headers from the forward-auth proxy); a request without those headers counts as admin
   *       unless DASHBOARD_REQUIRE_AUTH=true (then 401). 503 while the console is not configured, unless the
   *       index uses the Public API source.
   *     tags:
   *       - Inventory
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               lane:
   *                 type: string
   *                 enum: [endpoints, details, presence, tags]
   *                 default: endpoints
   *     responses:
   *       202:
   *         description: Accepted
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 lane: { type: string, enum: [endpoints, details, presence, tags] }
   *                 accepted: { type: boolean, enum: [true] }
   *                 timestamp: { type: string, format: date-time }
   *       400:
   *         description: "Unknown lane, or the tags lane on a source without tags"
   *       401:
   *         description: "No X-Authentik-Username header while DASHBOARD_REQUIRE_AUTH=true: {error: Unauthorized, message, hint, requireAuth}"
   *       403:
   *         description: "Not in DASHBOARD_ADMIN_GROUP: {error: Forbidden, message, userGroups}"
   *       409:
   *         description: Lane already running (or the sync is shutting down)
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.post('/api/inventory/sync', authentikMiddleware, requireAdmin(), route('Failed to start the index sync', async (req, res) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const lane = (body.lane === undefined ? 'endpoints' : body.lane) as InventoryLane;
    if (lane !== 'endpoints' && lane !== 'details' && lane !== 'presence' && lane !== 'tags') throw new HttpError(400, 'lane must be endpoints, details, presence or tags');
    if (lane === 'tags' && !sync.laneEnabled('tags')) throw new HttpError(400, 'the tags lane is off: this index source carries no tags');
    const r = sync.kick(lane);
    if (!r.accepted) throw new HttpError(409, `The ${lane} lane is already running`);
    res.status(202).json({ lane, accepted: true, timestamp: new Date().toISOString() });
  }));
}
