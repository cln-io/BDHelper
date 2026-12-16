/**
 * find_incidents_by_indicator: "which incidents involve this IP / hash / domain / URL / user / file / process?".
 *
 * Console evidence (research/*.har, read 2026-12):
 *  - Entity filter, captured on the wire (login_search_incidents_browse_incidents.har tid 35-37): the Incidents grid's
 *    Entities type-ahead UnifiedIncidents.getIncidentsEntities {page: 1, limit: 100, searchString, filters: []} answers
 *    [{label, value, type}] (type 1 endpoint, 103 IP, 104 domain seen; the console's node types also list users 20-26,
 *    email 102, DNS 105, ...), and readRecords then filters with {property: 'entities', value: [{label, type}]} next to
 *    status, assignee and the empty alert search, without a type filter. Exactly what list_incidents' host filter sends.
 *  - Field search (the grid's "Parameter" drop-down: Alert name, ATT&CK technique, IP, MD5, SHA256, Node name, ...):
 *    verified live for IP (2026-12-09, browser network tab): readRecords {page: 1, limit: 100, filter: [status,
 *    {assignee: null}, {property: 'searchFields.values.ip', value: '<ip as a plain string>'}, {insertDemoIncident: true}]}
 *    (the parameter REPLACES the alert-name search: no `searchFields.values.alerts` beside it; no type) and the
 *    matching incident came back. The other fields (searchFields.values.{md5, sha256, name, username, fileName,
 *    filePath, processName, processPath, url}, named by the console's scripts: COMPLEX_SEARCH_FILTERS,
 *    Constants.EDR.Incidents.Filters) go out the same way, only the property differs, but are not confirmed live: a
 *    hit on one of those is checked against the same request without the field (as many incidents = ignored, its rows
 *    dropped). IP needs no such check.
 *  - No SHA-1 search exists in the console's lists; rows carry no searchable hashes either.
 *
 * Bounded: one type-ahead call, at most 3 searches of at most SCAN_PAGES pages of 100, one 5-row baseline read when an
 * unverified field search had a hit. Local cross-checks (no console call): the quarantine list (file name / path; it stores no hashes)
 * and the inventory (IP or name → host, user → hosts the user is logged on to).
 */
import net from 'net';
import { z } from 'zod';
import type { IncidentRecord } from '../../types/index.js';
import type { QuarantineItem } from '../../dashboard/quarantine.js';
import type { InventoryHost } from '../../inventory/store.js';
import { mcpActor } from '../../services/actor.js';
import { redactForLog } from '../../server/log-safe.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { IncidentPort } from '../deps.js';
import { mcpWarn, recordToolError, safe } from '../log.js';
import { fitBudget } from './util.js';
import {
  assertConsoleReady, clip, consoleCall, expandStatus, incidentRow, incidentTypeChoice, parseTime, statusNames, timeOf, TYPE_WORDS,
} from './incidents.js';
import { lastDaysWindow, partialList, quarantineRow } from './quarantine.js';

export const INDICATOR_KINDS = ['ip', 'domain', 'url', 'md5', 'sha1', 'sha256', 'file', 'path', 'process', 'user', 'host'] as const;
/** `name` = a bare word the detector cannot place (a host or a user name): searched as both. */
export type IndicatorKind = typeof INDICATOR_KINDS[number] | 'name';

/** Console pages of 100 each search reads at most (the newest incidents first). */
export const INDICATOR_SCAN_PAGES = 3;
const PAGE_SIZE = 100;

/** Grid search fields whose request shape and effect were verified on a live console (no ignored-field check). */
const VERIFIED_FIELDS = new Set(['ip']);

/** The grid search fields this tool uses (COMPLEX_SEARCH_FILTERS of the console's incidents grid) with their UI label. */
const FIELD_LABEL: Record<string, string> = {
  ip: 'IP', name: 'Node name', username: 'Username', fileName: 'File name', filePath: 'File path',
  processName: 'Process name', processPath: 'Process path', md5: 'MD5', sha256: 'SHA256', url: 'URL',
};

/** The console's node types (Constants.XDR.Nodes.Type) as words, for the matched entities. */
const ENTITY_TYPE: Record<number, string> = {
  1: 'endpoint', 2: 'server', 3: 'mobile_device', 4: 'printer', 5: 'router', 6: 'iot',
  20: 'user', 21: 'user_aws', 23: 'user_gcp', 24: 'user_ad', 25: 'user_azure_ad', 26: 'user_atlassian',
  101: 'attacker', 102: 'email', 103: 'ip', 104: 'domain', 105: 'dns', 106: 'dga', 107: 'cloud_storage', 108: 'tor_node', 109: 'external_drive',
};

const entityType = (t: number): string => ENTITY_TYPE[t] ?? `type_${t}`;

/** Entity types an explicit `user` indicator may match: the user node types and e-mail. */
const USER_ENTITY_TYPES = new Set([20, 21, 23, 24, 25, 26, 102]);

/** Exact entities sent in one filter (and shown) at most. */
const MAX_ENTITIES = 10;

/** Per kind: the entity filter, and the grid search fields (at most two). */
const PLAN: Record<IndicatorKind, { entity: boolean; fields: string[] }> = {
  ip: { entity: true, fields: ['ip'] },
  domain: { entity: true, fields: ['name'] },
  host: { entity: true, fields: ['name'] },
  url: { entity: false, fields: ['url'] },
  md5: { entity: false, fields: ['md5'] },
  sha256: { entity: false, fields: ['sha256'] },
  sha1: { entity: false, fields: [] },
  file: { entity: false, fields: ['fileName'] },
  process: { entity: false, fields: ['processName'] },
  path: { entity: false, fields: ['filePath', 'processPath'] },
  user: { entity: true, fields: ['username'] },
  name: { entity: true, fields: ['username'] },
};

/** File extensions that make a dotted word a file name (not a domain). No `com` / `one`: those are common TLDs. */
const EXEC_EXT = new Set(['exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'msi', 'msp', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'jse', 'wsf', 'hta', 'jar', 'lnk', 'elf', 'bin']);
const OTHER_EXT = new Set(['js', 'py', 'sh', 'so', 'zip', 'rar', '7z', 'iso', 'img', 'vhd', 'vhdx', 'doc', 'docx', 'docm', 'xls', 'xlsx', 'xlsm', 'ppt', 'pptx', 'pdf', 'rtf', 'tmp', 'dat', 'dmg', 'pkg', 'apk', 'txt', 'csv', 'htm', 'html', 'svg', 'reg', 'inf', 'ini', 'log', 'db']);

const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/i;
const DOMAIN_USER = /^[A-Za-z0-9._-]{1,64}\\[^\\/:*?"<>|\s]{1,104}$/;
const EMAIL = /^[^@\s]{1,64}@[^@\s]+\.[A-Za-z]{2,}$/;

/** Defanged forms analysts paste (198[.]51[.]100[.]7, hxxps://, example[.]test) → the plain value. */
export function refang(raw: string): { value: string; refanged: boolean } {
  const trimmed = raw.trim().replace(/^["'`]+|["'`]+$/g, '').trim();
  const value = trimmed
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/^hxxp(s?):\/\//i, 'http$1://')
    .replace(/^hxxp(s?)\[:\]\/\//i, 'http$1://');
  return { value, refanged: value !== trimmed };
}

const extOf = (name: string): string => {
  const m = /\.([A-Za-z0-9]{1,5})$/.exec(name);
  return m ? m[1].toLowerCase() : '';
};

const knownExt = (name: string): boolean => {
  const ext = extOf(name);
  return !!ext && (EXEC_EXT.has(ext) || OTHER_EXT.has(ext));
};

/** host or host:port of a schemeless URL's first segment (a domain or an IPv4 address). */
function looksLikeAuthority(seg: string): boolean {
  const host = seg.replace(/:\d{1,5}$/, '');
  return DOMAIN.test(host) || net.isIPv4(host);
}

/** The last segment of a path (either separator). */
export function baseName(p: string): string {
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? p;
}

/** The kind of an indicator by its shape (ip, hashes by length, url, DOMAIN\user, path, e-mail, file, domain, name). */
export function detectKind(v: string): IndicatorKind {
  const bare = v.replace(/^\[(.*)\]$/, '$1');
  if (net.isIP(bare)) return 'ip';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return 'url';
  // CORP\john.smith is a user; CORP\invoice.exe is a (relative) path
  if (DOMAIN_USER.test(v) && !knownExt(v)) return 'user';
  if (/^[A-Za-z]:[\\/]/.test(v) || v.startsWith('\\\\') || /^%[A-Za-z_]+%[\\/]/.test(v) || v.includes('\\')) return 'path';
  if (v.includes('/')) return looksLikeAuthority(v.split('/')[0]) ? 'url' : 'path';
  if (EMAIL.test(v)) return 'user';
  // File names may carry spaces ("Quarterly Report.pdf")
  if (knownExt(v)) return 'file';
  if (DOMAIN.test(v)) return 'domain';
  return 'name';
}

/** invalid_argument when an explicit kind does not fit the value (hash lengths, IP syntax). */
function checkKind(kind: IndicatorKind, v: string): void {
  const bad = (what: string) => { throw new ToolError('invalid_argument', `kind ${kind} needs ${what}; omit kind to detect it`, false); };
  if (kind === 'ip' && !net.isIP(v.replace(/^\[(.*)\]$/, '$1'))) bad('an IPv4 or IPv6 address');
  if (kind === 'md5' && !/^[a-f0-9]{32}$/i.test(v)) bad('32 hex characters');
  if (kind === 'sha1' && !/^[a-f0-9]{40}$/i.test(v)) bad('40 hex characters');
  if (kind === 'sha256' && !/^[a-f0-9]{64}$/i.test(v)) bad('64 hex characters');
}

/** The value sent to the console / matched locally: hashes lower-cased, IPv6 without brackets. */
function normalise(kind: IndicatorKind, v: string): string {
  if (kind === 'md5' || kind === 'sha1' || kind === 'sha256') return v.toLowerCase();
  if (kind === 'ip') return v.replace(/^\[(.*)\]$/, '$1');
  return v;
}

/** The user part of DOMAIN\user or user@domain (entities and logged-on users may carry either form). */
function userCore(v: string): string {
  if (v.includes('\\')) return v.split('\\').pop() || v;
  if (EMAIL.test(v)) return v.split('@')[0];
  return v;
}

/** Labels an entity of this indicator may carry (lower case). */
function entityLabels(kind: IndicatorKind, v: string): string[] {
  const out = new Set([v.toLowerCase()]);
  if (kind === 'user' || kind === 'name') out.add(userCore(v).toLowerCase());
  if (kind === 'host' && v.includes('.')) out.add(v.split('.')[0].toLowerCase());
  return [...out].filter(Boolean);
}

/** What a search matches, in words (returned with every search so the answer can say it). */
function fieldMatchText(field: string): string {
  return `the console's own "${FIELD_LABEL[field] ?? field}" search of the Incidents grid (searchFields.values.${field}); exact or partial matching is the console's. `
    + (VERIFIED_FIELDS.has(field)
      ? 'Request shape and effect verified on a live console'
      : 'Sent like the live-verified IP search (only the field differs); this field itself is not yet confirmed on a live console');
}

const ENTITY_MATCH_TEXT = 'incident entities (the Entities column: endpoints, IPs, domains, users, ...) whose label equals the indicator (case-insensitive), through the console\'s entity filter (as captured)';

interface SearchOutcome {
  how: 'entity' | 'field';
  field?: string;
  matches: string;
  /** entity: the exact labels the console filtered by; similar = other suggestions it offered. */
  matchedEntities?: Array<{ label: string; type: string }>;
  similarEntities?: Array<{ label: string; type: string }>;
  consoleTotal?: number;
  scanned?: number;
  scanComplete?: boolean;
  ignored?: boolean;
  /** The ignore check could not run: the rows are left out. */
  unverified?: boolean;
  note?: string;
  error?: string;
  records: IncidentRecord[];
}

/** A later page failed: the pages read before it are kept (scanComplete false, error set). */
class PartialScanError extends Error {
  constructor(cause: unknown, readonly partial: { records: IncidentRecord[]; total: number; scanned: number }) {
    super(cause instanceof Error ? cause.message : String(cause));
  }
}

/**
 * Read the newest pages of one filter (at most INDICATOR_SCAN_PAGES). Complete only when every incident the console
 * counted was read (an empty page before that is not completeness).
 */
async function scan(port: IncidentPort, filter: Array<{ property: string; value: unknown }>): Promise<{ records: IncidentRecord[]; total: number; scanned: number; complete: boolean }> {
  const records: IncidentRecord[] = [];
  let total = 0;
  for (let page = 1; page <= INDICATOR_SCAN_PAGES; page++) {
    let r: { data: IncidentRecord[]; total: number };
    try {
      r = await port.readIncidents(page, PAGE_SIZE, filter);
    } catch (e) {
      if (page === 1) throw e;
      throw new PartialScanError(e, { records, total, scanned: records.length });
    }
    total = r.total;
    records.push(...r.data);
    if (records.length >= r.total) return { records, total, scanned: records.length, complete: true };
    if (r.data.length === 0) break;
  }
  return { records, total, scanned: records.length, complete: false };
}

/** One console search; a failure becomes {error} (logged as `[mcp]` and in the error log), the other searches go on. */
async function guarded(ctx: ToolContext, what: string, base: Omit<SearchOutcome, 'records'>, fn: () => Promise<Partial<SearchOutcome>>): Promise<SearchOutcome> {
  try {
    return { ...base, records: [], ...(await fn()) } as SearchOutcome;
  } catch (e) {
    const message = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool find_incidents_by_indicator: ${what} failed: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
    recordToolError('find_incidents_by_indicator', 'warn', 'console_error', `${what} failed: ${message}`, ctx.user.username);
    // Pages read before a later page failed still count (the search is then partial, not empty)
    const p = e instanceof PartialScanError ? e.partial : null;
    return {
      ...base, records: p?.records ?? [], error: message.slice(0, 200),
      ...(p ? { consoleTotal: p.total, scanned: p.scanned, scanComplete: false } : {}),
    } as SearchOutcome;
  }
}

interface ConsoleAnswer {
  searches: SearchOutcome[];
  baselineTotal: number | null;
}

async function searchConsole(ctx: ToolContext, port: IncidentPort, kind: IndicatorKind, value: string, statuses: number[]): Promise<ConsoleAnswer> {
  const plan = PLAN[kind];
  const fields = [...plan.fields];
  // An executable's name is also searched as a process name
  if (kind === 'file' && EXEC_EXT.has(extOf(value))) fields.push('processName');
  const searches: SearchOutcome[] = [];
  if (plan.entity) {
    const search = kind === 'user' || kind === 'name' ? userCore(value) : value;
    searches.push(await guarded(ctx, 'the entity search', { how: 'entity', matches: ENTITY_MATCH_TEXT }, async () => {
      const suggested = await port.searchIncidentEntities(search);
      const wanted = new Set(entityLabels(kind, value));
      // An explicit user is matched against user / e-mail entities only (not an endpoint that happens to share the name)
      const typeOk = (t: number) => kind !== 'user' || USER_ENTITY_TYPES.has(t);
      const exact = suggested.filter(e => wanted.has(e.label.toLowerCase()) && typeOk(e.type)).slice(0, MAX_ENTITIES);
      const similar = suggested.filter(e => !exact.includes(e)).slice(0, 5).map(e => ({ label: clip(e.label, 200), type: entityType(e.type) }));
      // The type-ahead answers 100 suggestions at most: a full list may lack the exact one
      const capped = suggested.length >= 100;
      if (!exact.length) {
        return {
          matchedEntities: [], ...(similar.length ? { similarEntities: similar } : {}),
          note: capped ? 'no exact entity among the console\'s first 100 suggestions (the list was full: an exact one may exist beyond it)' : 'the console lists no incident entity with this exact label',
          consoleTotal: 0, scanned: 0, scanComplete: !capped,
        };
      }
      // As the console sends it: status, assignee, empty alert search, entities; no type
      const filter = port.buildIncidentFilterArray({ statuses, entities: exact.map(e => ({ label: e.label, type: e.type })) });
      const r = await scan(port, filter);
      return {
        matchedEntities: exact.map(e => ({ label: clip(e.label, 200), type: entityType(e.type) })), ...(similar.length ? { similarEntities: similar } : {}),
        consoleTotal: r.total, scanned: r.scanned, scanComplete: r.complete, records: r.records,
      };
    }));
  }
  for (const field of fields) {
    searches.push(await guarded(ctx, `the ${field} search`, { how: 'field', field, matches: fieldMatchText(field) }, async () => {
      // As the console's Parameter search sends it (verified live for IP): the text as a plain string, no alert search
      const filter = port.buildIncidentFieldSearch({ statuses, field, value });
      const r = await scan(port, filter);
      return { consoleTotal: r.total, scanned: r.scanned, scanComplete: r.complete, records: r.records };
    }));
  }
  // A field the console does not know may be ignored: then it answers as many incidents as without it. Every
  // unverified field search with a hit is checked (one 5-row read); one that cannot be told apart from "every
  // incident" is not counted as a match. IP is verified live and skips the check. A search with rows is checked even
  // when a later page failed (its first pages are kept), and a count of 0 next to rows (no usable total) is no proof.
  let baselineTotal: number | null = null;
  const toCheck = searches.filter(s => s.how === 'field' && !VERIFIED_FIELDS.has(s.field!) && ((s.consoleTotal ?? 0) >= 1 || s.records.length > 0));
  if (toCheck.length) {
    try {
      const base = await port.readIncidents(1, 5, port.buildIncidentFieldSearch({ statuses }));
      baselineTotal = base.total;
      for (const s of toCheck) {
        if (!s.consoleTotal || !baselineTotal) {
          s.unverified = true;
          s.note = 'could not check that the console applied this filter (the console gave no usable incident count): its rows are not counted as matches';
          s.records = [];
          mcpWarn(`tool find_incidents_by_indicator: no usable count to check the searchFields.values.${s.field} filter (with it ${s.consoleTotal ?? 0}, without it ${baselineTotal}) (user ${safe(ctx.user.username, 100)})`);
        } else if (s.consoleTotal === baselineTotal) {
          s.ignored = true;
          s.note = `the console answered as many incidents (${baselineTotal}) with this search as without it: the ${FIELD_LABEL[s.field!] ?? s.field} filter was probably not applied, so its rows are not counted as matches`;
          s.records = [];
          mcpWarn(`tool find_incidents_by_indicator: the console seems to ignore the searchFields.values.${s.field} filter (${baselineTotal} incidents either way) (user ${safe(ctx.user.username, 100)})`);
        }
      }
    } catch (e) {
      const message = redactForLog(e instanceof Error ? e.message : String(e));
      mcpWarn(`tool find_incidents_by_indicator: the baseline count failed: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
      recordToolError('find_incidents_by_indicator', 'warn', 'console_error', `the baseline count failed: ${message}`, ctx.user.username);
      for (const s of toCheck) {
        s.unverified = true;
        s.note = 'could not check that the console applied this filter (the count without it failed): its rows are not counted as matches';
        s.records = [];
      }
    }
  }
  return { searches, baselineTotal };
}

// ---------------------------------------------------------------- local cross-checks

function hostRow(ctx: ToolContext, h: InventoryHost): Record<string, unknown> {
  return {
    host: h.name, fqdn: h.fqdn, ip: h.ip, online: h.isOnline, lastSeen: h.lastSeen, lastUser: h.lastUser, endpointId: h.endpointId,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(h.protectedEntityId)}`),
    consoleUrl: ctx.consoleHostUrl(h.protectedEntityId),
  };
}

/** Inventory hosts read for the user cross-check. */
const USER_SEARCH_ROWS = 50;

const qualified = (u: string): boolean => u.includes('\\') || u.includes('@');

/**
 * Does the inventory user `u` match the indicator `v`? 'a' = the same account (equal, case-insensitive), 'b' = the same
 * user name where one side has no domain or the forms differ (DOMAIN\\user vs user@domain); null = different (two
 * accounts of the same form in different domains never match).
 */
function userMatch(v: string, u: string): 'a' | 'b' | null {
  const a = v.toLowerCase();
  const b = u.toLowerCase().trim();
  if (!b) return null;
  if (a === b) return 'a';
  if (userCore(a) !== userCore(b)) return null;
  const sameForm = (a.includes('\\') && b.includes('\\')) || (a.includes('@') && b.includes('@'));
  if (qualified(a) && qualified(b) && sameForm) return null;
  return 'b';
}

const uniqueHosts = (list: InventoryHost[]): InventoryHost[] => [...new Map(list.map(h => [h.protectedEntityId, h])).values()];

async function inventoryPart(ctx: ToolContext, kind: IndicatorKind, value: string): Promise<Record<string, unknown> | null> {
  if (!['ip', 'host', 'domain', 'user', 'name'].includes(kind)) return null;
  const inv = ctx.deps.inventory;
  if (!inv) return { checked: false, reason: 'no host inventory on this server' };
  try {
    const out: Record<string, unknown> = { checked: true };
    if (kind === 'ip' || kind === 'host' || kind === 'domain' || kind === 'name') {
      const found = await inv.store.lookup(value);
      const hosts = uniqueHosts(kind === 'ip' ? [...found.ip, ...found.exact] : [...found.byId, ...found.exact]);
      out[kind === 'ip' ? 'hostsWithThisIp' : 'hostsWithThisName'] = hosts.slice(0, 5).map(h => hostRow(ctx, h));
      if (hosts.length > 5) out.moreHosts = hosts.length - 5;
    }
    if (kind === 'user' || kind === 'name') {
      const { rows, total } = await inv.store.search({ q: userCore(value), state: null, limit: USER_SEARCH_ROWS, offset: 0 });
      const on: Array<{ h: InventoryHost; match: string }> = [];
      for (const h of rows) {
        const m = [...(h.users ?? []), h.lastUser ?? ''].map(u => userMatch(value, String(u))).filter(Boolean).sort()[0];
        if (m) on.push({ h, match: m === 'a' ? 'exact' : 'user name only (another or no domain)' });
      }
      out.hostsUserIsLoggedOnTo = on.slice(0, 5).map(({ h, match }) => ({ ...hostRow(ctx, h), userMatch: match }));
      out.userNote = 'logged-on users as of the last inventory refresh, not a login history';
      if (on.length > 5) out.moreUserHosts = on.length - 5;
      if (total > rows.length) out.userSearchTruncated = `only the first ${rows.length} of ${total} inventory hosts matching the name were checked`;
    }
    const st = await inv.status?.().catch(() => null);
    if (st) out.indexLastSyncAt = st.lastSyncAt ?? null;
    return out;
  } catch (e) {
    const message = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool find_incidents_by_indicator: the inventory could not be read: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
    recordToolError('find_incidents_by_indicator', 'warn', 'inventory_error', `the inventory could not be read: ${message}`, ctx.user.username);
    return { checked: false, error: 'inventory_error', message: message.slice(0, 200) };
  }
}

/** Quarantine rows read for the cross-check (one page of the service's maximum). */
const QUARANTINE_PAGE = 100;
const QUARANTINE_DAYS = 30;

async function quarantinePart(ctx: ToolContext, kind: IndicatorKind, value: string): Promise<Record<string, unknown> | null> {
  if (kind === 'md5' || kind === 'sha1' || kind === 'sha256') {
    return { checked: false, reason: 'the quarantine list stores no file hashes; search it by file name with list_quarantine { text }' };
  }
  if (kind !== 'file' && kind !== 'process' && kind !== 'path') return null;
  const q = ctx.deps.quarantine;
  if (!q) return { checked: false, reason: 'the quarantine list is not available on this server' };
  const name = baseName(value);
  const norm = (s: string) => s.toLowerCase().replace(/\//g, '\\');
  const next = `list_quarantine { text: "${name.replace(/["\\]/g, '')}", last_days: ${QUARANTINE_DAYS} }`;
  try {
    const ans = await q.list(mcpActor(ctx.user), { ...lastDaysWindow(QUARANTINE_DAYS), q: name, sort: 'date', dir: 'desc', perPage: QUARANTINE_PAGE, page: 1 });
    const items = ans.data as QuarantineItem[];
    // The list's text search also matches threat and host names: keep the file matches only
    const kept = items.filter(it => kind === 'path'
      ? norm(it.filePath || '').includes(norm(value))
      : (it.fileName || '').toLowerCase() === name.toLowerCase());
    const part = partialList(ans.window);
    const lower = (Number(ans.meta.total) || 0) > items.length || part.partial === true;
    return {
      checked: true,
      matches: kind === 'path' ? 'quarantined files whose path contains the indicator (case-insensitive)' : 'quarantined files with exactly this file name (case-insensitive)',
      count: kept.length,
      ...(lower ? { countIsLowerBound: true } : {}),
      ...(part.partial ? { note: part.partialNote } : {}),
      hosts: [...new Set(kept.map(it => it.endpointName).filter((n): n is string => !!n))].slice(0, 10),
      items: kept.slice(0, 5).map(it => quarantineRow(ctx, it)),
      window: { from: ans.filters.from, to: ans.filters.to },
      next,
    };
  } catch (e) {
    const message = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool find_incidents_by_indicator: quarantine could not be read: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
    recordToolError('find_incidents_by_indicator', 'warn', 'quarantine_error', `quarantine could not be read: ${message}`, ctx.user.username);
    return { checked: false, error: 'quarantine_error', message: message.slice(0, 200), next };
  }
}

// ---------------------------------------------------------------- the tool

const KIND_WORDS = ['auto', ...INDICATOR_KINDS] as const;

/** One search as the answer shows it (without the records). */
function searchView(s: SearchOutcome): Record<string, unknown> {
  const { records: _records, ...rest } = s;
  return rest;
}

export const findIncidentsByIndicator = defineTool({
  name: 'find_incidents_by_indicator',
  title: 'Find incidents by indicator (IOC)',
  description: 'Which incidents involve an indicator: IP, domain, URL, MD5 / SHA-256, file name, path, process, user or host (kind auto-detected). '
    + 'Every status by default; also checks local quarantine and inventory. Args: indicator, kind, status, last_days / since / until, type, offset.',
  input: z.object({
    indicator: z.string().min(1).max(1000).describe('The value: IP, domain, URL, hash, file name, path, process, user or host. Defanged forms ([.], hxxp) are accepted.'),
    kind: z.enum(KIND_WORDS).optional().describe('auto (default, detected from the value) or the kind to search as.'),
    status: z.string().max(100).optional().describe('any (default), open, closed; also new, investigating, false_positive; comma list.'),
    last_hours: z.number().int().min(1).max(8760).optional().describe('Created in the last N hours.'),
    last_days: z.number().int().min(1).max(365).optional().describe('Created in the last N days.'),
    since: z.string().max(40).optional().describe('Created at or after (ISO date).'),
    until: z.string().max(40).optional().describe('Created at or before (ISO date).'),
    type: z.enum(TYPE_WORDS).optional()
      .describe('edr / endpoint, xdr / organization, all / any. Unset: endpoint only unless MCP_INCLUDE_ORGANIZATION_INCIDENTS=true.'),
    offset: z.number().int().min(0).max(10000).optional().describe('First incident row (next_offset of the previous answer).'),
    limit: z.number().int().optional().describe('Incident rows, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const { value: plain, refanged } = refang(args.indicator);
    if (!plain) throw new ToolError('invalid_argument', 'indicator is empty', false);
    const detected = detectKind(plain);
    const kind: IndicatorKind = args.kind && args.kind !== 'auto' ? args.kind : detected;
    checkKind(kind, plain);
    const value = normalise(kind, plain);
    const limit = args.limit as number;
    const offset = args.offset ?? 0;
    const hours = args.last_hours ?? (args.last_days ? args.last_days * 24 : undefined);
    const since = hours ? Date.now() - hours * 3_600_000 : parseTime('since', args.since);
    const until = parseTime('until', args.until);
    const typing = incidentTypeChoice(args.type, false, ctx.deps.config.includeOrganizationIncidents);
    const statusWords = args.status?.trim() || 'any';

    // Local cross-checks first: they work without a console session
    const [inventory, quarantine] = await Promise.all([inventoryPart(ctx, kind, value), quarantinePart(ctx, kind, value)]);

    let incidents: Record<string, unknown>;
    let consoleSearch: Record<string, unknown>;
    let found = 0;
    let lowerBound = false;
    let excludedOrg = 0;
    const inc = ctx.deps.incidents;
    const notSearched = kind === 'sha1' ? 'the console has no SHA-1 search (its incident searches cover MD5 and SHA-256): no console search was made' : null;
    const empty = { total: null, offset, returned: 0, truncated: false, next_offset: null, items: [] };
    if (notSearched) {
      // Nothing the console could be asked: no session needed, and never "no incident found"
      incidents = { ...empty, notSearched };
      consoleSearch = { searches: [], notSearched };
    } else try {
      if (!inc) throw new ToolError('unavailable', 'incident tools are not wired on this server');
      assertConsoleReady(inc.console);
      const port = inc.port;
      const statuses = await consoleCall('indicator search failed', async () => port.parseIncidentStatuses(expandStatus(statusWords, port), 'open'));
      const answer = await consoleCall('indicator search failed', () => searchConsole(ctx, port, kind, value, statuses));
      // Union by incident id, with how each was found
      const byId = new Map<string, { rec: IncidentRecord; via: Set<string> }>();
      for (const s of answer.searches) {
        for (const r of s.records) {
          if (!r?._id) continue;
          const e = byId.get(r._id) ?? { rec: r, via: new Set<string>() };
          e.via.add(s.how === 'entity' ? 'entity' : `field:${s.field}`);
          byId.set(r._id, e);
        }
      }
      const wantType = typing.type === 'edr' ? 2 : typing.type === 'xdr' ? 1 : null;
      const kept: Array<{ rec: IncidentRecord; via: Set<string> }> = [];
      for (const e of byId.values()) {
        const created = timeOf(e.rec.created);
        if ((since != null || until != null) && created == null) continue;
        if (since != null && created! < since) continue;
        if (until != null && created! > until) continue;
        if (wantType !== null && e.rec.type !== wantType) {
          if (wantType === 2 && e.rec.type === 1) excludedOrg++;
          continue;
        }
        kept.push(e);
      }
      kept.sort((a, b) => (timeOf(b.rec.created) ?? 0) - (timeOf(a.rec.created) ?? 0) || (b.rec.number ?? 0) - (a.rec.number ?? 0));
      const names = statusNames(port);
      const window = kept.slice(offset, offset + limit);
      const more = kept.length > offset + window.length;
      found = kept.length;
      // A search that failed (nothing read), was ignored or could not be checked may have missed matches
      const failed = answer.searches.filter(s => s.error && !s.scanned).length;
      const ignored = answer.searches.filter(s => s.ignored || s.unverified).length;
      lowerBound = answer.searches.some(s => s.scanComplete === false || !!s.error) || ignored > 0;
      const noneWorked = failed + ignored === answer.searches.length;
      incidents = noneWorked
        ? {
          ...empty,
          error: failed ? 'console_error' : 'not_searchable',
          message: failed && ignored ? 'no console search worked: one failed, the console ignored the other (see consoleSearch.searches)'
            : failed ? 'every console search failed (see consoleSearch.searches)'
              : 'the console ignored the search for this kind of indicator: it could not be searched there (see consoleSearch.searches)',
        }
        : {
          total: kept.length, offset, returned: window.length, truncated: more, next_offset: more ? offset + window.length : null,
          ...(lowerBound ? { totalIsLowerBound: true, lowerBoundNote: 'a search read only the newest matching incidents, failed, or could not be checked: more matches may exist (see consoleSearch.searches). A narrower status reaches further back (the console applies it); the time window and type are applied here and do not' } : {}),
          items: window.map(e => ({ ...incidentRow(e.rec, port, names, ctx.consoleIncidentUrl), matchedBy: [...e.via] })),
        };
      consoleSearch = {
        searches: answer.searches.map(searchView),
        ...(answer.baselineTotal !== null ? { incidentsWithoutTheIndicatorFilter: answer.baselineTotal } : {}),
        notCovered: 'alert names (list_incidents search), command lines and registry keys are not searched here; the incident detail (get_incident section nodes) shows them',
      };
    } catch (e) {
      if (!(e instanceof ToolError) || !['console_unavailable', 'unavailable'].includes(e.code)) throw e;
      // No console session: the local checks still answer
      mcpWarn(`tool find_incidents_by_indicator: incidents not searched: ${safe(e.message, 300)} (user ${safe(ctx.user.username, 100)})`);
      recordToolError('find_incidents_by_indicator', 'warn', e.code, `incidents not searched: ${e.message}`, ctx.user.username);
      incidents = { ...empty, error: e.code, message: e.message, retryable: e.retryable };
      consoleSearch = { searches: [] };
      lowerBound = true;
    }

    const summary: string[] = [];
    if (typeof incidents.total === 'number') {
      summary.push(found ? `${lowerBound ? 'at least ' : ''}${found} incident(s) involve ${value}` : `no ${statusWords === 'any' ? '' : `${statusWords} `}incident found for ${value}${lowerBound ? ' among the searches that ran (see consoleSearch)' : ''}`);
    } else summary.push(notSearched ?? `incidents not searched: ${String(incidents.message ?? incidents.error)}`);
    if (excludedOrg) {
      summary.push(typing.typeDefault
        ? `${excludedOrg} organization incident(s) left out by the type default (type: "any" includes them)`
        : `${excludedOrg} organization incident(s) left out (type ${typing.type})`);
    }
    const invHosts = (inventory?.hostsWithThisIp ?? inventory?.hostsWithThisName) as Array<{ host: string }> | undefined;
    if (invHosts?.length) summary.push(`${kind === 'ip' ? 'the address belongs to' : 'the name is'} inventory host ${invHosts.map(h => h.host).join(', ')}`);
    const userHosts = inventory?.hostsUserIsLoggedOnTo as Array<{ host: string }> | undefined;
    if (userHosts?.length) summary.push(`the user was logged on to ${userHosts.map(h => h.host).join(', ')} at the last inventory refresh`);
    if (quarantine?.checked === true) {
      const qh = quarantine.hosts as string[];
      const atLeast = quarantine.countIsLowerBound === true;
      summary.push(quarantine.count
        ? `quarantined ${atLeast ? 'at least ' : ''}${quarantine.count} time(s) in the last ${QUARANTINE_DAYS} days${qh.length ? ` on ${qh.join(', ')}` : ''}`
        : atLeast ? `no matching quarantined file among the quarantine rows checked (${QUARANTINE_DAYS} days; list_quarantine reads further)` : `not quarantined in the last ${QUARANTINE_DAYS} days`);
    }

    const out: Record<string, unknown> = {
      indicator: value,
      kind,
      kindSource: args.kind && args.kind !== 'auto' ? 'given' : 'detected',
      ...(refanged ? { refanged: true } : {}),
      summary: summary.join('; '),
      filters: {
        status: statusWords, type: typing.type,
        since: since != null ? new Date(since).toISOString() : null, until: until != null ? new Date(until).toISOString() : null,
      },
      ...(typing.typeDefault ? { typeDefault: typing.typeDefault } : {}),
      ...(excludedOrg ? { excludedOrganizationIncidents: excludedOrg } : {}),
      incidents,
      consoleSearch,
      ...(inventory ? { inventory } : {}),
      ...(quarantine ? { quarantine } : {}),
    };
    const fitted = fitBudget(out, ['incidents'], () => 'find_incidents_by_indicator with the same arguments and offset: <incidents.next_offset>');
    const section = fitted.incidents as { next_offset?: number | null; note?: string };
    // A next_offset that does not move forward (every row cut by the budget) would send the caller round in circles
    if (section.next_offset != null && section.next_offset <= offset) {
      section.next_offset = null;
      section.note = 'the rows did not fit the answer size; open the incidents one by one with investigate_incident';
    }
    // fitBudget keeps 1 KB of room under the limit, so this line still fits
    if (section.next_offset != null) fitted.next = `find_incidents_by_indicator with the same arguments and offset ${section.next_offset}`;
    return fitted;
  },
});
