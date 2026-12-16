/**
 * list_incidents / get_incident: live console reads through the REST routes' helpers (IncidentHelpers in
 * src/server/routes/incidents.ts: same filters, same validation, same status map incl. INCIDENT_STATUS_MAP).
 * They never trigger a console login: without a usable session they answer console_unavailable at once.
 *
 * list_incidents lists incidents across the whole console; every filter is optional. With a host it resolves the
 * host in the local inventory (ambiguous_host / host_not_found), filters the console by the host's incident entity
 * when the console lists one, and otherwise scans the newest incidents (bounded, reported as scanned / scan_complete).
 * The row shape (incidentRow) is shared with investigate_incident and get_host.
 */
import { z } from 'zod';
import type { IncidentNote, IncidentRecord } from '../../types/index.js';
import { HttpError } from '../../server/route-errors.js';
import { ConsoleSessionUnavailableError } from '../../client/edr-client.js';
import { redactForLog } from '../../server/log-safe.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { ConsoleGate, IncidentPort } from '../deps.js';
import { compact, listResult, fitBudget, RESULT_BUDGET_BYTES } from './util.js';
import { hostLabels, resolveHostRef, type HostRef } from './hostref.js';
import { codePointLength, sliceCodePoints, stripHidden } from '../../actions/text.js';
import { mcpWarn, recordToolError, safe } from '../log.js';

/** Console pages of 100 a client-side filter (host without an incident entity, time window, severity) reads at most. */
export const SCAN_MAX_PAGES = 5;
export const SCAN_PAGE_SIZE = 100;

/** Statuses that count as closed; every other status of the map is "open" for the tools. */
const CLOSED_NAMES = new Set(['closed', 'false_positive']);

/** Minimum incident score (0-100) per severity word. The thresholds are this service's, not the console's. */
export const SEVERITY_MIN_SCORE: Record<string, number> = { low: 0, medium: 40, high: 70, critical: 90 };

/**
 * Severity words a tool accepts → the canonical word (list_incidents and summarize_incidents share it). Matched after
 * trim + lower case, so "High" and " CRITICAL " work too; the schema's enum is built from these keys.
 */
const SEVERITY_ALIASES = {
  low: 'low', lo: 'low', minor: 'low', info: 'low', informational: 'low',
  medium: 'medium', med: 'medium', moderate: 'medium',
  high: 'high', hi: 'high',
  critical: 'critical', crit: 'critical',
} as const;
type SeverityWord = keyof typeof SEVERITY_ALIASES;
const SEVERITY_WORDS = Object.keys(SEVERITY_ALIASES) as [SeverityWord, ...SeverityWord[]];
const lowerWord = (v: unknown): unknown => (typeof v === 'string' ? v.trim().toLowerCase() : v);

/** The `severity` argument of the incident tools: a minimum severity, synonyms and any letter case accepted. */
export const severityArg = () => z.preprocess(lowerWord, z.enum(SEVERITY_WORDS));

/** A severity argument (word or synonym) → the canonical word, undefined when unset. */
export function severityWord(v: string | undefined): 'low' | 'medium' | 'high' | 'critical' | undefined {
  return v ? SEVERITY_ALIASES[v as SeverityWord] : undefined;
}

/** list_incidents' sort words → the order (newest = the console's own order). */
const SORT_ALIASES = { newest: 'newest', created: 'newest', severity: 'severity', score: 'severity', updated: 'updated', last_updated: 'updated' } as const;
type SortWord = keyof typeof SORT_ALIASES;
const SORT_WORDS = Object.keys(SORT_ALIASES) as [SortWord, ...SortWord[]];
export type IncidentSort = 'newest' | 'severity' | 'updated';

/** The severity word of a score (the thresholds above), null without a score. */
export function severityOf(score: unknown): string | null {
  if (typeof score !== 'number' || !Number.isFinite(score)) return null;
  return score >= 90 ? 'critical' : score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low';
}

/** The console_unavailable message: always names the tool that explains why. */
export const CONSOLE_UNAVAILABLE_MSG = 'there is no console session right now; call get_status to see why';

/** console_unavailable unless a console session is there now (no login is started from here). */
export function assertConsoleReady(gate: ConsoleGate): void {
  if (!gate.configured()) {
    throw new ToolError('console_unavailable', 'the GravityZone console is not configured on this server (get_status shows the setup)', false, { reason: 'not_configured' });
  }
  const block = gate.loginBlock();
  if (block) {
    throw new ToolError('console_unavailable', 'console logins are blocked after a rejected login; an administrator has to retry the login on /setup/ (get_status shows why)', true, { reason: 'login_blocked', why: redactForLog(block.reason) });
  }
  if (!gate.isAuthenticated()) {
    const boot = gate.bootLogin?.() ?? null;
    const reason = boot?.pending ? 'boot_login_running' : boot && !boot.ok ? 'boot_login_failed' : 'no_session';
    throw new ToolError('console_unavailable', boot?.pending ? 'the console login is still running; try again in a minute' : CONSOLE_UNAVAILABLE_MSG, true, { reason, ...(boot?.error ? { why: redactForLog(boot.error) } : {}) });
  }
}

export function incidentsOf(ctx: ToolContext): { port: IncidentPort; console: ConsoleGate } {
  const inc = ctx.deps.incidents;
  if (!inc) throw new ToolError('unavailable', 'incident tools are not wired on this server');
  assertConsoleReady(inc.console);
  return inc;
}

/** A console / validation failure → a ToolError the model can act on. */
export async function consoleCall<T>(what: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ToolError) throw e;
    if (e instanceof ConsoleSessionUnavailableError) {
      throw new ToolError('console_unavailable', CONSOLE_UNAVAILABLE_MSG, true, { reason: 'no_session' });
    }
    if (e instanceof HttpError) {
      if (e.status === 400) throw new ToolError('invalid_argument', e.message, false, e.details);
      if (e.status === 404) throw new ToolError('not_found', e.message, false);
      if (e.status === 503) throw new ToolError('console_unavailable', redactForLog(e.message), true);
      throw new ToolError('console_error', `${what}: ${redactForLog(e.message)}`, e.status >= 500);
    }
    throw new ToolError('console_error', `${what}: ${redactForLog(e instanceof Error ? e.message : String(e))}`, true);
  }
}

/** Number → status name through the same map the REST routes use (INCIDENT_STATUS_MAP overrides included). */
export function statusNames(port: IncidentPort): Map<number, string> {
  const m = new Map<number, string>();
  for (const [name, n] of Object.entries(port.getIncidentStatusMap())) if (!m.has(n)) m.set(n, name);
  return m;
}

/** Console status codes that count as closed. By number: an alias of a closed code (e.g. {"resolved":3}) is closed too. */
export function closedStatusCodes(port: IncidentPort): Set<number> {
  const map = port.getIncidentStatusMap();
  return new Set([...CLOSED_NAMES].map(n => map[n]).filter((n): n is number => typeof n === 'number'));
}

/**
 * The tools' status words → the REST routes' status list: open = every status that is not closed / false_positive
 * (default map: 1 open + 2 investigating), new = the console's own Open status only, any = all.
 */
export function expandStatus(raw: string | undefined, port: IncidentPort): string {
  const words = (raw?.trim() || 'open').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const map = port.getIncidentStatusMap();
  const closedCodes = closedStatusCodes(port);
  const out = new Set<string>();
  for (const w of words) {
    // every status the map knows (INCIDENT_STATUS_MAP additions included), not only the console's four
    if (w === 'any' || w === 'all') { for (const name of Object.keys(map)) out.add(name); continue; }
    if (w === 'open') { for (const [name, n] of Object.entries(map)) if (!closedCodes.has(n)) out.add(name); }
    else if (w === 'new') out.add('open');
    else out.add(w);
  }
  return [...out].join(',');
}

export function labels(list: unknown, max = 5): string[] {
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const e of list) {
    const v = typeof e === 'string' ? e : e && typeof e === 'object' ? (e as Record<string, unknown>).label ?? (e as Record<string, unknown>).name : null;
    if (typeof v === 'string' && v && !out.includes(v)) out.push(v);
    if (out.length >= max) break;
  }
  return out;
}

/**
 * A console text for the model: hidden characters removed (people write console notes and names, and a pasted
 * invisible payload must not reach the model unseen: src/actions/text.ts), cut to `max` code points (rows must stay
 * small whatever the console sends).
 */
export function clip(v: unknown, max = 300): string {
  const t = stripHidden(String(v ?? ''));
  return codePointLength(t) > max ? `${sliceCodePoints(t, max - 1)}…` : t;
}

/** One incident as every tool shows it: number, status, severity, host, created, updated first. */
export function incidentRow(r: IncidentRecord, port: IncidentPort, names: Map<number, string>, link?: (id: unknown) => string | null): Record<string, unknown> {
  const sp = r.specifics ?? {};
  const status = names.get(r.status) ?? null;
  return {
    number: r.number,
    id: r._id,
    consoleUrl: link ? link(r._id) : null,
    status,
    ...(status === null ? { statusCode: r.status } : {}),
    severity: severityOf(r.score),
    score: r.score ?? null,
    priority: r.priority ?? null,
    kind: port.incidentKind(r.type),
    host: sp.endpoint?.name ?? null,
    created: r.created ?? null,
    updated: r.lastUpdated ?? null,
    alertCount: r.alerts ?? null,
    alertNames: Array.isArray(sp.distinctAlertNames) ? sp.distinctAlertNames.slice(0, 5).map(n => clip(n)) : [],
    entities: labels(r.entities).map(n => clip(n)),
    assigned: !!r.assignedUser?.id,
  };
}

/** Does the incident involve the host (endpoint id, endpoint name or an entity label)? */
function involvesHost(r: IncidentRecord, host: HostRef, wanted: Set<string>): boolean {
  const ep = r.specifics?.endpoint;
  // Both sides carry an endpoint id: it decides (another endpoint with the same name is not this host)
  if (host.endpointId && ep?.id) return ep.id === host.endpointId;
  if (ep?.name && wanted.has(String(ep.name).toLowerCase())) return true;
  return labels(r.entities, 50).some(l => wanted.has(l.toLowerCase()));
}

/** An incident of another endpoint that shares a label with this host (entity filter by label). */
function otherEndpoint(r: IncidentRecord, host: HostRef): boolean {
  const id = r.specifics?.endpoint?.id;
  return !!(host.endpointId && id && id !== host.endpointId);
}

/** Console times may come without an offset: parsed as given (good to about an hour for a window filter). */
export function timeOf(v: unknown): number | null {
  if (typeof v !== 'string' || !v) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

export function parseTime(name: string, v: string | undefined): number | null {
  if (!v?.trim()) return null;
  const t = Date.parse(v.trim());
  if (!Number.isFinite(t)) throw new ToolError('invalid_argument', `${name} is not an ISO date / time (e.g. 2026-12-01 or 2026-12-01T08:00:00Z)`, false);
  return t;
}

export interface IncidentQuery {
  status?: string;
  type?: 'edr' | 'xdr' | 'all';
  host?: HostRef | null;
  search?: string;
  unassigned?: boolean;
  since?: number | null;
  until?: number | null;
  minScore?: number | null;
  /** An incident left out of the rows and the count (investigate_incident: the incident itself). */
  excludeId?: string;
  /** Order of the rows: newest (the console's order, default), or severity / updated, sorted here within the scan. */
  sort?: IncidentSort;
  page: number;
  limit: number;
}

/** What one bounded scan read: every match (console order), how far it read, and the filter it sent. */
interface ScanResult {
  matches: IncidentRecord[]; scanned: number; consoleTotal: number; scanComplete: boolean; excluded: number;
}

/** Most severe first: score high to low (no score last), then newest created, then highest number. */
function bySeverity(a: IncidentRecord, b: IncidentRecord): number {
  const sa = typeof a.score === 'number' && Number.isFinite(a.score) ? a.score : -1;
  const sb = typeof b.score === 'number' && Number.isFinite(b.score) ? b.score : -1;
  if (sa !== sb) return sb - sa;
  return byTime(a.created, b.created) || (Number(b.number) || 0) - (Number(a.number) || 0);
}

/** Later time first, unreadable times last. */
function byTime(a: unknown, b: unknown): number {
  const ta = timeOf(a) ?? -Infinity;
  const tb = timeOf(b) ?? -Infinity;
  return ta === tb ? 0 : tb > ta ? 1 : -1;
}

/** Most recently updated first, then highest number. */
function byUpdated(a: IncidentRecord, b: IncidentRecord): number {
  return byTime(a.lastUpdated, b.lastUpdated) || (Number(b.number) || 0) - (Number(a.number) || 0);
}

/** The matches in the order asked for (a copy; newest keeps the console's order). */
export function sortIncidents(rows: IncidentRecord[], sort: IncidentSort | undefined): IncidentRecord[] {
  if (sort === 'severity') return [...rows].sort(bySeverity);
  if (sort === 'updated') return [...rows].sort(byUpdated);
  return rows;
}

/** list_incidents' type words → the console type (the schema's enum is built from these keys). */
const TYPE_ALIASES = { edr: 'edr', endpoint: 'edr', xdr: 'xdr', organization: 'xdr', all: 'all', any: 'all' } as const;
export type TypeWord = keyof typeof TYPE_ALIASES;
export const TYPE_WORDS = Object.keys(TYPE_ALIASES) as [TypeWord, ...TypeWord[]];

/**
 * list_incidents' `type`: an explicit value always wins. Unset without a host: endpoint (EDR) incidents only, unless
 * MCP_INCLUDE_ORGANIZATION_INCIDENTS=true. Unset with a host: every type (an organization incident involving the host
 * concerns it, and the console's entity filter is sent without a type, as the console does). `typeDefault` tells the
 * model which default applied, so it can say so.
 */
export function incidentTypeChoice(type: TypeWord | undefined, hostScoped: boolean, includeOrganization: boolean): {
  type: 'edr' | 'xdr' | 'all'; typeDefault: string | null;
} {
  if (type) return { type: TYPE_ALIASES[type], typeDefault: null };
  if (hostScoped) return { type: 'all', typeDefault: 'all (host searches keep organization incidents that involve the host)' };
  if (includeOrganization) return { type: 'all', typeDefault: 'all (MCP_INCLUDE_ORGANIZATION_INCIDENTS=true)' };
  return { type: 'edr', typeDefault: 'endpoint (organization incidents excluded by MCP_INCLUDE_ORGANIZATION_INCIDENTS=false; pass type: any to include)' };
}

/**
 * The incidents matching a query, read as list_incidents reads them: the console filter (status, assignee, alert text,
 * type, host entity) in every readRecords request, pages of 100 up to `maxPages`, and the client-side filters (host by
 * scan, time window, minimum score) applied here. Every page up to the cap is read: the console's order is not
 * documented, so there is no early stop on old pages. No sort parameter is sent: none is evidenced in the captured
 * console requests (research/*.har: page, limit and filter only).
 */
export async function scanIncidents(port: IncidentPort, q: Omit<IncidentQuery, 'page' | 'limit' | 'sort'>, maxPages = SCAN_MAX_PAGES): Promise<ScanResult & {
  statuses: number[]; method: string;
}> {
  const prep = await prepareQuery(port, q);
  return { ...(await scanPages(port, q, prep, maxPages)), statuses: prep.statuses, method: prep.entities ? 'console_entity_filter+scan' : prep.method };
}

interface PreparedQuery {
  statuses: number[]; filter: Array<{ property: string; value: unknown }>; entities?: Array<{ label: string; type: number }>;
  hostByScan: boolean; method: string;
}

async function prepareQuery(port: IncidentPort, q: Omit<IncidentQuery, 'page' | 'limit' | 'sort'>): Promise<PreparedQuery> {
  const statuses = port.parseIncidentStatuses(expandStatus(q.status, port), 'open');
  const types = q.type && q.type !== 'all' ? port.parseIncidentTypes(q.type) : q.host ? undefined : [1, 2];
  const assignee = q.unassigned ? await port.resolveIncidentAssignee('unassigned') : null;
  let entities: Array<{ label: string; type: number }> | undefined;
  if (q.host) {
    const found = await port.findIncidentEntities(q.host.name, hostLabels(q.host));
    if (found.length) entities = found;
  }
  const filter = port.buildIncidentFilterArray({ statuses, assignee, search: q.search, types, entities });
  const hostByScan = !!q.host && !entities;
  const method = entities ? 'console_entity_filter' : hostByScan ? 'scan_by_host' : 'console_filter';
  return { statuses, filter, entities, hostByScan, method };
}

async function scanPages(port: IncidentPort, q: Omit<IncidentQuery, 'page' | 'limit' | 'sort'>, prep: PreparedQuery, maxPages: number): Promise<ScanResult> {
  const { filter, hostByScan } = prep;
  const wanted = q.host ? new Set(hostLabels(q.host)) : new Set<string>();
  const matches: IncidentRecord[] = [];
  let scanned = 0;
  let consoleTotal = 0;
  let complete = false;
  let excluded = 0;
  for (let page = 1; page <= maxPages; page++) {
    const { data, total } = await port.readIncidents(page, SCAN_PAGE_SIZE, filter);
    consoleTotal = total;
    scanned += data.length;
    for (const r of data) {
      if (q.excludeId && r._id === q.excludeId) continue;
      const created = timeOf(r.created);
      if (q.host && hostByScan && !involvesHost(r, q.host, wanted)) continue;
      if (q.host && !hostByScan && otherEndpoint(r, q.host)) { excluded++; continue; }
      // A window needs a readable creation time
      if ((q.since != null || q.until != null) && created == null) continue;
      if (q.since != null && created! < q.since) continue;
      if (q.until != null && created! > q.until) continue;
      if (q.minScore != null && !(typeof r.score === 'number' && r.score >= q.minScore)) continue;
      matches.push(r);
    }
    if (data.length === 0 || page * SCAN_PAGE_SIZE >= total) { complete = true; break; }
  }
  return { matches, scanned, consoleTotal, scanComplete: complete, excluded };
}

/** The search behind list_incidents (also get_host's and investigate_incident's host incidents). */
export async function queryIncidents(port: IncidentPort, q: IncidentQuery): Promise<{
  rows: IncidentRecord[]; total: number; method: string; scanned?: number; consoleTotal?: number; scanComplete?: boolean; statuses: number[];
  excludedOtherEndpoints?: number;
}> {
  const prep = await prepareQuery(port, q);
  const { statuses, filter, entities, hostByScan, method } = prep;
  // A sort other than the console's own order needs every match in hand: sorted here within the bounded scan
  const sorted = !!q.sort && q.sort !== 'newest';
  const clientSide = hostByScan || q.since != null || q.until != null || q.minScore != null || sorted;
  if (!clientSide) {
    const { data, total: consoleTotal } = await port.readIncidents(q.page, q.limit, filter);
    const self = q.excludeId ? data.filter(r => r._id === q.excludeId).length : 0;
    const rows = data.filter(r => r._id !== q.excludeId).slice(0, q.limit);
    const total = Math.max(0, consoleTotal - self);
    if (!q.host) return { rows, total, method, statuses };
    // The entity filter matches by label: incidents of another endpoint with the same name are dropped here
    const kept = rows.filter(r => !otherEndpoint(r, q.host!));
    const excluded = rows.length - kept.length;
    return { rows: kept, total: Math.max(0, total - excluded), method, statuses, ...(excluded ? { excludedOtherEndpoints: excluded } : {}) };
  }
  const s = await scanPages(port, q, prep, SCAN_MAX_PAGES);
  const ordered = sortIncidents(s.matches, q.sort);
  const from = (q.page - 1) * q.limit;
  return {
    rows: ordered.slice(from, from + q.limit), total: ordered.length, method: entities ? 'console_entity_filter+scan' : method,
    scanned: s.scanned, consoleTotal: s.consoleTotal, scanComplete: s.scanComplete, statuses, ...(s.excluded ? { excludedOtherEndpoints: s.excluded } : {}),
  };
}

/** The host argument of a tool: `host`, or the alias `hostname`. */
export function hostArg(args: { host?: string; hostname?: string }): string | undefined {
  return args.host?.trim() || args.hostname?.trim() || undefined;
}

/** The resolved host as list_incidents echoes it. */
export function hostEcho(h: HostRef): Record<string, unknown> {
  return { host: h.name, fqdn: h.fqdn, ip: h.ip, endpointId: h.endpointId, resolvedFrom: h.source, dashboardUrl: h.dashboardUrl, consoleUrl: h.consoleUrl };
}

export const listIncidents = defineTool({
  name: 'list_incidents',
  title: 'List incidents',
  description: 'List security incidents across the whole console; every filter is optional. '
    + 'Args: status (open default | closed | any), host, last_hours / last_days / since / until, severity, search, type, '
    + 'sort (newest default | severity = most severe first | updated), page. Overview counts: summarize_incidents.',
  input: z.object({
    status: z.string().max(100).optional().describe('open (default), closed, any; also new, investigating, false_positive; comma list.'),
    host: z.string().max(255).optional().describe('Only this host: name, FQDN, IP or endpoint id.'),
    hostname: z.string().max(255).optional().describe('Alias of host.'),
    last_hours: z.number().int().min(1).max(8760).optional().describe('Created in the last N hours.'),
    last_days: z.number().int().min(1).max(365).optional().describe('Created in the last N days.'),
    since: z.string().max(40).optional().describe('Created at or after (ISO date).'),
    until: z.string().max(40).optional().describe('Created at or before (ISO date).'),
    severity: severityArg().optional().describe('Minimum severity: low, medium (40+), high (70+), critical (90+).'),
    search: z.string().max(200).optional().describe('Text in alert names.'),
    type: z.enum(TYPE_WORDS).optional()
      .describe('edr / endpoint, xdr / organization, all / any. Unset: endpoint only unless MCP_INCLUDE_ORGANIZATION_INCIDENTS=true; with host: all.'),
    sort: z.preprocess(lowerWord, z.enum(SORT_WORDS)).optional()
      .describe('newest (default), severity (most severe first), updated (last updated first); sorted within the newest 500 read.'),
    unassigned: z.boolean().optional().describe('Only incidents nobody is assigned to.'),
    page: z.number().int().min(1).max(100).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows per page, 1-50 (default 10).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 10 },
  handler: async (ctx, args) => {
    const { port } = incidentsOf(ctx);
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const wantedHost = hostArg(args);
    const host = wantedHost ? await resolveHostRef(ctx, wantedHost) : null;
    const hours = args.last_hours ?? (args.last_days ? args.last_days * 24 : undefined);
    const since = hours ? Date.now() - hours * 3_600_000 : parseTime('since', args.since);
    const until = parseTime('until', args.until);
    const severity = severityWord(args.severity);
    const minScore = severity ? SEVERITY_MIN_SCORE[severity] : null;
    const sort: IncidentSort = args.sort ? SORT_ALIASES[args.sort] : 'newest';
    const typing = incidentTypeChoice(args.type, !!host, ctx.deps.config.includeOrganizationIncidents);
    const orgExcludedByDefault = typing.type === 'edr' && typing.typeDefault !== null;
    const r = await consoleCall('incident search failed', () => queryIncidents(port, {
      status: args.status, type: typing.type, host, search: args.search?.trim() || undefined, unassigned: args.unassigned,
      since, until, minScore, sort, page, limit,
    }));
    const names = statusNames(port);
    const morePages = r.total > (page - 1) * limit + r.rows.length;
    // A local sort orders what the scan read; paging pages that ordered list (each page re-reads the same scan)
    const sortedWithin = sort !== 'newest' && r.scanned !== undefined ? {
      sortedWithin: {
        by: sort === 'severity' ? 'score, high to low (then newest created)' : 'last update, newest first',
        incidentsRead: r.scanned, cap: SCAN_MAX_PAGES * SCAN_PAGE_SIZE, scan_complete: r.scanComplete,
        note: r.scanComplete
          ? 'sorted here over every incident matching the console filter'
          : `sorted here over the newest ${r.scanned} incidents read (the console has no sort option); an older incident outside them is not ranked: narrow status, type or the time window`,
      },
    } : {};
    return listResult(r.rows.map(x => incidentRow(x, port, names, ctx.consoleIncidentUrl)), r.total, limit, {
      page,
      truncated: morePages,
      ...(morePages ? { next: page < 100 ? `list_incidents with the same arguments and page ${page + 1}` : 'narrow the filters (page 100 is the last)' } : {}),
      ...(r.total === 0 && (!args.status?.trim() || orgExcludedByDefault) ? {
        hint: [
          `no ${args.status?.trim() ? '' : 'open '}incident matched${r.scanned !== undefined && !r.scanComplete ? ' among the incidents read' : ''}`,
          ...(!args.status?.trim() ? ['status: "any" includes closed ones'] : []),
          ...(orgExcludedByDefault ? ['type: "any" includes organization incidents'] : []),
        ].join('; '),
      } : {}),
      ...(r.excludedOtherEndpoints ? { excludedOtherEndpoints: r.excludedOtherEndpoints, excludedNote: 'incidents of other endpoints with the same name were left out' } : {}),
      filters: {
        status: args.status?.trim() || 'open', statuses: r.statuses.map(n => names.get(n) ?? n), type: typing.type,
        search: args.search ?? null, unassigned: !!args.unassigned,
        since: since != null ? new Date(since).toISOString() : null, until: until != null ? new Date(until).toISOString() : null,
        severity: severity ?? null, sort,
      },
      ...sortedWithin,
      ...(typing.typeDefault ? { typeDefault: typing.typeDefault } : {}),
      ...(host ? { resolvedHost: hostEcho(host) } : {}),
      method: r.method,
      ...(r.scanned !== undefined ? {
        scanned: r.scanned, consoleTotal: r.consoleTotal, scan_complete: r.scanComplete,
        ...(r.scanComplete ? {} : { note: `only the newest ${r.scanned} incidents were read; narrow the status, type or time window to look further back` }),
      } : {}),
    });
  },
});

/** Incidents of one host (status words as list_incidents; optionally the last `days` days), newest first. */
export async function hostIncidents(port: IncidentPort, host: HostRef, opts: { days?: number; status?: string; limit: number; excludeId?: string; link?: (id: unknown) => string | null }): Promise<{
  count: number; countIsLowerBound: boolean; items: Record<string, unknown>[];
}> {
  const since = opts.days ? Date.now() - opts.days * 86_400_000 : null;
  const r = await queryIncidents(port, { host, status: opts.status, since, excludeId: opts.excludeId, page: 1, limit: opts.limit });
  const names = statusNames(port);
  const rows = r.rows.slice(0, opts.limit);
  return {
    count: r.total,
    countIsLowerBound: r.scanned !== undefined && !r.scanComplete,
    items: rows.map(x => {
      const row = incidentRow(x, port, names, opts.link);
      return { number: row.number, consoleUrl: row.consoleUrl, kind: row.kind, status: row.status, severity: row.severity, created: row.created, updated: row.updated, alertNames: (row.alertNames as string[]).slice(0, 3) };
    }),
  };
}

// ---------------------------------------------------------------- get_incident

const SECTION_DEFAULT: Record<'alerts' | 'nodes' | 'actions' | 'notes', number> = { alerts: 25, nodes: 40, actions: 20, notes: 20 };
const SECTION_MAX = 200;

type SectionName = keyof typeof SECTION_DEFAULT;

interface Section {
  total: number;
  offset: number;
  returned: number;
  truncated: boolean;
  next_offset: number | null;
  items: unknown[];
  extra?: Record<string, unknown>;
  error?: string;
}

/** One part of get_incident: a console failure becomes {error} in the result (and a `[mcp]` line + error-log record). */
async function section(name: string, user: string, fn: () => Promise<Section>): Promise<Section | { error: string }> {
  try {
    return await fn();
  } catch (e) {
    const error = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool get_incident: ${name} could not be read: ${safe(error, 300)} (user ${safe(user, 100)})`);
    recordToolError('get_incident', 'warn', 'console_error', `${name} could not be read: ${error}`, user);
    // The answer carries a bounded message (fitBudget only shrinks paged sections)
    return { error: clip(error, 500) };
  }
}

/** Raw console items, bounded (command lines and paths kept up to 2,000 characters). */
const investigationItems = (list: unknown[]): unknown[] => list.map(x => compact(x, 6, 25, 2000));

function makeSection(window: unknown[], total: number, offset: number, extra?: Record<string, unknown>): Section {
  const items = investigationItems(window);
  const end = offset + items.length;
  // An empty answer before the end (the console returned nothing there) must not send the caller round in circles
  const more = items.length > 0 && total > end;
  return {
    total, offset, returned: items.length, truncated: more, next_offset: more ? end : null, items,
    ...(extra ? { extra } : {}),
  };
}

/**
 * Items [offset, offset+limit) of a console list read in pages of `limit` (at most two pages; a console that ignores
 * paging and answers everything is sliced directly).
 */
async function pagedRange(read: (page: number, limit: number) => Promise<{ data: unknown[]; total: number }>, offset: number, limit: number): Promise<{ items: unknown[]; total: number }> {
  const page = Math.floor(offset / limit) + 1;
  const a = await read(page, limit);
  const total = Math.max(a.total, a.data.length);
  if (a.data.length > limit) return { items: a.data.slice(offset, offset + limit), total };
  const start = offset - (page - 1) * limit;
  let items = a.data.slice(start);
  if (items.length < limit && start > 0 && a.data.length === limit && total > page * limit) {
    const b = await read(page + 1, limit);
    items = items.concat(b.data.slice(0, limit - items.length));
  }
  return { items: items.slice(0, limit), total };
}

/** Notes newest first (by created; a note without a readable time goes last, console order kept otherwise). */
export function newestNotesFirst(notes: IncidentNote[]): IncidentNote[] {
  const t = (n: IncidentNote) => { const v = n.created ? Date.parse(n.created) : NaN; return Number.isFinite(v) ? v : -Infinity; };
  return notes.map((n, i) => ({ n, i })).sort((a, b) => (t(b.n) - t(a.n)) || (a.i - b.i)).map(x => x.n);
}

/** One note as the tools show it: the text clipped to `max` characters, hidden characters removed (clip). */
export function noteView(n: IncidentNote, max: number): Record<string, unknown> {
  return { id: n.id, author: n.author === null ? null : clip(n.author, 200), created: n.created, updated: n.updated && n.updated !== n.created ? n.updated : null, text: clip(n.text, max) };
}

/** The endpoint(s) the console names for the incident (EDR: one; XDR: often none). */
export function hostsOf(rec: IncidentRecord): Array<{ host: string | null; endpointId: string | null }> {
  const ep = rec.specifics?.endpoint;
  return ep ? [{ host: ep.name ?? null, endpointId: ep.id ?? null }] : [];
}

const INCIDENT_REF = /^(\d{1,12}|[0-9a-fA-F]{24})$/;

/** invalid_argument unless the reference is an incident number or a 24-hex id (checked before any console call). */
export function checkIncidentRef(raw: string): string {
  const ref = raw.trim().replace(/^#/, '');
  if (!INCIDENT_REF.test(ref)) throw new ToolError('invalid_argument', 'incident must be the incident number (digits, e.g. 4711) or its 24-hex id', false);
  return ref;
}

/** The incident from the console, or not_found that says how to look for it. */
export async function findIncidentOrFail(port: IncidentPort, ref: string): Promise<IncidentRecord> {
  const rec = await consoleCall('incident lookup failed', () => port.findIncident(ref));
  if (!rec) throw new ToolError('not_found', `incident ${ref} not found (an id is looked for among the newest incidents only); list_incidents { status: "any" } shows the numbers that exist`, false);
  return rec;
}

/** The summary get_incident and investigate_incident share: the row fields (consoleUrl too) plus hosts with dashboard and console links, MITRE tags. */
export async function incidentSummary(ctx: ToolContext, port: IncidentPort, rec: IncidentRecord): Promise<Record<string, unknown>> {
  // Hosts with their dashboard page (from the local inventory by endpoint id; no console call)
  const hosts = await Promise.all(hostsOf(rec).map(async h => {
    let dashboardUrl: string | null = null;
    let consoleUrl: string | null = null;
    if (h.endpointId && ctx.deps.inventory) {
      try {
        const found = await ctx.deps.inventory.store.lookup(h.endpointId);
        if (found.byId.length === 1) {
          dashboardUrl = ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(found.byId[0].protectedEntityId)}`);
          consoleUrl = ctx.consoleHostUrl(found.byId[0].protectedEntityId);
        }
      } catch { /* a link is an extra */ }
    }
    return { ...h, dashboardUrl, consoleUrl };
  }));
  const row = incidentRow(rec, port, statusNames(port), ctx.consoleIncidentUrl);
  return {
    ...row,
    alertNames: Array.isArray(rec.specifics?.distinctAlertNames) ? rec.specifics.distinctAlertNames.slice(0, 15).map(n => clip(n)) : [],
    entities: labels(rec.entities, 20).map(n => clip(n)),
    hosts,
    mitreTags: compact(rec.mitreTags, 2, 20, 120) ?? [],
  };
}

export const getIncident = defineTool({
  name: 'get_incident',
  title: 'Get one incident with its alerts and process tree',
  description: 'One incident by number (or 24-hex id) with the raw console detail: alerts, nodes (process tree, files, users, network), response actions and analyst notes. '
    + 'Use section + offset to page one part. For a first look call investigate_incident instead.',
  input: z.object({
    incident: z.string().min(1).max(64).describe('Incident number (e.g. 4711) or 24-hex id.'),
    section: z.enum(['all', 'summary', 'alerts', 'nodes', 'actions', 'notes']).optional().describe('all (default), or one part to page.'),
    offset: z.number().int().min(0).max(100000).optional().describe('First item of the section (its next_offset).'),
    limit: z.number().int().min(1).max(SECTION_MAX).optional().describe('Items of the section, up to 200.'),
  }),
  readOnly: true,
  role: 'user',
  handler: async (ctx, args) => {
    const ref = checkIncidentRef(args.incident);
    const { port } = incidentsOf(ctx);
    const which = args.section ?? 'all';
    const offset = which === 'all' || which === 'summary' ? 0 : args.offset ?? 0;
    const rec = await findIncidentOrFail(port, ref);
    const lim = (name: SectionName): number => which === 'all' ? Math.min(args.limit ?? SECTION_DEFAULT[name], SECTION_MAX) : Math.min(args.limit ?? 50, SECTION_MAX);
    const want = (name: SectionName): boolean => which === 'all' || which === name;
    const user = ctx.user.username;

    const [alerts, nodes, actions, notes] = await Promise.all([
      want('alerts') ? section('alerts', user, async () => {
        const a = await pagedRange((p, l) => port.getIncidentAlerts(rec._id, rec.type, p, l), offset, lim('alerts'));
        return makeSection(a.items, a.total, offset);
      }) : null,
      want('nodes') ? section('nodes', user, async () => {
        const n = await port.getIncidentNodes(rec._id, rec.type);
        const transitions = Array.isArray(n.extra?.transitions) ? n.extra.transitions as unknown[] : [];
        return makeSection(n.data.slice(offset, offset + lim('nodes')), n.data.length, offset,
          transitions.length ? { transitions: compact(transitions, 4, 100, 300), transitionsTotal: transitions.length } : undefined);
      }) : null,
      want('actions') ? section('response actions', user, async () => {
        const r = await pagedRange((p, l) => port.getIncidentResponseActions(rec._id, rec.type, p, l), offset, lim('actions'));
        return makeSection(r.items, r.total, offset);
      }) : null,
      // Read-only: the console's notes list (newest first), texts up to 2,000 characters
      want('notes') ? section('notes', user, async () => {
        const all = newestNotesFirst(await port.getIncidentNotes(rec._id, rec.type));
        return makeSection(all.slice(offset, offset + lim('notes')).map(n => noteView(n, 2000)), all.length, offset);
      }) : null,
    ]);

    const count = (s: Section | { error: string } | null) => (s && 'total' in s ? s.total : null);
    const summary = {
      ...(await incidentSummary(ctx, port, rec)),
      counts: { alerts: count(alerts) ?? rec.alerts ?? null, nodes: count(nodes), responseActions: count(actions), notes: count(notes) },
      next: `investigate_incident { incident: "${rec.number ?? ref}" } for the hosts, related incidents, quarantine and rules`,
    };
    const out: Record<string, unknown> = { summary };
    if (alerts) out.alerts = alerts;
    if (nodes) out.nodes = nodes;
    if (actions) out.responseActions = actions;
    if (notes) out.notes = notes;
    return fitBudget(out, ['nodes', 'alerts', 'responseActions', 'notes'], (s: string) => `get_incident { incident: "${ref}", section: "${s === 'responseActions' ? 'actions' : s}", offset: <next_offset> }`);
  },
});

export { RESULT_BUDGET_BYTES };
