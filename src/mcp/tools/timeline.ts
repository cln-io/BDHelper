/**
 * get_host_timeline: "what happened on host X around this incident / time?", read-only.
 *
 * The same console read as search_events (CCORE/model EdrStandardEvents.readRecords, verified live 2026-12-09) with
 * the query `other.hostname: "<name>"` (OR the FQDN when the inventory knows one), optionally ANDed with a filter, in
 * a window around a centre: an explicit time (`at`) or the incident's creation time. The events read are sorted
 * oldest first here and trimmed to one compact row each (time, minutes from the centre, event type / name and a
 * one-line `what`); `detail: "full"` gives search_events' rows instead.
 *
 * With an incident, the console's own pivot UnifiedIncidents.getAdvancedSearchIncidentEvents {incidentId} is read
 * best effort (describe + client only, never seen live: shape {query, timeFrame, company} inferred from the client),
 * reported as `incidentEvents` beside the link #!/xdr/events/<incidentId> (route verified in the console's code).
 * A failure of that part is logged and reported in the answer; the timeline is still returned.
 */
import { z } from 'zod';
import { consoleOrigin } from '../../services/console-links.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { IncidentRecord } from '../../types/index.js';
import { redactForLog } from '../../server/log-safe.js';
import { mcpWarn, recordToolError, safe } from '../log.js';
import { compact, fitBudget } from './util.js';
import { checkIncidentRef, consoleCall, findIncidentOrFail, hostsOf, incidentsOf, parseTime } from './incidents.js';
import { resolveHostRef, type HostRef } from './hostref.js';
import { hostRef as incidentHostRef } from './investigate.js';
import { companyOf, eventRow, huntingOf, lucenePhrase, searchConsoleUrl, SEARCH_EVENTS_TOTAL_CAP } from './events.js';

const TOOL = 'get_host_timeline';
/** Minutes on each side of the centre: default and cap. */
export const TIMELINE_DEFAULT_MINUTES = 60;
export const TIMELINE_MAX_MINUTES = 360;
/** Raw events are kept 3 days, alerts 90 days (Bitdefender defaults): a window may start at most 90 days ago. */
const RAW_RETENTION_MS = 72 * 3_600_000;
const MAX_AGE_MS = 90 * 86_400_000;
/** The console grid's page size; larger limits are read as several pages of this size. */
const CONSOLE_PAGE = 50;
const MAX_FILTER = 1000;

const str = (v: unknown, max = 300): string | undefined => {
  if (v === null || v === undefined || v === '') return undefined;
  const t = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : JSON.stringify(v);
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});

const base = (p: unknown): string | undefined => {
  const s = str(p, 500);
  return s ? s.split(/[\\/]/).pop() || s : undefined;
};

/** An event time (epoch s / ms, numeric string or ISO) as epoch ms, or null. */
export function eventMs(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v < 1e12 ? v * 1000 : v;
  if (typeof v !== 'string' || !v.trim()) return null;
  if (/^\d+(\.\d+)?$/.test(v.trim())) return eventMs(Number(v.trim()));
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

/** A console time string with an explicit zone (Z or ±hh:mm)? Times without one are read as UTC here. */
const hasZone = (v: string): boolean => /(Z|[+-]\d{2}:?\d{2})$/i.test(v.trim());

/** The incident's creation time as epoch ms and whether its zone was given. */
export function incidentCentre(rec: Pick<IncidentRecord, 'created'>): { ms: number; zoneKnown: boolean } | null {
  const c = typeof rec.created === 'string' ? rec.created.trim() : '';
  if (!c) return null;
  const zoneKnown = hasZone(c);
  // An ISO time without a zone would be parsed as the server's local time: read it as UTC instead, said in the answer
  const ms = Date.parse(zoneKnown || !/T\d/.test(c) ? c : `${c}Z`);
  return Number.isFinite(ms) ? { ms, zoneKnown } : null;
}

/** One line for the model: what the event says, from its non-empty key fields. */
export function eventWhat(e: Record<string, unknown>): string {
  const parts: string[] = [];
  const a = obj(e.alert);
  if (a.name) {
    const extra = [a.severity_score !== undefined ? `severity ${str(a.severity_score, 10)}` : '', str(a['att&ck_technique_id'], 20) ?? ''].filter(Boolean).join(', ');
    parts.push(`ALERT ${str(a.name, 150)}${extra ? ` (${extra})` : ''}`);
  }
  const p = obj(e.process);
  const pname = str(p.name, 100) ?? base(p.path);
  if (pname || p.command_line) {
    const parent = base(p.parent_path);
    parts.push(`process ${pname ?? '?'}${p.command_line ? `: ${str(p.command_line, 300)}` : ''}${parent ? ` (parent ${parent})` : ''}${p.user ? ` as ${str(p.user, 80)}` : ''}`);
  }
  const f = obj(e.file);
  if (f.path || f.name) parts.push(`file ${str(f.operation, 20) ?? ''} ${str(f.path, 300) ?? str(f.name, 200)}`.replace(/\s+/g, ' '));
  const n = obj(e.network);
  if (n.destination_ip || n.domain_name || n.source_ip) {
    const src = n.source_ip ? `${str(n.source_ip, 60)}${n.source_port ? `:${str(n.source_port, 8)}` : ''}` : '';
    const dst = n.destination_ip ? `${str(n.destination_ip, 60)}${n.destination_port ? `:${str(n.destination_port, 8)}` : ''}` : '';
    parts.push(`network ${[str(n.direction, 12), str(n.protocol, 12)].filter(Boolean).join(' ')} ${src}${src && dst ? ' -> ' : ''}${dst}${n.domain_name ? ` (${str(n.domain_name, 150)})` : ''}`.replace(/\s+/g, ' '));
  }
  const r = obj(e.registry);
  if (r.key) parts.push(`registry ${str(r.operation, 12) ?? ''} ${str(r.key, 250)}${r.value ? `\\${str(r.value, 100)}` : ''}${r.data ? ` = ${str(r.data, 100)}` : ''}`.replace(/\s+/g, ' '));
  const u = obj(e.user);
  if (u.name && !parts.length) parts.push(`user ${u.domain ? `${str(u.domain, 60)}\\` : ''}${str(u.name, 100)}${u.logon_type ? ` logon type ${str(u.logon_type, 20)}` : ''}${u.operation ? ` ${str(u.operation, 30)}` : ''}`);
  const line = parts.join(' | ');
  return line.length > 600 ? `${line.slice(0, 599)}…` : line;
}

/** The compact row: time, minutes from the centre, type / name, what; the incident number of an alert. */
export function timelineRow(e: Record<string, unknown>, centre: number, hostNames: Set<string>): Record<string, unknown> {
  const other = obj(e.other);
  const t = eventMs(e.event_time);
  const host = str(other.hostname, 200);
  const inc = obj(e.alert).incident_number;
  return {
    time: str(e.event_time, 60) ?? null,
    min: t === null ? null : Math.round((t - centre) / 6000) / 10,
    type: str(other.event_type, 40) ?? null,
    event: str(other.event_name, 80) ?? null,
    what: eventWhat(e) || null,
    ...(inc !== undefined && inc !== null && inc !== '' ? { incident: str(inc, 20) } : {}),
    ...(host && !hostNames.has(host.toLowerCase()) ? { host } : {}),
  };
}

/**
 * A filter that stays one expression inside the parentheses it is put in: quotes closed (backslash escapes
 * honoured) and parentheses balanced outside quotes, never closing more than it opened. Otherwise a `)` could end
 * the group early and an OR after it would widen the search beyond the host.
 */
export function filterIsSelfContained(f: string): boolean {
  let depth = 0;
  let quoted = false;
  for (let i = 0; i < f.length; i++) {
    const ch = f[i];
    if (ch === '\\') { i++; continue; }
    if (ch === '"') { quoted = !quoted; continue; }
    if (quoted) continue;
    if (ch === '(') depth++;
    else if (ch === ')' && --depth < 0) return false;
  }
  return depth === 0 && !quoted;
}

/** A part that could not be read: { error, message }, logged to the docker console and the error log (never fatal). */
function partError(ctx: ToolContext, part: string, e: unknown): Record<string, unknown> {
  const t = e instanceof ToolError ? e : new ToolError('console_error', e instanceof Error ? e.message : String(e), true);
  const message = redactForLog(t.message);
  mcpWarn(`tool ${TOOL}: ${part} could not be read (${t.code}): ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
  recordToolError(TOOL, 'warn', t.code, `${part} could not be read: ${message}`, ctx.user.username);
  return { error: t.code, message };
}

export const getHostTimeline = defineTool({
  name: 'get_host_timeline',
  title: 'Timeline of one host around an incident or a time',
  description: 'What happened on ONE host around an incident or a time: its stored events, default 1 hour either side, oldest first, one line each. '
    + 'Give incident, or host + at. To hunt across hosts or for one specific thing use search_events instead. Read-only; raw events kept 3 days.',
  input: z.object({
    incident: z.string().min(1).max(64).optional().describe('Incident number or 24-hex id: centre = its creation time, host = its endpoint (unless host is given).'),
    host: z.string().max(255).optional().describe('Host name, FQDN, IP or endpoint id (required without incident).'),
    hostname: z.string().max(255).optional().describe('Alias of host.'),
    at: z.string().max(40).optional().describe('Centre time (ISO, e.g. 2026-12-01T08:00:00Z); overrides the incident time.'),
    window_minutes: z.number().int().min(1).max(TIMELINE_MAX_MINUTES).optional().describe('Minutes on each side of the centre (default 60, at most 360).'),
    filter: z.string().max(MAX_FILTER).optional().describe('Optional extra query ANDed in, e.g. other.event_type: alert or process.name: powershell.exe.'),
    detail: z.enum(['compact', 'full']).optional().describe('compact (default): one line per event; full: every key field.'),
    page: z.number().int().min(1).max(SEARCH_EVENTS_TOTAL_CAP).optional().describe('Page, from 1 (the `next` of the previous answer).'),
    limit: z.number().int().optional().describe('Events per page, 1-200 (default 100; above 50 rounded up to a multiple of 50).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 200, default: 100 },
  handler: async (ctx, args) => {
    const incRef = args.incident?.trim() ? checkIncidentRef(args.incident) : null;
    const hostArg = (args.host ?? args.hostname)?.trim() || null;
    if (!incRef && !hostArg) throw new ToolError('invalid_argument', 'give incident, or host and at', false);
    const atMs = parseTime('at', args.at);
    if (!incRef && atMs === null) throw new ToolError('invalid_argument', 'without incident, at (the centre time, ISO) is required', false);
    const filter = args.filter?.trim() || null;
    // eslint-disable-next-line no-control-regex
    if (filter && /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(filter)) throw new ToolError('invalid_argument', 'filter contains control characters', false);
    if (filter && !filterIsSelfContained(filter)) throw new ToolError('invalid_argument', 'filter must be one expression: close every quote and parenthesis it opens', false);
    let limit = args.limit as number;
    if (limit > CONSOLE_PAGE) limit = Math.ceil(limit / CONSOLE_PAGE) * CONSOLE_PAGE;
    const page = args.page ?? 1;
    if ((page - 1) * limit >= SEARCH_EVENTS_TOTAL_CAP) throw new ToolError('invalid_argument', `the console shows at most ${SEARCH_EVENTS_TOTAL_CAP} events per search: narrow window_minutes or add a filter`, false);
    const minutes = args.window_minutes ?? TIMELINE_DEFAULT_MINUTES;
    const { port } = huntingOf(ctx);

    // 1. The incident (console) when given: its host and its creation time
    let rec: IncidentRecord | null = null;
    if (incRef) rec = await findIncidentOrFail(incidentsOf(ctx).port, incRef);
    let host: HostRef | null = null;
    if (hostArg) host = await resolveHostRef(ctx, hostArg);
    else if (rec) {
      const named = hostsOf(rec)[0];
      if (!named || (!named.host && !named.endpointId)) {
        throw new ToolError('invalid_argument', `incident ${rec.number ?? incRef} names no single endpoint (an organization incident): give host as well (get_incident section "nodes" lists the hosts)`, false);
      }
      host = await incidentHostRef(ctx, named);
      if (!host) throw new ToolError('host_not_found', `the endpoint of incident ${rec.number ?? incRef} is not in the inventory and has no name: give host`, false);
    }
    if (!host) throw new ToolError('invalid_argument', 'no host to read', false);

    // 2. The window
    const inc = rec ? incidentCentre(rec) : null;
    if (rec && atMs === null && !inc) throw new ToolError('invalid_argument', `incident ${rec.number ?? incRef} carries no usable creation time: give at`, false);
    const centre = atMs ?? inc!.ms;
    const centreSource = atMs !== null ? 'at' : 'incident_created';
    const now = Date.now();
    if (centre > now + 60_000) throw new ToolError('invalid_argument', 'the centre time is in the future', false);
    const since = centre - minutes * 60_000;
    const until = Math.min(centre + minutes * 60_000, now);
    if (since >= until) throw new ToolError('invalid_argument', 'the centre time is in the future', false);
    if (since < now - MAX_AGE_MS) throw new ToolError('invalid_argument', 'the window starts more than 90 days ago: even alerts are gone by then (default retention)', false);
    const pastRaw = since < now - RAW_RETENTION_MS;

    // 3. The query: the host by name (and FQDN), the optional filter
    const names = [...new Set([host.name, host.fqdn].filter((v): v is string => !!v).map(v => v.toLowerCase()))];
    const hostNames = new Set([...names, host.name.split('.')[0].toLowerCase()]);
    const hostClause = [host.name, ...(host.fqdn && host.fqdn.toLowerCase() !== host.name.toLowerCase() ? [host.fqdn] : [])].map(v => `other.hostname: ${lucenePhrase(v)}`).join(' OR ');
    const query = filter ? `(${hostClause}) AND (${filter})` : hostClause.includes(' OR ') ? `(${hostClause})` : hostClause;
    const company = await companyOf(port);

    // 4. The events (pages of at most 50, as the console's grid reads them) and, with an incident, its pivot query
    const size = Math.min(limit, CONSOLE_PAGE);
    const offset = (page - 1) * limit;
    const firstPage = offset / size + 1;
    const pages = limit / size;
    const pivot = rec ? readPivot(ctx, rec) : null;
    const events: Array<Record<string, unknown>> = [];
    let total = 0;
    let errors: unknown[] = [];
    for (let i = 0; i < pages; i++) {
      const data = { page: firstPage + i, limit: size, filter: { companyId: company.id, startDate: since, endDate: until, query } };
      const response = await consoleCall('host timeline read failed', () => port.call('EdrStandardEvents', 'readRecords', data));
      const result = response?.result as { data?: unknown; total?: unknown; errors?: unknown } | null | undefined;
      if (!result || typeof result !== 'object') {
        mcpWarn(`tool ${TOOL}: EdrStandardEvents.readRecords answered no result object (user ${safe(ctx.user.username, 100)})`);
        recordToolError(TOOL, 'warn', 'console_error', 'EdrStandardEvents.readRecords answered no result object', ctx.user.username);
        throw new ToolError('console_error', 'the console answered the event search without a result', true);
      }
      const batch = Array.isArray(result.data) ? (result.data as Array<Record<string, unknown>>).filter(e => e && typeof e === 'object').slice(0, size) : [];
      if (Array.isArray(result.errors) && result.errors.length) errors = (result.errors as unknown[]).slice(0, 5);
      if (i === 0) total = Number(result.total) || 0;
      events.push(...batch);
      if (batch.length < size || offset + events.length >= total) break;
    }
    if (errors.length && !events.length) {
      throw new ToolError('invalid_argument', 'the console rejected the filter (see detail.errors)', false, { errors, query });
    }
    if (errors.length) {
      // Rows came back with the console's remarks: the call succeeds, so the remarks are logged here
      mcpWarn(`tool ${TOOL}: the console answered with ${errors.length} query remark(s) beside the events (user ${safe(ctx.user.username, 100)})`);
      recordToolError(TOOL, 'warn', 'query_remarks', `the console answered with query remarks beside the events: ${safe(JSON.stringify(errors), 300)}`, ctx.user.username);
    }

    // 5. Oldest first (over the events read); unknown times last
    const sorted = events.map(e => ({ e, t: eventMs(e.event_time) }))
      .sort((a, b) => (a.t ?? Infinity) - (b.t ?? Infinity)).map(x => x.e);
    const full = args.detail === 'full';
    const items = sorted.map(e => {
      if (!full) return timelineRow(e, centre, hostNames);
      const row = eventRow(e);
      const t = eventMs(e.event_time);
      return { time: row.time, min: t === null ? null : Math.round((t - centre) / 6000) / 10, ...row };
    });
    const capped = total >= SEARCH_EVENTS_TOTAL_CAP;
    const more = total > offset + items.length && items.length > 0 && offset + items.length < SEARCH_EVENTS_TOTAL_CAP;
    const counts: Record<string, number> = {};
    let alerts = 0;
    for (const e of events) {
      const o = obj(e.other);
      const k = String(o.event_name ?? o.event_type ?? 'unknown');
      counts[k] = (counts[k] ?? 0) + 1;
      if (o.event_type === 'alert' || o.event_type === 'xalert') alerts++;
    }
    const byEvent = Object.fromEntries(Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 10));
    const times = sorted.map(e => eventMs(e.event_time)).filter((t): t is number => t !== null);
    const iso = (t: number) => new Date(t).toISOString();
    const incNo = rec ? `"${rec.number ?? incRef}"` : null;
    const sameArgs = incNo ? `get_host_timeline { incident: ${incNo}${hostArg ? `, host: "${host.name}"` : ''}${args.at ? `, at: "${args.at}"` : ''}` : `get_host_timeline { host: "${host.endpointId ?? host.name}", at: "${iso(centre)}"`;
    const tail = `${args.window_minutes ? `, window_minutes: ${minutes}` : ''}${filter ? ', filter: <same>' : ''}${full ? ', detail: "full"' : ''}, limit: ${limit}`;

    const summaryText = total
      ? `${capped ? 'at least ' : ''}${total} event(s) on ${host.name} between ${iso(since)} and ${iso(until)}; ${items.length} read (${alerts} alert(s) among them)${more ? ', more on the next page' : ''}.`
      : `no stored event on ${host.name} between ${iso(since)} and ${iso(until)}${pastRaw ? ' (the window reaches past the 3-day raw-event retention: only alerts may remain)' : ''}.`;

    const pivotPart = pivot ? await pivot : null;
    const out: Record<string, unknown> = {
      summary: summaryText,
      host: { host: host.name, fqdn: host.fqdn, endpointId: host.endpointId, dashboardUrl: host.dashboardUrl, consoleUrl: host.consoleUrl },
      centre: {
        time: iso(centre), source: centreSource,
        ...(centreSource === 'incident_created' && inc && !inc.zoneKnown ? { note: 'the console gave the incident time without a time zone; read as UTC (it may be the console\'s local time): widen window_minutes or pass at if events seem shifted' } : {}),
      },
      window: { since: iso(since), until: iso(until), minutesEachSide: minutes, ...(until < centre + minutes * 60_000 ? { endClampedToNow: true } : {}) },
      ...(rec ? { incident: { number: rec.number ?? null, id: rec._id, consoleUrl: ctx.consoleIncidentUrl(rec._id) } } : {}),
      query,
      order: 'oldest first, sorted here over the events read (min = minutes from the centre); when there are more events than one page, which ones the console sends first is its own order',
      counts: { byEvent, alerts },
      ...(times.length ? { readSpan: { first: iso(times[0]), last: iso(times[times.length - 1]) } } : {}),
      events: { total, totalCapped: capped, offset, returned: items.length, truncated: more, next_offset: more ? offset + items.length : null, items },
      ...(errors.length ? { queryErrors: errors } : {}),
      ...(pivotPart ? { incidentEvents: pivotPart } : {}),
      consoleUrl: searchConsoleUrl(ctx.deps.config.consoleLinks.baseUrl, query),
      consoleUrlNote: 'opens Incidents > Search with this query in the console\'s default window (last 24 hours): set the time range there',
      hostFilter: 'other.hostname equals the inventory name or FQDN (an event carrying another form of the name is missed)',
      retention: pastRaw ? 'the window reaches past the 3-day raw-event retention: older raw events are gone, alerts stay 90 days' : 'raw events 3 days, alerts 90 days by default',
      ...(more ? { next: `${sameArgs}${tail}, page: ${page + 1} }` } : capped ? { next: 'narrow window_minutes or add a filter (e.g. other.event_type: alert)' } : {}),
    };
    const fitted = fitBudget(out, ['events'], () => `the call in next (this page again with a smaller limit)`);
    const ev = fitted.events as { returned: number; truncated: boolean; next_offset: number | null; cut?: string };
    if (fitted.budget && ev.returned < items.length) {
      // The rows were sorted here: what the budget dropped is the newest of the events read, not a console range, so
      // paging on would skip them. This page is read again with a smaller limit that keeps the console's page alignment.
      const r = Math.max(1, ev.returned);
      const smaller = [150, 100, 50, 40, 30, 25, 20, 15, 10, 5, 1].find(l => l <= r && l < limit && offset % l === 0) ?? 1;
      ev.truncated = true;
      ev.next_offset = offset;
      ev.cut = 'cut to fit the answer size: the rows shown are the oldest of the events read; read this page again with the limit in next';
      fitted.next = `${sameArgs}${tail.replace(/, limit: \d+$/, '')}, page: ${offset / smaller + 1}, limit: ${smaller} }`;
    }
    return fitted;
  },
});

/** The console's own query for the incident's events (best effort; unverified shape). Never throws. */
async function readPivot(ctx: ToolContext, rec: IncidentRecord): Promise<Record<string, unknown>> {
  const origin = consoleOrigin(ctx.deps.config.consoleLinks.baseUrl);
  const consoleUrl = origin && /^[0-9a-f]{24}$/i.test(rec._id) ? `${origin}/#!/xdr/events/${rec._id}` : null;
  const note = 'the console\'s own query for this incident\'s events (UnifiedIncidents.getAdvancedSearchIncidentEvents; shape not verified live)';
  try {
    const { port } = huntingOf(ctx);
    const r = await consoleCall('incident events query failed', () => port.call('UnifiedIncidents', 'getAdvancedSearchIncidentEvents', { incidentId: rec._id }));
    const res = obj(r?.result);
    const body = res.query !== undefined ? res : obj(res.data);
    const q = typeof body.query === 'string' && body.query.trim() ? str(body.query, 2000) : undefined;
    return {
      consoleUrl, note,
      ...(q ? { query: q, next: 'search_events { query: <this query> } reads those events (narrow the window with since / until)' } : { query: null }),
      ...(body.timeFrame !== undefined ? { timeFrame: compact(body.timeFrame, 2, 5, 100) ?? null } : {}),
    };
  } catch (e) {
    return { consoleUrl, note, ...partError(ctx, 'incident events query', e) };
  }
}
