/**
 * search_events: the console's historical event search (Incidents > Search), read-only.
 *
 * Verified live (2026-12-09, browser network tab): CCORE/model EdrStandardEvents.readRecords
 *   {page: 1, limit: 50, filter: {companyId: <24-hex>, startDate: <epoch ms>, endDate: <epoch ms>, query: "process.name: powershell.exe"}}
 * answers {total (capped at 10,000), data: [event]}, each event the nested object the grid reads (event_time,
 * protectedEntity._id, other.hostname / event_type / event_name / sensor_name, alert.*, process.*, file.*, network.*,
 * registry.*). The console's own client (app/xdrSearch.js in the research HARs) sends page = skipped / pageSize + 1
 * and reads `errors: [{from, to, type}]` for syntax errors (that error shape is inferred from the client, not seen live).
 *
 * Nothing runs on endpoints. The console also stores a "recent" view when a person runs a search in the UI
 * (HistoricalSearchSmartViews.addRecentView); that is a UI convenience and is never called here.
 */
import { z } from 'zod';
import { consoleOrigin } from '../../services/console-links.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { HuntingPort, ConsoleGate } from '../deps.js';
import { mcpWarn, recordToolError, safe } from '../log.js';
import { fitBudget } from './util.js';
import { assertConsoleReady, consoleCall, parseTime } from './incidents.js';
import { resolveHostRef } from './hostref.js';

/** Raw events are kept 3 days by default (Bitdefender docs): the longest window this tool asks for. */
export const SEARCH_EVENTS_MAX_HOURS = 72;
/** The console shows at most this many events for one search (its `total` stops there). */
export const SEARCH_EVENTS_TOTAL_CAP = 10_000;
const DEFAULT_HOURS = 24;
const MAX_QUERY = 2000;
const MAX_LINK = 2000;

/** The hunting deps with the console checked (the same gate as the incident tools). */
export function huntingOf(ctx: ToolContext): { port: HuntingPort; console: ConsoleGate } {
  const h = ctx.deps.hunting;
  if (!h) throw new ToolError('unavailable', 'the hunting tools are not wired on this server');
  assertConsoleReady(h.console);
  return h;
}

/** The session's company id (24 hex), or console_unavailable. */
export async function companyOf(port: HuntingPort): Promise<{ id: string; name: string | null }> {
  const c = await consoleCall('reading the console user\'s company failed', () => port.company());
  if (!c || typeof c.id !== 'string' || !/^[0-9a-f]{24}$/i.test(c.id)) {
    throw new ToolError('console_error', 'the console session gave no company id (getUserInfo company.id)', true);
  }
  return c;
}

/** A value as a Lucene phrase: "…" with \ and " escaped. */
export function lucenePhrase(v: string): string {
  return `"${v.replace(/[\\"]/g, m => `\\${m}`)}"`;
}

/** The console's search page with this query (#!/xdr/<url-encoded query>, verified in the console's routes), or null. */
export function searchConsoleUrl(baseUrl: string, query: string): string | null {
  const origin = consoleOrigin(baseUrl);
  if (!origin) return null;
  const url = `${origin}/#!/xdr/${encodeURIComponent(query)}`;
  return url.length <= MAX_LINK ? url : null;
}

const str = (v: unknown, max = 500): string | undefined => {
  if (v === null || v === undefined || v === '') return undefined;
  const t = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : JSON.stringify(v);
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};

/** The fields of one category the answer keeps (the rest of the event stays in the console). */
const KEEP: Record<string, string[]> = {
  alert: ['name', 'type', 'severity_score', 'att&ck_technique_id', 'att&ck_technique', 'att&ck_tactic', 'actions_taken', 'incident_number', 'description', 'id'],
  process: ['name', 'path', 'command_line', 'pid', 'user', 'parent_path', 'parent_cmdline', 'parent_pid', 'sha256', 'md5', 'integrity_level', 'target_path', 'task_name', 'service_name'],
  file: ['name', 'path', 'operation', 'old_path', 'sha256', 'md5', 'size', 'url', 'destination_file', 'is_removable_device'],
  network: ['direction', 'protocol', 'source_ip', 'source_port', 'destination_ip', 'destination_port', 'domain_name', 'hostname', 'uri', 'request_method', 'status_code'],
  registry: ['operation', 'key', 'value', 'data', 'type'],
  user: ['name', 'domain', 'logon_type', 'operation'],
  resource: ['name', 'type', 'path', 'sha256', 'url'],
  email: ['subject', 'sender_address', 'receiver_address', 'attachments_names'],
};

const OTHER_KEEP = ['event_name', 'event_type', 'sensor_name', 'detection_class', 'os', 'user', 'script', 'result_status'];

/** One event as the answer shows it: when, where, what, and the non-empty key fields of each category. */
export function eventRow(e: Record<string, unknown>): Record<string, unknown> {
  const other = (e.other && typeof e.other === 'object' ? e.other : {}) as Record<string, unknown>;
  const pe = (e.protectedEntity && typeof e.protectedEntity === 'object' ? e.protectedEntity : {}) as Record<string, unknown>;
  const row: Record<string, unknown> = {
    time: str(e.event_time, 60) ?? null,
    host: str(other.hostname, 200) ?? null,
    endpointId: str(pe._id, 40) ?? null,
  };
  for (const k of OTHER_KEEP) {
    const v = str(other[k]);
    if (v !== undefined) row[k] = v;
  }
  for (const [cat, keys] of Object.entries(KEEP)) {
    const src = e[cat];
    if (!src || typeof src !== 'object' || Array.isArray(src)) continue;
    const part: Record<string, unknown> = {};
    for (const k of keys) {
      const v = str((src as Record<string, unknown>)[k], k === 'command_line' || k === 'parent_cmdline' || k === 'description' ? 1000 : 500);
      if (v !== undefined) part[k] = v;
    }
    if (Object.keys(part).length) row[cat] = part;
  }
  return row;
}

export const searchEvents = defineTool({
  name: 'search_events',
  title: 'Search stored EDR events (historical search)',
  description: 'Search the console\'s stored EDR/XDR events with its query language (e.g. process.name: powershell.exe). Read-only, nothing runs on endpoints. '
    + 'Raw events are kept 3 days. Args: query, host, last_hours / since / until, page, limit.',
  input: z.object({
    query: z.string().min(1).max(MAX_QUERY).describe('Console query: field: value, AND / OR / NOT, * wildcards, e.g. process.name: powershell.exe AND process.command_line: *-enc*.'),
    host: z.string().max(255).optional().describe('Only events of this host (name, FQDN, IP or endpoint id; adds other.hostname to the query).'),
    hostname: z.string().max(255).optional().describe('Alias of host.'),
    last_hours: z.number().int().min(1).max(SEARCH_EVENTS_MAX_HOURS).optional().describe('Events of the last N hours (default 24, at most 72: the raw-event retention).'),
    since: z.string().max(40).optional().describe('Window start (ISO date / time), at most 72 hours ago.'),
    until: z.string().max(40).optional().describe('Window end (ISO date / time; default now).'),
    page: z.number().int().min(1).max(200).optional().describe('Page, from 1 (the `next` of the previous answer).'),
    limit: z.number().int().optional().describe('Events per page, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const raw = args.query.trim();
    // eslint-disable-next-line no-control-regex
    if (!raw || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(raw)) throw new ToolError('invalid_argument', 'query is empty or contains control characters', false);
    const now = Date.now();
    const until = parseTime('until', args.until) ?? now;
    const since = args.last_hours ? until - args.last_hours * 3_600_000 : parseTime('since', args.since) ?? until - DEFAULT_HOURS * 3_600_000;
    if (since >= until) throw new ToolError('invalid_argument', 'since must be before until', false);
    const oldest = now - SEARCH_EVENTS_MAX_HOURS * 3_600_000;
    if (since < oldest - 60_000) {
      throw new ToolError('invalid_argument', `the window may start at most ${SEARCH_EVENTS_MAX_HOURS} hours ago: raw events are kept 3 days by default (alerts longer: open the search in the console for an older window)`, false);
    }
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const { port } = huntingOf(ctx);

    const hostArg = (args.host ?? args.hostname)?.trim();
    const host = hostArg ? await resolveHostRef(ctx, hostArg) : null;
    const query = host ? `(${raw}) AND other.hostname: ${lucenePhrase(host.name)}` : raw;
    const company = await companyOf(port);

    // As the console's grid sends it (verified live 2026-12-09)
    const data = { page, limit, filter: { companyId: company.id, startDate: since, endDate: until, query } };
    const response = await consoleCall('event search failed', () => port.call('EdrStandardEvents', 'readRecords', data));
    const result = response?.result as { data?: unknown; total?: unknown; errors?: unknown } | null | undefined;
    if (!result || typeof result !== 'object') {
      mcpWarn(`tool search_events: EdrStandardEvents.readRecords answered no result object (user ${safe(ctx.user.username, 100)})`);
      recordToolError('search_events', 'warn', 'console_error', 'EdrStandardEvents.readRecords answered no result object', ctx.user.username);
      throw new ToolError('console_error', 'the console answered the event search without a result', true);
    }
    const events = Array.isArray(result.data) ? (result.data as Array<Record<string, unknown>>).filter(e => e && typeof e === 'object') : [];
    const errors = Array.isArray(result.errors) ? (result.errors as unknown[]).slice(0, 5) : [];
    if (errors.length && !events.length) {
      throw new ToolError('invalid_argument', `the console rejected the query: ${errors.map(e => {
        const o = (e ?? {}) as Record<string, unknown>;
        return `line ${String(o.from ?? '?')}, column ${String(o.to ?? '?')}: ${str(o.type ?? o.message, 200) ?? 'syntax error'}`;
      }).join('; ')}`, false, { errors, query });
    }
    const total = Number(result.total) || 0;
    const capped = total >= SEARCH_EVENTS_TOTAL_CAP;
    const offset = (page - 1) * limit;
    const items = events.slice(0, limit).map(eventRow);
    const more = total > offset + items.length && items.length > 0;
    const consoleUrl = searchConsoleUrl(ctx.deps.config.consoleLinks.baseUrl, query);
    const nextArgs = (p: number) => `search_events with the same arguments and page ${p}`;

    const out: Record<string, unknown> = {
      query,
      window: { since: new Date(since).toISOString(), until: new Date(until).toISOString() },
      ...(host ? { resolvedHost: { host: host.name, endpointId: host.endpointId, dashboardUrl: host.dashboardUrl, consoleUrl: host.consoleUrl }, hostFilter: 'other.hostname equals the inventory name (inferred field use: an event that carries only the FQDN may be missed; search without host and read the hosts then)' } : {}),
      summary: total
        ? `${capped ? 'at least ' : ''}${total} event(s) in the window${capped ? ` (the console counts at most ${SEARCH_EVENTS_TOTAL_CAP}: narrow the query or the window)` : ''}`
        : 'no event matches in the window (raw events are kept 3 days: older activity is not searchable here)',
      events: { total, totalCapped: capped, offset, returned: items.length, truncated: more, next_offset: more ? offset + items.length : null, items },
      ...(errors.length ? { queryErrors: errors } : {}),
      consoleUrl,
      ...(consoleUrl ? { consoleUrlNote: 'opens Incidents > Search with this query and the console\'s default window (last 24 hours)' } : {}),
      retention: 'raw events 3 days, alerts 90 days by default (other.event_type: alert); the console shows at most 10,000 events per search',
      ...(more ? { next: nextArgs(page + 1) } : {}),
    };
    const fitted = fitBudget(out, ['events'], () => `${nextArgs(page)} and a smaller limit`);
    // Rows cut by the budget: the console pages by `limit`, so the rest is read with a smaller limit
    const ev = fitted.events as { returned: number };
    if (fitted.budget && ev.returned < items.length) {
      const r = ev.returned;
      fitted.next = r > 0 && offset % r === 0
        ? `search_events with the same arguments, limit ${r} and page ${offset / r + 2}`
        : `search_events with the same arguments, page ${page} and a smaller limit`;
    }
    return fitted;
  },
});
