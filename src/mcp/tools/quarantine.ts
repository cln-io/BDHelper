/**
 * list_quarantine: the Quarantine tab's list through the shared quarantine service (src/services/quarantine.ts,
 * `list` with mcpActor(user): same window rules, caps and role check as the dashboard). It reads the stored list the
 * background lane keeps; only before the lane's first pass does the service read the console for it.
 */
import { z } from 'zod';
import { mcpActor } from '../../services/actor.js';
import type { QuarantineItem } from '../../dashboard/quarantine.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { listResult } from './util.js';
import { resolveHostRef } from './hostref.js';
import { mcpWarn, recordToolError, safe } from '../log.js';
import { redactForLog } from '../../server/log-safe.js';

const DAY = /^\d{4}-\d{2}-\d{2}$/;

export function quarantineOf(ctx: ToolContext) {
  const q = ctx.deps.quarantine;
  if (!q) throw new ToolError('unavailable', 'the quarantine list is not available on this server (Quarantine tab off)', false);
  return q;
}

function day(t: number): string {
  return new Date(t).toISOString().slice(0, 10);
}

/**
 * "The last N days" the way the quarantine list counts its window (src/dashboard/quarantine.ts resolveWindow): up to
 * tomorrow (UTC), from N days before that. last_days 30 is then exactly the stored list's default window, so the
 * answer comes from the stored list and not from a console read.
 */
export function lastDaysWindow(days: number, now = Date.now()): { from: string; to: string } {
  const to = day(now + 86_400_000);
  return { from: day(Date.parse(`${to}T00:00:00Z`) - days * 86_400_000), to };
}

/** Rows read to filter out other endpoints with the same name before counting (one page of the service's maximum). */
const HOST_PAGE = 100;

export function quarantineRow(ctx: ToolContext, it: QuarantineItem): Record<string, unknown> {
  return {
    id: it.id,
    created: it.quarantinedDate,
    host: it.endpointName,
    ip: it.endpointIp,
    file: it.fileName,
    path: it.filePath,
    size: it.size,
    threats: it.threats.map(t => t.name).slice(0, 5),
    status: it.statusLabel,
    statusGroup: it.statusGroup,
    module: it.moduleLabel,
    retrieval: it.retrieval.state,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/quarantine/${encodeURIComponent(it.id)}`),
    // The host's console page (protectedEntity.eps.id is the protected entity id, not the endpoint id)
    hostConsoleUrl: ctx.consoleHostUrl(it.protectedEntityId),
  };
}

/** The list's completeness: while the first pass reads, or past its cap, counts are lower bounds. */
export function partialList(w: unknown): Record<string, unknown> {
  const win = (w ?? {}) as { complete?: boolean; loading?: boolean; truncated?: boolean };
  const partial = win.loading === true || win.complete === false || win.truncated === true;
  return partial ? { partial: true, partialNote: win.loading ? 'the quarantine list is still being read for the first time: more records follow, ask again later' : 'the quarantine list holds only part of this window: counts are lower bounds' } : {};
}

/** The host name the quarantine list stores (the console's endpoint name), from the inventory when it knows the host. */
export async function quarantineHostName(ctx: ToolContext, raw: string): Promise<{ name: string; endpointId?: string | null; note?: string }> {
  try {
    const h = await resolveHostRef(ctx, raw);
    return { name: h.name, endpointId: h.endpointId };
  } catch (e) {
    // A host no longer in the inventory can still have quarantine records under its name
    if (e instanceof ToolError && e.code === 'host_not_found') {
      return { name: raw.trim().split('.')[0], note: 'host not in the inventory: matched by the name as given' };
    }
    throw e;
  }
}

/**
 * Quarantined files of one host in the last `days` days (get_host's count, investigate_incident's part): count,
 * the newest `rows` rows, the window and the call that lists them. Other endpoints with the same name are left out.
 */
export async function quarantineForHost(ctx: ToolContext, name: string, endpointId: string | null, days: number, rows: number, tool = 'get_host'): Promise<Record<string, unknown>> {
  const next = `list_quarantine { host: "${name}", last_days: ${days} }`;
  const q = ctx.deps.quarantine;
  if (!q) return { count: null, error: 'unavailable', message: 'the quarantine list is not available on this server', next };
  try {
    // With an endpoint id a whole page is read, so records of another endpoint with the same name leave the count too
    const ans = await q.list(mcpActor(ctx.user), {
      host: name, ...lastDaysWindow(days), sort: 'date', dir: 'desc', perPage: endpointId ? HOST_PAGE : Math.max(1, rows), page: 1,
    });
    const items = ans.data as QuarantineItem[];
    const total = Number(ans.meta.total) || 0;
    const kept = endpointId ? items.filter(it => !it.endpointId || it.endpointId === endpointId) : items;
    const excluded = items.length - kept.length;
    // Beyond the page read, other endpoints' records with the same name cannot be told apart: the count is then an upper bound
    const approximate = !!endpointId && total > items.length;
    const part = partialList(ans.window);
    return {
      count: Math.max(0, total - excluded),
      ...(part.partial ? { countIsLowerBound: true, note: part.partialNote } : {}),
      ...(approximate ? { countIsApproximate: true, approximateNote: 'past the first 100 records, files of another endpoint with the same name (if any) are counted too' } : {}),
      ...(rows > 0 ? { items: kept.slice(0, rows).map(it => quarantineRow(ctx, it)) } : {}),
      window: { from: ans.filters.from, to: ans.filters.to },
      next,
    };
  } catch (e) {
    const message = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool ${tool}: quarantine could not be read: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
    recordToolError(tool, 'warn', 'quarantine_error', `quarantine could not be read: ${message}`, ctx.user.username);
    return { count: null, error: 'quarantine_error', message: message.slice(0, 200), next };
  }
}

export const listQuarantine = defineTool({
  name: 'list_quarantine',
  title: 'List quarantined files',
  description: 'List files the Bitdefender agents quarantined (default the last 30 days), newest first; every filter is optional. '
    + 'Args: host, text (file name or path part), threat, status, last_days / since / until, page.',
  input: z.object({
    host: z.string().max(255).optional().describe('Only this host: name, FQDN, IP or endpoint id.'),
    hostname: z.string().max(255).optional().describe('Alias of host.'),
    text: z.string().max(200).optional().describe('Part of a file name, path, threat or host name.'),
    threat: z.string().max(256).optional().describe('Exact threat name.'),
    status: z.enum(['quarantined', 'retrieving', 'retrieved', 'failed', 'pending']).optional().describe('Record state.'),
    last_days: z.number().int().min(1).max(365).optional().describe('The last N days (default 30).'),
    since: z.string().max(10).optional().describe('First day, YYYY-MM-DD.'),
    until: z.string().max(10).optional().describe('Last day, YYYY-MM-DD.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows per page, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const svc = quarantineOf(ctx);
    for (const [k, v] of [['since', args.since], ['until', args.until]] as const) {
      if (v && !DAY.test(v)) throw new ToolError('invalid_argument', `${k} must be a day as YYYY-MM-DD`, false);
    }
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const wanted = args.host?.trim() || args.hostname?.trim();
    const host = wanted ? await quarantineHostName(ctx, wanted) : null;
    const win = args.last_days ? lastDaysWindow(args.last_days) : null;
    const until = args.until ?? win?.to;
    const since = args.since ?? win?.from;
    const ans = await svc.list(mcpActor(ctx.user), {
      from: since, to: until, host: host?.name, threat: args.threat, q: args.text, status: args.status,
      sort: 'date', dir: 'desc', page, perPage: limit,
    });
    // The list filters by host name: records of another endpoint with the same name are left out here
    const items = ans.data as QuarantineItem[];
    const kept = host?.endpointId ? items.filter(it => !it.endpointId || it.endpointId === host.endpointId) : items;
    const excluded = items.length - kept.length;
    const rows = kept.map(it => quarantineRow(ctx, it));
    const total = Math.max(0, (Number(ans.meta.total) || 0) - excluded);
    const more = (Number(ans.meta.total) || 0) > (page - 1) * limit + items.length;
    return listResult(rows, total, limit, {
      page,
      truncated: more,
      ...(more ? { next: page < 1000 ? `list_quarantine with the same arguments and page ${page + 1}` : 'narrow the filters (page 1000 is the last)' } : {}),
      ...(excluded ? { excludedOtherEndpoints: excluded } : {}),
      window: { from: ans.filters.from, to: ans.filters.to },
      ...partialList(ans.window),
      filters: { host: host?.name ?? null, threat: args.threat ?? null, text: args.text ?? null, status: args.status ?? null },
      ...(host?.note ? { note: host.note } : {}),
      dashboardUrl: ctx.dashboardUrl('/dashboard/quarantine'),
    });
  },
});
