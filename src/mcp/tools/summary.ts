/**
 * summarize_incidents: one small answer to "how was this week / what is going on": counts of the incidents created in
 * a window (default the last 7 days) by status, severity band and type, the hosts and alert names seen most, the
 * newest critical incidents (with consoleUrl) and the calls to make next.
 *
 * It reads the console exactly as list_incidents does (scanIncidents: the same UnifiedIncidents.readRecords request,
 * the same status / type / alert-text filter, the same default for organization incidents), in pages of 100 up to
 * SUMMARY_SCAN_MAX_PAGES; counts over a scan that stopped at the cap are lower bounds (scan_complete false). No new
 * console method, never a login, read-only. A few rows only, so the answer stays far below the 25 KB budget.
 */
import { z } from 'zod';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import {
  incidentsOf, consoleCall, scanIncidents, statusNames, severityArg, severityWord, SEVERITY_MIN_SCORE,
  incidentTypeChoice, TYPE_WORDS, SCAN_PAGE_SIZE,
} from './incidents.js';
import { RESULT_BUDGET_BYTES } from './util.js';
import { mcpWarn, safe } from '../log.js';
import { summarizeRecords, hostLinksFor, SUMMARY_SCAN_MAX_PAGES } from '../../services/incident-summary.js';

// The counting itself is shared with the daily digest mail (src/services/incident-summary.ts); re-exported for importers.
export { summarizeRecords, SUMMARY_SCAN_MAX_PAGES };

const DEFAULT_DAYS = 7;
/** The row lists cut first when an answer is still over the budget (multi-byte text). */
const CUTTABLE = ['newestCritical', 'topHosts', 'topAlertNames'] as const;

/** Keeps the summary under RESULT_BUDGET_BYTES by dropping rows from its longest list (UTF-8 bytes), and says so. */
function trimToBudget(out: Record<string, unknown>, budget = RESULT_BUDGET_BYTES): Record<string, unknown> {
  const bytes = () => Buffer.byteLength(JSON.stringify(out), 'utf8');
  const target = budget - 1024;
  const cut = new Set<string>();
  while (bytes() > target) {
    const lists = CUTTABLE.map(k => [k, out[k]] as const).filter((e): e is readonly [typeof CUTTABLE[number], unknown[]] => Array.isArray(e[1]) && e[1].length > 0);
    if (!lists.length) break;
    const [k, list] = lists.sort((a, b) => Buffer.byteLength(JSON.stringify(b[1])) - Buffer.byteLength(JSON.stringify(a[1])))[0];
    out[k] = list.slice(0, list.length - 1);
    cut.add(k);
  }
  if (cut.size) out.budget = { limitBytes: budget, reduced: true, cutLists: [...cut], howToGetMore: ['ask with a smaller top, or use the list_incidents call in next'] };
  return out;
}

function parseTime(name: string, v: string | undefined): number | null {
  if (!v?.trim()) return null;
  const t = Date.parse(v.trim());
  if (!Number.isFinite(t)) throw new ToolError('invalid_argument', `${name} is not an ISO date / time (e.g. 2026-12-01 or 2026-12-01T08:00:00Z)`, false);
  return t;
}

/** The type argument word of an effective console type (what list_incidents takes). */
const TYPE_WORD_OF = { edr: 'endpoint', xdr: 'organization', all: 'any' } as const;

/** A host's dashboard and console pages from the local inventory by endpoint id (no console call; links are extras). */
function hostLinks(ctx: ToolContext, endpointId: string | null): Promise<{ dashboardUrl: string | null; consoleUrl: string | null }> {
  const inv = ctx.deps.inventory;
  return hostLinksFor(inv ? (id: string) => inv.store.lookup(id) : null, endpointId, ctx,
    m => mcpWarn(`tool summarize_incidents: host link lookup failed: ${safe(m, 200)}`));
}

export const summarizeIncidents = defineTool({
  name: 'summarize_incidents',
  title: 'Summarize incidents of a period',
  description: 'Overview of the incidents created in a window (default the last 7 days): counts by status, severity and type, '
    + 'top hosts and alert names, newest critical incidents, next calls. For "how was this week" / "what is going on". Live console read.',
  input: z.object({
    last_hours: z.number().int().min(1).max(8760).optional().describe('Created in the last N hours.'),
    last_days: z.number().int().min(1).max(365).optional().describe('Created in the last N days (default 7).'),
    since: z.string().max(40).optional().describe('Created at or after (ISO date).'),
    until: z.string().max(40).optional().describe('Created at or before (ISO date).'),
    status: z.string().max(100).optional().describe('any (default), open, closed; as list_incidents.'),
    severity: severityArg().optional().describe('Minimum severity: low, medium, high, critical.'),
    type: z.enum(TYPE_WORDS).optional().describe('endpoint, organization, any; unset = as list_incidents.'),
    top: z.number().int().min(1).max(10).optional().describe('Rows per top list (default 5).'),
  }),
  readOnly: true,
  role: 'user',
  handler: async (ctx, args) => {
    const { port } = incidentsOf(ctx);
    const topN = args.top ?? 5;
    const hours = args.last_hours ?? (args.last_days ? args.last_days * 24 : undefined);
    const explicitSince = parseTime('since', args.since);
    const until = parseTime('until', args.until);
    const since = hours ? Date.now() - hours * 3_600_000 : explicitSince ?? (until != null ? null : Date.now() - DEFAULT_DAYS * 86_400_000);
    if (since != null && until != null && since > until) throw new ToolError('invalid_argument', 'since is after until', false);
    const severity = severityWord(args.severity);
    const minScore = severity ? SEVERITY_MIN_SCORE[severity] : null;
    const status = args.status?.trim() || 'any';
    const typing = incidentTypeChoice(args.type, false, ctx.deps.config.includeOrganizationIncidents);
    const scan = await consoleCall('incident summary failed', () => scanIncidents(port, {
      status, type: typing.type, since, until, minScore,
    }, SUMMARY_SCAN_MAX_PAGES));
    const names = statusNames(port);
    const s = summarizeRecords(scan.matches, port, topN, ctx.consoleIncidentUrl);
    const topHosts = await Promise.all(s.topHosts.map(async h => ({ ...h, ...(await hostLinks(ctx, h.endpointId)) })));

    // The summary's own filters as list_incidents arguments, so every `next` call lists the incidents counted here:
    // the window (until too), status, severity and the effective type (a host search would otherwise take every type)
    const windowArg = [
      args.last_hours ? `last_hours: ${args.last_hours}` : args.last_days ? `last_days: ${args.last_days}`
        : since != null && (args.since || args.until) ? `since: "${new Date(since).toISOString()}"` : since != null ? `last_days: ${DEFAULT_DAYS}` : '',
      until != null ? `until: "${new Date(until).toISOString()}"` : '',
    ].filter(Boolean).join(', ');
    const days = hours ? Math.ceil(hours / 24) : args.since || args.until ? null : DEFAULT_DAYS;
    // Status words were validated by the console filter above; JSON quoting keeps the call well-formed anyway
    const filterArgs = [
      windowArg, `status: ${JSON.stringify(status)}`, ...(severity ? [`severity: "${severity}"`] : []),
      `type: "${TYPE_WORD_OF[typing.type]}"`,
    ].filter(Boolean).join(', ');
    const next: string[] = [
      `list_incidents { ${filterArgs}, sort: "severity" } for the incidents behind these counts, most severe first`,
    ];
    if (s.newestCritical[0]?.number != null) next.push(`investigate_incident { incident: "${s.newestCritical[0].number}" } for the newest critical one`);
    else if (s.mostSevere?.number != null) next.push(`investigate_incident { incident: "${s.mostSevere.number}" } for the most severe one`);
    if (topHosts[0]) next.push(`list_incidents { host: ${JSON.stringify(topHosts[0].endpointId ?? topHosts[0].host)}, ${filterArgs} } for the busiest host`);
    if (days != null) {
      next.push(`list_detection_rules { fired_last_days: ${Math.min(30, days)} } for the custom rules that fired`);
      next.push(`list_quarantine { last_days: ${Math.min(365, days + 1)} } for the files quarantined (calendar days in UTC)`);
    }
    const out: Record<string, unknown> = {
      window: {
        since: since != null ? new Date(since).toISOString() : null, until: until != null ? new Date(until).toISOString() : null,
        on: 'creation time (console times may carry no time zone: accurate to about an hour)',
      },
      filters: { status, statuses: scan.statuses.map(n => names.get(n) ?? n), type: typing.type, severity: severity ?? null },
      ...(typing.typeDefault ? { typeDefault: typing.typeDefault } : {}),
      ...s,
      topHosts,
      scan: {
        incidentsRead: scan.scanned, consoleTotal: scan.consoleTotal, cap: SUMMARY_SCAN_MAX_PAGES * SCAN_PAGE_SIZE,
        scan_complete: scan.scanComplete,
        note: scan.scanComplete
          ? 'every incident matching the console filter was read: the counts are exact'
          : `only the newest ${scan.scanned} incidents (the cap) were read: every count is a lower bound; narrow the window, status or type for exact counts`,
      },
      ...(s.total === 0 ? {
        hint: [
          !scan.scanComplete ? `no incident matched among the newest ${scan.scanned} read; older ones in the window were not read: narrow status or type, or set until`
            : severity || args.status?.trim() ? 'no incident in the window matched the filters' : 'no incident was created in the window',
          ...(typing.type === 'edr' && typing.typeDefault ? ['type: "any" includes organization incidents'] : []),
        ].join('; '),
      } : {}),
      next,
    };
    return trimToBudget(out);
  },
});
