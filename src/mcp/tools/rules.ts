/**
 * list_detection_rules / get_detection_rule (and the rule links of investigate_incident): the console's custom detection rules and the incidents linked to them,
 * through the shared rules service (src/services/rules.ts, mcpActor(user): same role check as the Rules page). Both
 * read only the local rules database the rules lane keeps (src/dashboard/rules-sync.ts): no console call, never a
 * login. Nothing here creates, changes, enables or deletes a rule.
 */
import { z } from 'zod';
import { mcpActor } from '../../services/actor.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { compact, fitBudget, listResult } from './util.js';
import { severityOf } from './incidents.js';

const RULE_ID = /^[0-9a-fA-F]{24}$/;
/** Above this the rule's conditions are shortened (the answer's budget is RESULT_BUDGET_BYTES). */
const RULE_PART_BYTES = 12_000;
const bytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');

export function rulesOf(ctx: ToolContext): NonNullable<ToolContext['deps']['rules']> {
  const r = ctx.deps.rules;
  if (!r) throw new ToolError('unavailable', 'custom detection rules are not available on this server (RULES_SYNC_INTERVAL_SEC=0)', false);
  return r;
}

/** The lane's state in a few fields: whether the stored list can be trusted, and how the links were made. */
function syncNote(s: Record<string, any> | undefined): Record<string, unknown> {
  if (!s) return {};
  const rules = s.rules ?? {};
  const links = s.links ?? {};
  return {
    sync: {
      source: s.source,
      listState: rules.state ?? 'not_read_yet',
      listReadAt: rules.fetchedAt ?? null,
      ...(rules.message ? { listMessage: String(rules.message).slice(0, 300) } : {}),
      incidentWindowDays: s.windowDays,
      linksScannedAt: links.scannedAt ?? null,
      linksComplete: links.complete ?? null,
      ruleIdFilter: links.ruleFilter ? 'on' : 'off',
      linkNote: s.note,
    },
  };
}

function listRow(ctx: ToolContext, r: Record<string, any>): Record<string, unknown> {
  return {
    id: r.id,
    name: r.name,
    status: r.enabled === true ? 'enabled' : r.enabled === false ? 'disabled' : null,
    type: r.kind,
    severity: r.severityLabel,
    target: r.target,
    tags: r.tags?.length ? r.tags : undefined,
    owner: r.owner,
    updated: r.lastModified,
    openIncidents: r.counts?.open ?? 0,
    incidents: r.counts?.total ?? 0,
    lastFired: r.counts?.lastHit ?? null,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/rules/${r.id}`),
  };
}

/** Rules read per page, and pages at most, while walking the rules with incidents from the most recently fired. */
const FIRED_PAGE = 100;
const FIRED_MAX_PAGES = 10;

/**
 * fired_last_days: the rules with incidents, most recently fired first, read page by page from the stored list until
 * one fired before the window (the order makes the rest older too). Console times may carry no zone: about an hour
 * of slack.
 */
async function firedRecently(ctx: ToolContext, svc: NonNullable<ToolContext['deps']['rules']>, days: number,
  args: { status?: string; type?: string; query?: string }, page: number, limit: number): Promise<Record<string, unknown>> {
  const cutoff = Date.now() - days * 86_400_000;
  const fired: Array<Record<string, any>> = [];
  let sync: Record<string, any> | undefined;
  let complete = false;
  for (let p = 1; p <= FIRED_MAX_PAGES; p++) {
    const ans = await svc.list(mcpActor(ctx.user), {
      q: args.query, enabled: args.status === 'enabled' ? 'on' : args.status === 'disabled' ? 'off' : undefined,
      kind: args.type, hits: '1', sort: 'hit', dir: 'desc', page: p, per_page: FIRED_PAGE,
    }) as { meta: { total: number }; data: Array<Record<string, any>>; sync: Record<string, any> };
    sync = ans.sync;
    let older = false;
    for (const r of ans.data) {
      const t = Date.parse(String(r.counts?.lastHit ?? ''));
      if (Number.isFinite(t) && t >= cutoff) fired.push(r); else older = true;
    }
    if (older || ans.data.length < FIRED_PAGE || p * FIRED_PAGE >= (Number(ans.meta.total) || 0)) { complete = true; break; }
  }
  const from = (page - 1) * limit;
  const rows = fired.slice(from, from + limit).map(r => listRow(ctx, r));
  const more = fired.length > from + rows.length;
  return listResult(rows, fired.length, limit, {
    page,
    truncated: more,
    ...(more ? { next: `list_detection_rules with the same arguments and page ${page + 1}` } : {}),
    ...(complete ? {} : { countIsLowerBound: true, note: `only the ${FIRED_PAGE * FIRED_MAX_PAGES} most recently fired rules were read` }),
    filters: { fired_last_days: days, status: args.status ?? null, type: args.type ?? null, query: args.query ?? null },
    ...syncNote(sync),
    dashboardUrl: ctx.dashboardUrl('/dashboard/rules'),
  });
}

export const listDetectionRules = defineTool({
  name: 'list_detection_rules',
  title: 'List custom detection rules',
  description: 'List the organisation\'s custom detection rules with how many incidents each raised and when it last fired; every filter is optional. '
    + 'Args: fired_last_days (rules that fired in the last N days), has_incidents, query, status, type, page.',
  input: z.object({
    fired_last_days: z.number().int().min(1).max(30).optional().describe('Only rules that fired in the last N days, most recent first.'),
    has_incidents: z.boolean().optional().describe('Only rules with incidents in the last 30 days, most first.'),
    query: z.string().max(200).optional().describe('Text in the name, criteria, YARA text, owner or tags.'),
    status: z.enum(['enabled', 'disabled']).optional().describe('Rule state.'),
    type: z.enum(['basic', 'yara', 'advanced']).optional().describe('Rule type.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows per page, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const svc = rulesOf(ctx);
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const hits = args.has_incidents === true || !!args.fired_last_days;
    if (args.fired_last_days) return firedRecently(ctx, svc, args.fired_last_days, args, page, limit);
    const ans = await svc.list(mcpActor(ctx.user), {
      q: args.query, enabled: args.status === 'enabled' ? 'on' : args.status === 'disabled' ? 'off' : undefined,
      kind: args.type, hits: hits ? '1' : undefined, sort: hits ? 'total' : 'name', dir: hits ? 'desc' : 'asc', page, per_page: limit,
    }) as { meta: { total: number }; data: Array<Record<string, any>>; sync: Record<string, any> };
    const rows = ans.data.map(r => listRow(ctx, r));
    const total = Number(ans.meta.total) || 0;
    const more = total > (page - 1) * limit + rows.length;
    return listResult(rows, total, limit, {
      page,
      truncated: more,
      ...(more ? { next: page < 1000 ? `list_detection_rules with the same arguments and page ${page + 1}` : 'narrow the filters (page 1000 is the last)' } : {}),
      filters: { status: args.status ?? null, type: args.type ?? null, query: args.query ?? null, has_incidents: hits },
      ...syncNote(ans.sync),
      dashboardUrl: ctx.dashboardUrl('/dashboard/rules'),
    });
  },
});

export const getDetectionRule = defineTool({
  name: 'get_detection_rule',
  title: 'Get a custom detection rule with its incidents',
  description: 'One custom detection rule by id or exact name: what it detects (criteria, query or YARA), its automatic actions, '
    + 'and the incidents it raised in the last 30 days. Args: id or name, incidents_offset.',
  input: z.object({
    id: z.string().max(64).optional().describe('Rule id (24 hex).'),
    name: z.string().max(200).optional().describe('Exact rule name, case-insensitive.'),
    incidents_offset: z.number().int().min(0).max(100_000).optional().describe('First incident to return (default 0).'),
    limit: z.number().int().optional().describe('Incidents per answer, 1-100 (default 25).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 100, default: 25 },
  handler: async (ctx, args) => {
    const svc = rulesOf(ctx);
    const actor = mcpActor(ctx.user);
    if (!args.id && !args.name) throw new ToolError('invalid_argument', 'give id or name; list_detection_rules { query } finds a rule', false);
    if (args.id && !RULE_ID.test(args.id.trim())) throw new ToolError('invalid_argument', 'id must be 24 hex characters (or use name)', false);
    const id = args.id ? args.id.trim().toLowerCase() : await svc.resolveName(actor, args.name as string);
    const limit = args.limit as number;
    const offset = args.incidents_offset ?? 0;
    // The service pages by page number: read the page holding offset, then slice (limit divides offset when it came from next_offset)
    const page = Math.floor(offset / limit) + 1;
    const ans = await svc.get(actor, id, { page, per_page: limit }) as Record<string, any>;
    const r = ans.rule as Record<string, any> | null;
    const inc = ans.incidents as { meta: { total: number }; data: Array<Record<string, any>> };
    const skip = offset - (page - 1) * limit;
    const items = inc.data.slice(skip).map(i => ({
      number: i.number, id: i.id, consoleUrl: ctx.consoleIncidentUrl(i.id), status: i.statusLabel, open: i.open, severity: severityOf(i.score), score: i.score, host: i.host, endpointId: i.endpointId,
      created: i.created, updated: i.lastUpdated, lastAlert: i.lastAt, alerts: i.alerts, linkedBy: i.methods,
      ...(i.criteriaState === 'ok' && i.criteria ? { matched: compact(i.criteria, 3, 10, 300) } : i.criteriaState === 'unavailable' ? { matched: 'unavailable (could not be decoded)' } : {}),
      hostDashboardUrl: i.host ? ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(i.host)}`) : undefined,
    }));
    const total = Number(inc.meta.total) || 0;
    const end = offset + items.length;
    const out: Record<string, unknown> = {
      rule: r ? {
        id: r.id, name: r.name, description: r.description, status: r.enabled === true ? 'enabled' : r.enabled === false ? 'disabled' : null,
        type: r.kind, severity: r.severityLabel, target: r.target, tags: r.tags, owner: r.owner,
        created: r.created, updated: r.lastModified, criteriaModified: r.criteriaModified,
        appliesTo: { companies: r.targetCompanies, endpointTags: r.targetTags },
        conditions: {
          ...(r.criteria?.length ? { criteria: r.criteria } : {}),
          ...(r.alertName ? { alertName: r.alertName } : {}),
          ...(r.edrql ? { edrQuery: compact(r.edrql, 1, 1, 4000) } : {}),
          ...(r.yara ? { yara: compact(r.yara, 1, 1, 8000) } : {}),
          ...(r.advancedQuery ? { advancedQuery: compact(r.advancedQuery, 1, 1, 4000) } : {}),
        },
        automaticActions: r.automaticActionsEnabled ? (r.automaticActions ?? []).filter((a: { enabled: boolean }) => a.enabled).map((a: { label: string }) => a.label) : [],
        generateRca: r.generateRca,
        source: r.source,
      } : null,
      ...(ans.removed ? { removed: true, name: ans.name, note: 'Incident alerts name this rule id, but the console no longer lists the rule (deleted, or not readable).' } : {}),
      counts: ans.counts,
      refreshed: ans.refreshed ?? null,
      incidents: { offset, returned: items.length, total, truncated: total > end, next_offset: total > end ? end : null, items },
      ...syncNote(ans.sync),
      dashboardUrl: ctx.dashboardUrl(`/dashboard/rules/${id}`),
      next: total ? 'get_incident { incident: <number> } for an incident\'s alerts and process tree' : 'no incident in the window is linked to this rule (normal for a rule that has not fired)',
    };
    // The rule itself must leave room for incidents: very long conditions are shortened first (full text on the dashboard page)
    const rule = out.rule as Record<string, unknown> | null;
    for (const [items, chars] of [[10, 300], [5, 100]] as const) {
      if (!rule || bytesOf(rule) <= RULE_PART_BYTES) break;
      rule.conditions = compact(rule.conditions, 4, items, chars);
      rule.conditionsShortened = `cut to fit the answer; the full conditions are on the dashboard page ${out.dashboardUrl}`;
    }
    const fitted = fitBudget(out, ['incidents'], () => `get_detection_rule { id: "${id}", incidents_offset: <next_offset>, limit: ${Math.max(1, Math.floor(limit / 2))} }`);
    // A continuation must make progress: no incident fitted at all = ask for one at a time
    const sec = fitted.incidents as { returned: number; next_offset: number | null; offset: number };
    if (sec.returned === 0 && sec.next_offset === sec.offset && fitted.budget) {
      (fitted.budget as Record<string, unknown>).howToGetMore = [`get_detection_rule { id: "${id}", incidents_offset: ${sec.offset}, limit: 1 }`];
    }
    return fitted;
  },
});
