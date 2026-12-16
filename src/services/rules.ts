/**
 * Custom detection rules (the Rules page, /dashboard/api/rules; an MCP tool can call the same functions): the rule
 * list as the rules lane stored it (rules-sync.ts), each rule's linked incidents of the scan window, and the lane's
 * state. Read-only: nothing here changes a rule, and no call reaches the console (the lane does that). User role,
 * like the Quarantine and Console activity pages: a rule's criteria name processes, files and paths, no secrets.
 * Inputs are query-shaped (the URL's strings; numbers accepted). docs/services.md.
 */
import { KIND_LABELS, RULE_ID_RE, SEVERITY_LABELS, incidentStatusLabel, openIncidentStatuses, type RuleKind, type RuleRecord } from '../dashboard/rules.js';
import { RULE_SORTS, type RuleSort, type RulesStore } from '../dashboard/rules-store.js';
import type { RulesLaneStatus } from '../dashboard/rules-sync.js';
import { consoleIncidentUrl } from './console-links.js';
import { intInput, pageMeta, requireUserRole, ServiceError, type Actor } from './actor.js';

export interface RulesServiceDeps {
  store: RulesStore;
  lane: () => Promise<RulesLaneStatus>;
  /** RULES_INCIDENT_WINDOW_DAYS (the counts and the incident lists cover it). */
  windowDays: number;
  now?: () => number;
  env?: NodeJS.ProcessEnv;
}

export type RulesInput = Record<string, unknown>;

/** Shown wherever linked incidents are: how the link is made, and that it is not verified live yet. */
export const LINK_NOTE = 'Links: rule_id_filter = the console\'s per-rule incident filter (Detection Rule ID, exact, verified live; the primary link, on by default), alert_rule_id = an alert of the incident names the rule id (field not yet seen filled live), alert_name = fallback, an alert\'s name equals the rule name. A rule with no incidents is normal.';

const DAY_MS = 86_400_000;

function perr(param: string, message: string): ServiceError {
  return new ServiceError('invalid_param', 400, `${param}: ${message}`, { details: { param }, retryable: false });
}

function text(input: RulesInput, key: string, max: number): string | null {
  let v = input[key];
  if (v === undefined || v === null) return null;
  if (typeof v === 'number' && Number.isFinite(v)) v = String(v);
  if (typeof v !== 'string') throw perr(key, 'one value expected');
  const t = v.trim();
  if (t.length > max) throw perr(key, `at most ${max} characters`);
  return t || null;
}

function oneOf<T extends string>(input: RulesInput, key: string, allowed: readonly T[]): T | null {
  const v = text(input, key, 40);
  if (v === null) return null;
  const lc = v.toLowerCase() as T;
  if (!allowed.includes(lc)) throw perr(key, `one of ${allowed.join(', ')}`);
  return lc;
}

/** The list row: what the table shows (no criteria, no query text). */
export interface RuleListItem {
  id: string;
  name: string;
  description: string | null;
  enabled: boolean | null;
  severity: number | null;
  severityLabel: string | null;
  kind: RuleKind | null;
  kindLabel: string | null;
  target: string | null;
  tags: string[];
  owner: string | null;
  created: string | null;
  lastModified: string | null;
  automaticActionsEnabled: boolean | null;
  counts: { open: number; total: number; lastHit: string | null };
}

function labels(r: RuleRecord) {
  return {
    severityLabel: r.severity === null ? null : SEVERITY_LABELS[r.severity] ?? `Severity ${r.severity}`,
    kindLabel: r.kind ? KIND_LABELS[r.kind] : null,
  };
}

function listItem(r: RuleRecord, counts: RuleListItem['counts']): RuleListItem {
  return {
    id: r.id, name: r.name, description: r.description, enabled: r.enabled, severity: r.severity, kind: r.kind, target: r.target,
    tags: r.tags, owner: r.owner, created: r.created, lastModified: r.lastModified, automaticActionsEnabled: r.automaticActionsEnabled,
    ...labels(r), counts,
  };
}

/** The lane's state as the page shows it next to the list. */
function syncView(l: RulesLaneStatus) {
  return {
    enabled: l.enabled, source: l.source, windowDays: l.windowDays,
    rules: { state: l.rules.state, message: l.rules.message, fetchedAt: l.rules.okAt, error: l.rules.error, stored: l.rules.stored },
    links: {
      state: l.links.state, message: l.links.message, scannedAt: l.links.okAt, error: l.links.error, complete: l.links.complete,
      incidents: l.links.incidents, scanned: l.links.scanned, pending: l.links.pending, oldest: l.links.oldest, ruleFilter: l.links.ruleFilter,
    },
    refreshing: l.running,
    note: LINK_NOTE,
  };
}

export interface RulesService {
  list(actor: Actor, input: RulesInput): Promise<Record<string, unknown>>;
  get(actor: Actor, id: string, input?: RulesInput): Promise<Record<string, unknown>>;
  requestRefresh(actor: Actor): Promise<{ requested: true }>;
  /** A rule's id from its exact name (case-insensitive): not_found with suggestions, ambiguous with candidates. */
  resolveName(actor: Actor, name: string): Promise<string>;
  /** The custom rules linked to one stored incident (24-hex id or number); incident null when the lane has not stored it. */
  forIncident(actor: Actor, ref: string): Promise<{
    incident: { id: string; number: number | null; host: string | null; endpointId: string | null; status: string; score: number | null; created: string | null; lastUpdated: string | null } | null;
    rules: Array<{ id: string; name: string | null; status: 'enabled' | 'disabled' | null; severity: string | null; alerts: number; lastAt: string | null; linkedBy: string[] }>;
    /** Every linked rule (rules holds the first 20). */
    total: number;
    windowDays: number;
  }>;
}

export function createRulesService(deps: RulesServiceDeps): RulesService {
  const now = deps.now ?? Date.now;
  const env = deps.env ?? process.env;
  const windowStart = () => now() - deps.windowDays * DAY_MS;

  return {
    async list(actor, input) {
      requireUserRole(actor);
      const q = text(input, 'q', 200);
      const enabled = oneOf(input, 'enabled', ['on', 'off'] as const);
      const sevText = text(input, 'severity', 4);
      if (sevText !== null && !/^\d{1,3}$/.test(sevText)) throw perr('severity', 'a number expected');
      const kind = oneOf(input, 'kind', ['basic', 'yara', 'advanced'] as const);
      const hits = oneOf(input, 'hits', ['1', 'true'] as const) !== null;
      const sort = (oneOf(input, 'sort', RULE_SORTS) ?? 'name') as RuleSort;
      const dir = oneOf(input, 'dir', ['asc', 'desc'] as const) ?? (sort === 'name' || sort === 'kind' ? 'asc' : 'desc');
      const page = intInput(input.page, 1, 1, 100_000);
      const perPage = intInput(input.per_page, 50, 1, 100);
      const [res, facets, lane] = await Promise.all([
        deps.store.listRules({
          q, enabled: enabled === null ? null : enabled === 'on', severity: sevText === null ? null : Number(sevText), kind, hits, sort, dir, page, perPage,
          windowStartMs: windowStart(), openStatuses: openIncidentStatuses(env),
        }),
        deps.store.ruleFacets(),
        deps.lane(),
      ]);
      return {
        meta: pageMeta(res.total, page, perPage),
        filters: { q, enabled, severity: sevText === null ? null : Number(sevText), kind, hits, sort, dir, page, per_page: perPage },
        data: res.rows.map(r => listItem(r.rule, r.counts)),
        facets,
        sync: syncView(lane),
      };
    },

    async get(actor, id, input = {}) {
      requireUserRole(actor);
      if (typeof id !== 'string' || !RULE_ID_RE.test(id)) throw new ServiceError('invalid_id', 400, 'Rule id: 24 hex characters expected', { retryable: false });
      const ruleId = id.toLowerCase();
      const page = intInput(input.page, 1, 1, 100_000);
      const perPage = intInput(input.per_page, 50, 1, 200);
      const start = windowStart();
      const open = openIncidentStatuses(env);
      // Console ids are lower-case hex; accept the id as given too (a source that sends upper case)
      let rule = await deps.store.getRule(id);
      if (!rule && id !== ruleId) rule = await deps.store.getRule(ruleId);
      const key = rule ? rule.id : id;
      const [linked, counts, inc, lane, refreshed] = await Promise.all([
        rule ? Promise.resolve(null) : deps.store.linkedRuleName(key),
        deps.store.ruleCounts(key, start, open),
        deps.store.ruleIncidents(key, start, page, perPage),
        deps.lane(),
        rule ? deps.store.ruleRefresh(rule.id) : Promise.resolve(null),
      ]);
      if (!rule && (!linked || linked.links === 0)) throw new ServiceError('not_found', 404, 'No custom detection rule with this id in the stored list', { retryable: false });
      return {
        rule: rule ? { ...rule, ...labels(rule) } : null,
        // A rule id the alerts name but the list no longer has (deleted in the console)
        removed: !rule,
        name: rule ? rule.name : linked?.name ?? null,
        counts,
        refreshed,
        incidents: {
          meta: pageMeta(inc.total, page, perPage),
          data: inc.rows.map(r => ({
            id: r.incident.id, number: r.incident.number, consoleUrl: consoleIncidentUrl(r.incident.id, env), type: r.incident.type,
            status: r.incident.status, statusLabel: incidentStatusLabel(r.incident.status, env), open: r.incident.status !== null && open.includes(r.incident.status),
            score: r.incident.score, priority: r.incident.priority, host: r.incident.host, endpointId: r.incident.endpointId,
            created: r.incident.created, lastUpdated: r.incident.lastUpdated,
            alerts: r.alerts, firstAt: r.firstAt, lastAt: r.lastAt, ruleName: r.ruleName, criteria: r.criteria, criteriaState: r.criteriaState,
            alertsPartial: r.incident.alertsPartial, methods: r.methods, scannedAt: r.incident.scannedAt,
          })),
        },
        sync: syncView(lane),
      };
    },

    async resolveName(actor, name) {
      requireUserRole(actor);
      const n = typeof name === 'string' ? name.trim() : '';
      if (!n || n.length > 200) throw new ServiceError('invalid_param', 400, 'name: 1 to 200 characters', { details: { param: 'name' }, retryable: false });
      const found = await deps.store.findByName(n);
      if (found.exact.length === 1) return found.exact[0].id;
      if (found.exact.length > 1) {
        throw new ServiceError('ambiguous', 409, `${found.exact.length} rules have this name: pass the id`, { details: { candidates: found.exact }, retryable: false });
      }
      throw new ServiceError('not_found', 404, 'No custom detection rule with this name in the stored list', { details: { suggestions: found.similar }, retryable: false });
    },

    async forIncident(actor, ref) {
      requireUserRole(actor);
      const t = typeof ref === 'string' ? ref.trim() : '';
      const byId = /^[0-9a-fA-F]{24}$/.test(t);
      if (!byId && !/^\d{1,12}$/.test(t)) throw new ServiceError('invalid_param', 400, 'incident: a number or a 24-hex id expected', { details: { param: 'incident' }, retryable: false });
      const found = await deps.store.incidentRules(byId ? { id: t.toLowerCase() } : { number: Number(t) });
      const i = found.incident;
      return {
        incident: i ? {
          id: i.id, number: i.number, host: i.host, endpointId: i.endpointId, status: incidentStatusLabel(i.status, env),
          score: i.score, created: i.created, lastUpdated: i.lastUpdated,
        } : null,
        rules: found.rules.map(r => ({
          id: r.ruleId, name: r.name, status: r.enabled === null ? null : r.enabled ? 'enabled' as const : 'disabled' as const,
          severity: r.severity === null ? null : SEVERITY_LABELS[r.severity] ?? `Severity ${r.severity}`,
          alerts: r.alerts, lastAt: r.lastAt, linkedBy: r.methods,
        })),
        total: found.total,
        windowDays: deps.windowDays,
      };
    },

    async requestRefresh(actor) {
      requireUserRole(actor);
      await deps.store.requestRefresh(new Date(now()).toISOString());
      return { requested: true };
    },
  };
}
