/**
 * Custom detection rules: one normalised rule model for both sources, the alert → rule link, labels and settings.
 *
 * Sources of the rule list (RULES_SOURCE):
 *  - console (default): the console's own grid read, DetectionRules.readRecords on CCORE/model
 *    ({page, limit, sort, dir, filter:[{property:'status', value:[1,0]}]} → {data, total}). Shape seen live in the
 *    console (2026-12): _id, companyId, name, details (description), created / lastModified / matchingCriteriaModifiedOn
 *    (console time, no offset), status (1 enabled, 0 disabled), type (0 Basic, 1 YARA), ruleType, severity (number),
 *    tags, owner {id, name}, canEdit, canScan, generateRca, enableAutomaticActions, automaticActions [{type, enabled}],
 *    targets {companies [{_id, name}], companyId, emptyTarget, endpointTags? [{tagId, companyId}]}, query: Basic
 *    {type: 'file' | 'process' | …, edrql, rules [{field, relation, value [], operator?}]}, YARA {yara: '<source>'}.
 *  - public-api: the documented Public API, `getCustomRulesList` on /api/v1.0/jsonrpc/incidents ({type: 1, page,
 *    perPage ≤ 100} → {total, page, perPage, pagesCount, items}); items {id, name, owner (username), description,
 *    companyId, tags, type (1 detection), subtype (0 Basic, 1 YARA, 2 Advanced), settings {status, severity (1 low,
 *    2 medium, 3 high), target, criteriaList [{field, relation, value}], filters [{field: 'detection', value}],
 *    enableAutomaticActions, automaticActions, yaraQuery, advancedQuery}, targets}. Needs the Incidents API on the key.
 *
 * Alert → rule (both sources): the alerts of an EDR incident (EdrEvents.readRecordsByIncidentIds) carry
 * userDetectionRuleId (the rule's id), userDetectionDetails ({name, …}; absent once the rule is deleted) and
 * userDetectionRules (base64 of the JSON criteria that matched: {type, rules: [{field, relation, value []}], detection}).
 * Field names from the console's own scripts (edr.js); every captured alert had them null, so a filled value has not
 * been seen yet: everything here is tolerant (absent, null, other types), and bad base64 / JSON is "unavailable".
 */

export type RuleKind = 'basic' | 'yara' | 'advanced';
export type RulesSource = 'console' | 'public-api';

export interface RuleCriterion {
  field: string;
  relation: string;
  values: string[];
  /** AND / OR before this criterion, when the console says so. */
  operator: string | null;
}

export interface RuleAction {
  type: number;
  label: string;
  enabled: boolean;
}

/** A rule as stored and served (no raw console record: only these fields leave the service). */
export interface RuleRecord {
  id: string;
  name: string;
  description: string | null;
  /** On (status 1) / off (0); null when the source gave neither. */
  enabled: boolean | null;
  status: number | null;
  severity: number | null;
  kind: RuleKind | null;
  /** Console `type` / Public API `subtype` as sent. */
  kindCode: number | null;
  /** What the rule watches: file, process, connection, registry, … (Basic rules). */
  target: string | null;
  criteria: RuleCriterion[];
  /** The console's own query text of a Basic rule (EDRQL). */
  edrql: string | null;
  /** Alert name the rule is limited to (Public API filters / criteria `detection`). */
  alertName: string | null;
  yara: string | null;
  advancedQuery: string | null;
  tags: string[];
  owner: string | null;
  created: string | null;
  lastModified: string | null;
  criteriaModified: string | null;
  automaticActionsEnabled: boolean | null;
  automaticActions: RuleAction[];
  generateRca: boolean | null;
  /** Company names the rule applies to, and how many endpoint tags narrow it. */
  targetCompanies: string[];
  targetTags: number;
  source: RulesSource;
}

export const AUTOMATIC_ACTION_LABELS: Record<number, string> = {
  1: 'Isolate endpoint', 2: 'Collect investigation package', 3: 'Add to Sandbox', 4: 'Kill process', 5: 'Antimalware scan', 6: 'Quarantine', 7: 'Risk scan',
};

/** Public API severities 1-3 (the console sends the same numbers; other values are shown as they are). */
export const SEVERITY_LABELS: Record<number, string> = { 1: 'Low', 2: 'Medium', 3: 'High' };

export const KIND_LABELS: Record<RuleKind, string> = { basic: 'Basic', yara: 'YARA', advanced: 'Advanced' };

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() !== '' ? v : null);
const int = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : typeof v === 'string' && /^-?\d+$/.test(v.trim()) ? Number(v.trim()) : null);
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : v === 1 || v === 0 ? v === 1 : null);

const MAX_TEXT = 20_000;
const clip = (s: string | null, max = MAX_TEXT): string | null => (s === null ? null : s.length > max ? `${s.slice(0, max)}…` : s);

/** 24 hex (console ids). */
export const RULE_ID_RE = /^[0-9a-fA-F]{24}$/;

/** Text of a value list entry (strings as they are, numbers and booleans printed, anything else dropped). */
function valueText(v: unknown): string | null {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return null;
}

/** [{field, relation, value: [] | scalar, operator?}] → criteria (entries without a field are dropped). */
export function criteriaOf(list: unknown): RuleCriterion[] {
  if (!Array.isArray(list)) return [];
  const out: RuleCriterion[] = [];
  for (const c of list.slice(0, 200)) {
    if (!isObj(c)) continue;
    const field = str(c.field);
    if (!field) continue;
    const raw = Array.isArray(c.value) ? c.value : c.value === undefined || c.value === null ? [] : [c.value];
    out.push({
      field,
      relation: str(c.relation) ?? '',
      values: raw.map(valueText).filter((x): x is string => x !== null).slice(0, 200).map(x => clip(x, 2000) as string),
      operator: str(c.operator),
    });
  }
  return out;
}

/** Tags as strings: strings as they are, objects by name (else id). */
function tagsOf(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.map(t => (typeof t === 'string' ? t : isObj(t) ? str(t.name) ?? str(t.label) ?? str(t.id) ?? str(t._id) : null))
    .filter((x): x is string => !!x).slice(0, 100);
}

function actionsOf(v: unknown): RuleAction[] {
  if (!Array.isArray(v)) return [];
  const out: RuleAction[] = [];
  for (const a of v.slice(0, 50)) {
    if (!isObj(a)) continue;
    const type = int(a.type);
    if (type === null) continue;
    out.push({ type, label: AUTOMATIC_ACTION_LABELS[type] ?? `Action ${type}`, enabled: a.enabled === true });
  }
  return out;
}

function companiesOf(targets: unknown): { names: string[]; tags: number } {
  if (!isObj(targets)) return { names: [], tags: 0 };
  const names = Array.isArray(targets.companies)
    ? targets.companies.map(c => (isObj(c) ? str(c.name) ?? str(c._id) : typeof c === 'string' ? c : null)).filter((x): x is string => !!x).slice(0, 100)
    : [];
  return { names, tags: Array.isArray(targets.endpointTags) ? targets.endpointTags.length : 0 };
}

function ownerOf(v: unknown): string | null {
  if (typeof v === 'string') return str(v);
  if (isObj(v)) return str(v.name) ?? str(v.username) ?? str(v.email) ?? null;
  return null;
}

function statusEnabled(status: number | null): boolean | null {
  return status === 1 ? true : status === 0 ? false : null;
}

/** One record of DetectionRules.readRecords → the rule model (null without an id). */
export function ruleFromConsole(r: unknown): RuleRecord | null {
  if (!isObj(r)) return null;
  const id = str(r._id) ?? str(r.id);
  if (!id) return null;
  const q = isObj(r.query) ? r.query : {};
  const kindCode = int(r.type);
  const yara = clip(str(q.yara));
  const advanced = clip(str(q.advancedQuery) ?? str(q.advanced));
  const kind: RuleKind | null = kindCode === 0 ? 'basic' : kindCode === 1 ? 'yara' : kindCode === 2 ? 'advanced'
    : yara ? 'yara' : advanced ? 'advanced' : Array.isArray(q.rules) ? 'basic' : null;
  const status = int(r.status);
  const t = companiesOf(r.targets);
  return {
    id, name: str(r.name) ?? '(no name)', description: clip(str(r.details) ?? str(r.description)),
    enabled: statusEnabled(status), status, severity: int(r.severity), kind, kindCode,
    target: str(q.type), criteria: criteriaOf(q.rules), edrql: clip(str(q.edrql)), alertName: str(q.detection) ?? null,
    yara, advancedQuery: advanced, tags: tagsOf(r.tags), owner: ownerOf(r.owner),
    created: str(r.created), lastModified: str(r.lastModified), criteriaModified: str(r.matchingCriteriaModifiedOn),
    automaticActionsEnabled: bool(r.enableAutomaticActions), automaticActions: actionsOf(r.automaticActions), generateRca: bool(r.generateRca),
    targetCompanies: t.names, targetTags: t.tags, source: 'console',
  };
}

/** One item of the Public API's getCustomRulesList → the rule model (null without an id). */
export function ruleFromPublicApi(r: unknown): RuleRecord | null {
  if (!isObj(r)) return null;
  const id = str(r.id) ?? str(r._id);
  if (!id) return null;
  const s = isObj(r.settings) ? r.settings : {};
  const kindCode = int(r.subtype);
  const kind: RuleKind | null = kindCode === 0 ? 'basic' : kindCode === 1 ? 'yara' : kindCode === 2 ? 'advanced' : null;
  const status = int(s.status);
  const filters = Array.isArray(s.filters) ? s.filters : [];
  const detection = filters.find(f => isObj(f) && f.field === 'detection') as Obj | undefined;
  const t = companiesOf(r.targets);
  return {
    id, name: str(r.name) ?? '(no name)', description: clip(str(r.description)),
    enabled: statusEnabled(status), status, severity: int(s.severity), kind, kindCode,
    target: str(s.target), criteria: criteriaOf(s.criteriaList), edrql: null,
    alertName: detection ? (valueText(detection.value) ?? (Array.isArray(detection.value) ? detection.value.map(valueText).filter(Boolean).join(', ') : null)) : null,
    yara: clip(str(s.yaraQuery)), advancedQuery: clip(str(s.advancedQuery)), tags: tagsOf(r.tags), owner: ownerOf(r.owner),
    created: str(r.created), lastModified: str(r.lastModified) ?? str(r.modified), criteriaModified: null,
    automaticActionsEnabled: bool(s.enableAutomaticActions), automaticActions: actionsOf(s.automaticActions), generateRca: null,
    targetCompanies: t.names, targetTags: t.tags, source: 'public-api',
  };
}

// ---------------------------------------------------------------- alert → rule link

export interface MatchedCriteria {
  type: string | null;
  criteria: RuleCriterion[];
  alertName: string | null;
}

export type CriteriaState = 'ok' | 'none' | 'unavailable';

/** What one alert says about the rule that raised it (null: the alert names no custom rule). */
/**
 * How a rule ↔ incident link was found:
 *  - rule_id_filter: the console's per-rule incident filter ("Detection Rule ID" = the rule's _id, exact;
 *    RULES_INCIDENT_RULE_FILTER names its request property);
 *  - alert_rule_id: an alert of the incident carries the rule's id (userDetectionRuleId);
 *  - alert_name: fallback, an alert's name equals the rule's name exactly (case-insensitive) and no other rule has it.
 */
export type RuleLinkMethod = 'rule_id_filter' | 'alert_rule_id' | 'alert_name';
export const LINK_METHODS: readonly RuleLinkMethod[] = ['rule_id_filter', 'alert_rule_id', 'alert_name'];

export interface AlertRuleLink {
  method: 'alert_rule_id' | 'alert_name';
  ruleId: string;
  ruleName: string | null;
  criteria: MatchedCriteria | null;
  criteriaState: CriteriaState;
  at: string | null;
}

/**
 * userDetectionRules → the criteria that matched. The console's own panel does JSON.parse(atob(value)); an object
 * (a future console sending it decoded) is accepted too. Anything else is 'unavailable' (bad base64 / JSON).
 */
export function decodeMatchedCriteria(v: unknown): { state: CriteriaState; value: MatchedCriteria | null } {
  if (v === null || v === undefined || v === '') return { state: 'none', value: null };
  let parsed: unknown = v;
  if (typeof v === 'string') {
    const s = v.trim();
    if (!/^[A-Za-z0-9+/=_-]+$/.test(s) || s.length > 200_000) return { state: 'unavailable', value: null };
    try {
      parsed = JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    } catch {
      return { state: 'unavailable', value: null };
    }
  }
  if (!isObj(parsed)) return { state: 'unavailable', value: null };
  const rules = criteriaOf(parsed.rules);
  const detection = valueText(parsed.detection);
  if (!rules.length && !detection && !str(parsed.type)) return { state: 'unavailable', value: null };
  return { state: 'ok', value: { type: str(parsed.type), criteria: rules, alertName: detection } };
}

/** The custom rule an alert names, if any (tolerant: absent / null / non-string ids mean "no custom rule"). */
export function alertRuleLink(alert: unknown): AlertRuleLink | null {
  if (!isObj(alert)) return null;
  const ruleId = str(alert.userDetectionRuleId);
  if (!ruleId || ruleId.length > 64) return null;
  const details = isObj(alert.userDetectionDetails) ? alert.userDetectionDetails : null;
  const decoded = decodeMatchedCriteria(alert.userDetectionRules);
  return {
    method: 'alert_rule_id',
    ruleId,
    ruleName: details ? str(details.name) : null,
    criteria: decoded.value,
    criteriaState: decoded.state,
    at: str(alert.created) ?? str(alert.date),
  };
}

/** The alert's name (the EDR alert model's `name`), trimmed; for the alert-name fallback. */
export function alertName(alert: unknown): string | null {
  if (!isObj(alert)) return null;
  const n = str(alert.name);
  return n && n.trim() ? n.trim() : null;
}

/** A name key for the exact (case-insensitive) alert-name match. */
export function nameKey(s: string): string {
  return s.trim().toLowerCase();
}

/**
 * Fallback link of an alert without userDetectionRuleId: its name equals exactly one stored rule's name.
 * `byName`: nameKey(rule name) → rule ids (a name two rules share links nothing).
 */
export function alertNameLink(alert: unknown, byName: Map<string, string[]>): AlertRuleLink | null {
  const n = alertName(alert);
  if (!n) return null;
  const ids = byName.get(nameKey(n));
  if (!ids || ids.length !== 1) return null;
  return { method: 'alert_name', ruleId: ids[0], ruleName: n, criteria: null, criteriaState: 'none', at: str((alert as Record<string, unknown>).created) ?? str((alert as Record<string, unknown>).date) };
}

// ---------------------------------------------------------------- time

/** A console time ("2026-12-03T11:34:05", no offset) or an ISO time → ms (no offset read as UTC); NaN otherwise. */
export function consoleMs(t: string | null | undefined): number {
  if (!t) return NaN;
  const s = String(t).trim();
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(s)) return Date.parse(`${s}Z`);
  return Date.parse(s);
}

// ---------------------------------------------------------------- settings

export const DEFAULT_RULES_SYNC_INTERVAL_SEC = 900;
const MIN_INTERVAL_SEC = 60;
const MAX_INTERVAL_SEC = 86_400;

function envNum(env: NodeJS.ProcessEnv, key: string): number | null {
  const raw = (env[key] ?? '').trim();
  if (raw === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

/** RULES_SYNC_INTERVAL_SEC: default 900; 0 (or below) = off (no Rules page); otherwise 60 s .. 1 day. */
export function readRulesSyncInterval(env: NodeJS.ProcessEnv = process.env): number {
  const n = envNum(env, 'RULES_SYNC_INTERVAL_SEC');
  if (n === null) return DEFAULT_RULES_SYNC_INTERVAL_SEC;
  if (n <= 0) return 0;
  return Math.min(Math.max(Math.floor(n), MIN_INTERVAL_SEC), MAX_INTERVAL_SEC);
}

/** RULES_SOURCE: console (default) or public-api. */
export function readRulesSource(env: NodeJS.ProcessEnv = process.env): RulesSource {
  const v = (env.RULES_SOURCE ?? '').trim().toLowerCase();
  return v === 'public-api' || v === 'publicapi' || v === 'api' ? 'public-api' : 'console';
}

/** RULES_INCIDENT_WINDOW_DAYS: days of incidents (by last update) scanned for custom-rule alerts; default 30, 1..365. */
export function readRulesIncidentWindowDays(env: NodeJS.ProcessEnv = process.env): number {
  const n = envNum(env, 'RULES_INCIDENT_WINDOW_DAYS');
  if (n === null || n < 1) return 30;
  return Math.min(Math.floor(n), 365);
}

/** RULES_INCIDENT_MAX_PAGES: incident list pages of 100 read per run; default 5, 1..50. */
export function readRulesIncidentMaxPages(env: NodeJS.ProcessEnv = process.env): number {
  const n = envNum(env, 'RULES_INCIDENT_MAX_PAGES');
  if (n === null || n < 1) return 5;
  return Math.min(Math.floor(n), 50);
}

/** RULES_ALERT_READS_PER_RUN: incidents whose alerts are read per run; default 50, 0 = no linking, at most 1000. */
export function readRulesAlertReads(env: NodeJS.ProcessEnv = process.env): number {
  const n = envNum(env, 'RULES_ALERT_READS_PER_RUN');
  if (n === null || n < 0) return 50;
  return Math.min(Math.floor(n), 1000);
}

/**
 * The console's per-rule incident filter (the Incidents grid's Parameter → "Detection Rule ID"), captured live
 * 2026-12: UnifiedIncidents.readRecords with {property: 'searchFields.values.userDetectionRulesIds', value: [<rule _id>]}
 * (an array). Exact per rule: a rule that fired returns its incidents, one that did not returns none.
 */
export const DEFAULT_RULE_FILTER_PROPERTY = 'searchFields.values.userDetectionRulesIds';

/**
 * RULES_INCIDENT_RULE_FILTER: that filter's property. Unset = DEFAULT_RULE_FILTER_PROPERTY (on); an explicit empty
 * value, off, false or 0 = off (links from the alerts only). Letters, digits, '.', '_' only, up to 100.
 */
export function readRulesIncidentRuleFilter(env: NodeJS.ProcessEnv = process.env): { property: string | null; invalid: boolean } {
  const raw = env.RULES_INCIDENT_RULE_FILTER;
  if (raw === undefined) return { property: DEFAULT_RULE_FILTER_PROPERTY, invalid: false };
  const v = raw.trim();
  if (!v || /^(off|false|0|no|none)$/i.test(v)) return { property: null, invalid: false };
  return /^[A-Za-z0-9_.]{1,100}$/.test(v) ? { property: v, invalid: false } : { property: null, invalid: true };
}

/** Incident status numbers counted as open (1 open, 2 investigating: HAR-verified; INCIDENT_STATUS_MAP aware). */
export function openIncidentStatuses(env: NodeJS.ProcessEnv = process.env): number[] {
  const map: Record<string, number> = { open: 1, investigating: 2 };
  try {
    const o = env.INCIDENT_STATUS_MAP ? JSON.parse(env.INCIDENT_STATUS_MAP) : null;
    if (o && Number.isInteger(o.open)) map.open = o.open;
    if (o && Number.isInteger(o.investigating)) map.investigating = o.investigating;
  } catch { /* the incident routes warn about a bad map */ }
  return [...new Set([map.open, map.investigating])];
}

/** Incident status number → label (the incident routes' default map; unknown numbers as they are). */
export function incidentStatusLabel(n: number | null, env: NodeJS.ProcessEnv = process.env): string {
  if (n === null) return 'unknown';
  const map: Record<string, number> = { open: 1, investigating: 2, closed: 3, false_positive: 4 };
  try {
    const o = env.INCIDENT_STATUS_MAP ? JSON.parse(env.INCIDENT_STATUS_MAP) : null;
    if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) if (Number.isInteger(v)) map[k.toLowerCase()] = v as number;
  } catch { /* ignored */ }
  const name = Object.entries(map).find(([, v]) => v === n)?.[0];
  return name ? name.replace('_', ' ') : `status ${n}`;
}
