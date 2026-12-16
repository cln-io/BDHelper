/**
 * list_risks: the console's Risk management grids (Findings, Resources, Account risks, Accounts, Vulnerabilities),
 * read-only. Nothing here scans, fixes, ignores, isolates or changes a watchlist.
 *
 * Seen on the wire (live console, 2026-12-10, browser network tab):
 *  - every grid: CCORE/model <Action>.readRecords {page (from 1), limit, sort: "scoreBreakdown.finalScore", dir: "DESC",
 *    filter: [{property: <row field path>, value}]}; the score filter value is {min, max}, an enum filter an array of codes.
 *    Answer {data: [rows], total, extraDetails}.
 *  - Misconfigurations (Findings) also sends {property: "subcategory", value: [1,2,4,3,5,6,7,8,10,11]}; each row lists
 *    EVERY affected device id (100 rows were 8.1 MB, ~20 s in the console itself): read in small pages only, the id
 *    lists never returned.
 *  - RiskManagementDevices (Resources): score filter only.
 *  - UserBehaviorRisks (Account risks): score + {property: "mitigation", value: [1,2]}; rows shaped like findings with
 *    affectedUsers [{type, count, ids}] (ids = the accounts' uniqueIdentifier; 17 rows were 956 kB). mitigation 1 =
 *    Manual, 2 = Automatic.
 *  - Account risks "Account risk name" filter (one name ticked): {property: "indicatorId", value: [id]} first, then the
 *    score and mitigation filters, limit 100 → that one row.
 *  - Findings "Finding name" filter (one name ticked; live console 2026-12-10): Misconfigurations.readRecords with
 *    {property: "indicatorId", value: [id]} in `filter` next to the score and subcategory filters: the same mechanism,
 *    sent here with a small limit (each row carries its affected-device list).
 *  - RiskManagementUsers.getDropdownUsernames {limit: 10, companyId, userIds: [uniqueIdentifier...]} → {count, data:
 *    [{label: user name, value: id}]} (an account risk's side panel): names a capped sample of affected accounts.
 *  - RiskManagementUsers (Accounts): score + {property: "userType", value: [1,2,1000,1002,1005,1006]}.
 *  - Vulnerabilities: score filter; the console answered total 0 (no scan data), so its row shape is unknown.
 *  - RiskManagementTexts.getTranslationDictionary {language} (the console's JS sends the user's language; en_US in the
 *    research HARs): short_name / description / action / compliance keyed by indicatorId (1.7 MB, cached here).
 *
 *  - Resources "Resource name" filter (one resource ticked, Apply; live console 2026-12-10): RiskManagementDevices.readRecords
 *    {page: 1, limit: 100, filter: [{property: "endpointId", value: [<endpoint id>]}, {score 0-100}], sort, dir} → that
 *    one row. Used for `host` (risk of one host), one id at a time; several ids in one filter were not sent.
 *
 * Not captured, so not used: the grids' text filters (host name as text, CVE), other sort columns, several ids in one
 * id filter. "Hosts affected by finding X" resolves a capped number of the finding row's affected device ids through
 * the local inventory.
 */
import { z } from 'zod';
import { buildConsoleRiskPageUrl, type ConsoleRiskPage } from '../../services/console-links.js';
import { cleanLine, cleanText } from '../../actions/text.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { HuntingPort } from '../deps.js';
import { mcpInfo, mcpWarn, recordToolError, safe } from '../log.js';
import { redactForLog } from '../../server/log-safe.js';
import { clip, consoleCall } from './incidents.js';
import { huntingOf } from './events.js';
import { fitBudget } from './util.js';
import { resolveHostRef, type HostRef } from './hostref.js';

export const RISK_KINDS = ['finding', 'account_risk', 'resource', 'account', 'vulnerability'] as const;
export type RiskKind = typeof RISK_KINDS[number];

const SCORE_PATH = 'scoreBreakdown.finalScore';

interface Grid { action: string; label: string; page: ConsoleRiskPage; heavy: boolean; extraFilter: Array<{ property: string; value: unknown }> }

/** Each grid as the console sends it (values as captured, 2026-12-10). */
const GRIDS: Record<RiskKind, Grid> = {
  finding: { action: 'Misconfigurations', label: 'finding', page: 'finding', heavy: true, extraFilter: [{ property: 'subcategory', value: [1, 2, 4, 3, 5, 6, 7, 8, 10, 11] }] },
  resource: { action: 'RiskManagementDevices', label: 'resource', page: 'resource', heavy: false, extraFilter: [] },
  // Rows list every affected account id (17 rows were 956 kB): heavy
  account_risk: { action: 'UserBehaviorRisks', label: 'account risk', page: 'account_risk', heavy: true, extraFilter: [{ property: 'mitigation', value: [1, 2] }] },
  account: { action: 'RiskManagementUsers', label: 'account', page: 'account', heavy: false, extraFilter: [{ property: 'userType', value: [1, 2, 1000, 1002, 1005, 1006] }] },
  vulnerability: { action: 'Vulnerabilities', label: 'vulnerability', page: 'vulnerability', heavy: false, extraFilter: [] },
};

/** Rows per page for the grids whose rows carry every affected id (Findings: ~80 KB per row). */
export const RISK_HEAVY_MAX_LIMIT = 25;
/** Indicator ids read through the grids' indicatorId (name) filter at most, one read each; more matches fall back to the scan. */
export const RISK_FINDING_FILTER_MAX = 5;
/** Finding pages read at most to find one finding when the filter cannot be used (`finding` argument): the top 75 of the score range. */
export const RISK_FINDING_SCAN_PAGES = 3;
const SCAN_LIMIT = 25;
/** Affected device ids resolved through the inventory at most (the console lists thousands). */
export const RISK_HOSTS_MAX = 50;
const HOSTS_DEFAULT = 20;

/** The request body of one grid read, exactly as the console's grids send it. */
export function riskRequest(kind: RiskKind, page: number, limit: number, min: number, max: number): Record<string, unknown> {
  return {
    page, limit, sort: SCORE_PATH, dir: 'DESC',
    filter: [{ property: SCORE_PATH, value: { min, max } }, ...GRIDS[kind].extraFilter.map(f => ({ property: f.property, value: Array.isArray(f.value) ? [...f.value] : f.value }))],
  };
}

/**
 * The request of the Resources grid filtered to one resource, exactly as the console sent it when one resource was
 * ticked in its "Resource name" filter (endpoint id filter first, then the full score range).
 */
export function riskHostRequest(endpointId: string): Record<string, unknown> {
  return {
    page: 1, limit: 100,
    filter: [{ property: 'endpointId', value: [endpointId] }, { property: SCORE_PATH, value: { min: 0, max: 100 } }],
    sort: SCORE_PATH, dir: 'DESC',
  };
}

/**
 * The console endpoint id of an inventory host, or null when the index cannot tell it apart: rows from the console's
 * own inventory carry specifics.endpointId next to the protected entity id; rows from the Public API carry one id in
 * both fields, and which console id that is has not been verified, so it is never sent as an endpoint id.
 */
export function consoleEndpointId(ref: Pick<HostRef, 'endpointId' | 'protectedEntityId'>): string | null {
  const ep = ref.endpointId?.toLowerCase() ?? null;
  if (!ep || !/^[0-9a-f]{24}$/.test(ep)) return null;
  if (!ref.protectedEntityId || ref.protectedEntityId.toLowerCase() === ep) return null;
  return ep;
}

/**
 * One finding / account risk by its indicatorId: the grid's name filter. Seen on the wire for Account risks
 * (UserBehaviorRisks: indicatorId, then score, then mitigation; limit 100) and for Findings (Misconfigurations:
 * indicatorId next to score and subcategory); Findings are read with a small limit.
 */
export function riskFindingRequest(kind: 'finding' | 'account_risk', indicatorId: number, min: number, max: number, limit: number): Record<string, unknown> {
  return {
    page: 1, limit,
    filter: [{ property: 'indicatorId', value: [indicatorId] }, { property: SCORE_PATH, value: { min, max } }, ...GRIDS[kind].extraFilter.map(f => ({ property: f.property, value: Array.isArray(f.value) ? [...f.value] : f.value }))],
    sort: SCORE_PATH, dir: 'DESC',
  };
}

// ---- codes: only those seen rendered next to the grid; anything else is "code N" ----------------------------------
const SEVERITY: Record<number, string> = { 3: 'high' };
const STATUS: Record<number, string> = { 2: 'detected' };
const STATE: Record<number, string> = { 1: 'active' };
const MITIGATION: Record<number, string> = { 1: 'manual', 2: 'automatic' };
const WATCHLIST: Record<number, string> = { 2: 'no' };
const SUBCATEGORY: Record<number, string> = { 3: 'OS' };
const OS: Record<number, string> = { 3: 'windows' };
const USER_TYPE: Record<number, string> = { 2: 'active directory' };

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : {});
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : null);
const text = (v: unknown, max = 200): string | null => {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return null;
  const t = clip(String(v), max);
  return t === '' ? null : t;
};
const OBJECT_ID = /^[0-9a-f]{24}$/i;

/** A code as a word when it was seen rendered, else "code N"; null when absent. */
export function codeWord(map: Record<number, string>, v: unknown): string | null {
  if (v === null || v === undefined) return null;
  const n = num(v);
  if (n === null) return text(v, 40);
  return map[n] ?? `code ${n}`;
}

function codeWords(map: Record<number, string>, v: unknown): string[] | null {
  if (!Array.isArray(v)) return v === null || v === undefined ? null : [codeWord(map, v)].filter((x): x is string => !!x);
  return v.slice(0, 10).map(x => codeWord(map, x)).filter((x): x is string => !!x);
}

function scores(r: Rec): { score: number | null; baseScore: number | null } {
  const sb = obj(r.scoreBreakdown);
  return { score: num(sb.finalScore), baseScore: num(sb.baseScore) };
}

/** [{type, count, ids|items}] → counts only (the id lists are never returned). */
export function affectedCounts(v: unknown): { total: number; byType: Array<{ type: string; count: number }> } | null {
  if (!Array.isArray(v)) return null;
  const byType: Array<{ type: string; count: number }> = [];
  let total = 0;
  // The total over every group; the breakdown lists the first 20
  for (const e of v.slice(0, 10_000)) {
    const o = obj(e);
    const count = num(o.count) ?? (Array.isArray(o.ids) ? o.ids.length : Array.isArray(o.items) ? o.items.length : null);
    if (count === null) continue;
    total += count;
    if (byType.length < 20) byType.push({ type: codeWord({}, o.type) ?? 'unknown', count });
  }
  return { total, byType };
}

/** Affected device ids of a row (24-hex strings only, deduplicated, in the console's order). */
export function affectedIds(v: unknown): { ids: string[]; listed: number } {
  const seen = new Set<string>();
  let listed = 0;
  if (Array.isArray(v)) {
    for (const e of v) {
      const o = obj(e);
      const list = Array.isArray(o.ids) ? o.ids : Array.isArray(o.items) ? (o.items as unknown[]).map(i => obj(i).endpointId) : [];
      listed += list.length;
      for (const id of list) if (typeof id === 'string' && OBJECT_ID.test(id)) seen.add(id.toLowerCase());
    }
  }
  return { ids: [...seen], listed };
}

// ---- the dictionary (finding names, descriptions, recommendations, compliance) ------------------------------------
const NAMED_ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: '\'', nbsp: ' ' };

/** Console HTML → plain text: tags dropped (line breaks kept), entities decoded, hidden characters removed, capped. */
export function htmlToText(raw: unknown, max: number): string {
  if (typeof raw !== 'string' || !raw) return '';
  const noTags = raw.slice(0, 50_000)
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, ' ')
    .replace(/<\s*br\s*\/?\s*>/gi, '\n')
    .replace(/<\s*li\b[^>]*>/gi, '\n- ')
    .replace(/<\/\s*(p|div|li|ul|ol|h\d|tr|table)\s*>/gi, '\n')
    .replace(/<[^>]*>/g, '');
  const decoded = noTags.replace(/&(#\d{1,7}|#x[0-9a-f]{1,6}|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : '';
    }
    return NAMED_ENTITIES[e.toLowerCase()] ?? m;
  });
  // One line break between blocks, no indentation left by the markup
  return clip(cleanText(decoded.replace(/[ \t]+/g, ' ')).replace(/\n[ \t]+/g, '\n').replace(/\n{2,}/g, '\n'), max);
}

export interface RiskDictionary {
  names: Map<number, string>;
  descriptions: Map<number, string>;
  actions: Map<number, string>;
  compliance: Map<number, string[]>;
  readAt: string;
}

/** The language the console's own client sends (the user's profile language in every research HAR). */
export const RISK_DICTIONARY_LANGUAGE = 'en_US';
export const RISK_DICTIONARY_TTL_MS = 6 * 3_600_000;
const DICTIONARY_RETRY_MS = 2 * 60_000;
const DICTIONARY_MAX_ENTRIES = 20_000;

let dictCache: { value: RiskDictionary | null; at: number; failedAt: number; error: string | null; pending: Promise<RiskDictionary> | null } = { value: null, at: 0, failedAt: 0, error: null, pending: null };

/** Tests: forget the cached dictionary. */
export function resetRiskDictionary(): void {
  dictCache = { value: null, at: 0, failedAt: 0, error: null, pending: null };
}

/** The console's dictionary answer → the parts kept (all text cleaned: it is console data shown to a model). */
export function parseRiskDictionary(result: unknown, now = new Date()): RiskDictionary {
  const r = obj(result);
  const entries = (v: unknown): Array<[number, unknown]> => Object.entries(obj(v)).slice(0, DICTIONARY_MAX_ENTRIES)
    .map(([k, x]) => [Number(k), x] as [number, unknown]).filter(([k]) => Number.isInteger(k));
  const names = new Map<number, string>();
  for (const [k, v] of entries(r.short_name)) {
    const n = typeof v === 'string' ? cleanLine(htmlToText(v, 400), 200) : '';
    if (n) names.set(k, n);
  }
  const descriptions = new Map<number, string>();
  for (const [k, v] of entries(r.description)) { const t = htmlToText(v, 1500); if (t) descriptions.set(k, t); }
  const actions = new Map<number, string>();
  for (const [k, v] of entries(r.action)) { const t = htmlToText(v, 2000); if (t) actions.set(k, t); }
  const compliance = new Map<number, string[]>();
  for (const [k, v] of entries(r.compliance)) {
    const out: string[] = [];
    for (const [std, refs] of Object.entries(obj(v)).slice(0, 20)) {
      const name = cleanLine(std, 40);
      if (!name) continue;
      const ids = Array.isArray(refs) ? refs.slice(0, 5).map(x => (Array.isArray(x) ? x[x.length - 1] : x)).map(x => text(x, 30)).filter(Boolean) : [];
      out.push(ids.length ? `${name} ${ids.join(', ')}` : name);
    }
    if (out.length) compliance.set(k, out);
  }
  return { names, descriptions, actions, compliance, readAt: now.toISOString() };
}

/**
 * The dictionary, cached in memory for RISK_DICTIONARY_TTL_MS (it is static text, the same for every user); one read
 * at a time; after a failure no new read for 2 minutes. Never throws: { dict: null, error } instead (logged).
 */
export async function riskDictionary(ctx: ToolContext, port: HuntingPort, tool = 'list_risks'): Promise<{ dict: RiskDictionary | null; error?: string }> {
  const now = Date.now();
  if (dictCache.value && now - dictCache.at < RISK_DICTIONARY_TTL_MS) return { dict: dictCache.value };
  if (!dictCache.pending && dictCache.failedAt && now - dictCache.failedAt < DICTIONARY_RETRY_MS) {
    mcpWarn(`tool ${tool}: finding names unavailable (the last read failed ${Math.round((now - dictCache.failedAt) / 1000)} s ago: ${safe(dictCache.error ?? 'error', 200)}; retried after 2 minutes) (user ${safe(ctx.user.username, 100)})`);
    return { dict: dictCache.value, error: `the finding names could not be read recently (${dictCache.error ?? 'error'}); retried after 2 minutes` };
  }
  if (!dictCache.pending) {
    const started = Date.now();
    dictCache.pending = (async () => {
      const res = await port.call('RiskManagementTexts', 'getTranslationDictionary', { language: RISK_DICTIONARY_LANGUAGE });
      const result = res?.result;
      if (!result || typeof result !== 'object' || !obj(result).short_name) throw new Error('RiskManagementTexts.getTranslationDictionary answered no short_name');
      const dict = parseRiskDictionary(result);
      // An answer without names must not replace a good copy for hours
      if (!dict.names.size) throw new Error('RiskManagementTexts.getTranslationDictionary answered no finding names');
      mcpInfo(`tool ${tool}: risk dictionary read: ${dict.names.size} finding name(s) in ${Date.now() - started} ms (cached ${RISK_DICTIONARY_TTL_MS / 3_600_000} h)`);
      return dict;
    })();
    const p = dictCache.pending;
    p.then(d => { if (dictCache.pending === p) dictCache = { value: d, at: Date.now(), failedAt: 0, error: null, pending: null }; },
      (e: unknown) => {
        if (dictCache.pending !== p) return;
        const message = redactForLog(e instanceof Error ? e.message : String(e));
        dictCache = { ...dictCache, failedAt: Date.now(), error: message.slice(0, 200), pending: null };
      });
  }
  const pending = dictCache.pending;
  try {
    return { dict: await pending };
  } catch (e) {
    const message = redactForLog(e instanceof Error ? e.message : String(e));
    mcpWarn(`tool ${tool}: the risk dictionary (finding names) could not be read: ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
    recordToolError(tool, 'warn', 'console_error', `risk dictionary could not be read: ${message}`, ctx.user.username);
    // A stale copy is better than no names
    return { dict: dictCache.value, error: `the finding names could not be read: ${message.slice(0, 200)}` };
  }
}

// ---- rows ------------------------------------------------------------------------------------------------------
function findingName(dict: RiskDictionary | null, id: number | null): string | null {
  return id !== null && dict ? dict.names.get(id) ?? null : null;
}

/** A Misconfigurations (or, defensively, a UserBehaviorRisks) row; `detail` adds the description in full and the recommendation. */
export function findingRow(r: Rec, dict: RiskDictionary | null, detail = false): Rec {
  const id = num(r.indicatorId);
  const row: Rec = {
    indicatorId: id,
    name: findingName(dict, id),
    ...scores(r),
    severity: codeWord(SEVERITY, r.severity),
    status: codeWord(STATUS, r.status),
    state: codeWord(STATE, r.state),
    mitigation: codeWord(MITIGATION, r.mitigation),
    findingType: codeWord(SUBCATEGORY, r.subcategory),
    os: codeWord(OS, r.operatingSystem),
    inWatchlist: codeWord(WATCHLIST, r.watchlist),
  };
  // Every [{type, count, ids}] field (affectedDevices; account-risk rows may name theirs differently): counts only
  for (const [k, v] of Object.entries(r)) {
    if (!Array.isArray(v) || !v.length || !v.every(e => e && typeof e === 'object' && 'count' in (e as Rec))) continue;
    const c = affectedCounts(v);
    if (c) row[k === 'affectedDevices' ? 'affected' : k] = c;
  }
  const comp = id !== null ? dict?.compliance.get(id) : undefined;
  if (comp?.length) row.compliance = detail ? comp.slice(0, 20) : comp.slice(0, 4).map(c => c.split(' ')[0]);
  const desc = id !== null ? dict?.descriptions.get(id) : undefined;
  if (desc) row.description = clip(desc, detail ? 1500 : 200);
  if (detail) {
    const act = id !== null ? dict?.actions.get(id) : undefined;
    if (act) row.recommendation = act;
  }
  return row;
}

/** A RiskManagementDevices row (one resource = one endpoint). */
export function resourceRow(ctx: Pick<ToolContext, 'dashboardUrl' | 'consoleHostUrl'>, r: Rec, dict: RiskDictionary | null): Rec {
  const pe = typeof r.protectedEntityId === 'string' && OBJECT_ID.test(r.protectedEntityId) ? r.protectedEntityId.toLowerCase() : null;
  const mis = Array.isArray(r.misconfigurationIds) ? r.misconfigurationIds.map(num).filter((x): x is number => x !== null) : [];
  return {
    host: text(r.endpointName, 200),
    fqdn: text(r.fqdn, 255),
    ip: text(r.ip, 64),
    ...scores(r),
    findings: { count: mis.length, names: mis.slice(0, 5).map(i => findingName(dict, i) ?? `indicator ${i}`), ...(mis.length > 5 ? { more: mis.length - 5 } : {}) },
    cveCount: num(r.cveCount),
    os: codeWord(OS, r.operatingSystem),
    endpointType: codeWord({}, r.endpointType),
    lastScan: text(r.lastScan, 40),
    isolated: typeof r.isIsolated === 'boolean' ? r.isIsolated : null,
    tags: Array.isArray(r.tags) ? r.tags.slice(0, 5).map(t => text(t, 80)).filter(Boolean) : [],
    status: codeWord(STATUS, r.status),
    state: codeWord(STATE, r.state),
    inWatchlist: codeWord(WATCHLIST, r.watchlist),
    endpointId: typeof r.endpointId === 'string' && OBJECT_ID.test(r.endpointId) ? r.endpointId.toLowerCase() : null,
    dashboardUrl: pe ? ctx.dashboardUrl(`/dashboard/hosts/${pe}`) : null,
    consoleUrl: pe ? ctx.consoleHostUrl(pe) : null,
  };
}

/** A RiskManagementUsers row: user name and department; e-mail address and account SID are left out. */
const EMAIL_LIKE = /[^\s@]+@[^\s@]+\.[^\s@]+/;
const SID_LIKE = /S-1-\d+(-\d+)+/i;

export function accountRow(r: Rec): Rec {
  const devices = affectedCounts(r.devices);
  const name = text(r.username, 200);
  // A user name that IS an e-mail address or an account SID is left out like the fields themselves
  const hidden = !!name && (EMAIL_LIKE.test(name) || SID_LIKE.test(name));
  return {
    username: hidden ? null : name,
    ...(hidden ? { usernameNote: 'left out: the console\'s user name is an e-mail address or account id' } : {}),
    department: text(r.department, 200),
    userType: codeWords(USER_TYPE, r.userType),
    ...scores(r),
    devices: devices?.total ?? null,
    os: codeWords(OS, r.operatingSystems),
    lastScan: text(r.lastScan, 40),
    status: codeWord(STATUS, r.status),
    state: codeWord(STATE, r.state),
    inWatchlist: codeWord(WATCHLIST, r.watchlist),
  };
}

/** Keys never shown from a row of unknown shape: ids, company, personal / account identifiers, addresses. */
const DENY_KEY = /^_id$|company|e-?mail|mail$|sid$|uniqueidentifier|^macs?$|ids?$|user|account|login|owner|^ip$|ips$|fqdn|endpoint|protectedentity|resourceid/i;
const CVE = /^CVE-\d{4}-\d{4,7}$/i;

/**
 * A row of unknown shape (Vulnerabilities): top-level scalars only (clipped), scores, [{type, count}] fields as
 * counts, CVE lists (first 5); every other array is counted and every other object left out; keys that could carry
 * ids or personal data are dropped.
 */
export function genericRow(v: unknown): Rec {
  const out: Rec = {};
  for (const [k, x] of Object.entries(obj(v)).slice(0, 60)) {
    if (k === 'scoreBreakdown') { Object.assign(out, scores(obj(v))); continue; }
    if (DENY_KEY.test(k)) continue;
    const key = cleanLine(k, 60);
    if (!key || x === null || x === undefined) continue;
    if (typeof x === 'string') { const t = text(x, 200); if (t) out[key] = t; continue; }
    if (typeof x === 'number' || typeof x === 'boolean') { out[key] = x; continue; }
    if (Array.isArray(x)) {
      if (x.length && x.every(e => typeof e === 'string' && CVE.test(e))) {
        out[key] = { count: x.length, first: x.slice(0, 5).map(e => text(e, 30)) };
      } else if (x.length && x.every(e => e && typeof e === 'object' && 'count' in (e as Rec))) {
        out[key] = affectedCounts(x);
      } else {
        out[`${key}Count`] = x.length;
      }
    }
  }
  return out;
}

// ---- console reads ---------------------------------------------------------------------------------------------
interface GridPage { rows: Rec[]; total: number; totalKnown: boolean; ms: number; /** data entries that were not objects */ dropped: number }

async function readGrid(ctx: ToolContext, port: HuntingPort, kind: RiskKind, page: number, limit: number, min: number, max: number,
  hint = 'ask again with a smaller limit or a narrower score range', body?: Record<string, unknown>, what?: string): Promise<GridPage> {
  const g = GRIDS[kind];
  const started = Date.now();
  let res: { result?: unknown };
  try {
    res = await consoleCall(`${g.action}.readRecords failed`, () => port.call(g.action, 'readRecords', body ?? riskRequest(kind, page, limit, min, max)));
  } catch (e) {
    if (e instanceof ToolError && e.code === 'console_error' && /timed? ?out/i.test(e.message)) {
      throw new ToolError('console_error', `${e.message} (Risk management reads are slow: ${hint})`, true, e.detail);
    }
    throw e;
  }
  const result = res?.result;
  if (!result || typeof result !== 'object' || !Array.isArray((result as Rec).data)) {
    throw new ToolError('console_error', `the console answered ${g.action}.readRecords without a data list`, true);
  }
  const data = (result as Rec).data as unknown[];
  const rows = data.filter((x): x is Rec => !!x && typeof x === 'object' && !Array.isArray(x));
  const reported = num((result as Rec).total);
  const total = reported ?? rows.length;
  const ms = Date.now() - started;
  mcpInfo(`tool list_risks: ${g.action}.readRecords ${what ?? `page ${page} limit ${limit} score ${min}-${max}`}: ${rows.length} row(s) of ${total} in ${ms} ms (user ${safe(ctx.user.username, 100)})`);
  return { rows, total, totalKnown: reported !== null, ms, dropped: data.length - rows.length };
}

/** "the finding the user named" → indicator ids: a number as given, a name through the dictionary (exact, else contained). */
export function findingTargets(raw: string, dict: RiskDictionary | null): { ids: number[]; matchedBy: 'id' | 'exact_name' | 'name_part' } {
  const ref = raw.trim();
  if (/^\d{1,9}$/.test(ref)) return { ids: [Number(ref)], matchedBy: 'id' };
  if (!dict) throw new ToolError('unavailable', 'finding names cannot be resolved right now (the console\'s name list could not be read): give the finding\'s indicatorId from list_risks { kind: "finding" }', true);
  const want = ref.toLowerCase();
  const exact: number[] = [];
  const part: number[] = [];
  for (const [id, name] of dict.names) {
    const n = name.toLowerCase();
    if (n === want) exact.push(id); else if (n.includes(want)) part.push(id);
  }
  if (exact.length) return { ids: exact.slice(0, 20), matchedBy: 'exact_name' };
  if (part.length > 20) {
    throw new ToolError('ambiguous', `${part.length} finding names contain "${ref}"`, false, { examples: part.slice(0, 10).map(id => ({ indicatorId: id, name: dict.names.get(id) })), hint: 'call again with a longer part of the name or the indicatorId' });
  }
  if (!part.length) {
    throw new ToolError('not_found', `no finding name contains "${ref}"`, false, { hint: 'list_risks { kind: "finding" } lists the findings with their names and indicatorId' });
  }
  return { ids: part, matchedBy: 'name_part' };
}

/** A capped number of a finding's affected device ids → inventory hosts (lookup by endpoint id or protected entity id). */
async function affectedHosts(ctx: ToolContext, r: Rec, cap: number): Promise<Rec> {
  const counts = affectedCounts(r.affectedDevices);
  const { ids, listed } = affectedIds(r.affectedDevices);
  const inv = ctx.deps.inventory;
  const base: Rec = { totalAffected: counts?.total ?? null, idsListedByConsole: listed };
  if (!inv) {
    mcpWarn(`tool list_risks: no host inventory on this server: the hosts of a finding cannot be named (user ${safe(ctx.user.username, 100)})`);
    return { ...base, error: 'unavailable', message: 'the host inventory is not available on this server: affected hosts cannot be named' };
  }
  const checked = ids.slice(0, cap);
  const items: Rec[] = [];
  let missing = 0;
  for (const id of checked) {
    const found = await inv.store.lookup(id);
    const h = found.byId[0];
    if (!h) { missing++; continue; }
    items.push({
      host: h.name, fqdn: h.fqdn, ip: h.ip, online: h.isOnline, endpointId: h.endpointId,
      dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(h.protectedEntityId)}`),
      consoleUrl: ctx.consoleHostUrl(h.protectedEntityId),
    });
  }
  return {
    ...base,
    checked: checked.length,
    inInventory: items.length,
    notInInventory: missing,
    // A paged section for the answer's budget (fitBudget); more hosts are not pageable: hosts_limit sets the sample
    offset: 0,
    total: items.length,
    returned: items.length,
    next_offset: null,
    truncated: ids.length > checked.length,
    unverified: true,
    note: `the first ${checked.length} of the ${ids.length} device id(s) the console row lists, matched against the inventory by endpoint id or protected entity id (which id kind the row carries is not verified; ids not found may be other device types or removed hosts). Counts come from the console; the host list is a sample, not the full set.`,
    items,
  };
}

/** scoreBreakdown → {baseScore, finalScore, multipliers}: numbers only, at most 10 multipliers (keys cleaned). */
export function scoreBreakdown(v: unknown): Rec {
  const sb = obj(v);
  const multipliers: Rec = {};
  for (const [k, x] of Object.entries(obj(sb.multiplier)).slice(0, 10)) {
    const key = cleanLine(k, 40);
    const n = num(x);
    if (key && n !== null) multipliers[key] = n;
  }
  return { finalScore: num(sb.finalScore), baseScore: num(sb.baseScore), multipliers };
}

/** One resource's findings (its misconfigurationIds) resolved through the dictionary: name, short description, recommendation. */
function hostFinding(dict: RiskDictionary | null, id: number): Rec {
  const desc = dict?.descriptions.get(id);
  const act = dict?.actions.get(id);
  return {
    indicatorId: id,
    name: findingName(dict, id),
    ...(desc ? { description: clip(desc, 200) } : {}),
    ...(act ? { recommendation: clip(act, 300) } : {}),
  };
}

/** list_risks { host }: the Resources grid filtered to the host's console endpoint id, as the console's own filter sends it. */
/** Account ids of an account risk row (`affectedUsers[].ids`: the accounts' uniqueIdentifier values), deduplicated, in order. */
export function affectedUserIds(v: unknown): { ids: string[]; listed: number } {
  const seen = new Set<string>();
  let listed = 0;
  if (Array.isArray(v)) {
    for (const e of v) {
      const list = Array.isArray(obj(e).ids) ? obj(e).ids as unknown[] : [];
      listed += list.length;
      for (const id of list) if (typeof id === 'string' && id.length > 0 && id.length <= 300 && !/[\u0000-\u001f]/.test(id)) seen.add(id);
    }
  }
  return { ids: [...seen], listed };
}

/** Names per getDropdownUsernames call, as the console's side panel sends it (larger limits not verified). */
export const RISK_USERNAMES_BATCH = 10;
/** Marks a label that was the account id itself (never shown). */
const ID_LABEL = '\u0000id';

/**
 * A capped sample of an account risk's affected accounts, named through RiskManagementUsers.getDropdownUsernames
 * {limit: 10, companyId, userIds} (seen on the wire: answer {count, data: [{label: user name, value: id}]}), in
 * batches of 10. Only user names are returned (never the ids / SIDs); a name that is itself an e-mail address or an
 * account id is left out. Counts come from the console row and stay exact.
 */
async function affectedAccounts(ctx: ToolContext, port: HuntingPort, r: Rec, cap: number): Promise<Rec> {
  const counts = affectedCounts(r.affectedUsers);
  const { ids, listed } = affectedUserIds(r.affectedUsers);
  const base: Rec = { totalAffected: counts?.total ?? null, idsListedByConsole: listed };
  const checked = ids.slice(0, cap);
  if (!checked.length) return { ...base, checked: 0, offset: 0, total: 0, returned: 0, next_offset: null, truncated: false, items: [] };
  let companyId = typeof r.companyId === 'string' && OBJECT_ID.test(r.companyId) ? r.companyId : null;
  const items: Rec[] = [];
  let unnamed = 0;
  let hidden = 0;
  let requested = 0;
  let error: string | null = null;
  let batchNo = 0;
  try {
    if (!companyId) companyId = (await consoleCall('reading the console user\'s company failed', () => port.company())).id;
    for (let i = 0; i < checked.length; i += RISK_USERNAMES_BATCH) {
      const batch = checked.slice(i, i + RISK_USERNAMES_BATCH);
      batchNo++;
      const started = Date.now();
      const res = await consoleCall('RiskManagementUsers.getDropdownUsernames failed', () => port.call('RiskManagementUsers', 'getDropdownUsernames', { limit: RISK_USERNAMES_BATCH, companyId, userIds: batch }));
      const data = Array.isArray(obj(res?.result).data) ? obj(res?.result).data as unknown[] : null;
      if (!data) throw new ToolError('console_error', 'the console answered RiskManagementUsers.getDropdownUsernames without a data list', true);
      const byId = new Map<string, string>();
      for (const d of data.slice(0, RISK_USERNAMES_BATCH * 2)) {
        const o = obj(d);
        if (typeof o.value !== 'string' || !batch.includes(o.value) || typeof o.label !== 'string') continue;
        // A label that is (or contains) an account id is never shown
        const raw = o.label.trim().toLowerCase();
        if (batch.some(id => id.toLowerCase() === raw || raw.includes(id.toLowerCase()))) { byId.set(o.value, ID_LABEL); continue; }
        const l = text(o.label, 200);
        if (l) byId.set(o.value, l);
      }
      mcpInfo(`tool list_risks: RiskManagementUsers.getDropdownUsernames ${batch.length} id(s): ${byId.size} name(s) in ${Date.now() - started} ms (user ${safe(ctx.user.username, 100)})`);
      requested += batch.length;
      for (const id of batch) {
        const name = byId.get(id);
        if (!name) { unnamed++; continue; }
        if (name === ID_LABEL || EMAIL_LIKE.test(name) || SID_LIKE.test(name)) { hidden++; continue; }
        items.push({ username: name });
      }
    }
  } catch (e) {
    // The console's message may echo the account ids sent: only the error kind is logged and returned
    const kind = e instanceof ToolError ? e.code : e instanceof Error ? e.name : 'error';
    const what = companyId ? `RiskManagementUsers.getDropdownUsernames batch ${batchNo} failed (${kind})` : `the console user's company could not be read (${kind})`;
    mcpWarn(`tool list_risks: the affected accounts could not be named: ${what} (user ${safe(ctx.user.username, 100)})`);
    recordToolError('list_risks', 'warn', 'console_error', `affected accounts could not be named: ${what}`, ctx.user.username);
    error = what;
  }
  return {
    ...base,
    checked: requested,
    ...(requested < checked.length ? { notRequested: checked.length - requested } : {}),
    named: items.length,
    notNamed: unnamed,
    ...(hidden ? { leftOut: hidden, leftOutNote: 'user names that are e-mail addresses or account ids are left out' } : {}),
    ...(error ? { error: 'console_error', message: `naming stopped: ${error}` } : {}),
    offset: 0,
    total: items.length,
    returned: items.length,
    next_offset: null,
    truncated: ids.length > requested,
    note: `user names of the first ${requested} of the ${ids.length} account id(s) the console row lists (RiskManagementUsers.getDropdownUsernames, ${RISK_USERNAMES_BATCH} per call as the console sends it). totalAffected is the console's exact count; the names are a sample, not the full set.`,
    items,
  };
}

/** The call that continues a list at `offset` with about `limit` rows per page (page × limit must land on offset), or why not. */
export function continueAt(args: string, offset: number, limit: number): string {
  const gcd = (a: number, b: number): number => (b ? gcd(b, a % b) : a);
  const l = Math.max(1, limit);
  const d = offset > 0 ? gcd(offset, l) : l;
  const page = offset / d + 1;
  return page <= 500 ? `list_risks { ${args}, page: ${page}, limit: ${d} }` : 'page 500 is the last: the rest cannot be paged with this limit';
}

async function hostRisk(ctx: ToolContext, port: HuntingPort, rawHost: string, page: number, limit: number): Promise<Rec> {
  const resourcesUrl = buildConsoleRiskPageUrl('resource', ctx.deps.config.consoleLinks);
  const ref = await resolveHostRef(ctx, rawHost);
  const name = clip(ref.name, 200);
  const hostInfo: Rec = { name, fqdn: ref.fqdn ? clip(ref.fqdn, 255) : null, ip: ref.ip ? clip(ref.ip, 64) : null, dashboardUrl: ref.dashboardUrl, consoleUrl: ref.consoleUrl };
  if (ref.source === 'as_given') {
    throw new ToolError('unavailable', 'the host inventory is not available on this server: the host\'s console endpoint id cannot be looked up', false, {
      consoleUrl: resourcesUrl, hint: 'open consoleUrl (Resources) and use its "Resource name" filter, or list_risks { kind: "resource" } to browse hosts by risk',
    });
  }
  const endpointId = consoleEndpointId(ref);
  if (!endpointId) {
    throw new ToolError('not_found', `the inventory holds no console endpoint id for "${name}"`, false, {
      host: hostInfo, consoleUrl: resourcesUrl,
      hint: 'the Resources grid filters by the console\'s endpoint id; this host\'s index row has only one id (Public API source) whose console id kind is not verified, so it is not sent. Open consoleUrl (Resources) and use its "Resource name" filter, or list_risks { kind: "resource" } to browse hosts by risk',
    });
  }
  const namesP = riskDictionary(ctx, port);
  const gridP = readGrid(ctx, port, 'resource', 1, 100, 0, 100, 'ask again in a moment', riskHostRequest(endpointId), `endpointId ${endpointId}`);
  const [namesR, gridR] = await Promise.allSettled([namesP, gridP]);
  if (gridR.status === 'rejected') throw gridR.reason;
  const names = namesR.status === 'fulfilled' ? namesR.value : { dict: null, error: 'the finding names could not be read' };
  const dict = names.dict;
  const gp = gridR.value;
  const common: Rec = {
    kind: 'resource',
    host: { ...hostInfo, endpointId },
    evidence: 'RiskManagementDevices.readRecords with the Resources page\'s "Resource name" filter {property: "endpointId", value: [id]} as seen on a live console (one id, 2026-12-10)',
    ...(names.error ? { namesUnavailable: names.error } : {}),
    codesNote: 'codes not yet seen rendered by the console are shown as "code N"',
    consoleUrl: resourcesUrl,
  };
  // An answer that is not plainly "no rows" must never read as "no record"
  if (gp.dropped || (!gp.rows.length && gp.totalKnown && gp.total > 0)) {
    throw new ToolError('console_error', `the console answered the endpoint id filter with ${gp.rows.length} usable row(s), ${gp.dropped} unreadable, total ${gp.total}: the answer cannot be trusted`, true, { host: hostInfo, consoleUrl: resourcesUrl });
  }
  if (!gp.rows.length) {
    return {
      ...common, found: false,
      summary: `the console returned NO Risk management record for "${name}" (0 rows for its endpoint id): Risk management has no score for this host (for example never assessed, or not covered). This is not "no risks".`,
    };
  }
  // Only a row of this endpoint answers for it: a console that ignored the filter must not lend another host's risk
  const mine = gp.rows.filter(r => typeof r.endpointId === 'string' && r.endpointId.toLowerCase() === endpointId);
  if (!mine.length) {
    throw new ToolError('console_error', `the console answered ${gp.rows.length} resource row(s) for the endpoint id filter, none of them for this host (filter not applied?)`, false, { host: hostInfo, consoleUrl: resourcesUrl });
  }
  const r = mine[0];
  const rawIds = r.misconfigurationIds;
  const ids = Array.isArray(rawIds) ? rawIds.slice(0, 10_000).map(num).filter((x): x is number => x !== null && Number.isInteger(x)) : [];
  const unreadable = Array.isArray(rawIds) ? rawIds.length - ids.length : 0;
  const idsKnown = Array.isArray(rawIds) && unreadable === 0;
  if (!idsKnown) {
    mcpWarn(`tool list_risks: the resource row of endpoint ${endpointId} has ${Array.isArray(rawIds) ? `${unreadable} unreadable finding id(s)` : 'no misconfigurationIds list'}: the finding count is not exact (user ${safe(ctx.user.username, 100)})`);
  }
  const offset = (page - 1) * limit;
  const items = ids.slice(offset, offset + limit).map(id => hostFinding(dict, id));
  const more = ids.length > offset + items.length && items.length > 0;
  const hostArg = `host: "${endpointId}"`;
  const breakdown = scoreBreakdown(r.scoreBreakdown);
  const cves = num(r.cveCount);
  const findingCount = idsKnown ? String(ids.length) : 'an unknown number of';
  const out: Rec = {
    ...common,
    found: true,
    summary: `"${name}": risk score ${breakdown.finalScore ?? 'unknown'} of 100, ${findingCount} finding(s), ${cves ?? 'unknown'} CVE(s); page ${page} lists ${items.length} finding(s)`,
    score: breakdown.finalScore,
    scoreBreakdown: breakdown,
    cveCount: cves,
    lastScan: text(r.lastScan, 40),
    lastScanNote: 'lastScan is the console\'s time without a zone, as given: the zone is unknown',
    os: codeWord(OS, r.operatingSystem),
    isolated: typeof r.isIsolated === 'boolean' ? r.isIsolated : null,
    tags: Array.isArray(r.tags) ? r.tags.slice(0, 5).map(t => text(t, 80)).filter(Boolean) : [],
    status: codeWord(STATUS, r.status),
    state: codeWord(STATE, r.state),
    inWatchlist: codeWord(WATCHLIST, r.watchlist),
    ...(mine.length > 1 ? { otherRecords: mine.length - 1, otherRecordsNote: 'the console holds more than one resource row for this endpoint id: the first (highest score) is shown' } : {}),
    findings: { offset, returned: items.length, total: idsKnown ? ids.length : null, truncated: more, next_offset: more ? offset + items.length : null, items },
    findingsNote: idsKnown
      ? 'total is the exact number of findings on the console row; names, descriptions and recommendations come from the console\'s finding dictionary. Severity is not on this row: list_risks { finding: "<indicatorId>" } gives one finding\'s severity and detail'
      : `the console row's finding list is ${Array.isArray(rawIds) ? `partly unreadable (${unreadable} entries skipped)` : 'missing'}: the count is NOT known, never read it as zero`,
    ...(more ? { next: continueAt(hostArg, offset + items.length, limit) } : {}),
  };
  const fitted = fitBudget(out, ['findings'], () => continueAt(hostArg, offset, Math.max(1, Math.floor(limit / 2))));
  const sec = fitted.findings as { returned: number };
  if (fitted.budget && sec.returned < items.length) {
    fitted.next = continueAt(hostArg, offset + sec.returned, sec.returned || limit);
    fitted.summary = `${String(fitted.summary)} (findings cut to ${sec.returned} to fit the answer)`;
  }
  return fitted;
}

const EVIDENCE: Record<RiskKind, { evidence: string; unverified?: string }> = {
  finding: { evidence: 'Misconfigurations.readRecords as seen on a live console (request and row shape, 2026-12-10)' },
  resource: { evidence: 'RiskManagementDevices.readRecords as seen on a live console (request and row shape, 2026-12-10)' },
  account: { evidence: 'RiskManagementUsers.readRecords as seen on a live console (request and row shape, 2026-12-10)' },
  account_risk: { evidence: 'UserBehaviorRisks.readRecords as seen on a live console (request and row shape, 2026-12-10)' },
  vulnerability: { evidence: 'Vulnerabilities.readRecords request as seen on a live console (2026-12-10)', unverified: 'the console seen had no vulnerability data, so the row shape is unknown: rows are shown generically' },
};

export const listRisks = defineTool({
  name: 'list_risks',
  title: 'List Risk management findings, resources, accounts',
  description: 'Risk management (read-only): findings, risky resources (hosts), account risks, accounts, vulnerabilities, highest risk score first. '
    + 'finding (id or name) also lists its affected hosts; host (name or id): one host\'s risk score and findings. Args: kind, min_score, max_score, finding, host, page, limit.',
  input: z.object({
    kind: z.enum(RISK_KINDS).optional().describe('finding (default; misconfigurations), resource (hosts by risk), account_risk, account, vulnerability.'),
    min_score: z.number().int().min(0).max(100).optional().describe('Lowest risk score, 0-100 (default 0; 60 = the console\'s "High risk score" view).'),
    max_score: z.number().int().min(0).max(100).optional().describe('Highest risk score, 0-100 (default 100).'),
    finding: z.string().max(200).optional().describe('kind finding / account_risk only: one finding by indicatorId or name (exact name first, else part of a name), read through the page\'s own name filter; returns its detail and the affected hosts (accounts for account_risk).'),
    host: z.string().max(512).optional().describe('One host (name, FQDN, IP or endpoint id): its risk score, breakdown, CVE count and findings (page / limit page the findings). Not with finding or a score range.'),
    hosts_limit: z.number().int().min(1).max(RISK_HOSTS_MAX).optional().describe(`With finding: affected hosts (or accounts) to name, 1-${RISK_HOSTS_MAX} (default ${HOSTS_DEFAULT}).`),
    page: z.number().int().min(1).max(500).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe(`Rows per page, 1-50 (default 10; finding and account_risk at most ${RISK_HEAVY_MAX_LIMIT}).`),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 10 },
  handler: async (ctx, args) => {
    const kind: RiskKind = args.kind ?? 'finding';
    const g = GRIDS[kind];
    const min = args.min_score ?? 0;
    const max = args.max_score ?? 100;
    if (min > max) throw new ToolError('invalid_argument', 'min_score must not be above max_score', false);
    if (args.finding !== undefined && kind !== 'finding' && kind !== 'account_risk') {
      throw new ToolError('invalid_argument', 'finding works with kind "finding" or "account_risk" only (a resource\'s findings are listed on its row)', false);
    }
    if (args.host !== undefined) {
      if (args.kind !== undefined && args.kind !== 'resource') throw new ToolError('invalid_argument', 'host works with kind "resource" (or no kind) only', false);
      if (args.finding !== undefined) throw new ToolError('invalid_argument', 'give host or finding, not both (the host\'s answer lists its findings)', false);
      if (args.min_score !== undefined || args.max_score !== undefined) throw new ToolError('invalid_argument', 'host reads the full score range, as the console\'s Resource name filter does: leave min_score / max_score out', false);
      const { port: hostPort } = huntingOf(ctx);
      return hostRisk(ctx, hostPort, args.host, args.page ?? 1, args.limit as number);
    }
    const requested = args.limit as number;
    const limit = g.heavy ? Math.min(requested, RISK_HEAVY_MAX_LIMIT) : requested;
    const page = args.page ?? 1;
    const { port } = huntingOf(ctx);
    const consoleUrl = buildConsoleRiskPageUrl(g.page, ctx.deps.config.consoleLinks);
    const needsNames = kind === 'finding' || kind === 'account_risk' || kind === 'resource';
    // The list's grid read runs alongside the (cached) name dictionary; a finding by name needs the names first
    const namesP: Promise<{ dict: RiskDictionary | null; error?: string }> = needsNames ? riskDictionary(ctx, port) : Promise.resolve({ dict: null });
    const gridP = args.finding === undefined ? readGrid(ctx, port, kind, page, limit, min, max) : null;
    // Both settle before either outcome is used (no unobserved rejection)
    const [namesR, gridR] = await Promise.allSettled([namesP, gridP ?? Promise.resolve(null)]);
    if (gridR.status === 'rejected') throw gridR.reason;
    const names = namesR.status === 'fulfilled' ? namesR.value : { dict: null, error: 'the finding names could not be read' };
    const dict = names.dict;
    const ev = EVIDENCE[kind];
    const common: Rec = {
      kind,
      scoreRange: { min, max },
      evidence: ev.evidence,
      ...(ev.unverified ? { unverified: true, unverifiedNote: ev.unverified } : {}),
      ...(names.error ? { namesUnavailable: names.error } : {}),
      codesNote: 'codes not yet seen rendered by the console are shown as "code N"',
      consoleUrl,
    };

    if (args.finding !== undefined) {
      const targets = findingTargets(args.finding, dict);
      const want = new Set(targets.ids);
      let found: Rec[] = [];
      let lookup: Rec | null = null;
      let fallbackReason: string | null = null;
      // 1. The grids' own name filter: an exact indicatorId filter, one id per read (seen on the wire for both grids)
      if (targets.ids.length <= RISK_FINDING_FILTER_MAX) {
        const filterLimit = kind === 'account_risk' ? 100 : SCAN_LIMIT;
        const rows: Rec[] = [];
        let foreign = 0;
        for (const id of targets.ids) {
          const gp = await readGrid(ctx, port, kind, 1, filterLimit, min, max, 'ask again in a moment', riskFindingRequest(kind as 'finding' | 'account_risk', id, min, max, filterLimit), `indicatorId ${id} score ${min}-${max}`);
          if (gp.dropped) throw new ToolError('console_error', `the console answered the indicatorId filter with ${gp.dropped} unreadable row(s)`, true);
          if (!gp.rows.length && gp.totalKnown && gp.total > 0) throw new ToolError('console_error', `the console answered the indicatorId filter with no row but total ${gp.total}`, true);
          const mine = gp.rows.slice(0, filterLimit).filter(r => num(r.indicatorId) === id);
          foreign += Math.min(gp.rows.length, filterLimit) - mine.length;
          rows.push(...mine);
        }
        // A filter that answers other rows was not applied: never guess from them
        if (foreign) throw new ToolError('console_error', `the console answered the indicatorId filter with ${foreign} row(s) of other ${g.label}s (filter not applied?)`, false);
        found = rows.sort((a, b) => (scores(b).score ?? -1) - (scores(a).score ?? -1));
        lookup = { method: 'indicatorId filter', indicatorIds: targets.ids, verifiedOnWire: true };
      } else {
        fallbackReason = `${targets.ids.length} indicator ids match the name (the filter is read for at most ${RISK_FINDING_FILTER_MAX})`;
        mcpInfo(`tool list_risks: ${fallbackReason}; reading the ${RISK_FINDING_SCAN_PAGES * SCAN_LIMIT} highest-scoring rows instead (user ${safe(ctx.user.username, 100)})`);
      }
      let scan: { rowsRead: number; consoleTotal: number; complete: boolean; cap: number } | null = null;
      if (!lookup) {
        // 2. Fallback: the highest-scoring rows of the range, in small pages
        let read = 0;
        let consoleTotal = 0;
        let complete = false;
        let unreadable = 0;
        for (let p = 1; p <= RISK_FINDING_SCAN_PAGES; p++) {
          const gp = await readGrid(ctx, port, kind, p, SCAN_LIMIT, min, max, 'narrow min_score / max_score around the finding\'s score');
          // Never more rows than asked for, whatever the console sends
          const rows = gp.rows.slice(0, SCAN_LIMIT);
          consoleTotal = gp.total;
          read += rows.length;
          unreadable += gp.dropped;
          for (const r of rows) { const id = num(r.indicatorId); if (id === null) unreadable++; else if (want.has(id)) found.push(r); }
          // Complete only when the console says so: a known total reached, or (no total) a short page; never with unreadable rows
          if (gp.totalKnown ? read >= gp.total : rows.length + gp.dropped < SCAN_LIMIT) { complete = unreadable === 0; break; }
          if (!rows.length) break;
          if (new Set(found.map(r => num(r.indicatorId))).size >= want.size) break;
        }
        scan = { rowsRead: read, consoleTotal, complete, cap: RISK_FINDING_SCAN_PAGES * SCAN_LIMIT };
        lookup = { method: 'bounded scan', ...(fallbackReason ? { fallbackReason } : {}) };
      }

      if (!found.length) {
        const byFilter = !scan;
        return {
          ...common, found: false, finding: { query: clip(args.finding, 200), indicatorIds: targets.ids.slice(0, 10), matchedBy: targets.matchedBy, names: targets.ids.slice(0, 5).map(i => findingName(dict, i)) },
          lookup,
          ...(scan ? { scan } : {}),
          summary: byFilter
            ? `the console's indicatorId filter answered no ${g.label} with ${targets.ids.length > 1 ? 'these indicator ids' : 'this indicator id'} and a risk score in ${min}-${max}`
            : scan!.complete
              ? `no ${g.label} with ${targets.ids.length > 1 ? 'these indicator ids' : 'this indicator id'} has a risk score in ${min}-${max} (all ${scan!.rowsRead} row(s) of the range were read)`
              : `not among the ${scan!.rowsRead} highest-scoring ${g.label}s of the range ${min}-${max} (of ${scan!.consoleTotal}): unknown beyond them, never "absent". Narrow min_score / max_score around the finding's score (from list_risks) and ask again`,
        };
      }
      const cap = args.hosts_limit ?? HOSTS_DEFAULT;
      const first = found[0];
      const section = kind === 'finding' ? 'hosts' : 'accounts';
      const out: Rec = {
        ...common,
        found: true,
        matchedBy: targets.matchedBy,
        finding: findingRow(first, dict, true),
        ...(found.length > 1 ? { otherMatches: found.slice(1, 6).map(r => findingRow(r, dict)), otherMatchesNote: `more ${g.label}s match: ask again with the indicatorId of one of them for its ${section}` } : {}),
        [section]: kind === 'finding' ? await affectedHosts(ctx, first, cap) : await affectedAccounts(ctx, port, first, cap),
        lookup,
        ...(scan ? { scan } : {}),
      };
      return fitBudget(out, [section], () => `list_risks { kind: "${kind}", finding: "<indicatorId>", hosts_limit: ${Math.max(1, Math.floor(cap / 2))} } (the same ${g.label} with fewer ${section})`);
    }

    const gp = gridR.value as GridPage;
    const rows = gp.rows.slice(0, limit);
    const items = rows.map(r => kind === 'resource' ? resourceRow(ctx, r, dict)
      : kind === 'account' ? accountRow(r)
        : kind === 'vulnerability' ? genericRow(r)
          : findingRow(r, dict));
    const offset = (page - 1) * limit;
    // Without a console total a full page may have more behind it: the total stays unknown
    const more = items.length > 0 && (gp.totalKnown ? gp.total > offset + items.length : items.length >= limit);
    const total = gp.totalKnown ? gp.total : null;
    const fullRange = min === 0 && max === 100;
    let summary: string;
    if (kind === 'vulnerability' && gp.totalKnown && gp.total === 0) {
      summary = fullRange
        ? 'The console holds NO vulnerability data (0 records at any score): vulnerability scanning has produced no results on this console. This is not evidence that there are no vulnerabilities.'
        : `No vulnerability record with a score in ${min}-${max}. The console may hold no vulnerability data at all (ask again with min_score 0 to tell): not evidence that there are none.`;
    } else {
      summary = `${total ?? `an unknown number of (the console sent no total; at least ${offset + items.length})`} ${g.label}(s) with a risk score in ${min}-${max}, highest first; page ${page} shows ${items.length}`;
    }
    const nextCall = (p: number) => `list_risks with the same arguments and page ${p}`;
    const out: Rec = {
      ...common,
      summary,
      ...(kind === 'vulnerability' && gp.totalKnown && gp.total === 0 ? { noData: true } : {}),
      ...(g.heavy && requested > limit ? { limitNote: `at most ${RISK_HEAVY_MAX_LIMIT} ${g.label}s per page: every row carries its full affected-device list on the console side` } : {}),
      ...(kind === 'account' ? { personalData: 'user names and departments only: e-mail addresses and account SIDs are left out' } : {}),
      ...(kind === 'resource' || kind === 'account' ? { lastScanNote: 'lastScan is the console\'s time without a zone, as given' } : {}),
      ...(kind === 'finding' && items.length ? { howToGetHosts: 'list_risks { kind: "finding", finding: "<indicatorId>", min_score: <its score>, max_score: <its score> } names the hosts it affects' } : {}),
      risks: { offset, returned: items.length, total, truncated: more, next_offset: more ? offset + items.length : null, items },
      ...(more ? { next: page < 500 ? nextCall(page + 1) : 'narrow the score range (page 500 is the last)' } : {}),
    };
    const fitted = fitBudget(out, ['risks'], () => `${nextCall(page)} and a smaller limit`);
    const sec = fitted.risks as { returned: number };
    if (fitted.budget && sec.returned < items.length) {
      const r = sec.returned;
      // Rows offset .. offset+r-1 were returned: a page size dividing both offset and r continues exactly at offset+r
      const gcd = (a: number, b: number): number => (b ? gcd(b, a % b) : a);
      const d = r > 0 ? gcd(offset, r) || r : 0;
      const np = d > 0 ? (offset + r) / d + 1 : 0;
      fitted.next = d > 0 && np <= 500 ? `list_risks with the same arguments, limit ${d} and page ${np}` : d > 0 ? 'narrow the score range (page 500 is the last)' : `list_risks with the same arguments, page ${page} and a smaller limit`;
      fitted.summary = `${String(fitted.summary)} (cut to ${r} to fit the answer)`;
    }
    return fitted;
  },
});
