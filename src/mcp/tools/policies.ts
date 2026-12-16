/**
 * get_policy: what one console policy SAYS (read-only), by policy id, name, or as the active policy of a host; without
 * arguments a compact list of the policies.
 *
 * Console evidence (live captures, 2026-12-10, browser network tab):
 *  - Opening a policy (route #!/policies/edit/<24-hex id>/policy/details) sent PolicyTemplates.getPolicy
 *    {policyTemplateId: "<24-hex>"}; the answer was result {success: true, data: {_id, name, company {id, name},
 *    created, lastModified (both "YYYY-MM-DDTHH:MM:SS", no UTC offset), default, readOnly, service, ownerId,
 *    ownerFullName, ownerUserName, inheritance: [], inheritors: [{name, id}], uiSettings {...}}} (43 kB).
 *  - uiSettings: the module flags read below, each at the path seen on the wire. The flag names are not consistent
 *    (`enable` in some modules, `enabled` in others, at different depths): every module reads exactly its own path, and
 *    anything that is not a boolean there is `unknown`, never a guess. For the same policy the console's editor showed
 *    Sandbox Analyzer, Firewall OFF and Device Control, Incidents Sensor, Blocklist, Live Search ON, matching
 *    networkSandboxing.enabled, firewall.settings.enable, deviceControl.dataLossPrevention.enable,
 *    edrSensor.general.enabled, blocklistRules.enabled and liveSearch.enabled.
 *  - The Policies page (#!/policies) sent PolicyTemplates.readRecords {page: 1, limit: 20, sort: "appliedPending",
 *    dir: "DESC", filter: [{property: "company.id[exactMatch]", value: "<24-hex company id>"}]} (the literal
 *    "[exactMatch]" inside the property; value a plain string); the answer result {data: [20 rows], total} where every
 *    row is a FULL policy object (the getPolicy fields plus noOwner, applied, pending, targets; the last three null
 *    while the grid showed "Computing..."): 866 kB per page. So the list is read 20 at a time, at most
 *    POLICY_SCAN_PAGES pages, kept compact (id, name, owner, lastModified; never uiSettings) and cached in memory.
 *  - `default` was false for the policy the Policies list renders with a "(default)" suffix: not used (isDefault null).
 *  - Not used (not inspected): ExclusionLists.getCompanyListsForType (the exclusions sent with the policy page), every
 *    uiSettings part not read here, list limits above 20 and any other filter.
 *  - PolicyTemplates has write methods: this tool calls getPolicy and readRecords and nothing else.
 */
import { z } from 'zod';
import { buildConsolePolicyUrl, consoleOrigin } from '../../services/console-links.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { HuntingPort } from '../deps.js';
import { mcpInfo, mcpWarn, safe } from '../log.js';
import { clip, consoleCall } from './incidents.js';
import { companyOf, huntingOf } from './events.js';
import { resolveHostRef } from './hostref.js';
import { fitBudget, listResult, RESULT_BUDGET_BYTES } from './util.js';

const OBJECT_ID = /^[0-9a-f]{24}$/i;
/** A policy console link pasted as the argument: its id. */
const POLICY_URL_ID = /#!\/policies\/(?:endpoints\/)?edit\/([0-9a-f]{24})(?:[/?]|$)/i;
/** Inheritor names returned at most (the rest counted). */
const MAX_INHERITORS = 20;
/** Active policies read from the inventory to resolve a name (fallback). */
const NAME_SCAN = 500;

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : {});
/** Console text for the answer: hidden characters stripped, clipped, null when empty. */
const text = (v: unknown, max = 200): string | null => {
  if (typeof v !== 'string' || !v) return null;
  const c = clip(v, max);
  return c === '' ? null : c;
};
const at = (root: unknown, path: readonly string[]): unknown => path.reduce<unknown>((o, k) => obj(o)[k], root);
const state = (v: unknown): 'on' | 'off' | 'unknown' => (v === true ? 'on' : v === false ? 'off' : 'unknown');

/**
 * Each module of the summary and the ONE uiSettings flag it is read from (as captured). Names that carry a part
 * (antiTamperingVulnerableDrivers, exchangeBlackList, riskIndicators...) say that only that part was captured.
 */
export const POLICY_MODULE_FLAGS: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['onAccessScanning', ['antimalware', 'onAccess', 'onAccessScanning', 'enable']],
  ['onExecuteVirusControl', ['antimalware', 'onExecute', 'virusControl', 'enable']],
  ['dynamicThreatDefense', ['antimalware', 'dynamicThreatDefense', 'enable']],
  ['antiExploit', ['antimalware', 'antiExploit', 'enable']],
  ['antiTamperingVulnerableDrivers', ['antimalware', 'antiTampering', 'vulnerableDrivers', 'enabled']],
  ['edrSensor', ['edrSensor', 'general', 'enabled']],
  ['edrResponseActions', ['edrSensor', 'general', 'responseActions', 'enabled']],
  ['edrResponseActionsPreExecution', ['edrSensor', 'general', 'responseActions', 'preExecution']],
  ['edrResponseActionsPostExecution', ['edrSensor', 'general', 'responseActions', 'postExecution']],
  ['sandboxAnalyzer', ['networkSandboxing', 'enabled']],
  ['firewall', ['firewall', 'settings', 'enable']],
  ['webAccessControl', ['contentControl', 'webAccess', 'enable']],
  ['deviceControl', ['deviceControl', 'dataLossPrevention', 'enable']],
  ['encryption', ['encryption', 'enabled']],
  ['integrityMonitoringRealTime', ['integrityMonitor', 'realTime', 'enabled']],
  ['riskIndicators', ['indicatorsOfRisk', 'enabled']],
  ['blocklist', ['blocklistRules', 'enabled']],
  ['liveSearch', ['liveSearch', 'enabled']],
  ['phasr', ['phasr', 'enabled']],
  ['exchangeBlackList', ['exchange', 'blackList', 'enable']],
];

/** The module summary of a policy's uiSettings: on / off / unknown per module, from its one captured flag. */
export function policyModules(uiSettings: unknown): Record<string, 'on' | 'off' | 'unknown'> {
  const out: Record<string, 'on' | 'off' | 'unknown'> = {};
  for (const [name, path] of POLICY_MODULE_FLAGS) out[name] = state(at(uiSettings, path));
  return out;
}

const MODULES_NOTE = 'what the policy SAYS, one captured flag per module (on / off; unknown = the flag is missing or not a true / false); '
  + 'not what the host runs (get_host protection). onExecuteVirusControl = the on-execute process monitoring (likely Advanced Threat Control, inferred); '
  + 'antiTamperingVulnerableDrivers, exchangeBlackList, riskIndicators, integrityMonitoringRealTime cover only that part of the module; '
  + 'edrResponseActions* = the EDR sensor\'s response actions setting (its exact effect not verified). Settings, actions, scan profiles and exclusions are not read: open consoleUrl';
const TIMES_NOTE = 'created / lastModified are the console\'s time as given, without a UTC offset (the zone is not stated; do not read them as UTC)';
const EVIDENCE = 'PolicyTemplates.getPolicy {policyTemplateId} as the console\'s policy page sends it (captured live); module flags at the captured paths only';
const LIST_EVIDENCE = 'PolicyTemplates.readRecords {page, limit: 20, sort: "appliedPending", dir: "DESC", company filter} as the console\'s Policies page sends it (captured live), at most 10 pages, kept 10 minutes';

/**
 * The owner's full name, or null: never the user name / e-mail (a full name that is an e-mail address or repeats
 * the user name is left out too), and null for a policy without an owner (noOwner).
 */
export function ownerName(d: Rec): string | null {
  if (d.noOwner === true) return null;
  const full = text(d.ownerFullName, 200);
  if (!full) return null;
  const user = typeof d.ownerUserName === 'string' ? clip(d.ownerUserName, 500).trim().toLowerCase() : '';
  if (/@/.test(full) || (user && (full.trim().toLowerCase() === user || full.toLowerCase().includes(user)))) return null;
  return full;
}

/** The policy as the answer shows it. */
export function policyView(d: Rec, consoleUrl: string | null): Rec {
  const inheritors = Array.isArray(d.inheritors) ? d.inheritors as unknown[] : [];
  const names = inheritors.map(i => text(obj(i).name, 200) ?? text(obj(i).id, 40)).filter((n): n is string => n !== null);
  const inheritance = Array.isArray(d.inheritance) ? d.inheritance.length : null;
  return {
    name: text(d.name, 200),
    id: text(d._id, 40),
    owner: ownerName(d),
    ...(d.noOwner === true ? { noOwner: true } : {}),
    company: text(obj(d.company).name, 200),
    created: text(d.created, 40),
    lastModified: text(d.lastModified, 40),
    timesNote: TIMES_NOTE,
    isDefault: null,
    isDefaultNote: 'not known: the console\'s default flag was false for the policy its Policies list marks "(default)"',
    modules: policyModules(d.uiSettings),
    modulesNote: MODULES_NOTE,
    // Policies that take their settings from this one (the console's inheritors: names only)
    inheritors: {
      total: names.length, offset: 0, returned: Math.min(names.length, MAX_INHERITORS), truncated: names.length > MAX_INHERITORS,
      next_offset: null, items: names.slice(0, MAX_INHERITORS),
    },
    ...(inheritance ? { inheritsFromCount: inheritance, inheritsFromNote: 'the console\'s inheritance list (its entries were not captured): open consoleUrl' } : {}),
    consoleUrl,
    ...(consoleUrl ? { consoleUrlNote: 'opens the console\'s policy EDITOR (it can change the policy): give it for reading, and say not to Save there' } : {}),
  };
}

// ---------------------------------------------------------------- the Policies list (PolicyTemplates.readRecords)

/** Rows per page: what the console's Policies page sends (captured; larger limits unverified). */
export const POLICY_PAGE_SIZE = 20;
/** Pages read at most: the first 200 policies (each row is a full policy object, ~43 kB). */
export const POLICY_SCAN_PAGES = 10;
/** How long the compact list is kept in memory (per company). */
export const POLICY_LIST_TTL_MS = 10 * 60_000;

export interface PolicyListRow { id: string; name: string | null; owner: string | null; lastModified: string | null; noOwner?: true }
/** A list row with the name as matched (hidden characters stripped, lower case, up to 1,000 characters; never shown). */
interface CachedRow extends PolicyListRow { key: string | null }
interface PolicyList { rows: CachedRow[]; consoleTotal: number | null; complete: boolean; problems: string[]; readAt: number }

/** The form a policy name is compared in (hidden characters stripped, lower case). */
const nameKey = (v: unknown): string | null => {
  if (typeof v !== 'string') return null;
  const k = clip(v, 1000).trim().toLowerCase();
  return k || null;
};

const listCache = new Map<string, { at: number; list?: PolicyList; pending?: Promise<PolicyList> }>();
/** Tests: forget the cached lists. */
export function clearPolicyListCache(): void { listCache.clear(); }

/** One list row, compact: never uiSettings (the rows are full policy objects). */
export function policyListRow(x: unknown): (PolicyListRow & { key: string | null }) | null {
  const o = obj(x);
  const id = typeof o._id === 'string' ? o._id.trim() : '';
  if (!OBJECT_ID.test(id)) return null;
  return {
    id: id.toLowerCase(), name: text(o.name, 200), owner: ownerName(o), lastModified: text(o.lastModified, 40),
    ...(o.noOwner === true ? { noOwner: true as const } : {}),
    key: nameKey(o.name),
  };
}

/** A cached row as the answer shows it (without the match key). */
const shownRow = ({ key: _key, ...row }: CachedRow): PolicyListRow => row;

/**
 * Reads the Policies list as the console's page sends it ({page, limit: 20, sort: "appliedPending", dir: "DESC",
 * filter: [{property: "company.id[exactMatch]", value: companyId}]}), page after page up to POLICY_SCAN_PAGES; kept
 * compact (id, name, owner, lastModified) and cached POLICY_LIST_TTL_MS per company; concurrent calls share one read.
 */
async function readPolicyList(ctx: ToolContext, port: HuntingPort, companyId: string): Promise<PolicyList> {
  const hit = listCache.get(companyId);
  if (hit?.list && Date.now() - hit.at < POLICY_LIST_TTL_MS) return hit.list;
  if (hit?.pending) {
    try {
      return await hit.pending;
    } catch {
      // The read this call joined failed (perhaps the other call's deadline ended it): read once on its own
    }
  }
  return startPolicyListRead(ctx, port, companyId);
}

async function startPolicyListRead(ctx: ToolContext, port: HuntingPort, companyId: string): Promise<PolicyList> {
  const pending = (async (): Promise<PolicyList> => {
    const started = Date.now();
    const rows: CachedRow[] = [];
    const seen = new Set<string>();
    const problems: string[] = [];
    let consoleTotal: number | null = null;
    let ended = false;
    let pages = 0;
    for (let page = 1; page <= POLICY_SCAN_PAGES; page++) {
      const data = { page, limit: POLICY_PAGE_SIZE, sort: 'appliedPending', dir: 'DESC', filter: [{ property: 'company.id[exactMatch]', value: companyId }] };
      const response = await consoleCall('reading the policy list failed', () => port.call('PolicyTemplates', 'readRecords', data));
      const r = response as { type?: unknown; message?: unknown; result?: unknown } | null | undefined;
      const result = obj(r?.result);
      // The captured answer has no `success` field; an explicit success: false is a failure, never an empty list
      if (r?.type === 'exception' || result.success === false || !Array.isArray(result.data)) {
        const why = r?.type === 'exception' ? `the console answered an exception: ${safe(text(r.message, 200) ?? 'no message', 200)}`
          : result.success === false ? 'the console answered success: false' : 'the console answered without a policy list';
        throw new ToolError('console_error', `reading the policy list failed (PolicyTemplates.readRecords page ${page}): ${why}`, true);
      }
      pages = page;
      const raw = result.data as unknown[];
      const total = typeof result.total === 'number' && Number.isFinite(result.total) ? result.total : null;
      if (total !== null && consoleTotal !== null && total !== consoleTotal) problems.push(`the console's policy count changed from ${consoleTotal} to ${total} while the list was read`);
      if (total !== null) consoleTotal = total;
      let bad = 0;
      let dup = 0;
      for (const x of raw) {
        const row = policyListRow(x);
        if (!row) { bad++; continue; }
        if (seen.has(row.id)) { dup++; continue; }
        seen.add(row.id);
        rows.push(row);
      }
      if (bad) problems.push(`${bad} row(s) of page ${page} had no policy id`);
      if (dup) problems.push(`${dup} policy(ies) came twice (the console's order moved while the list was read)`);
      if (raw.length < POLICY_PAGE_SIZE || (consoleTotal !== null && rows.length + bad >= consoleTotal)) { ended = true; break; }
    }
    if (ended && consoleTotal !== null && rows.length !== consoleTotal && !problems.length) problems.push(`the console counts ${consoleTotal} policies but gave ${rows.length}`);
    const list: PolicyList = { rows, consoleTotal, complete: ended && !problems.length, problems, readAt: Date.now() };
    mcpInfo(`tool get_policy: PolicyTemplates.readRecords ${pages} page(s), ${rows.length} policies of ${consoleTotal ?? '?'} in ${Date.now() - started} ms${list.complete ? '' : ' (incomplete)'} (user ${safe(ctx.user.username, 100)})`);
    if (problems.length) mcpWarn(`tool get_policy: the policy list was not read cleanly: ${safe(problems.join('; '), 400)}`);
    return list;
  })();
  listCache.set(companyId, { at: Date.now(), pending });
  try {
    const list = await pending;
    if (listCache.get(companyId)?.pending === pending) listCache.set(companyId, { at: Date.now(), list });
    return list;
  } catch (e) {
    if (listCache.get(companyId)?.pending === pending) listCache.delete(companyId);
    throw e;
  }
}

/** Exact (case-insensitive, hidden characters ignored) first, else every name containing the text; `want` is a nameKey. */
export function matchPolicyName<T extends { id: string; key: string | null }>(rows: T[], want: string): { exact: T[]; partial: T[] } {
  const named = rows.filter(p => p.key !== null);
  const exact = named.filter(p => p.key === want);
  const partial = exact.length ? [] : named.filter(p => (p.key as string).includes(want));
  return { exact, partial };
}

interface NameHit { id: string; name: string | null; key: string | null; owner?: string | null; hostsWithItActive?: number }

/** A policy argument → a 24-hex id: the id itself, a pasted policy console link, or a name (console list, else the inventory). */
async function resolvePolicyId(ctx: ToolContext, raw: string): Promise<{ id: string; matchedBy: string; nameSource?: string; nameNote?: string }> {
  const ref = raw.trim().replace(/^["'`]+|["'`]+$/g, '').trim();
  if (!ref) throw new ToolError('invalid_argument', 'policy is empty', false);
  if (OBJECT_ID.test(ref)) return { id: ref.toLowerCase(), matchedBy: 'id' };
  const fromUrl = POLICY_URL_ID.exec(ref);
  if (fromUrl) return { id: fromUrl[1].toLowerCase(), matchedBy: 'console_url' };
  const want = nameKey(ref);
  if (!want) throw new ToolError('invalid_argument', 'policy has no visible characters', false);

  // 1. The console's Policies list (needs the session's company id)
  let rows: NameHit[] | null = null;
  let source = '';
  let incomplete = false;
  let listProblem: string | null = null;
  const { port } = huntingOf(ctx);
  try {
    const company = await companyOf(port);
    const list = await readPolicyList(ctx, port, company.id);
    rows = list.rows;
    source = 'the console\'s Policies list';
    incomplete = !list.complete;
  } catch (e) {
    if (!(e instanceof ToolError) || e.code === 'console_unavailable' || e.code === 'timeout') throw e;
    listProblem = e.message;
    mcpWarn(`tool get_policy: the policy list could not be read, the name is looked up in the inventory: ${safe(e.message, 300)} (user ${safe(ctx.user.username, 100)})`);
  }
  // 2. Fallback: the policies the inventory saw active on hosts
  if (!rows) {
    const inv = ctx.deps.inventory;
    if (!inv?.store.activePolicies) {
      throw new ToolError('console_error', `the policy list could not be read (${listProblem ?? 'unknown'}) and there is no inventory: give the 24-hex policy id or a host`, true);
    }
    rows = (await inv.store.activePolicies(NAME_SCAN)).filter(p => OBJECT_ID.test(p.id)).map(p => ({ id: p.id.toLowerCase(), name: text(p.name), key: nameKey(p.name), hostsWithItActive: p.hosts }));
    source = 'the policies active on inventoried hosts (the console list could not be read)';
    incomplete = true;
  }
  const { exact, partial } = matchPolicyName(rows, want);
  const pick = exact.length ? exact : partial;
  const ids = [...new Set(pick.map(p => p.id))];
  const cand = (p: NameHit) => ({ id: p.id, name: p.name, ...(p.owner !== undefined ? { owner: p.owner } : {}), ...(p.hostsWithItActive !== undefined ? { hostsWithItActive: p.hostsWithItActive } : {}) });
  // A part of a name is accepted only from the whole list: in a partial one the exact name may sit in the unread rest
  if (ids.length === 1 && (exact.length || !incomplete)) {
    return {
      id: ids[0], matchedBy: exact.length ? 'name' : 'part_of_name', nameSource: source,
      ...(incomplete ? { nameNote: 'the list was read incompletely: another policy with the same name may exist' } : {}),
    };
  }
  if (ids.length >= 1) {
    const why = ids.length === 1 ? `one policy has a name containing "${clip(ref, 100)}", but ${source} was read incompletely` : `${ids.length} policies ${exact.length ? 'are named' : 'have names containing'} "${clip(ref, 100)}"`;
    throw new ToolError('ambiguous', why, false, {
      candidates: pick.slice(0, 10).map(cand), ...(pick.length > 10 ? { moreCandidates: pick.length - 10 } : {}),
      hint: 'call again with policy set to one candidate id',
    });
  }
  throw new ToolError('not_found', `no policy named "${clip(ref, 100)}" in ${source}${incomplete ? ' (read incompletely: it may still exist)' : ''}`, false, {
    hint: 'get_policy without arguments lists the policies; or give a host, or the 24-hex policy id from the console address bar',
  });
}

/** The console's Policies page (route #!/policies, seen live). */
function policiesPageUrl(ctx: ToolContext): string | null {
  const origin = consoleOrigin(ctx.deps.config.consoleLinks?.baseUrl ?? '');
  return origin ? `${origin}/#!/policies` : null;
}

export const getPolicy = defineTool({
  name: 'get_policy',
  title: 'Get one policy',
  description: 'What one console policy SAYS (read-only): owner, dates, inheritors, modules on / off (EDR sensor, sandbox, firewall, device control...). '
    + 'By host (its active policy), policy id or name; no argument lists policies. What a host runs: get_host protection.',
  input: z.object({
    host: z.string().max(512).optional().describe('Host name, FQDN, IP or endpoint id: its active policy.'),
    policy: z.string().max(500).optional().describe('24-hex policy id, the policy\'s console link, or its name (exact, else a unique part of it).'),
    offset: z.number().int().min(0).max(1000).optional().describe('List mode (no host / policy): rows to skip (next_offset of the previous answer).'),
    limit: z.number().int().optional().describe('List mode: rows, 1-50 (default 25).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 25 },
  handler: async (ctx, args) => {
    const hostArg = args.host?.trim();
    const policyArg = args.policy?.trim();
    if (hostArg && policyArg) throw new ToolError('invalid_argument', 'give host or policy, not both', false);

    if (!hostArg && !policyArg) {
      const { port } = huntingOf(ctx);
      const company = await companyOf(port);
      const list = await readPolicyList(ctx, port, company.id);
      const limit = args.limit as number;
      const offset = args.offset ?? 0;
      const sorted = [...list.rows].sort((a, b) => (a.name ?? '').localeCompare(b.name ?? '') || a.id.localeCompare(b.id));
      const items = sorted.slice(offset, offset + limit).map(shownRow);
      // Within the answer budget (long names in many-byte scripts): fewer rows, the next page starts after the last one shown
      while (items.length > 1 && Buffer.byteLength(JSON.stringify(items), 'utf8') > RESULT_BUDGET_BYTES - 5_000) items.pop();
      const end = offset + items.length;
      const more = sorted.length > end;
      const pageUrl = policiesPageUrl(ctx);
      return listResult(items, sorted.length, limit, {
        offset,
        truncated: more || !list.complete,
        next_offset: more ? end : null,
        ...(more ? { next: `get_policy with offset ${end}` } : {}),
        scan: { policiesRead: list.rows.length, consoleTotal: list.consoleTotal, complete: list.complete, cap: POLICY_SCAN_PAGES * POLICY_PAGE_SIZE, readAt: new Date(list.readAt).toISOString(), ...(list.problems.length ? { problems: list.problems } : {}) },
        ...(!list.complete ? { partialNote: list.problems.length ? `the list could not be read completely (${list.problems.join('; ')}): open the console page` : `only the first ${list.rows.length} policies were read: the total is a lower bound` } : {}),
        listNote: 'sorted by name here; owner = the owner\'s full name; lastModified without a UTC offset; get_policy { policy: <id> } for the modules. Targets / applied / pending counts are not given (the console was still computing them)',
        consoleUrl: pageUrl,
        evidence: LIST_EVIDENCE,
      });
    }

    let id: string;
    let via: Rec;
    if (hostArg) {
      const ref = await resolveHostRef(ctx, hostArg);
      const full = ref.protectedEntityId && ctx.deps.inventory ? await ctx.deps.inventory.store.getFull(ref.protectedEntityId) : null;
      const p = obj(obj(full?.details).policy);
      const pid = typeof p.id === 'string' ? p.id.trim() : '';
      if (!OBJECT_ID.test(pid)) {
        throw new ToolError('not_found', `the active policy id of ${clip(ref.name, 100)} is not known yet${text(p.name) ? ` (its policy is named "${text(p.name)}")` : ''}`, false, {
          reason: full ? 'policy_id_unknown' : 'host_details_missing',
          hint: 'the inventory reads host details in the background; try later, or pass policy (its name or 24-hex id)',
        });
      }
      id = pid.toLowerCase();
      const assigned = obj(obj(full?.details).assignedPolicy);
      via = {
        host: clip(ref.name, 260), policySource: 'the host\'s active policy (inventory details)',
        ...(text(assigned.name) || text(assigned.id) ? { assignedPolicy: { name: text(assigned.name), id: text(assigned.id, 40) }, assignedPolicyNote: 'the host\'s assigned policy differs from the active one (likely a policy rule): get_policy { policy: <its id> } reads it' } : {}),
        ...(ref.dashboardUrl ? { hostDashboardUrl: ref.dashboardUrl } : {}),
      };
    } else {
      const r = await resolvePolicyId(ctx, policyArg as string);
      id = r.id;
      via = { matchedBy: r.matchedBy, ...(r.nameSource ? { nameSource: r.nameSource } : {}), ...(r.nameNote ? { nameNote: r.nameNote } : {}) };
    }

    const { port } = huntingOf(ctx);
    const started = Date.now();
    const response = await consoleCall('reading the policy failed', () => port.call('PolicyTemplates', 'getPolicy', { policyTemplateId: id }));
    const r = response as { type?: unknown; message?: unknown; result?: unknown } | null | undefined;
    const result = obj(r?.result);
    const data = obj(result.data);
    if (r?.type === 'exception' || result.success !== true || !Object.keys(data).length) {
      const why = r?.type === 'exception' ? `the console answered an exception: ${safe(text(r.message, 200) ?? 'no message', 200)}`
        : result.success === false ? `the console answered success: false${text(result.message) ? ` (${safe(text(result.message), 200)})` : ''}` : 'the console answered without a policy';
      // The registry logs this error (console_error: error level) and records it
      throw new ToolError('console_error', `reading policy ${id} failed (PolicyTemplates.getPolicy): ${why}`, true);
    }
    // Settings are attributed to a policy only when the answer names that policy
    if (typeof data._id !== 'string' || data._id.trim().toLowerCase() !== id) {
      throw new ToolError('console_error', typeof data._id === 'string' ? `the console answered another policy (${safe(data._id, 40)}) for ${id}` : `the console's answer for ${id} carries no policy id`, true);
    }
    mcpInfo(`tool get_policy: PolicyTemplates.getPolicy in ${Date.now() - started} ms (user ${safe(ctx.user.username, 100)})`);
    const links = ctx.deps.config.consoleLinks;
    const consoleUrl = links ? buildConsolePolicyUrl(id, links) : null;
    const out: Rec = { ...via, policy: policyView({ ...data, _id: id }, consoleUrl), evidence: EVIDENCE };
    return fitBudget(out, [], () => 'open the console page');
  },
});
