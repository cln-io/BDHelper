/** list_hosts / get_host: the local host inventory (hostname index + presence history). No console call except get_host's open-incident count. */
import { z } from 'zod';
import type { InventoryHost, HostTag } from '../../inventory/store.js';
import { tagTypeLabel } from '../../inventory/store.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { compact, listResult, presenceView } from './util.js';
import { hostActivitySummary } from './activity.js';
import { resolveHostRef, type HostRef } from './hostref.js';
import { consoleEndpointId } from './risks.js';
import { assertConsoleReady, consoleCall, hostIncidents } from './incidents.js';
import { quarantineForHost } from './quarantine.js';
import { resolveTagRef, tagFreshness } from './tags.js';

function inventoryOf(ctx: ToolContext) {
  const inv = ctx.deps.inventory;
  if (!inv) throw new ToolError('unavailable', 'the host inventory is not available on this server', false);
  return inv;
}

/** One host as every tool shows it: host, online, lastSeen, lastUser first. */
function hostRow(ctx: ToolContext, h: InventoryHost, presence: Record<string, unknown> | null): Record<string, unknown> {
  return {
    host: h.name,
    fqdn: h.fqdn,
    ip: h.ip,
    online: h.isOnline,
    lastSeen: h.lastSync,
    lastUser: h.lastUser,
    os: h.os,
    group: h.groupPath,
    agentVersion: h.agentVersion,
    remoteAccess: h.remoteAccessCapable,
    endpointId: h.endpointId,
    protectedEntityId: h.protectedEntityId,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(h.protectedEntityId)}`),
    consoleUrl: ctx.consoleHostUrl(h.protectedEntityId),
    ...(presence ? { presence } : {}),
  };
}

async function presenceFor(ctx: ToolContext, ids: string[]): Promise<Record<string, Record<string, unknown> | null>> {
  const lookup = ctx.deps.inventory?.presence;
  if (!lookup || ids.length === 0) return {};
  try {
    const raw = await lookup(ids);
    return Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, presenceView(v)]));
  } catch {
    return {}; // presence is an extra: the host rows still answer
  }
}

async function indexState(ctx: ToolContext): Promise<Record<string, unknown>> {
  try {
    const s = ctx.deps.inventory?.status ? await ctx.deps.inventory.status() : null;
    return s ? { indexLastSyncAt: s.lastSyncAt ?? null, indexStale: s.stale ?? null } : {};
  } catch {
    return {};
  }
}

export const listHosts = defineTool({
  name: 'list_hosts',
  title: 'List hosts',
  description: 'List endpoints (hosts) from the inventory by part of a host name, FQDN, IP or logged-in user, tag or group; every filter is optional, '
    + 'total counts every match. Args: query, tag, group, state (online | offline | unknown), page.',
  input: z.object({
    query: z.string().max(200).optional().describe('Part of a host name, FQDN, IP or user name; empty = all hosts.'),
    tag: z.string().max(200).optional().describe('Only hosts with this tag: exact tag name (case-insensitive) or tag id; list_tags lists them.'),
    group: z.string().max(500).optional().describe('Only hosts whose group name (the rows\' group field) starts with this, e.g. Finance (case-insensitive).'),
    state: z.enum(['online', 'offline', 'unknown']).optional().describe('Only hosts in this state.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows, 1-50 (default 10).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 10 },
  handler: async (ctx, args) => {
    const inv = inventoryOf(ctx);
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const tag = args.tag !== undefined ? await resolveTagRef(ctx, inv.store, args.tag) : null;
    const group = args.group?.trim() || null;
    const { rows, total } = await inv.store.search({
      q: args.query?.trim() || null, state: args.state ?? null, limit, offset: (page - 1) * limit,
      ...(tag ? { tags: [tag.id] } : {}), ...(group ? { group } : {}),
    });
    const presence = await presenceFor(ctx, rows.map(r => r.protectedEntityId));
    const items = rows.map(r => ({
      ...hostRow(ctx, r, presence[r.protectedEntityId] ?? null),
      tags: (r.tags ?? []).slice(0, 10).map(t => t.name ?? t.id),
      ...(r.matchedBy ? { matchedBy: r.matchedBy } : {}),
    }));
    const more = total > (page - 1) * limit + items.length;
    return listResult(items, total, limit, {
      page,
      truncated: more,
      ...(more ? { next: page < 1000 ? `list_hosts with the same arguments and page ${page + 1}` : 'narrow the query (page 1000 is the last)' } : {}),
      ...(tag ? { tag } : {}),
      ...(group ? { group } : {}),
      ...(group && total === 0 ? { hint: 'group matches the start of the host\'s group name as the rows\' group field shows it (e.g. Finance); hosts whose group is still null (details not read yet) never match' } : {}),
      ...await indexState(ctx),
      ...(tag ? await tagFreshness(inv.store) : {}),
    });
  },
});

function tagView(t: HostTag): Record<string, unknown> {
  return { id: t.id, name: t.name, type: t.type === null ? null : tagTypeLabel(t.type) };
}

/** The policy name the details lane stored (console or Public API shape), else null. */
function policyName(details: Record<string, unknown> | null): string | null {
  const p = details?.policy;
  if (p && typeof p === 'object') {
    const n = (p as Record<string, unknown>).name;
    if (typeof n === 'string' && n) return n;
  }
  return null;
}

const objOf = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null);
const boolOr = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);
const strOr = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

/**
 * The host's policy as the details lane stored it (no console call), or null without one. Console source
 * (getEntityInfo activePolicy): id, name, inheritedFrom (group name; null = assigned on the host itself or via a
 * rule; absent = not known), enforced (force inheritance), confirmed, lastModified, and assignedPolicy when the
 * assigned policy differs from the active one (likely a policy rule). Public API source (getManagedEndpointDetails policy): id, name, applied.
 */
export function policyInfo(details: Record<string, unknown> | null): Record<string, unknown> | null {
  const p = objOf(details?.policy);
  if (!p) return null;
  const out: Record<string, unknown> = { name: strOr(p.name), id: strOr(p.id) };
  // inheritedFrom: group name, null = not inherited (console record), absent = not known (Public API, older records)
  if ('inheritedFrom' in p) out.inheritedFrom = strOr(p.inheritedFrom);
  if (strOr(p.lastModified)) out.lastModified = p.lastModified;
  for (const k of ['enforced', 'confirmed', 'applied'] as const) if (typeof p[k] === 'boolean') out[k] = p[k];
  const assigned = objOf(details?.assignedPolicy);
  if (assigned && (strOr(assigned.name) || strOr(assigned.id))) out.assignedPolicy = { name: strOr(assigned.name), id: strOr(assigned.id) };
  return out;
}

function moduleState(installed: boolean | null, enabled: boolean | null): string {
  if (installed === false) return 'not installed';
  if (enabled === true) return 'on';
  if (enabled === false) return 'off';
  return 'unknown';
}

/**
 * What protection runs on the host, from the details lane (no console call), or null without it. Console source:
 * getEntityInfo endpoint.features, every module the console reports (edr = EDR sensor, atc = Advanced Threat
 * Control, sandbox = Sandbox Analyzer, firewall, deviceControl, networkMonitor, hyperDetect, ...) as on / off /
 * not installed, and liveSearch (endpoint specifics.hasLiveSearch). Public API source: `modules` as reported
 * (module: true / false). These are the host's module states, not the policy's settings.
 */
export function protectionInfo(details: Record<string, unknown> | null): Record<string, unknown> | null {
  if (!details) return null;
  const features = objOf(details.features);
  const modules = objOf(details.modules);
  const liveSearch = boolOr(details.hasLiveSearch);
  if (!features && !modules && liveSearch === null) return null;
  const out: Record<string, unknown> = { source: strOr(details.source) };
  if (features) {
    const m: Record<string, string> = {};
    for (const [k, v] of Object.entries(features).slice(0, 40)) {
      const o = objOf(v);
      if (o) m[k] = moduleState(boolOr(o.installed), boolOr(o.enabled));
    }
    out.modules = m;
  } else if (modules) {
    const m: Record<string, boolean | null> = {};
    for (const [k, v] of Object.entries(modules).slice(0, 40)) m[k] = boolOr(v);
    out.modules = m;
  }
  if (liveSearch !== null) out.liveSearch = liveSearch;
  return out;
}

/**
 * The facts an investigation needs about one host (no console call): identity, online / last seen, last user,
 * policy, tags, presence summary, dashboard and console links. null when the inventory does not hold the host.
 */
export async function hostFacts(ctx: ToolContext, ref: HostRef): Promise<Record<string, unknown> | null> {
  const inv = ctx.deps.inventory;
  if (!inv || !ref.protectedEntityId) return null;
  const full = await inv.store.getFull(ref.protectedEntityId);
  if (!full) return null;
  const presence = (await presenceFor(ctx, [full.protectedEntityId]))[full.protectedEntityId] ?? null;
  return {
    host: full.name, fqdn: full.fqdn, ip: full.ip, online: full.isOnline, lastSeen: full.lastSync, lastUser: full.lastUser,
    users: full.users.slice(0, 5), os: full.os, group: full.groupPath, policy: policyName(full.details), agentVersion: full.agentVersion,
    tags: full.tags.map(t => t.name).slice(0, 20), endpointId: full.endpointId,
    usualHours: presence?.usualHours ?? null, nextLikelyOnline: presence?.nextLikelyOnline ?? null,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(full.protectedEntityId)}`),
    consoleUrl: ctx.consoleHostUrl(full.protectedEntityId),
  };
}

/** Open incidents of the host (count + the newest 3) when a console session is there; never a login, never fatal. */
async function openIncidents(ctx: ToolContext, ref: HostRef): Promise<Record<string, unknown>> {
  const next = `list_incidents { host: "${ref.name}" }`;
  const inc = ctx.deps.incidents;
  if (!inc) return { count: null, reason: 'incident tools not wired', next };
  try {
    assertConsoleReady(inc.console);
    const r = await consoleCall('open incident count failed', () => hostIncidents(inc.port, ref, { limit: 3, link: ctx.consoleIncidentUrl }));
    return { count: r.count, ...(r.countIsLowerBound ? { countIsLowerBound: true } : {}), newest: r.items, next };
  } catch (e) {
    return { count: null, reason: e instanceof ToolError ? `${e.code}: ${e.message}` : 'console read failed', next };
  }
}

export const getHost = defineTool({
  name: 'get_host',
  title: 'Get one host',
  description: 'One host by name, FQDN, IP or endpoint id: online / last seen, users, OS, group, policy and where it comes from, '
    + 'protection modules (EDR sensor, ATC, Sandbox, firewall... on / off), tags, usual hours, open incidents, quarantined files, '
    + 'console activity this week.',
  input: z.object({
    host: z.string().min(1).max(512).describe('Host name, FQDN, IP or endpoint id.'),
  }),
  readOnly: true,
  role: 'user',
  handler: async (ctx, args) => {
    const inv = inventoryOf(ctx);
    const ref = await resolveHostRef(ctx, args.host);
    // Only an index row that holds the console endpoint id can answer list_risks { host }
    const riskEndpointId = consoleEndpointId(ref);
    const full = ref.protectedEntityId ? await inv.store.getFull(ref.protectedEntityId) : null;
    if (!full) throw new ToolError('host_not_found', `host "${args.host.trim()}" disappeared from the inventory; list_hosts { query } finds it again`, true);
    const [presence, incidents, quarantine, index, activity] = await Promise.all([
      presenceFor(ctx, [full.protectedEntityId]).then(p => p[full.protectedEntityId] ?? null),
      openIncidents(ctx, ref),
      quarantineForHost(ctx, ref.name, ref.endpointId, 30, 0, 'get_host'),
      indexState(ctx),
      hostActivitySummary(ctx, ref),
    ]);
    return {
      ...hostRow(ctx, full, presence),
      users: full.users.slice(0, 10),
      policy: policyName(full.details),
      policyInfo: policyInfo(full.details),
      protection: protectionInfo(full.details),
      managed: full.isManaged,
      firstSeenInIndex: full.firstSeen,
      lastSeenInIndex: full.lastSeen,
      tags: full.tags.map(tagView),
      details: compact(full.details, 4, 15, 300) ?? null,
      ...(full.detailsError ? { detailsError: full.detailsError } : {}),
      dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(full.protectedEntityId)}`),
      openIncidents: incidents,
      quarantine,
      ...(activity ? { consoleActivity: activity } : {}),
      // A pointer only (no console call here): the host's Risk management score and findings
      ...(ctx.deps.hunting && riskEndpointId ? { riskManagement: { next: `list_risks { host: "${riskEndpointId}" }` } } : {}),
      ...index,
    };
  },
});
