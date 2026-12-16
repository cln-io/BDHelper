/**
 * Incident summary shared by the MCP tool summarize_incidents (src/mcp/tools/summary.ts) and the daily SOC digest
 * mail (src/notify/digest-build.ts): one pass over incident records into counts by status, severity band and type,
 * the hosts and alert names seen most, the newest critical incidents and the most severe one.
 *
 * Pure (no console call, no login): the caller reads the records (scanIncidents, the list_incidents scan) and passes
 * the link builder. The output shape is summarize_incidents' answer and must not change with the digest's needs.
 */
import type { IncidentRecord } from '../types/index.js';
import type { IncidentPort } from '../mcp/deps.js';
import { statusNames, closedStatusCodes, severityOf, clip, sortIncidents } from '../mcp/tools/incidents.js';

/** Console pages of 100 summarize_incidents reads at most (a week of a busy console fits; more is a lower bound). */
export const SUMMARY_SCAN_MAX_PAGES = 10;
/** Display lengths: ten rows of each list stay far inside the budget even with multi-byte names. */
export const HOST_CHARS = 100;
export const NAME_CHARS = 120;
/** Alert names of one incident that are counted (the console's distinct list; a bound against a runaway answer). */
const MAX_ALERT_NAMES = 500;

/** The count map sorted high to low, the first `n` as rows. */
function top<V extends { count: number }>(m: Map<string, V>, n: number): V[] {
  return [...m.values()].sort((a, b) => b.count - a.count).slice(0, n);
}

/** The newest-created first (the console's order is not documented, so it is sorted here). */
export const byCreatedDesc = (a: IncidentRecord, b: IncidentRecord): number => {
  const ta = Date.parse(String(a.created ?? '')); const tb = Date.parse(String(b.created ?? ''));
  return (Number.isFinite(tb) ? tb : -Infinity) - (Number.isFinite(ta) ? ta : -Infinity) || (Number(b.number) || 0) - (Number(a.number) || 0);
};

/** The local inventory's lookup (InventoryStore.lookup): only the endpoint-id matches are used. */
export type HostIdLookup = (endpointId: string) => Promise<{ byId: Array<{ protectedEntityId: string }> }>;

/**
 * A host's dashboard and console pages from the local inventory by endpoint id (no console call; links are extras).
 * One exact endpoint-id match only; a lookup failure is reported through `warn` and answers no links.
 */
export async function hostLinksFor(
  lookup: HostIdLookup | null | undefined,
  endpointId: string | null,
  urls: { dashboardUrl: (path: string) => string | null; consoleHostUrl: (protectedEntityId: unknown) => string | null },
  warn: (message: string) => void,
): Promise<{ dashboardUrl: string | null; consoleUrl: string | null }> {
  const none = { dashboardUrl: null, consoleUrl: null };
  if (!endpointId || !lookup) return none;
  try {
    const found = await lookup(endpointId);
    if (found.byId.length !== 1) return none;
    const pe = found.byId[0].protectedEntityId;
    return { dashboardUrl: urls.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(pe)}`), consoleUrl: urls.consoleHostUrl(pe) };
  } catch (e) {
    warn(e instanceof Error ? e.message : String(e));
    return none;
  }
}

export function summarizeRecords(rows: IncidentRecord[], port: IncidentPort, topN: number, link: (id: unknown) => string | null) {
  const names = statusNames(port);
  const closed = closedStatusCodes(port);
  const byStatus: Record<string, number> = {};
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  const byType: Record<string, number> = { endpoint: 0, organization: 0 };
  const hosts = new Map<string, { host: string; endpointId: string | null; count: number; open: number; maxScore: number | null }>();
  const alerts = new Map<string, { name: string; count: number }>();
  let unassignedOpen = 0;
  let open = 0;
  for (const r of rows) {
    const status = names.get(r.status) ?? `code_${r.status}`;
    byStatus[status] = (byStatus[status] ?? 0) + 1;
    const isOpen = !closed.has(r.status);
    if (isOpen) { open++; if (!r.assignedUser?.id) unassignedOpen++; }
    bySeverity[severityOf(r.score) ?? 'unknown']++;
    const kind = port.incidentKind(r.type);
    const typeKey = kind === 'xdr' ? 'organization' : kind === 'edr' ? 'endpoint' : 'other';
    byType[typeKey] = (byType[typeKey] ?? 0) + 1;
    const ep = r.specifics?.endpoint;
    if (ep?.name || ep?.id) {
      const key = ep.id ? `id:${ep.id}` : `name:${String(ep.name).toLowerCase()}`;
      const h = hosts.get(key) ?? { host: clip(ep.name ?? ep.id, HOST_CHARS), endpointId: ep.id ?? null, count: 0, open: 0, maxScore: null };
      h.count++;
      if (isOpen) h.open++;
      if (typeof r.score === 'number' && (h.maxScore === null || r.score > h.maxScore)) h.maxScore = r.score;
      hosts.set(key, h);
    }
    // Counted by the full name (clipped for display only), every name of the incident once
    const seen = new Set<string>();
    for (const n of Array.isArray(r.specifics?.distinctAlertNames) ? r.specifics.distinctAlertNames.slice(0, MAX_ALERT_NAMES) : []) {
      const full = String(n ?? '');
      if (!full || seen.has(full)) continue;
      seen.add(full);
      const a = alerts.get(full) ?? { name: clip(full, NAME_CHARS), count: 0 };
      a.count++;
      alerts.set(full, a);
    }
  }
  const critical = rows.filter(r => severityOf(r.score) === 'critical').sort(byCreatedDesc).slice(0, topN).map(r => ({
    number: r.number, consoleUrl: link(r._id), status: names.get(r.status) ?? null, score: r.score ?? null,
    kind: port.incidentKind(r.type), host: r.specifics?.endpoint?.name ? clip(r.specifics.endpoint.name, HOST_CHARS) : null,
    created: r.created ?? null, alertNames: Array.isArray(r.specifics?.distinctAlertNames) ? r.specifics.distinctAlertNames.slice(0, 3).map(n => clip(n, NAME_CHARS)) : [],
  }));
  // Most severe first when there is no critical one: the one incident to look at
  const mostSevere = sortIncidents(rows, 'severity')[0];
  return {
    total: rows.length, open, unassignedOpen, byStatus, bySeverity, byType,
    topHosts: top(hosts, topN).map(h => ({ ...h, maxSeverity: severityOf(h.maxScore) })),
    topAlertNames: top(alerts, topN),
    newestCritical: critical,
    mostSevere: mostSevere ? {
      number: mostSevere.number, consoleUrl: link(mostSevere._id), status: names.get(mostSevere.status) ?? null,
      severity: severityOf(mostSevere.score), score: mostSevere.score ?? null, host: mostSevere.specifics?.endpoint?.name ? clip(mostSevere.specifics.endpoint.name, HOST_CHARS) : null,
      created: mostSevere.created ?? null,
    } : null,
  };
}

export type IncidentSummary = ReturnType<typeof summarizeRecords>;
