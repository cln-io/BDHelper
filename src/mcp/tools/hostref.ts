/**
 * A host reference from the model (short name, FQDN, IP, endpoint id) → one inventory host, through the same
 * index lookup the REST / remote-shell resolver uses (InventoryStore.lookup: id, exact name or FQDN, IP, then
 * name prefixes). Several matches = ambiguous_host with the candidates; none = host_not_found with suggestions.
 * Without an inventory the reference is used as given (the console filters by label then).
 */
import type { InventoryHost } from '../../inventory/store.js';
import { ToolError, type ToolContext } from '../registry.js';

export interface HostRef {
  /** Host name as the console shows it (the index's name, else the reference as given). */
  name: string;
  fqdn: string | null;
  ip: string | null;
  endpointId: string | null;
  protectedEntityId: string | null;
  /** inventory = resolved in the local index; as_given = no inventory on this server. */
  source: 'inventory' | 'as_given';
  dashboardUrl: string | null;
  /** The host's page in the GravityZone console (from protectedEntityId), else null. */
  consoleUrl: string | null;
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/** Lower-cased labels the console may use for the host in incident entities (name, short name, FQDN, IP). */
export function hostLabels(h: HostRef): string[] {
  const out = new Set<string>();
  for (const v of [h.name, h.name.split('.')[0], h.fqdn, h.fqdn?.split('.')[0], h.ip]) if (v) out.add(v.toLowerCase());
  return [...out];
}

function toRef(ctx: ToolContext, h: InventoryHost): HostRef {
  return {
    name: h.name, fqdn: h.fqdn, ip: h.ip, endpointId: h.endpointId || null, protectedEntityId: h.protectedEntityId,
    source: 'inventory', dashboardUrl: ctx.dashboardUrl(`/dashboard/hosts/${encodeURIComponent(h.protectedEntityId)}`),
    consoleUrl: ctx.consoleHostUrl(h.protectedEntityId),
  };
}

const candidate = (h: InventoryHost) => ({ name: h.name, fqdn: h.fqdn, ip: h.ip, endpointId: h.endpointId, group: h.groupPath });

export async function resolveHostRef(ctx: ToolContext, raw: string): Promise<HostRef> {
  const ref = raw.trim();
  if (!ref) throw new ToolError('invalid_argument', 'hostname is empty', false);
  const inv = ctx.deps.inventory;
  if (!inv) {
    return { name: ref, fqdn: ref.includes('.') && !IPV4.test(ref) ? ref : null, ip: IPV4.test(ref) ? ref : null, endpointId: null, protectedEntityId: null, source: 'as_given', dashboardUrl: null, consoleUrl: null };
  }
  let found = await inv.store.lookup(ref);
  let pick = found.byId.length ? found.byId : found.exact.length ? found.exact : found.ip;
  // An FQDN whose host carries no FQDN in the index: its short name
  if (pick.length === 0 && ref.includes('.') && !IPV4.test(ref)) {
    const short = await inv.store.lookup(ref.split('.')[0]);
    // Only hosts without a known FQDN: ws.lab must not resolve to the host ws.corp
    const same = short.exact.filter(h => !h.fqdn || h.fqdn.toLowerCase() === ref.toLowerCase());
    if (same.length) { found = short; pick = same; }
  }
  if (pick.length > 1) {
    throw new ToolError('ambiguous_host', `${pick.length} hosts match "${ref}"`, false, {
      candidates: pick.slice(0, 10).map(candidate),
      hint: 'call again with host set to the endpointId (or the FQDN) of one candidate',
    });
  }
  if (pick.length === 0) {
    const suggestions = found.prefix.slice(0, 5).map(candidate);
    throw new ToolError('host_not_found', `no host "${ref}" in the inventory`, false, {
      suggestions,
      hint: suggestions.length ? 'call again with one of the suggested names' : 'list_hosts { query: "<part of the name>" } finds the right name',
    });
  }
  return toRef(ctx, pick[0]);
}
