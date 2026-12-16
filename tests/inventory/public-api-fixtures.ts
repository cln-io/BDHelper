/**
 * GravityZone Public API payloads in the documented shapes (support articles 77209-128483
 * getEndpointsList, getManagedEndpointDetails, getNetworkInventoryItems; field sets as
 * the documented endpoint list / details / inventory item shapes).
 * Ids, names and addresses are invented.
 */
import type { ApiHttpRequest, ApiHttpResponse, GzEndpointDetails, GzEndpointListItem, GzInventoryItem, GzPage } from '../../src/inventory/public-api-client.js';

export const ENDPOINT_LIST_ITEM: GzEndpointListItem = {
  id: '5d3a7a1fbd4c5b0a8c1e2f01',
  name: 'WKS-0001',
  label: 'Finance laptop',
  fqdn: 'wks-0001.corp.example',
  groupId: '5d3a7a1fbd4c5b0a8c1e0001',
  isManaged: true,
  machineType: 1,
  operatingSystemVersion: 'Windows 11 Enterprise',
  ip: '10.20.30.40',
  macs: ['00:11:22:33:44:55'],
  ssid: '',
  managedWithBest: true,
  policy: { id: '5d3a7a1fbd4c5b0a8c1e0p01', name: 'Default policy', applied: true },
};

/** Recursive computers listing item with the endpoint fields nested under `details`. */
export const INVENTORY_ITEM_NESTED: GzInventoryItem = {
  id: '5d3a7a1fbd4c5b0a8c1e2f02',
  name: 'SRV-DB-01',
  type: 5,
  parentId: '5d3a7a1fbd4c5b0a8c1e0002',
  companyId: '5d3a7a1fbd4c5b0a8c1ec001',
  details: {
    label: '',
    fqdn: 'SRV-DB-01.corp.example',
    groupId: '5d3a7a1fbd4c5b0a8c1e0002',
    isManaged: true,
    machineType: 2,
    operatingSystemVersion: 'Ubuntu 22.04.4 LTS',
    ip: '10.20.31.5',
    macs: ['00:11:22:33:44:66'],
    managedWithBest: true,
  },
};

export const MANAGED_ENDPOINT_DETAILS: GzEndpointDetails = {
  id: '5d3a7a1fbd4c5b0a8c1e2f01',
  name: 'WKS-0001',
  companyId: '5d3a7a1fbd4c5b0a8c1ec001',
  operatingSystem: 'Windows 11 Enterprise 23H2',
  state: 1,
  ip: '10.20.30.41',
  lastSeen: '2026-11-05T09:12:33',
  machineType: 1,
  agent: {
    engineVersion: '7.98123',
    lastUpdate: '2026-11-05T08:00:00',
    licensed: 1,
    productOutdated: false,
    productVersion: '7.9.12.345',
    signatureOutdated: false,
    type: 3,
  },
  group: { id: '5d3a7a1fbd4c5b0a8c1e0001', name: 'Finance' },
  malwareStatus: { detection: false, infected: false },
  policy: { id: '5d3a7a1fbd4c5b0a8c1e0p01', name: 'Default policy', applied: true },
  modules: { antimalware: true, firewall: false, advancedThreatControl: true },
  label: 'Finance laptop',
  lastLoggedUsers: ['CORP\\jdoe', 'jane.smith@corp.example'],
  managedWithBest: true,
};

export function page<T>(items: T[], pageNo: number, perPage: number, total: number): GzPage<T> {
  return { total, page: pageNo, perPage, pagesCount: Math.max(1, Math.ceil(total / perPage)), items };
}

export function rpcOk(result: unknown): ApiHttpResponse {
  return { status: 200, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ jsonrpc: '2.0', id: 'x', result }) };
}

export function rpcError(code: number, message: string): ApiHttpResponse {
  return { status: 200, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ jsonrpc: '2.0', id: 'x', error: { code, message, data: { details: 'invalid parameter' } } }) };
}

export function http(status: number, headers: Record<string, string> = {}): ApiHttpResponse {
  return { status, headers, bodyText: '' };
}

/** Parsed JSON-RPC request of a recorded call. */
export function rpcOf(req: ApiHttpRequest): { method: string; params: Record<string, unknown>; jsonrpc: string; id: string } {
  return JSON.parse(req.body);
}

/** A whole fleet of recursive-listing items (flattened shape). */
export function fleet(n: number, prefix = 'HOST'): GzInventoryItem[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `${prefix.toLowerCase()}-${String(i).padStart(4, '0')}-id`,
    name: `${prefix}-${String(i).padStart(4, '0')}`,
    type: 5,
    fqdn: `${prefix.toLowerCase()}-${i}.corp.example`,
    ip: `10.1.${Math.floor(i / 250)}.${i % 250}`,
    isManaged: true,
    operatingSystemVersion: 'Windows 10 Pro',
  }));
}
