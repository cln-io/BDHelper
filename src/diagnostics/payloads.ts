/**
 * Request-shape builders, each a literal copy of a browser request captured in the HARs.
 * Keep these pure (no I/O) so tests can compare them to the captured payloads.
 */

export type ServiceName = 'CCORE' | 'CEPS' | 'CloudEndpoints' | 'Integration';
export type ServiceKind = 'model' | 'system';

export const ALLOWED_SERVICES: readonly ServiceName[] = ['CCORE', 'CEPS', 'CloudEndpoints', 'Integration'];
export const ALLOWED_KINDS: readonly ServiceKind[] = ['model', 'system'];

export interface RpcEnvelope {
  action: string;
  method: string;
  data: unknown;
  type: 'rpc';
  tid: number;
}

export function rpcPath(service: ServiceName, kind: ServiceKind): string {
  return `/webservice/${service}/${kind}`;
}

/** Body as the browser sends it (login.ndjson #42: `{"action","method","data":{},"type":"rpc","tid":4}`). */
export function rpcEnvelope(action: string, method: string, data: unknown, tid: number): RpcEnvelope {
  return { action, method, data: data ?? {}, type: 'rpc', tid };
}

/** `YYYY-MM-DDT00:00:00` / `YYYY-MM-DDT23:59:59` (UTC date part), the format used by every date filter in the HARs. */
export function dayStart(d: Date): string {
  return `${d.toISOString().slice(0, 10)}T00:00:00`;
}
export function dayEnd(d: Date): string {
  return `${d.toISOString().slice(0, 10)}T23:59:59`;
}
function daysBefore(d: Date, n: number): Date {
  return new Date(d.getTime() - n * 24 * 3600 * 1000);
}

/**
 * ProtectedEntitiesEPS.readRecordsNirvana on CEPS/model — browse_to_the_device #129:
 * {"page":1,"limit":100,"viewType":10,"nodeId":<root _id>,"additionalFilters":{"depth":1,"type":["computers","virtualMachines"],
 *  "managedNetworkV2":1,"unmanagedNetworkV2":1,"roleNetworkV2":["endpoint"]},"filter":[{"property":"name","value":"<HOST>"}],"paginationType":0}
 */
export function buildNirvanaPayload(nodeId: string, opts: { limit?: number; page?: number; name?: string } = {}): Record<string, unknown> {
  return {
    page: opts.page ?? 1,
    limit: opts.limit ?? 100,
    viewType: 10,
    nodeId,
    additionalFilters: {
      depth: 1,
      type: ['computers', 'virtualMachines'],
      managedNetworkV2: 1,
      unmanagedNetworkV2: 1,
      roleNetworkV2: ['endpoint'],
    },
    filter: opts.name !== undefined ? [{ property: 'name', value: opts.name }] : [],
    paginationType: 0,
  };
}

/**
 * UnifiedIncidents.readRecords on CCORE/model — README #136 / browse_incidents_use_all_filters_once #145:
 * {"page":1,"limit":100,"filter":[{"property":"status","value":[1,2,4,3]}, ...]}
 */
export function buildIncidentsPayload(status: number[], limit: number = 5, page: number = 1): Record<string, unknown> {
  return { page, limit, filter: [{ property: 'status', value: status }] };
}

/** XdrAlerts.getAlertsForIncident / XdrNodes.getNodesForIncident / XdrRisks.getXdrRisksSummary / EdrNodes.getNodesForIncident: `{incidentId}`. */
export function buildIncidentIdPayload(incidentId: string): Record<string, unknown> {
  return { incidentId };
}

/**
 * QuarantineEndpoints.readRecords on CloudEndpoints/model — retrieve_file_check_task_download_file #141 (30-day window):
 * {"page":1,"limit":100,"filter":[{"property":"quarantinedDate[min]","value":"2025-07-28T00:00:00"},
 *  {"property":"quarantinedDate[max]","value":"2025-08-27T23:59:59"}],"sort":"quarantinedDate","dir":"DESC"}
 */
export function buildQuarantinePayload(now: Date = new Date(), days: number = 30, limit: number = 100): Record<string, unknown> {
  return {
    page: 1,
    limit,
    filter: [
      { property: 'quarantinedDate[min]', value: dayStart(daysBefore(now, days)) },
      { property: 'quarantinedDate[max]', value: dayEnd(now) },
    ],
    sort: 'quarantinedDate',
    dir: 'DESC',
  };
}

/**
 * Tasks.readRecords on CloudEndpoints/model — retrieve_file_check_task_download_file #182 (7-day window):
 * {"page":1,"limit":100,"filter":[{"property":"startDate[min]","value":"2025-08-20T00:00:00"},
 *  {"property":"startDate[max]","value":"2025-08-27T23:59:59"}],"sort":"startDate","dir":"DESC"}
 */
export function buildTasksPayload(now: Date = new Date(), days: number = 7, limit: number = 100): Record<string, unknown> {
  return {
    page: 1,
    limit,
    filter: [
      { property: 'startDate[min]', value: dayStart(daysBefore(now, days)) },
      { property: 'startDate[max]', value: dayEnd(now) },
    ],
    sort: 'startDate',
    dir: 'DESC',
  };
}

/** Company.getCompanyCentralizedStorageLimit on CCORE/model — browse_to_network_open_shell... #255. */
export function buildStorageLimitPayload(companyId: string): Record<string, unknown> {
  return { companyId, profile: 'remoteAccess' };
}

// ---------------------------------------------------------------------------
// WebSocket (Socket.IO over /services-v2/) — remote_shell_via_chrome #0
// ---------------------------------------------------------------------------

export const WS_PATH = '/services-v2/';
export const HAR_TERMINAL_SIZE = { cols: 112, rows: 39 } as const;

/** Turn `https://wbs.example:443/` into the Socket.IO base and the literal wss URL the browser opens. */
export function resolveWsUrls(microservicesUrl: string): { base: string; wss: string; host: string } {
  const u = new URL(microservicesUrl);
  const host = u.hostname;
  const port = u.port && u.port !== '443' ? `:${u.port}` : '';
  return {
    base: `https://${host}${port}`,
    wss: `wss://${host}${port}${WS_PATH}?EIO=4&transport=websocket`,
    host,
  };
}

/** Frame `420["authenticate",{"jsonrpc":"2.0","id":<uuid>,"method":"GzConsoleAuthService/authenticate"}]` (sent with ack id). */
export function buildWsAuthenticate(id: string, csrfToken?: string | null): Record<string, unknown> {
  // Console v15670 (seen live 2026-11-16 in the browser's own socket): the frame carries the session's
  // csrfToken in `params`; without it the service answers GravityZoneNxError "Authentication failed" (code 23).
  // The 2025 captures had no `params` (older console), so it is only added when a token is known.
  return { jsonrpc: '2.0', id, method: 'GzConsoleAuthService/authenticate', ...(csrfToken ? { params: { csrfToken } } : {}) };
}

/** Frame `421["stream-start",{"method":"GzConsoleRemoteShell/startRemoteShell","payload":{"endpointId","authCode","size":{"cols":112,"rows":39}},"streamId":<uuid>}]`. */
export function buildStreamStart(
  endpointId: string,
  authCode: string,
  streamId: string,
  size: { cols: number; rows: number } = HAR_TERMINAL_SIZE
): Record<string, unknown> {
  return {
    method: 'GzConsoleRemoteShell/startRemoteShell',
    payload: { endpointId, authCode, size: { cols: size.cols, rows: size.rows } },
    streamId,
  };
}

/** Frame `42N["stream-message",{"payload":{"type":"data","data":{"encodedBuffer":"cA=="},"id":<uuid>},"streamId":<client uuid>}]`. */
export function buildKeystroke(text: string, streamId: string, id: string): Record<string, unknown> {
  return {
    payload: { type: 'data', data: { encodedBuffer: Buffer.from(text, 'utf8').toString('base64') }, id },
    streamId,
  };
}

/** Frame `42["stream-message",{"payload":{"type":"streamStop","streamStop":{"reason":1},"id"},"streamId"}]` (no ack id). */
export function buildStreamStop(streamId: string, id: string): Record<string, unknown> {
  return { payload: { type: 'streamStop', streamStop: { reason: 1 }, id }, streamId };
}

/** Split a command into the browser's one-character-per-frame chunks, followed by Enter (`\r`, base64 `DQ==`). */
export function commandToChunks(command: string, oneFrame: boolean = false): string[] {
  if (oneFrame) return [`${command}\r`];
  return [...Array.from(command), '\r'];
}
