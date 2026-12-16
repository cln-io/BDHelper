
// HAR-Validated Configuration with Environment Variables
export interface BitdefenderConfig {
  baseUrl: string;
  wsUrl?: string; // Optional - will be discovered dynamically if not provided
  username: string;
  password: string; // Will be base64 decoded from env
  mfaSeed: string;  // TOTP seed for auto-generating 2FA codes
  debug?: DebugConfig; // Optional debug configuration
  plaintextLogin?: boolean; // Escape hatch: send unencrypted credentials (defaults to BITDEFENDER_PLAINTEXT_LOGIN=true)
  tlsInsecure?: boolean; // Accept invalid console certificates (defaults to BITDEFENDER_TLS_INSECURE=true)
}

// Debug Configuration for HAR-level logging
export interface DebugConfig {
  harStyleLogging?: boolean;    // Full HAR-style request/response logging
  logHeaders?: boolean;         // Complete header logging
  logBodies?: boolean;          // Request/response body logging
  logTiming?: boolean;          // Performance timing metrics
  logWebSocketMessages?: boolean; // WebSocket message logging
  logCookies?: boolean;         // Cookie management logging
  maxBodyLogSize?: number;      // Maximum body size to log (default: 10000)
  logLevel?: 'none' | 'error' | 'info' | 'debug' | 'trace'; // Logging level
}

// Three-state answer of SecurityManager.getUserInfo: result:null / exception code 9 / user object
export type SessionProbeState = 'none' | 'pending2fa' | 'ok';

// User object returned by authenticate / submitTwoFactorCode / getUserInfo (only the fields we use)
export interface AuthenticatedUser {
  userName?: string;
  csrfToken?: string;
  profile?: { sessionTimeout?: number; [key: string]: any };
  [key: string]: any;
}

export interface SessionProfile {
  userName?: string;
  sessionTimeout?: number; // minutes (profile.sessionTimeout, 1440 in HAR)
  companyId?: string; // getUserInfo result.company.id (the companyId of Logs.readRecords)
  companyName?: string | null; // getUserInfo result.company.name (Live Search targetFilters.companyName); null = asked, none
}

// HAR-Validated Session Data
export interface SessionData {
  phpsessid: string;
  deviceId: string;
  csrfToken: string; // 40-character hex
  discoveredWsUrl?: string; // Dynamically discovered WebSocket URL
}

// HAR-Validated Remote Shell Session
export interface RemoteShellSession {
  streamId: string;        // client-generated uuid sent in stream-start (used on stream-message)
  serverStreamId: string;  // server-composed "<socket.id>-<uuid>" from the stream-start ack (used by prepareDownloadingProcess)
  socket: import('socket.io-client').Socket; // Socket.IO client
  endpointId: string;
}

// HAR-Style Request/Response Logging Interface
export interface HARRequestResponse {
  timestamp: string;
  requestId: number;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody?: string;
  requestSize: number;
  responseStatus: number;
  responseStatusText: string;
  responseHeaders: Record<string, string>;
  responseBody: string;
  responseSize: number;
  timings: {
    total: number;
    dns?: number;
    connect?: number;
    send?: number;
    wait?: number;
    receive?: number;
  };
  error?: {
    type: string;
    message: string;
    stack?: string;
  };
  sessionContext: {
    hasPhpSessionId: boolean;
    hasCsrfToken: boolean;
    hasDeviceId: boolean;
    authenticated: boolean;
  };
}

export interface APIResponse<T = any> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}

export interface PaginationMeta {
  // Numeric navigation
  previous: number | null;
  next: number | null;
  // URL templates with abstracted base
  current_page?: string | null;
  previous_page?: string | null;
  next_page?: string | null;
  per_page?: number;
  pages?: number; // total pages
  count?: number; // total records
}

export interface RPCRequest {
  action: string;
  method: string;
  data: any;
  type: 'rpc';
  tid: number;
}

export interface RPCResponse<T = any> {
  type: 'rpc';
  tid: number;
  action: string;
  method: string;
  result?: T; // null is a normal success value for several RPCs (validateRetrieveAction, getLoginFormCaptcha, ...)
  /** @deprecated The console never sends this field; failures arrive as {type:"exception"} and are thrown as RPCException. */
  error?: never;
}

// HAR-validated error envelope, e.g. {type:"exception",tid:8,message:"",code:9,exceptionType:"Exceptions\\WaitingForTwoFactorAuthenticationConfirmation"}
export interface RPCExceptionResponse {
  type: 'exception';
  tid: number;
  message: string;
  code?: number;
  exceptionType?: string;
  action?: string;
  method?: string;
}

export function isRPCExceptionResponse(value: unknown): value is RPCExceptionResponse {
  return typeof value === 'object' && value !== null && (value as { type?: unknown }).type === 'exception';
}

// Code 9 / WaitingForTwoFactorAuthenticationConfirmation: password accepted, TOTP still required (login#44, browse_to_network#60)
export const RPC_EXCEPTION_CODE_2FA_PENDING = 9;

// Exception types / messages that mean the session or CSRF token is no longer valid.
// No HAR captures an expired session, so these are deliberately broad but only applied to structured exceptions.
const SESSION_EXCEPTION_TYPE_PATTERN = /csrf|session|notlogged|notauthenticated|unauthori[sz]ed|twofactor/i;
const SESSION_EXCEPTION_MESSAGE_PATTERN = /invalid csrf token|csrf token not set|session expired|not authenticated|unauthori[sz]ed/i;

export class RPCException extends Error {
  readonly code?: number;
  readonly exceptionType?: string;
  readonly rpcMessage: string;
  readonly tid?: number;
  readonly rpc?: string;

  constructor(response: RPCExceptionResponse, rpc?: string) {
    const label = response.exceptionType || (response.code !== undefined ? `code ${response.code}` : 'unknown exception');
    super(`RPC exception${rpc ? ` in ${rpc}` : ''}: ${label}${response.message ? ` - ${response.message}` : ''}`);
    this.name = 'RPCException';
    this.code = response.code;
    this.exceptionType = response.exceptionType;
    this.rpcMessage = response.message || '';
    this.tid = response.tid;
    this.rpc = rpc;
  }

  get isTwoFactorPending(): boolean {
    return this.code === RPC_EXCEPTION_CODE_2FA_PENDING ||
      (this.exceptionType ?? '').includes('WaitingForTwoFactorAuthenticationConfirmation');
  }

  // True when the exception indicates the session/CSRF token is invalid and a re-login may help
  get isSessionError(): boolean {
    return this.isTwoFactorPending ||
      SESSION_EXCEPTION_TYPE_PATTERN.test(this.exceptionType ?? '') ||
      SESSION_EXCEPTION_MESSAGE_PATTERN.test(this.rpcMessage);
  }
}

// HAR-validated: UnifiedIncidents.readRecords row (CCORE/model).
// type 1 = XDR (organization) incident, type 2 = EDR (endpoint) incident.
export interface IncidentRecord {
  _id: string;                   // Backend MongoDB ID (used by every detail RPC as incidentId)
  number: number;                // Incident number shown to analysts in the console
  status: number;                // 1=open, 2=investigating, 3/4 see INCIDENT_STATUS_MAP
  priority: number;
  score?: number;                // 0-100
  type: number;                  // 1 = XDR, 2 = EDR
  created: string;
  lastUpdated: string;
  assignedUser: { id: string | null; companyId: string | null };
  company: { _id: string; name: string };
  alerts?: number;               // alert count
  entities?: any[];
  mitreTags?: any[];
  insightId?: string;
  resources?: any[];
  specifics?: {
    endpoint?: { id: string; operatingSystem?: number; name: string };
    distinctAlertNames?: string[];
    [key: string]: any;
  };
  [key: string]: any;
}

// XdrAlerts.getAlertsForIncident → {alerts, groups}
export interface IncidentAlert {
  _id: string;
  incidentId: string;
  uid?: number;
  type?: number;
  name?: string;
  [key: string]: any;
}

export interface XdrAlertsResult {
  alerts: IncidentAlert[];
  groups: any[];
}

// XdrNodes.getNodesForIncident → {nodes, groups, transitions}; EdrNodes.getNodesForIncident → {data}
export interface IncidentNode {
  _id: string;
  incidentId: string;
  type?: number;
  company?: { id: string };
  [key: string]: any;
}

export interface XdrNodesResult {
  nodes: IncidentNode[];
  groups: any[];
  transitions: any[];
}

// EdrNotes / XdrNotes.readNotes {incidentId} → [{_id, text, incidentId, user: {_id, name, company}, created, lastUpdated}],
// as IncidentHelpers.getIncidentNotes returns it (the author's name only)
export interface IncidentNote {
  id: string | null;
  text: string;
  author: string | null;
  created: string | null;
  updated: string | null;
}

// EdrEvents.readRecordsByIncidentIds → {total, data}
export interface EdrEvent {
  _id: string;
  type: number;                  // 184 / 185 seen in HAR
  incidentId: string;
  companyId: string;
  created: string;
  [key: string]: any;
}

// XdrRisks.getXdrRisksSummary {incidentId} → {rootCause, riskManagement, cloudSecurity}
export interface XDRRisksSummary {
  rootCause: any[];
  riskManagement: any[];
  cloudSecurity: { errorCode?: number; [key: string]: any };
  [key: string]: any;
}

// XdrResponseActions.getResponseActions / EdrResponseActions.readRecords rows
export interface ResponseAction {
  _id?: string;
  status?: number;
  type?: number;
  [key: string]: any;
}

// GET /api/incidents query (server side filters only; all HAR-validated except number)
export interface IncidentFilter {
  page?: number;
  limit?: number;
  status?: string;               // open,investigating,closed,false_positive,all (comma separated)
  type?: string;                 // xdr | edr | all
  assignee?: string;             // me | unassigned | <user id>
  host?: string;                 // entity label (hostname / IP)
  search?: string;               // searchFields.values.alerts
}

// HAR-validated: ProtectedEntitiesEPS.readRecordsNirvana row (CEPS/model), also
// ProtectedEntities.getEntityInfo().protectedEntity. type 260 = computer.
export interface ProtectedEntityRecord {
  _id: string;                   // Protected entity id (input of getEntityInfo)
  name: string;
  upperName?: string;
  type: number;
  parentId?: string;
  path?: string;
  company?: { id: string; name: string };
  specifics: {
    endpointId: string;          // Endpoint id (remote shell, quarantine, tasks)
    fqdn?: string;
    dnsHostName?: string;
    ip?: string;
    macs?: string[];
    operatingSystem?: number;
    operatingSystemVersion?: string;
    isOnline?: boolean;
    lastSync?: string;
    powerState?: number;
    hasRemoteAccess?: boolean;
    isManaged?: boolean;
    /** Ids of the GravityZone tags on this host (custom and automatic; tags captures). */
    gzTagIds?: string[];
    /** The same tags with their names ({id, name}). */
    gzTags?: Array<{ id?: string; name?: string }>;
    [key: string]: any;
  };
  assignedPolicy?: any;
  activePolicy?: any;
  hasSecurityIssues?: boolean;
  [key: string]: any;
}

// HAR-validated: ProtectedEntitiesEPS.getNodeChildrenNirvana row (groups: 257 AD, 258 custom, 272 excluded)
export interface NetworkGroupNode {
  _id: string;
  name: string;
  type: number;
  parentId?: string;
  path?: string;
  company?: { id: string; name: string };
  hasSecurityIssues?: boolean;
  [key: string]: any;
}

export interface NodeChildrenResult {
  data: NetworkGroupNode[];
  page: number;
  hasMoreChildNodes: boolean;
  realNode?: { id: string; type: number; [key: string]: any };
}

// GET /api/networks query → ProtectedEntitiesEPS.readRecordsNirvana additionalFilters
export interface NetworkFilter {
  page?: number;
  limit?: number;
  nodeId?: string;
  search?: string;
  type?: string[];               // computers | virtualMachines (HAR additionalFilters.type)
  managementStatus?: string[];   // managedNetworkV2 | unmanagedNetworkV2
  roleNetworkV2?: string[];      // endpoint | ...
}

export interface RemoteSessionAuth {
  resourceId: string;
  fromLocation: number;
  authorized: boolean;
}

// HAR-validated: ProtectedEntities.getProtectedEntityDetailsByEndpointId {endpointId}
// No online / lastSeen / fqdn here: use DeviceSummary (readRecordsNirvana specifics) for that.
export interface EndpointDetails {
  _id: string; // Protected Entity ID (device management)
  endpointId: string; // Endpoint ID (remote access operations)
  companyId: string;
  name: string;
  operatingSystem: number;
  ip: string;
  label?: string | null;
  ma: {
    company: boolean;
    endpoint: boolean;
  };
  features: {
    remoteAccess: boolean;
  };
  isManaged: boolean;
  collectInvestigationPackage?: boolean | null;
  [key: string]: any;
}

// HAR-validated: ProtectedEntities.getEntityInfo {protectedEntityId} result
export interface EntityInfoResult {
  protectedEntity: ProtectedEntityRecord;
  group?: any;
  companyMAStatus?: any;
  endpoint?: { _id: string; companyId?: string; hardwareId?: string; [key: string]: any };
  [key: string]: any;
}

export interface ShellCommandResponse {
  command: string;
  output: string;
  exitCode?: number;
  executionTime: number;
  success: boolean;
  error?: string;
  promptDetected?: boolean; // true if the shell prompt was seen after the command (normal completion)
  timedOut?: boolean;       // true if collection stopped on idle/overall timeout (output may be partial)
  truncated?: boolean;      // true if output exceeded SHELL_MAX_OUTPUT_BYTES
}

// Upload = POST /storage/remoteAccess; with metadata {streamId, path} the console pushes the file to the
// endpoint, which answers with the remoteAccessDownloadFinished stream frame.
export interface FileUploadResponse {
  success: boolean;            // true = stored in console storage; endpointDelivered says whether the endpoint wrote it
  status?: 'stored_in_console' | 'delivered';
  endpointDelivered?: boolean; // remoteAccessDownloadFinished reported every item with errorCode 0
  deliveredTo?: string[];      // items[].to of the finished frame
  permanent?: boolean;         // retrying cannot help (refused folder, file exists, ...)
  fileId?: string;             // console storage id (files[0].id)
  url?: string;                // console storage url (files[0].url)
  endpointPush?: 'no_destination' | 'not_confirmed';
  fileName: string;
  fileSize: number;
  uploadTime: number;
  destinationPath?: string;    // endpoint folder the file was pushed to (metadata.path)
  error?: string;
}

// HAR #120 response entry of POST /storage/remoteAccess
export interface RemoteAccessStorageUpload {
  success: boolean;
  fileId: string;
  url: string;
  name: string;
}

export interface FileDownloadResponse {
  success: boolean;
  fileName: string;
  fileSize: number;
  fileContent: Buffer;
  downloadTime: number;
  error?: string;
  contentType?: string;              // 'application/zip' for the storage flow, 'application/octet-stream' for the shell fallback
  method?: 'storage' | 'shell';      // storage = prepareDownloadingProcess + GET /storage/remoteAccess/<id>
  storageId?: string;
  sha256?: string;                   // of fileContent (console job log)
  precheckCommand?: string;          // the existence check as typed (console job log; path per JOB_LOG_PATHS)
  waitEvents?: string[];             // event names received while waiting for the download-ready notification
  permanent?: boolean;               // retrying cannot help (validateDownloadPath / packing error codes)
}

// Ack of stream-start: 431[{"success":true,"streamId":"<socket.id>-<client uuid>"}]
export interface StreamStartAck {
  success: boolean;
  streamId?: string;
}

// Ack of authenticate: 430[{"jsonrpc":"2.0","id":<uuid>,"result":{"success":true}}]
export interface WebSocketAuthAck {
  jsonrpc?: '2.0';
  id?: string;
  result?: { success?: boolean };
}

// HAR-Validated: Keystrokes are just base64 encoded characters
// No need for hardcoded mappings - encode on the fly

// HAR-Validated Terminal Size
export const HAR_VALIDATED_TERMINAL_SIZE = {
  cols: 112,
  rows: 39
} as const;

// Session Expiration Error Class
export class SessionExpiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SessionExpiredError';
  }
}

// Job Queue Types (generic SQLite-backed queue, one row per job, `kind` selects the executor)
export type JobKind = 'file_retrieval' | 'file_upload';

/**
 * - completed:          work finished end-to-end (retrieval: bytes stored; upload: endpoint confirmed delivery)
 * - stored_in_console:  upload reached GravityZone console storage, endpoint delivery not confirmed
 * - cancelled:          cancelled by a user; a running attempt cannot overwrite this
 */
export type JobStatus = 'pending' | 'processing' | 'completed' | 'stored_in_console' | 'failed' | 'expired' | 'cancelled';

export interface QueueJob<P = Record<string, unknown>, R = Record<string, unknown>> {
  id: string;                    // UUID job identifier
  kind: JobKind;
  deviceId: string;              // Device reference as submitted (protected entity id or endpoint id)
  endpointId?: string;           // Endpoint ID resolved once at submit (or on the first attempt)
  requestedBy: string;
  webhookUrl?: string;
  status: JobStatus;
  attempts: number;
  maxAttempts: number;
  createdAt: Date;
  lastAttempt?: Date;
  nextAttempt: Date;
  expiresAt: Date;
  completedAt?: Date;
  claimedAt?: Date;
  payload: P;                    // kind-specific input (JSON column)
  result?: R;                    // kind-specific output (JSON column)
  error?: string;
  contentSize?: number;          // size of the BLOB column (retrieval: downloaded bytes, upload: input bytes)
  content?: Buffer;              // only loaded on explicit request (getJob(id, { includeContent: true }))
  contentEvictedAt?: Date;       // content dropped by the storage policy (row and metadata kept)
  evictReason?: 'quota' | 'retention' | 'manual';
  lastDownloadAt?: Date;
}

export interface FileRetrievalPayload {
  filePath: string;
  protectedEntityId?: string;
  hostname?: string;             // host name as resolved (console log lines only)
  downloadTimeouts?: number;     // consecutive "download-ready not received" attempts while the host was online
}

export interface FileRetrievalResult {
  fileName: string;              // what the analyst gets: "<base>.zip" for the console archive
  fileSize: number;
  contentType?: string;          // 'application/zip' for the storage flow
}

export interface FileUploadPayload {
  fileName: string;
  destinationPath?: string;
  protectedEntityId?: string;
  hostname?: string;             // host name as resolved (console log lines only)
}

export interface FileUploadResult {
  fileId?: string;               // console storage id returned by the orchestrator (if any)
  fileSize: number;
  endpointDelivered: boolean;    // true only if the orchestrator reported delivery on the endpoint
}

export type FileRetrievalJob = QueueJob<FileRetrievalPayload, FileRetrievalResult>;
export type FileUploadJob = QueueJob<FileUploadPayload, FileUploadResult>;

export interface QueueJobRequest {
  deviceId: string;
  filePath: string;
  requestedBy: string;
  webhookUrl?: string;
  maxAttempts?: number;          // Default: every attempt that fits in the expiry window (clamped to it when given)
  expiresInDays?: number;        // Default: QUEUE_EXPIRES_IN_DAYS (14)
}

export interface UploadQueueJobRequest {
  deviceId: string;
  fileName: string;
  fileContent: string;           // Base64 encoded
  requestedBy: string;
  destinationPath?: string;
  webhookUrl?: string;
  maxAttempts?: number;
  expiresInDays?: number;
}

export interface QueueJobResponse {
  jobId: string;
  status: string;
  message: string;
  expiresAt?: string;
  poll?: string;
}

export interface QueueStats {
  totalJobs: number;
  pendingJobs: number;
  processingJobs: number;
  completedJobs: number;
  storedInConsoleJobs: number;
  failedJobs: number;
  expiredJobs: number;
  cancelledJobs: number;
  averageCompletionTime: number; // milliseconds
  successRate: number;           // percentage of finished jobs that succeeded
}

export interface WebhookPayload {
  jobId: string;
  kind: JobKind;
  status: JobStatus;
  deviceId: string;
  endpointId?: string;
  requestedBy: string;
  attempts: number;
  completedAt?: Date;
  filePath?: string;
  fileName?: string;
  fileSize?: number;
  fileContent?: string;          // Base64 (retrieval only, omitted above WEBHOOK_MAX_CONTENT_BYTES)
  fileId?: string;               // upload only
  error?: string;
}
// Device resolution (src/server/device-resolver.ts). Every field comes from
// readRecordsNirvana / getEntityInfo `specifics`.
export interface DeviceSummary {
  protectedEntityId: string;
  endpointId: string;
  name: string;
  fqdn: string | null;
  ip: string | null;
  os: string | null;             // specifics.operatingSystemVersion
  isOnline: boolean | null;      // null when the record carries no isOnline flag
  lastSync: string | null;
  powerState: number | null;
  remoteAccessCapable: boolean | null; // specifics.hasRemoteAccess
}

// 'ip' only from the hostname index (src/inventory), never from the live name search
export type DeviceMatchType = 'endpointId' | 'protectedEntityId' | 'exact' | 'prefix' | 'ip';

export interface ResolvedDevice extends DeviceSummary {
  matchedBy: DeviceMatchType;
  /**
   * index = answered by the local hostname index alone (never for exactOnly callers; its
   * `isOnline` is as of the last sweep: display/search only, never for queue decisions),
   * index+live = index candidate confirmed by a live getEntityInfo (all fields, isOnline
   * included, from the live record), live = console RPCs only.
   */
  source?: 'index' | 'index+live' | 'live';
}

// HAR-Validated: Task Management Types (CloudEndpoints/model Tasks.readRecords / readSubTasks)
export interface TaskFilter {
  page?: number;
  limit?: number;
  startDate?: {
    min?: string; // "YYYY-MM-DDTHH:mm:ss" (console time)
    max?: string;
  };
  sort?: string;
  dir?: 'ASC' | 'DESC';
}

export interface TaskRecord {
  _id: string;          // passed as `internalId` to readSubTasks (tasks have no separate internalId field)
  status: number;       // HAR: only 3 (finished) observed
  progress?: number;    // 0-1
  type: number;         // HAR: 1058304 Retrieve Quarantine Item, 1054721 Add file to quarantine, 1058305 retrieve subtask
  taskName?: string;
  startDate?: string;
  endDate?: string;
  ownerUserName?: string;
  specifics?: {
    errorMessage?: string | null;
    errorCode?: string | null;
    quarantineId?: string;
    archiveName?: string;
    action?: number;
    items?: Array<{ quarantineId: string }>;
    [key: string]: any;
  };
  targets?: Array<{ protectedEntityId?: string; name?: string; type?: number; [key: string]: any }>;
  [key: string]: any;
}

export interface TaskListResponse {
  data: TaskRecord[];
  total?: number;       // present on readSubTasks; not confirmed for readRecords
}

// HAR-Validated: Quarantine retrieval types
export interface QuarantineRetrievalResponse {
  success: boolean;     // retrieveQuarantineFile returns only {success:true}; no task id
}

// validateRetrieveAction / validateRetrievedFile return `result: null` on success
export type QuarantineFileValidationResponse = null;

// Quarantine Management Types (HAR-Validated: CloudEndpoints/model QuarantineEndpoints.readRecords)
export interface QuarantineFilter {
  page?: number;               // default 1
  limit?: number;              // default 100
  quarantinedDateMin?: string; // "2025-07-28T00:00:00" (default: 30 days ago, like the console)
  quarantinedDateMax?: string; // "2025-08-27T23:59:59" (default: end of tomorrow)
  filePath?: string;           // source.filePath filter
  sort?: string;               // default "quarantinedDate"
  dir?: 'ASC' | 'DESC';        // default "DESC"
}

export interface QuarantineArchiveSpecifics {
  fileId: string;              // id for validateRetrievedFile + /storage/quarantine/<fileId>
  url: string;
  expiresAt: string;           // ~24h after the archive was built
  archiveName: string;         // server appends ".zip" to the requested name
}

export interface QuarantineThreat {
  name: string;
  type: number;
}

// Raw record exactly as returned by the console (passed back verbatim to retrieveQuarantineFile)
export interface QuarantineRawRecord {
  _id: string;
  source: {
    fileId?: string;
    endpointId: string;
    company?: { id: string; name: string };
    filePath: string;
    protectedEntity?: {
      eps?: { id: string; type: number; name: string };
      name?: string;
      ip?: string;
      [key: string]: any;
    };
    [key: string]: any;
  };
  threats?: QuarantineThreat | QuarantineThreat[];
  actionStatus: number;        // HAR: 0 -> 5 (retrieval running) -> 7 (archive ready)
  module?: number;
  recordSource?: number;
  quarantinedDate: string;
  size?: number;
  canSubmitToSandbox?: boolean;
  archiveSpecifics?: QuarantineArchiveSpecifics;
  [key: string]: any;
}

export interface QuarantineListResult {
  data: QuarantineRawRecord[];
  total?: number;              // not confirmed in any HAR (bodies truncated)
}

// Console user activity (Accounts > User Activity; HAR: CloudEndpoints/model Logs.readRecords)
export interface ActivityFilter {
  /** created[min] / created[max]: console wall time WITH offset, as the console UI sends it ("2026-11-10T00:00:00+01:00"). */
  createdMin: string;
  createdMax: string;
  page?: number;               // default 1
  limit?: number;              // default 100 (the console UI asks 20)
  /** Default created ASC: new records are appended at the end, so the pages already read do not shift. */
  dir?: 'ASC' | 'DESC';
  /** Extra console filters (HAR: user.userName, user.role.name, model). */
  extra?: Array<{ property: string; value: string | number }>;
}

/** One record as the console sends it (structure from the capture; every field optional except _id). */
export interface ActivityRawRecord {
  _id: string;
  user?: { id?: string; email?: string; userName?: string; role?: { roleId?: string | null; name?: string; [key: string]: any }; companyId?: string; ip?: string; host?: string; [key: string]: any };
  recordSource?: number;
  model?: number;
  action?: number;
  targets?: Array<{ id?: string; model?: number; name?: string; type?: number; isEdrIncident?: boolean; [key: string]: any }>;
  /** Console wall time without offset ("2026-11-16T09:41:07"). */
  created?: string;
  details?: Record<string, any> | null;
  [key: string]: any;
}

export interface ActivityListResult {
  data: ActivityRawRecord[];
  total?: number;
}

/**
 * One GravityZone tag as GzTags.readRecords answers it (tags captures: CloudEndpoints/model; every field but _id
 * optional). `type`: the console bundle's Constants.GZ_TAGS: 0 = GZ_TAG_TYPE_CUSTOM ("custom"), 1 =
 * GZ_TAG_TYPE_AUTOMATIC ("automatic"); other values are kept as they come.
 */
export interface GzTagRecord {
  _id: string;
  name?: string;
  type?: number;
  description?: string | null;
  /** Console wall time without offset ("2026-11-16T09:41:07"). */
  created?: string | null;
  lastModified?: string | null;
  company?: { id?: string; name?: string } | null;
  [key: string]: any;
}

export interface GzTagListResult {
  data: GzTagRecord[];
  total?: number;
}

/** Options of the activity calls: noLogin = never log in for this call (the background lane). */
export interface ConsoleCallOptions {
  noLogin?: boolean;
  /**
   * Console exception types this caller expects and handles (e.g. LogsQueryResultExceedsLimitException: the lane
   * halves the window). Matched on the type name with or without the "Exceptions\" namespace. They are logged at
   * debug level only and do not reach the error log; every other exception of the call is still an error.
   */
  expectExceptions?: readonly string[];
}

export interface QuarantineRecord {
  id: string;
  fileId: string | null;
  endpointId: string;
  endpointName: string | null;
  endpointIp: string | null;
  protectedEntityId: string | null;
  company: string | null;
  filePath: string;
  fileName: string;
  size: number | null;
  threats: QuarantineThreat[];
  threatName: string | null;
  actionStatus: number;
  actionStatusLabel: string | null;
  module: number | null;
  recordSource: number | null;
  quarantinedDate: string;
  canSubmitToSandbox: boolean;
  archiveSpecifics: QuarantineArchiveSpecifics | null;
  download: string | null;     // API download URL once actionStatus = 7
}

export interface QuarantineValidationResponse {
  endpointId: string;
  canRetrieve: boolean;
  reason?: string;             // console exception message when denied
}
