/**
 * What the browser sent and received for each diagnose stage, distilled from the HAR captures.
 * Served verbatim by GET /api/diagnose/har-expectations so live results can be compared offline.
 * Host names and ids are placeholders; `<root>` = ProtectedEntitiesEPS.getRoot result._id (also the companyId).
 */

export interface HarExpectation {
  harRef: string;
  request: { url: string; body?: unknown; frames?: string[] };
  response: unknown;
  passCriteria: string;
  notes?: string;
}

export const HAR_EXPECTATIONS: Record<string, HarExpectation> = {
  product_info: {
    harRef: 'login.ndjson #42',
    request: { url: 'POST /webservice/CCORE/system (no csrfToken, cookies: PHPSESSID, lang)', body: { action: 'SecurityManager', method: 'getProductInfo', data: {}, type: 'rpc', tid: 4 } },
    response: { type: 'rpc', result: { platformFeatures: '{...}', productType: 2, status: 2, customSettings: '{...}', microservicesUrl: 'https://wbs.<domain>:443/' } },
    passCriteria: 'result.microservicesUrl is an https URL',
  },
  captcha: {
    harRef: 'login.ndjson #43',
    request: { url: 'POST /webservice/CCORE/system', body: { action: 'SecurityManager', method: 'getLoginFormCaptcha', data: {}, type: 'rpc', tid: 5 } },
    response: { type: 'rpc', tid: 5, action: 'SecurityManager', method: 'getLoginFormCaptcha', result: null },
    passCriteria: 'type:"rpc" and result === null (a non-null result means a captcha is demanded)',
  },
  auth_key: {
    harRef: 'browse_to_incidents.ndjson #58 (14 captures)',
    request: { url: 'POST /webservice/CCORE/system', body: { action: 'SecurityManager', method: 'getAuthenticationKey', data: {}, type: 'rpc', tid: 7 } },
    response: { type: 'rpc', result: '-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\\n-----END PUBLIC KEY-----' },
    passCriteria: 'result is a PEM RSA public key string (2048-bit, ~450 chars); there is NO `hash` field',
    notes: 'Key changes per session. The browser RSA-encrypts userName and password with it and sends isPasswordEncrypted:true, isUsernameEncrypted:true.',
  },
  session_probe: {
    harRef: 'console..15-18-02 #8 (null), login.ndjson #44 (code 9), remote_session.ndjson #44 (user object)',
    request: { url: 'POST /webservice/CCORE/system (no csrfToken)', body: { action: 'SecurityManager', method: 'getUserInfo', data: {}, type: 'rpc', tid: 6 } },
    response: {
      none: { type: 'rpc', result: null },
      pending2fa: { type: 'exception', message: '', code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' },
      ok: { type: 'rpc', result: { _id: '<userId>', userName: '<user>', email: '<user>', role: '{...}', profile: { sessionTimeout: 1440 } } },
    },
    passCriteria: 'anonymous jar => none; client jar after login => ok',
  },
  login: {
    harRef: 'login.ndjson #44-49; console..15-18-02 #13 (remembered device, no 2FA)',
    request: {
      url: 'POST /webservice/CCORE/system',
      body: {
        authenticate: { action: 'SecurityManager', method: 'authenticate', data: { userName: '<RSA b64>', password: '<RSA b64>', isPasswordHashed: false, captchaAnswer: '', isPasswordEncrypted: true, isUsernameEncrypted: true } },
        submitTwoFactorCode: { action: 'SecurityManager', method: 'submitTwoFactorCode', data: { code: '<TOTP>', rememberDevice: false } },
      },
    },
    response: {
      authenticate: 'either exception code 9 WaitingForTwoFactorAuthenticationConfirmation, or (deviceId cookie remembered) the user object directly',
      submitTwoFactorCode: 'user object; Set-Cookie deviceId (64 hex, 5-year Max-Age)',
    },
    passCriteria: 'after login getUserInfo (client cookies) returns a user object and the client holds a csrfToken (40 hex)',
  },
  network_root: {
    harRef: 'browse_to_the_device.ndjson #126',
    request: { url: 'POST /webservice/CCORE/model?csrfToken=<t>', body: { action: 'ProtectedEntitiesEPS', method: 'getRoot', data: {}, type: 'rpc' } },
    response: { type: 'rpc', result: { _id: '<root>', name: '<company>', type: 2, company: { id: '<parent>', name: '<parent>' } } },
    passCriteria: 'result._id present',
  },
  devices_ceps: {
    harRef: 'browse_to_the_device.ndjson #129 (13/13 captures on CEPS/model, never CCORE)',
    request: {
      url: 'POST /webservice/CEPS/model?csrfToken=<t>',
      body: {
        action: 'ProtectedEntitiesEPS',
        method: 'readRecordsNirvana',
        data: { page: 1, limit: 100, viewType: 10, nodeId: '<root>', additionalFilters: { depth: 1, type: ['computers', 'virtualMachines'], managedNetworkV2: 1, unmanagedNetworkV2: 1, roleNetworkV2: ['endpoint'] }, filter: [{ property: 'name', value: '<HOST>' }], paginationType: 0 },
      },
    },
    response: { type: 'rpc', result: { total: 1, data: [{ _id: '<protectedEntityId>', name: '<HOST>', type: 260, specifics: { endpointId: '<endpointId>', isOnline: true, lastSync: '2025-07-24T13:14:52', powerState: 512, hasRemoteAccess: true, isManaged: true, fqdn: '<fqdn>', operatingSystem: 3, operatingSystemVersion: 'Windows 10 Enterprise' } }] } },
    passCriteria: 'CEPS: result.data[] items carry specifics.isOnline. CCORE variant: recorded only (open question whether CCORE routes it)',
    notes: 'The diagnose stage sends filter:[] and limit 5 (an unfiltered listing was never captured; if CEPS rejects filter:[] that is itself a finding).',
  },
  device_resolve: {
    harRef: 'browse_to_the_device.ndjson #129; A15-48 #160-168 (prefix match, case-insensitive)',
    request: { url: 'POST /webservice/CEPS/model?csrfToken=<t>', body: { data: { filter: [{ property: 'name', value: '<HOST>' }] } } },
    response: 'as devices_ceps; full name => total 1; non-prefix substring => total 0',
    passCriteria: 'at least one match; reports endpointId, _id (protectedEntityId), specifics.isOnline, specifics.hasRemoteAccess',
  },
  incidents_list: {
    harRef: 'README.ndjson #136/#137, browse_incidents_use_all_filters_once.ndjson #145-155',
    request: { url: 'POST /webservice/CCORE/model?csrfToken=<t>', body: { action: 'UnifiedIncidents', method: 'readRecords', data: { page: 1, limit: 100, filter: [{ property: 'status', value: [1, 2, 4, 3] }, { property: 'assignee', value: null }, { property: 'searchFields.values.alerts', value: '' }, { property: 'type', value: [1, 2] }] } } },
    response: { type: 'rpc', result: { total: 1593, data: [{ _id: '<incidentId>', number: 1873, status: 1, priority: 0, score: 0, type: 1, created: '...', lastUpdated: '...', assignedUser: { id: null, companyId: null }, company: { _id: '<root>', name: '<company>' }, specifics: '{...}' }] } },
    passCriteria: 'result.data[] with numeric `type` (1 = XDR/organization, 2 = EDR/endpoint)',
    notes: 'status 1=open, 2=investigating confirmed. 3 vs 4 (closed / false positive) unconfirmed: F #149-155 totals 1=142, 2=5, 3=140, 4=1312. Check the two `number`s in the UI. The diagnose stage sends a reduced filter (status only, limit 5); the UI grid also sends assignee:null, searchFields.values.alerts:"" and type:[1,2] - replay those via POST /api/diagnose/rpc if totals differ.',
  },
  incident_detail: {
    harRef: 'type 1: console..15-18-02 #102/#103/#107; type 2: browse_to_open_and_investigating_incidents_click_on_details.ndjson #179, README #150',
    request: { url: 'POST /webservice/CCORE/model?csrfToken=<t>', body: { data: { incidentId: '<incidentId>' } } },
    response: {
      'XdrAlerts.getAlertsForIncident': { result: { alerts: '[...]', groups: '[...]' } },
      'XdrNodes.getNodesForIncident': { result: { nodes: '[...]', groups: '[...]', transitions: '[...]' } },
      'XdrRisks.getXdrRisksSummary': { result: { rootCause: [], riskManagement: [], cloudSecurity: { errorCode: 1 } } },
      'EdrNodes.getNodesForIncident': { result: { data: '[process-tree nodes, each with incident.number]' } },
    },
    passCriteria: 'type-appropriate calls return type:"rpc" with the keys above',
    notes: 'The UI uses EdrNodes.getNodesForIncident for EDR (not EdrNodes.readRecords, which appears in no capture); readRecords is tried as a secondary probe.',
  },
  quarantine_list: {
    harRef: 'retrieve_file_check_task_download_file.ndjson #141 (45 captures, all CloudEndpoints/model)',
    request: { url: 'POST /webservice/CloudEndpoints/model?csrfToken=<t>', body: { action: 'QuarantineEndpoints', method: 'readRecords', data: { page: 1, limit: 100, filter: [{ property: 'quarantinedDate[min]', value: '<today-30d>T00:00:00' }, { property: 'quarantinedDate[max]', value: '<today>T23:59:59' }], sort: 'quarantinedDate', dir: 'DESC' } } },
    response: { type: 'rpc', result: { success: true, data: [{ _id: '<qid>', source: { fileId: '<uuid>', endpointId: '<endpointId>', filePath: 'C:\\...', protectedEntity: { name: '<HOST>', ip: '...' } }, threats: { name: '...', type: 0 }, actionStatus: 0, module: 4, quarantinedDate: '...', size: 3528, canSubmitToSandbox: true }] } },
    passCriteria: 'CloudEndpoints: result.data[] array. CCORE variant recorded only',
  },
  tasks_list: {
    harRef: 'retrieve_file_check_task_download_file.ndjson #182',
    request: { url: 'POST /webservice/CloudEndpoints/model?csrfToken=<t>', body: { action: 'Tasks', method: 'readRecords', data: { page: 1, limit: 100, filter: [{ property: 'startDate[min]', value: '<today-7d>T00:00:00' }, { property: 'startDate[max]', value: '<today>T23:59:59' }], sort: 'startDate', dir: 'DESC' } } },
    response: { type: 'rpc', result: { data: [{ _id: '<taskId>', status: 3, progress: 1, type: 1058304, taskName: 'Retrieve Quarantine Item Task ...', startDate: '...', endDate: '...', hasFailedTasks: false }] } },
    passCriteria: 'result.data[] array; status 3 = finished; type 1058304 = retrieve quarantine, 1054721 = add to quarantine',
  },
  ws_discovery: {
    harRef: 'login.ndjson #42 + remote_shell_via_chrome.ndjson #0',
    request: { url: 'GET wss://wbs.<domain>/services-v2/?EIO=4&transport=websocket (Origin: https://<console>)' },
    response: 'microservicesUrl https://wbs.<domain>:443/ maps to wss://wbs.<domain>/services-v2/?EIO=4&transport=websocket',
    passCriteria: 'microservicesUrl resolvable; the wbs host answers HTTPS',
  },
  ws_handshake: {
    harRef: 'remote_shell_via_chrome.ndjson #0 (47 frames); same pattern socket #126, connect_to_host_and_type_pwd #0',
    request: {
      url: 'wss://wbs.<domain>/services-v2/?EIO=4&transport=websocket',
      frames: [
        'recv 0{"sid":..,"upgrades":[],"pingInterval":25000,"pingTimeout":20000,"maxPayload":1000000}',
        'send 40 / recv 40{"sid":"<socket.id>"}',
        'send 420["authenticate",{"jsonrpc":"2.0","id":"<uuid>","method":"GzConsoleAuthService/authenticate","params":{"csrfToken":"<session csrfToken>"}}] (params required by current consoles; absent in the 2025 captures)',
        'recv 42["rate-limit",{"maxBytesPending":1024000,"maxMessagesPending":10000,"minBytesPerMessage":10}]',
        'recv 430[{"jsonrpc":"2.0","id":"<uuid>","result":{"success":true}}]',
        'send 421["stream-start",{"method":"GzConsoleRemoteShell/startRemoteShell","payload":{"endpointId":"<endpointId>","authCode":"<TOTP>","size":{"cols":112,"rows":39}},"streamId":"<client uuid>"}]',
        'recv 431[{"success":true,"streamId":"<socket.id>-<client uuid>"}]   (180-450 ms later)',
        'recv 42N["stream-message",{"streamId":"<client uuid>","payload":{"id":"<uuid>","type":"data","data":{"message":"<ANSI text>"}}}]  -> send 43N[{"success":true}]',
        'startup prompt "PS C:\\WINDOWS\\system32>" 0.17-2.2 s after the stream-start ack',
        'send 42k["stream-message",{"payload":{"type":"data","data":{"encodedBuffer":"cA=="},"id":"<uuid>"},"streamId":"<client uuid>"}] -> recv 43k[{"success":true}]',
        'send 42["stream-message",{"payload":{"type":"streamStop","streamStop":{"reason":1},"id":"<uuid>"},"streamId":"<client uuid>"}]  (no ack, no reply)',
      ],
    },
    response: 'authenticate ack {jsonrpc,id,result:{success:true}}; stream-start ack {success:true, streamId:"<socket.id>-<client uuid>"}; incoming events: rate-limit, stream-message',
    passCriteria: 'both acks arrive (no event named after the uuid / stream-response-* ever exists); >=1 stream-message within 3 s',
  },
  storage_limit: {
    harRef: 'browse_to_network_open_shell_to_host_download_notepad_end_session.ndjson #255; remote_session #118',
    request: { url: 'POST /webservice/CCORE/model?csrfToken=<t>', body: { action: 'Company', method: 'getCompanyCentralizedStorageLimit', data: { companyId: '<root>', profile: 'remoteAccess' } } },
    response: { type: 'rpc', result: 2684354560 },
    passCriteria: 'result is a number (bytes)',
  },
};

export function expectationSummary(stageId: string): string {
  const e = HAR_EXPECTATIONS[stageId];
  return e ? `${e.harRef}: ${e.passCriteria}` : '';
}
