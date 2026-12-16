/**
 * Request-shape builders vs literal payloads captured in the HARs (ids replaced by placeholders).
 */
import {
  buildIncidentIdPayload,
  buildIncidentsPayload,
  buildKeystroke,
  buildNirvanaPayload,
  buildQuarantinePayload,
  buildStorageLimitPayload,
  buildStreamStart,
  buildStreamStop,
  buildTasksPayload,
  buildWsAuthenticate,
  commandToChunks,
  resolveWsUrls,
  rpcEnvelope,
  rpcPath,
} from '../../src/diagnostics/payloads.js';

const ROOT = '000000000000000000000001';

describe('diagnostics payload builders match HAR captures', () => {
  it('rpc envelope = login.ndjson #42', () => {
    expect(JSON.stringify(rpcEnvelope('SecurityManager', 'getProductInfo', {}, 4))).toBe(
      '{"action":"SecurityManager","method":"getProductInfo","data":{},"type":"rpc","tid":4}'
    );
    expect(rpcPath('CEPS', 'model')).toBe('/webservice/CEPS/model');
  });

  it('readRecordsNirvana = browse_to_the_device.ndjson #129', () => {
    const har = JSON.parse(
      `{"page":1,"limit":100,"viewType":10,"nodeId":"${ROOT}","additionalFilters":{"depth":1,"type":["computers","virtualMachines"],"managedNetworkV2":1,"unmanagedNetworkV2":1,"roleNetworkV2":["endpoint"]},"filter":[{"property":"name","value":"HOST-0001"}],"paginationType":0}`
    );
    expect(buildNirvanaPayload(ROOT, { name: 'HOST-0001' })).toEqual(har);
    expect(JSON.stringify(buildNirvanaPayload(ROOT, { name: 'HOST-0001' }))).toBe(JSON.stringify(har));
    expect(buildNirvanaPayload(ROOT, { limit: 5 })).toEqual({ ...har, limit: 5, filter: [] });
  });

  it('UnifiedIncidents.readRecords status filter is an array of {property,value}', () => {
    expect(buildIncidentsPayload([1, 2, 3, 4], 5)).toEqual({ page: 1, limit: 5, filter: [{ property: 'status', value: [1, 2, 3, 4] }] });
    expect(buildIncidentIdPayload('i1')).toEqual({ incidentId: 'i1' });
  });

  it('QuarantineEndpoints.readRecords = retrieve_file_check_task_download_file.ndjson #141', () => {
    const har = JSON.parse(
      '{"page":1,"limit":100,"filter":[{"property":"quarantinedDate[min]","value":"2025-07-28T00:00:00"},{"property":"quarantinedDate[max]","value":"2025-08-27T23:59:59"}],"sort":"quarantinedDate","dir":"DESC"}'
    );
    const built = buildQuarantinePayload(new Date('2025-08-27T17:00:00Z'));
    expect(JSON.stringify(built)).toBe(JSON.stringify(har));
  });

  it('Tasks.readRecords = retrieve_file_check_task_download_file.ndjson #182', () => {
    const har = JSON.parse(
      '{"page":1,"limit":100,"filter":[{"property":"startDate[min]","value":"2025-08-20T00:00:00"},{"property":"startDate[max]","value":"2025-08-27T23:59:59"}],"sort":"startDate","dir":"DESC"}'
    );
    expect(JSON.stringify(buildTasksPayload(new Date('2025-08-27T17:00:00Z')))).toBe(JSON.stringify(har));
  });

  it('getCompanyCentralizedStorageLimit = browse_to_network... #255', () => {
    expect(JSON.stringify(buildStorageLimitPayload(ROOT))).toBe(`{"companyId":"${ROOT}","profile":"remoteAccess"}`);
  });

  it('WS frames = remote_shell_via_chrome.ndjson #0', () => {
    const uuid = '00000000-0000-4000-8000-0000000000a2';
    expect(JSON.stringify(['authenticate', buildWsAuthenticate(uuid)])).toBe(
      `["authenticate",{"jsonrpc":"2.0","id":"${uuid}","method":"GzConsoleAuthService/authenticate"}]`
    );
    // Current consoles: the session csrfToken rides in params (browser frame seen live 2026-11-16)
    expect(JSON.stringify(['authenticate', buildWsAuthenticate(uuid, 'tok123')])).toBe(
      `["authenticate",{"jsonrpc":"2.0","id":"${uuid}","method":"GzConsoleAuthService/authenticate","params":{"csrfToken":"tok123"}}]`
    );
    const sid = '00000000-0000-4000-8000-0000000000a3';
    expect(JSON.stringify(['stream-start', buildStreamStart('67ec00000000000000000001', '246810', sid)])).toBe(
      `["stream-start",{"method":"GzConsoleRemoteShell/startRemoteShell","payload":{"endpointId":"67ec00000000000000000001","authCode":"246810","size":{"cols":112,"rows":39}},"streamId":"${sid}"}]`
    );
    const kid = '00000000-0000-4000-8000-0000000000a4';
    expect(JSON.stringify(['stream-message', buildKeystroke('p', sid, kid)])).toBe(
      `["stream-message",{"payload":{"type":"data","data":{"encodedBuffer":"cA=="},"id":"${kid}"},"streamId":"${sid}"}]`
    );
    expect(Buffer.from('\r').toString('base64')).toBe('DQ==');
    expect(JSON.stringify(buildStreamStop(sid, kid))).toBe(`{"payload":{"type":"streamStop","streamStop":{"reason":1},"id":"${kid}"},"streamId":"${sid}"}`);
    expect(commandToChunks('pwd')).toEqual(['p', 'w', 'd', '\r']);
    expect(commandToChunks('pwd', true)).toEqual(['pwd\r']);
  });

  it('microservicesUrl https://wbs.<domain>:443/ resolves to the browser wss URL', () => {
    expect(resolveWsUrls('https://wbs.example.test:443/')).toEqual({
      base: 'https://wbs.example.test',
      wss: 'wss://wbs.example.test/services-v2/?EIO=4&transport=websocket',
      host: 'wbs.example.test',
    });
  });
});
