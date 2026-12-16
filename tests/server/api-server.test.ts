/**
 * Basic tests for API Server
 */

import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server.js';
import { EDRClient } from '../../src/client/edr-client.js';
import type { APIConfig } from '../../src/types/index.js';
import { DeviceResolver } from '../../src/server/device-resolver.js';
import { HttpError } from '../../src/server/http.js';
import { LoginRejectCounter } from '../../src/server/login-reject-counter.js';

// Mock swagger-related modules to avoid ESM issues
jest.mock('swagger-jsdoc');
jest.mock('../../src/server/swagger-config.js');

// Mock the EDRClient
jest.mock('../../src/client/edr-client.js');

describe('EDRAPIServer', () => {
  let server: EDRAPIServer;
  let mockConfig: APIConfig;
  let app: any;

  beforeEach(() => {
    // Mock environment variables for testing
    process.env.NODE_ENV = 'test';
    process.env.BITDEFENDER_BASE_URL = 'https://test.example.com';
    process.env.BITDEFENDER_USERNAME = 'test-user';
    process.env.BITDEFENDER_PASSWORD = 'dGVzdC1wYXNzd29yZA=='; // base64 encoded "test-password"
    process.env.BITDEFENDER_MFA_SEED = 'JBSWY3DPEHPK3PXP';

    mockConfig = {
      port: 3000,
      edrBaseUrl: 'https://test.example.com',
      edrCredentials: {
        username: 'test-user',
        password: 'test-password',
        totpSecret: 'JBSWY3DPEHPK3PXP'
      }
    };

    server = new EDRAPIServer(mockConfig);
    app = (server as any).app;
  });

  afterEach(async () => {
    // Stop any background processes to prevent timers during tests
    if (server && typeof (server as any).stop === 'function') {
      await (server as any).stop();
    }
    
    // Clean up environment variables after each test
    delete process.env.NODE_ENV;
    delete process.env.BITDEFENDER_BASE_URL;
    delete process.env.BITDEFENDER_USERNAME;
    delete process.env.BITDEFENDER_PASSWORD;
    delete process.env.BITDEFENDER_MFA_SEED;
  });

  describe('Health Check', () => {
    it('should return health status', async () => {
      const response = await request(app)
        .get('/api/health')
        .expect(200);

      expect(response.body).toEqual({
        status: 'degraded', // Not all services healthy
        timestamp: expect.any(String),
        version: expect.stringMatching(/^\d+\.\d+\.\d+(?:-dev)?$/),
        services: {
          api: {
            healthy: true,
            uptime: expect.any(Number)
          },
          authentication: {
            healthy: false, // Not authenticated in tests
            connected: false,
            lastError: undefined
          },
          websocket: {
            mode: 'on-demand',
            description: 'WebSocket connections are established only when needed for API operations'
          }
        }
      });
    });
  });


  describe('Authentication Endpoint', () => {
    it('POST /api/authenticate forces a re-login and never returns session secrets', async () => {
      const edrClient = (server as any).edrClient;
      edrClient.authenticate.mockResolvedValue({ csrfToken: 'secret-token', phpsessid: 'secret-sid', deviceId: 'd' });
      edrClient.getSessionProfile.mockReturnValue({ userName: 'test-user', sessionTimeout: 1440 });

      const response = await request(app)
        .post('/api/authenticate')
        .send({})
        .expect(200);

      expect(edrClient.authenticate).toHaveBeenCalledTimes(1);
      expect(response.body).toEqual({ success: true, authenticated: true, user: 'test-user', timestamp: expect.any(String) });
      expect(JSON.stringify(response.body)).not.toMatch(/secret-/);
    });

    it('POST /api/auth uses ensureSession (no forced login)', async () => {
      const edrClient = (server as any).edrClient;
      edrClient.ensureSession.mockResolvedValue(undefined);

      const response = await request(app).post('/api/auth').expect(200);

      expect(edrClient.ensureSession).toHaveBeenCalledTimes(1);
      expect(edrClient.authenticate).not.toHaveBeenCalled();
      expect(response.body.success).toBe(true);
    });

    it('GET /api/auth/status reports the probeSession state', async () => {
      const edrClient = (server as any).edrClient;
      edrClient.probeSession.mockResolvedValue('pending2fa');
      edrClient.getSessionInfo.mockReturnValue({ csrfToken: null, sessionId: undefined, deviceId: 'd' });
      edrClient.getSessionProfile.mockReturnValue({ sessionTimeout: 1440 });

      const response = await request(app).get('/api/auth/status').expect(200);

      expect(response.body).toMatchObject({ authenticated: false, state: 'pending2fa', sessionTimeout: 1440 });
      expect(response.body.session).toEqual({ phpsessid: false, deviceId: true, csrfToken: false });
    });
  });

  describe('Removed mock endpoint details', () => {
    it('GET /api/endpoints/:id/details no longer exists', async () => {
      await request(app)
        .get('/api/endpoints/test-endpoint/details')
        .expect(404);
    });
  });

  // ---------------------------------------------------------------
  // Devices / networks / incidents: RPC payloads copied from the HARs
  // ---------------------------------------------------------------
  type Handler = (data: any) => any;
  const ROOT_ID = '5f0000000000000000000016';
  const PE = {
    _id: '5f0000000000000000000002',
    name: 'HOST-0021',
    upperName: 'HOST-0021',
    type: 260,
    specifics: {
      endpointId: '5f0000000000000000000001',
      fqdn: 'host-0021.example.com',
      ip: '10.0.0.21',
      operatingSystemVersion: 'Windows 10 Enterprise',
      isOnline: true,
      lastSync: '2025-07-24T13:14:52',
      powerState: 512,
      hasRemoteAccess: true
    }
  };
  const PE2 = { ...PE, _id: '5f0000000000000000000004', name: 'HOST-00210', upperName: 'HOST-00210', specifics: { ...PE.specifics, endpointId: '5f0000000000000000000003', isOnline: false } };

  function mockRpc(handlers: Record<string, Handler | any>) {
    const fn = jest.fn(async (service: string, action: string, method: string, data: any) => {
      const key = `${service}:${action}.${method}`;
      if (!(key in handlers)) throw new Error(`unexpected RPC ${key}`);
      const h = handlers[key];
      return { type: 'rpc', tid: 1, action, method, result: typeof h === 'function' ? h(data) : h };
    });
    (server as any).edrClient.makeModelRequest = fn;
    (server as any).edrClient.ensureSession = jest.fn(async () => {});
    (server as any).edrClient.isAuthenticated = () => true;
    return fn;
  }
  const calls = (fn: jest.Mock, method: string) => fn.mock.calls.filter(c => c[2] === method);

  describe('Devices', () => {
    it('lists devices via CEPS readRecordsNirvana with the HAR request shape and {meta,filters,data}', async () => {
      const fn = mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE], total: 1 }
      });
      const res = await request(app).get('/api/devices?search=HOST&per_page=500').expect(200);
      const [, , , data] = calls(fn, 'readRecordsNirvana')[0];
      expect(data).toEqual({
        page: 1,
        limit: 100,
        viewType: 10,
        nodeId: ROOT_ID,
        additionalFilters: { depth: 1, type: ['computers', 'virtualMachines'], managedNetworkV2: 1, unmanagedNetworkV2: 1, roleNetworkV2: ['endpoint'] },
        filter: [{ property: 'name', value: 'HOST' }],
        paginationType: 0
      });
      expect(res.body.data[0]).toMatchObject({ protectedEntityId: PE._id, endpointId: PE.specifics.endpointId, isOnline: true, lastSync: PE.specifics.lastSync });
      expect(res.body.meta).toMatchObject({ count: 1, pages: 1, per_page: 100, next: null });
      expect(res.body.meta.next_page_number).toBeUndefined();
    });

    it('returns 502 with the RPC message instead of an empty list', async () => {
      mockRpc({ 'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID } });
      (server as any).edrClient.makeModelRequest = jest.fn(async (_s: string, _a: string, method: string) => {
        if (method === 'getRoot') return { result: { _id: ROOT_ID } };
        throw Object.assign(new Error('MethodParameterException'), { name: 'RPCException', exceptionType: 'Exceptions\\MethodParameterException', code: 1 });
      });
      const res = await request(app).get('/api/devices').expect(502);
      expect(res.body.message).toBe('MethodParameterException');
    });

    it('pages is 0 when there are no devices', async () => {
      mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [], total: 0 }
      });
      const res = await request(app).get('/api/devices').expect(200);
      expect(res.body.meta).toMatchObject({ count: 0, pages: 0, next: null, previous: null });
    });

    it('resolve: case-insensitive exact match wins over other prefix matches', async () => {
      mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE, PE2], total: 2 }
      });
      const res = await request(app).get('/api/devices/resolve?hostname=host-0021').expect(200);
      expect(res.body).toMatchObject({ id: PE.specifics.endpointId, hostname: 'HOST-0021', matchedBy: 'exact' });
      expect(res.body.device.isOnline).toBe(true);
    });

    it('resolve: 409 only for several exact matches, 404 with candidates for an ambiguous prefix', async () => {
      mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE, { ...PE2, name: 'HOST-0021' }], total: 2 }
      });
      await request(app).get('/api/devices/resolve?hostname=HOST-0021').expect(409);

      mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE, PE2], total: 2 }
      });
      const res = await request(app).get('/api/devices/resolve?hostname=HOST-002').expect(404);
      expect(res.body.candidates).toHaveLength(2);
    });

    it('device details by endpoint id keep GravityZone ids and include isOnline', async () => {
      const fn = mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CCORE:ProtectedEntities.getProtectedEntityDetailsByEndpointId': { _id: PE._id, endpointId: PE.specifics.endpointId, name: PE.name, features: { remoteAccess: true } },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE], total: 1 },
        'CCORE:ProtectedEntities.getEntityInfo': { protectedEntity: PE, group: { name: 'G' } }
      });
      const res = await request(app).get(`/api/devices/${PE.specifics.endpointId}`).expect(200);
      expect(res.body.device).toMatchObject({ protectedEntityId: PE._id, endpointId: PE.specifics.endpointId, isOnline: true, matchedBy: 'endpointId' });
      expect(res.body.device._id).toBeUndefined();
      expect(calls(fn, 'getEntityInfo')[0][3]).toEqual({ protectedEntityId: PE._id });
    });

    it('device incidents use one readRecords with the entities filter and the real total', async () => {
      const fn = mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE], total: 1 },
        'CCORE:UnifiedIncidents.getIncidentsEntities': [{ label: 'host-0021', value: 'x-1', type: 1 }],
        'CCORE:UnifiedIncidents.readRecords': { total: 310, data: [{ _id: 'a'.repeat(24), number: 7, type: 2 }] }
      });
      const res = await request(app).get('/api/devices/HOST-0021/incidents').expect(200);
      expect(calls(fn, 'readRecords')).toHaveLength(1);
      expect(calls(fn, 'readRecords')[0][3]).toEqual({
        page: 1,
        limit: 30,
        filter: [
          { property: 'status', value: [1, 2, 4, 3] },
          { property: 'assignee', value: null },
          { property: 'searchFields.values.alerts', value: '' },
          { property: 'entities', value: [{ label: 'host-0021', type: 1 }] }
        ]
      });
      expect(res.body.meta.count).toBe(310);
      expect(res.body.data).toHaveLength(1);
    });
  });

  describe('DeviceResolver prefix safety', () => {
    const web01 = { ...PE, _id: '6'.repeat(24), name: 'WEB01', specifics: { ...PE.specifics, endpointId: '7'.repeat(24), fqdn: 'web01.example.net' } };
    const staging = { ...PE, _id: '8'.repeat(24), name: 'WEB01-STAGING', specifics: { ...PE.specifics, endpointId: '9'.repeat(24), fqdn: 'web01-staging.corp.local' } };
    const makeResolver = (rows: any[]) => new DeviceResolver({
      makeModelRequest: jest.fn(async (_s: string, _a: string, method: string) =>
        method === 'getRoot' ? { result: { _id: ROOT_ID } } : { result: { data: rows, total: rows.length } })
    } as any);

    it('web01.corp.local does not resolve to web01-staging', async () => {
      const resolver = makeResolver([staging]);
      await expect(resolver.resolve('web01.corp.local')).rejects.toMatchObject({ status: 404 });
      await expect(resolver.resolve('web01.corp.local', { exactOnly: true })).rejects.toMatchObject({ status: 404 });
    });

    it('web0 prefix-matches web01 only without exactOnly', async () => {
      const resolver = makeResolver([web01]);
      await expect(resolver.resolve('web0')).resolves.toMatchObject({ name: 'WEB01', matchedBy: 'prefix' });
      await expect(resolver.resolve('web0', { exactOnly: true })).rejects.toMatchObject({ status: 404 });
    });

    it('state-changing resolution (resolveDeviceRefToEndpointId) requires an exact match', async () => {
      mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [web01], total: 1 }
      });
      await expect((server as any).resolveDeviceRefToEndpointId('web0')).rejects.toMatchObject({ status: 404 });
      await expect((server as any).resolveDeviceRefToEndpointId('WEB01.example.net')).resolves.toBe(web01.specifics.endpointId);
    });
  });

  describe('Networks', () => {
    it('combines getNodeChildrenNirvana groups with readRecordsNirvana endpoints', async () => {
      const fn = mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CCORE:ProtectedEntitiesEPS.getNodeChildrenNirvana': { data: [{ _id: 'g1', name: 'Active Directory', type: 257 }], page: 0, hasMoreChildNodes: false, realNode: { id: 'r', type: 256 } },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [PE], total: 1 }
      });
      const res = await request(app).get('/api/networks?managementStatus=managedNetworkV2').expect(200);
      expect(calls(fn, 'getNodeChildrenNirvana')[0][3]).toEqual({ node: ROOT_ID, viewType: 10, page: 0 });
      expect(calls(fn, 'readRecordsNirvana')[0][3].additionalFilters).toEqual({ depth: 1, type: ['computers', 'virtualMachines'], managedNetworkV2: 1, roleNetworkV2: ['endpoint'] });
      expect(res.body.groups).toHaveLength(1);
      expect(res.body.data[0].isOnline).toBe(true);
      expect(res.body.meta.count).toBe(1);
    });

    // Express 5 defaults to the simple query parser; the app keeps Express 4's extended one (qs)
    it('accepts a list in bracket form (?type[]=a&type[]=b) like the comma form', async () => {
      const fn = mockRpc({
        'CCORE:ProtectedEntitiesEPS.getRoot': { _id: ROOT_ID },
        'CCORE:ProtectedEntitiesEPS.getNodeChildrenNirvana': { data: [], page: 0, hasMoreChildNodes: false, realNode: { id: 'r', type: 256 } },
        'CEPS:ProtectedEntitiesEPS.readRecordsNirvana': { data: [], total: 0 }
      });
      await request(app).get('/api/networks?type[]=computers&roleNetworkV2[]=endpoint&roleNetworkV2[]=relay').expect(200);
      await request(app).get('/api/networks?type=computers&roleNetworkV2=endpoint,relay').expect(200);
      const [bracket, comma] = calls(fn, 'readRecordsNirvana').map(c => c[3].additionalFilters);
      expect(bracket).toMatchObject({ type: ['computers'], roleNetworkV2: ['endpoint', 'relay'] });
      expect(bracket).toEqual(comma);
    });
  });

  describe('Incidents', () => {
    afterEach(() => {
      delete process.env.INCIDENT_STATUS_MAP;
    });

    it('sends the HAR filter array and caps per_page at 100', async () => {
      const fn = mockRpc({ 'CCORE:UnifiedIncidents.readRecords': { total: 0, data: [] } });
      const res = await request(app).get('/api/incidents?status=open,investigating&type=edr&per_page=500').expect(200);
      expect(calls(fn, 'readRecords')[0][3]).toEqual({
        page: 1,
        limit: 100,
        filter: [
          { property: 'status', value: [1, 2] },
          { property: 'assignee', value: null },
          { property: 'searchFields.values.alerts', value: '' },
          { property: 'type', value: [2] }
        ]
      });
      expect(res.body).toHaveProperty('data');
      expect(res.body.meta.pages).toBe(0);
    });

    it('rejects unknown status names with 400', async () => {
      mockRpc({ 'CCORE:UnifiedIncidents.readRecords': { total: 0, data: [] } });
      const res = await request(app).get('/api/incidents?status=open,bogus').expect(400);
      expect(res.body.error).toContain('bogus');
    });

    it('INCIDENT_STATUS_MAP overrides the 3/4 mapping', async () => {
      process.env.INCIDENT_STATUS_MAP = '{"closed":4,"false_positive":3}';
      const fn = mockRpc({ 'CCORE:UnifiedIncidents.readRecords': { total: 0, data: [] } });
      await request(app).get('/api/incidents?status=closed').expect(200);
      expect(calls(fn, 'readRecords')[0][3].filter[0]).toEqual({ property: 'status', value: [4] });
    });

    it('assignee=me and host=<name> use the console lookups', async () => {
      const fn = mockRpc({
        'CCORE:UnifiedIncidents.getAvailableUsersForAssigneeFilter': [{ name: 'Unassigned', _id: '000000000000000000000001' }, { name: 'Me', _id: '000000000000000000000003', company: { id: 'c' } }],
        'CCORE:UnifiedIncidents.getIncidentsEntities': [{ label: 'host-0021', value: 'x-1', type: 1 }],
        'CCORE:UnifiedIncidents.readRecords': { total: 0, data: [] }
      });
      await request(app).get('/api/incidents?status=all&assignee=me&host=HOST-0021').expect(200);
      expect(calls(fn, 'getIncidentsEntities')[0][3]).toEqual({ page: 1, limit: 100, searchString: 'HOST-0021', filters: [] });
      expect(calls(fn, 'readRecords')[0][3].filter).toEqual([
        { property: 'status', value: [1, 2, 4, 3] },
        { property: 'assignee', value: '000000000000000000000003' },
        { property: 'searchFields.values.alerts', value: '' },
        { property: 'entities', value: [{ label: 'host-0021', type: 1 }] }
      ]);
    });

    it('detail routes are type-aware (EDR nodes, XDR alerts)', async () => {
      const id = '5f0000000000000000000013';
      const fn = mockRpc({
        'CCORE:EdrNodes.getNodesForIncident': { data: [{ _id: 'n1', incidentId: id }] },
        'CCORE:XdrAlerts.getAlertsForIncident': { alerts: [{ _id: 'a1' }, { _id: 'a2' }], groups: [{ g: 1 }] }
      });
      const nodes = await request(app).get(`/api/incidents/${id}/nodes?type=edr`).expect(200);
      expect(calls(fn, 'getNodesForIncident')[0].slice(1)).toEqual(['EdrNodes', 'getNodesForIncident', { incidentId: id }]);
      expect(nodes.body.data).toHaveLength(1);

      const alerts = await request(app).get(`/api/incidents/${id}/alerts?type=xdr`).expect(200);
      expect(alerts.body.data).toHaveLength(2);
      expect(alerts.body.groups).toHaveLength(1);
      expect(alerts.body.meta.count).toBe(2);
    });

    it('incident type comes from the listing cache when no hint is given', async () => {
      const id = '5f0000000000000000000014';
      const fn = mockRpc({
        'CCORE:UnifiedIncidents.readRecords': { total: 1, data: [{ _id: id, number: 5, type: 1 }] },
        'CCORE:XdrResponseActions.getResponseActions': { data: [], total: 0, success: true }
      });
      await request(app).get('/api/incidents?status=all').expect(200);
      await request(app).get(`/api/incidents/${id}/actions`).expect(200);
      expect(calls(fn, 'getResponseActions')[0][3]).toEqual({
        incidentId: id,
        page: 1,
        limit: 100,
        columns: ['groupType', 'type', 'objectName', 'targetName', 'details', 'status', 'user_inline_actions'],
        filters: [{ property: 'status', value: [1, 5, 7] }]
      });
      expect(calls(fn, 'readRecords')).toHaveLength(1);
    });

    it('GET /api/incidents/:id finds an incident by _id via readRecords', async () => {
      const id = '5f0000000000000000000014';
      mockRpc({ 'CCORE:UnifiedIncidents.readRecords': { total: 2, data: [{ _id: 'b'.repeat(24), number: 4, type: 2 }, { _id: id, number: 5, type: 1 }] } });
      const res = await request(app).get(`/api/incidents/${id}`).expect(200);
      expect(res.body.incident).toMatchObject({ _id: id, number: 5 });
    });

    it('/api/risks/summary and /api/actions are gone', async () => {
      await request(app).get('/api/risks/summary').expect(410);
      const res = await request(app).get('/api/actions').expect(410);
      expect(res.body.use).toBe('GET /api/incidents/{id}/actions');
    });
  });
  describe('Error Handling', () => {
    it('should handle 404 for unknown routes', async () => {
      const response = await request(app)
        .get('/api/unknown-route')
        .expect(404);

      expect(response.body.success).toBe(false);
      expect(response.body.error).toContain('Route not found');
    });

    // The catch-all is a path-less app.use in Express 5 (a bare '*' path no longer parses): every method, any depth
    it.each([
      ['GET', '/a/b/c/d'], ['POST', '/api/unknown/deeper'], ['DELETE', '/'], ['PUT', '/api/devices'], ['GET', '/dashboard/no-such-view'],
    ])('%s %s answers the JSON 404', async (method, p) => {
      const res = await (request(app) as any)[method.toLowerCase()](p);
      expect(res.status).toBe(404);
      expect(res.body).toMatchObject({ success: false, error: 'Route not found' });
    });

    it('should return 401 when the EDR login fails', async () => {
      const edrClient = (server as any).edrClient as jest.Mocked<EDRClient>;
      edrClient.authenticate.mockRejectedValue(new Error('Network error'));

      const response = await request(app)
        .post('/api/authenticate')
        .send({})
        .expect(401);

      expect(response.body.success).toBe(false);
      expect(response.body.authenticated).toBe(false);
      expect(response.body.error).toContain('Network error');
    });
  });

  describe('Remote-shell readiness gate', () => {
    const rejected = { ok: false, checkedAt: '2026-11-06T00:00:00Z', host: 'wbs.example', connectMs: 40, reason: 'auth-rejected', error: 'Authentication failed (code 23)', serverError: { message: 'Authentication failed', code: 23 }, durationMs: 50 };
    function gateWith(readiness: any) {
      const gate = (server as any).remoteShell;
      jest.spyOn(gate, 'get').mockReturnValue(readiness);
      jest.spyOn(gate, 'check').mockResolvedValue(readiness);
      return gate;
    }

    it('refuses new file and upload jobs with 503 remote_shell_unavailable while the websocket rejects the session', async () => {
      mockRpc({});
      gateWith(rejected);
      const files = await request(app).post('/api/queue/files').send({ deviceId: 'd1', filePath: 'C:\\x.txt', requestedBy: 'me' });
      expect(files.status).toBe(503);
      expect(files.body).toMatchObject({ code: 'remote_shell_unavailable', statusPage: '/dashboard/status', remoteShell: { reason: 'auth-rejected' } });
      expect(files.body.error).toMatch(/Authentication failed \(code 23\)/);
      const uploads = await request(app).post('/api/queue/uploads').send({ deviceId: 'd1', fileName: 'a.txt', fileContent: 'QQ==', requestedBy: 'me' });
      expect(uploads.status).toBe(503);
      const dash = await request(app).post('/dashboard/api/requests').send({ hostId: 'pe1', hostQuery: 'host1', filePath: 'C:\\x.txt' });
      expect(dash.status).toBe(503);
      expect(dash.body).toMatchObject({ code: 'remote_shell_unavailable' });
    });

    describe('shell routes (sync and async) go through the gate', () => {
      let upSubmit: jest.SpyInstance; let fileSubmit: jest.SpyInstance; let exec: jest.SpyInstance; let warn: jest.SpyInstance;
      beforeEach(() => {
        mockRpc({});
        upSubmit = jest.spyOn((server as any).uploadQueue, 'submitJob').mockResolvedValue('job-up');
        fileSubmit = jest.spyOn((server as any).fileQueue, 'submitJob').mockResolvedValue('job-file');
        exec = jest.spyOn((server as any).sessionOrchestrator, 'executeOperations').mockResolvedValue([{ success: true, output: 'ok', executionTime: 1, fileId: 'f1', fileContent: Buffer.from('x'), fileName: 'x.txt' }]);
        jest.spyOn((server as any), 'resolveDeviceRefToEndpointId').mockResolvedValue('ep1');
        warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
      });
      afterEach(() => jest.restoreAllMocks());

      const upload = { file: 'QQ==', name: 'a.txt' };
      const cases: Array<[string, (a: any) => request.Test]> = [
        ['sync upload', a => request(a).post('/api/devices/d1/upload').send(upload)],
        ['async upload (query)', a => request(a).post('/api/devices/d1/upload?async=true').send(upload)],
        ['async upload (body)', a => request(a).post('/api/devices/d1/upload').send({ ...upload, async: true })],
        ['sync download (URL path)', a => request(a).post('/api/devices/d1/download/tmp/x.txt')],
        ['sync download (body path)', a => request(a).post('/api/devices/d1/download').send({ path: 'C:\\x.txt' })],
        ['async download (query)', a => request(a).post('/api/devices/d1/download/tmp/x.txt?async=true')],
        ['async download (body)', a => request(a).post('/api/devices/d1/download').send({ path: 'C:\\x.txt', async: 'true' })],
        ['exec', a => request(a).post('/api/devices/d1/exec').send({ command: 'whoami' })],
      ];

      it.each(cases)('%s: 503 with readiness and action, nothing queued or opened, logged', async (_n, send) => {
        (server as any).config.allowExec = true;
        gateWith(rejected);
        const res = await send(app);
        expect(res.status).toBe(503);
        expect(res.body).toMatchObject({
          code: 'remote_shell_unavailable',
          statusPage: '/dashboard/status',
          remoteShell: { ok: false, reason: 'auth-rejected', error: 'Authentication failed (code 23)' },
        });
        expect(res.body.error).toMatch(/Authentication failed \(code 23\)/);
        expect(res.body.action).toMatch(/POST \/api\/auth[\s\S]*POST \/api\/queue\/remote-shell\/check/);
        expect(res.body.timestamp).toEqual(expect.any(String));
        expect(upSubmit).not.toHaveBeenCalled();
        expect(fileSubmit).not.toHaveBeenCalled();
        expect(exec).not.toHaveBeenCalled();
        const line = warn.mock.calls.map(c => String(c[0])).find(l => l.includes('remote_shell_unavailable'));
        expect(line).toMatch(/POST \/api\/devices\/:id\/(upload|download|exec) refused .*reason=auth-rejected/);
        expect(line).not.toMatch(/x\.txt/); // route pattern only, no path from the request
      });

      it.each(cases)('%s: passes when the probe is ok', async (_n, send) => {
        (server as any).config.allowExec = true;
        gateWith({ ...rejected, ok: true, reason: 'ok', error: null, serverError: null });
        const res = await send(app);
        expect([200, 202]).toContain(res.status);
        expect(upSubmit.mock.calls.length + fileSubmit.mock.calls.length + exec.mock.calls.length).toBe(1);
      });

      it('async requests are accepted while the gate is not enforced (REMOTE_SHELL_GATE=false)', async () => {
        const gate = gateWith(rejected);
        (gate as any).enforce = false;
        const up = await request(app).post('/api/devices/d1/upload?async=true').send(upload);
        expect(up.status).toBe(202);
        expect(up.body).toMatchObject({ jobId: 'job-up', status: 'pending' });
        const dl = await request(app).post('/api/devices/d1/download').send({ path: 'C:\\x.txt', async: true });
        expect(dl.status).toBe(202);
        expect(dl.body).toMatchObject({ jobId: 'job-file' });
      });

      // Express 5: the URL path is the named wildcard *filepath, whose value is the list of decoded segments
      it('the URL path of a download keeps every segment and its decoding (Express 5 wildcard)', async () => {
        gateWith({ ...rejected, ok: true, reason: 'ok', error: null, serverError: null });
        const nested = await request(app).post('/api/devices/d1/download/var/log/app/x.log?async=true');
        expect(nested.status).toBe(202);
        expect(fileSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ deviceId: 'd1', filePath: 'var/log/app/x.log' }));
        const encoded = await request(app).post('/api/devices/d1/download/C%3A%5CUsers%5Cbob%5Ca%20b.txt?async=true');
        expect(encoded.status).toBe(202);
        expect(fileSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ filePath: 'C:\\Users\\bob\\a b.txt' }));
        // The same path in the URL and the body is no conflict; a different one is
        expect((await request(app).post('/api/devices/d1/download/tmp/x.txt?async=true').send({ path: 'tmp/x.txt' })).status).toBe(202);
        expect((await request(app).post('/api/devices/d1/download/tmp/x.txt?async=true').send({ path: 'tmp/y.txt' })).status).toBe(400);
        // No path at all: the plain route, 400
        expect((await request(app).post('/api/devices/d1/download/?async=true')).status).toBe(400);
      });

      it('input errors are answered before the gate (400, not 503)', async () => {
        (server as any).config.allowExec = true;
        gateWith(rejected);
        expect((await request(app).post('/api/devices/d1/download?async=true').send({ path: 'C:\\a\\..\\b' })).status).toBe(400);
        expect((await request(app).post('/api/devices/d1/upload?async=true').send({ name: 'a.txt' })).status).toBe(400);
        expect((await request(app).post('/api/devices/d1/exec').send({})).status).toBe(400);
        // No body at all (Express 5: req.body stays undefined): still the 400, not a 500
        const bare = await request(app).post('/api/devices/d1/exec');
        expect(bare.status).toBe(400);
        expect(bare.body.error).toBe('command is required');
      });

      it('exec stays 403 while ALLOW_EXEC is off, gate closed or not', async () => {
        (server as any).config.allowExec = false;
        gateWith(rejected);
        expect((await request(app).post('/api/devices/d1/exec').send({ command: 'whoami' })).status).toBe(403);
      });

      it('runs the first probe on demand when none ran yet', async () => {
        const gate = (server as any).remoteShell;
        const check = jest.spyOn(gate, 'check').mockResolvedValue(rejected);
        const res = await request(app).post('/api/devices/d1/upload?async=true').send(upload);
        expect(check).toHaveBeenCalledTimes(1);
        expect(res.status).toBe(503);
      });
    });

    it('the dashboard 503 carries the same readiness, action and status page, and logs it', async () => {
      mockRpc({});
      gateWith(rejected);
      const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
      try {
        const dash = await request(app).post('/dashboard/api/requests').send({ hostId: 'pe1', hostQuery: 'host1', filePath: 'C:\\x.txt' });
        expect(dash.status).toBe(503);
        expect(dash.body).toMatchObject({
          code: 'remote_shell_unavailable',
          statusPage: '/dashboard/status',
          remoteShell: { ok: false, reason: 'auth-rejected', host: 'wbs.example' },
        });
        expect(dash.body.error).toMatch(/Authentication failed \(code 23\)/);
        expect(dash.body.action).toMatch(/POST \/api\/auth/);
        expect(warn.mock.calls.some(c => /POST \/dashboard\/api\/requests by .* refused \(503 remote_shell_unavailable\).*reason=auth-rejected.*action: /.test(String(c[0])))).toBe(true);
      } finally {
        warn.mockRestore();
      }
    });

    it('exposes the readiness and lets an operator re-probe', async () => {
      mockRpc({});
      gateWith(rejected);
      const st = await request(app).get('/api/queue/remote-shell');
      expect(st.status).toBe(200);
      expect(st.body).toMatchObject({ enforced: true, readiness: { reason: 'auth-rejected' } });
      const re = await request(app).post('/api/queue/remote-shell/check');
      expect(re.status).toBe(200);
      expect(re.body.readiness.reason).toBe('auth-rejected');
      const dashStatus = await request(app).get('/dashboard/api/status');
      expect(dashStatus.status).toBe(200);
      expect(dashStatus.body.remoteShell).toMatchObject({ ok: false, enforced: true, reason: 'auth-rejected' });
    });
  });

  describe('Client mistakes and console failures are not 500s', () => {
    const real = jest.requireActual('../../src/client/edr-client.js') as typeof import('../../src/client/edr-client.js');
    const { RPCException: RealRpc } = jest.requireActual('../../src/types/index.js') as typeof import('../../src/types/index.js');
    let lines: string[];
    beforeEach(() => {
      lines = [];
      const push = (...a: unknown[]): void => { lines.push(a.map(String).join(' ')); };
      jest.spyOn(console, 'warn').mockImplementation(push);
      jest.spyOn(console, 'error').mockImplementation(push);
      jest.spyOn(console, 'log').mockImplementation(() => undefined);
    });
    afterEach(() => jest.restoreAllMocks());
    const http = (): string[] => lines.filter(l => l.startsWith('[http] '));
    const loginFails = (error: unknown) => {
      mockRpc({});
      (server as any).edrClient.isAuthenticated = () => false;
      (server as any).edrClient.ensureSession = jest.fn(async () => { throw error; });
    };

    it('POST /api/devices/{id}/upload: a reserved or unsafe name is a 400 in both modes, nothing reaches the console', async () => {
      mockRpc({});
      const orchestrate = jest.spyOn((server as any).sessionOrchestrator, 'executeOperations');
      for (const name of ['CON', 'nul.txt', 'COM1.log', 'a..b', 'x:y', 'trail.', ' lead']) {
        for (const q of ['', '?async=true']) {
          const res = await request(app).post(`/api/devices/HOST-0021/upload${q}`).send({ file: 'QQ==', name });
          expect(res.status).toBe(400);
          expect(res.body).toMatchObject({ field: 'name', code: 'invalid_file_name', timestamp: expect.any(String) });
        }
      }
      const reserved = await request(app).post('/api/devices/HOST-0021/upload').send({ file: 'QQ==', name: 'PRN' });
      expect(reserved.body.error).toBe('Invalid filename: name is a reserved device name');
      expect(orchestrate).not.toHaveBeenCalled();
      expect(http()).toContain('[http] 400 POST /api/devices/HOST-0021/upload: Invalid filename: name is a reserved device name (invalid_file_name)');
    });

    it('queue upload submit: a reserved name is a 400 validation_failed', async () => {
      mockRpc({});
      jest.spyOn((server as any).remoteShell, 'assertReady').mockResolvedValue(undefined);
      const res = await request(app).post('/api/queue/uploads').send({ deviceId: 'd1', fileName: 'aux.txt', fileContent: 'QQ==', requestedBy: 'me' });
      expect(res.status).toBe(400);
      expect(res.body).toMatchObject({ error: 'fileName is a reserved device name', code: 'validation_failed' });
    });

    it('login held back by the rejected-login guard → 503 login_held_back on every console-backed route kind', async () => {
      loginFails(new real.LoginBlockedError(new Date('2026-11-16T08:00:00Z'), 'Boot login skipped: 3 consecutive rejected logins', 'restart-guard'));
      const answers = await Promise.all([
        request(app).get('/api/devices'),                                                  // route()
        request(app).post('/api/devices/HOST-0021/upload').send({ file: 'QQ==', name: 'a.txt' }), // shell
        request(app).get('/api/sessions/HOST-0021/status'),
        request(app).post('/api/queue/uploads').send({ deviceId: 'd1', fileName: 'a.txt', fileContent: 'QQ==', requestedBy: 'me' }),
        request(app).get('/api/tasks'),
        request(app).get('/api/quarantine'),
      ]);
      for (const res of answers) {
        expect(res.status).toBe(503);
        expect(res.body).toMatchObject({ code: 'login_held_back', timestamp: expect.any(String) });
        expect(res.body.hint).toMatch(/administrator retry the login/);
      }
      expect(http().filter(l => /^\[http\] 503 .*\(login_held_back\)/.test(l))).toHaveLength(answers.length);
    });

    it('console rejected the login → 502 login_rejected; console unreachable → 503 with Retry-After', async () => {
      const rejected = new RealRpc({ type: 'exception', code: 1, exceptionType: 'Exceptions\\AuthenticationFailed', message: '' } as never, 'SecurityManager.authenticate');
      Object.defineProperty(rejected, 'loginFailure', { value: { rejected: true, twoFactor: false, locked: false, captcha: false, zone: false } });
      loginFails(rejected);
      for (const res of [await request(app).get('/api/incidents'), await request(app).post('/api/devices/HOST-0021/exec').send({ command: 'id' })]) {
        expect(res.status).toBe(502);
        expect(res.body).toMatchObject({ error: 'Console rejected the login', code: 'login_rejected' });
      }
      const down = new real.ConsoleLoginError('Authentication failed: connect ECONNREFUSED', Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }));
      loginFails(down);
      const res = await request(app).post('/api/devices/HOST-0021/download').send({ path: '/etc/hosts' });
      expect([res.status, res.headers['retry-after'], res.body.code]).toEqual([503, '30', 'console_unreachable']);
      expect(http()).toEqual(expect.arrayContaining([expect.stringMatching(/^\[http\] 502 GET \/api\/incidents: Console rejected the login: .*\(login_rejected\) \| hint: /)]));
    });

    it('a boot login skipped by the rejected-login guard also holds the logins of console requests', async () => {
      const client = (server as any).edrClient;
      client.ensureSession = jest.fn(async () => {});
      // In memory only: a counter file next to queue.db would be read by servers in other test workers
      const counter = new LoginRejectCounter(null);
      (server as any).loginRejects = counter;
      for (let i = 0; i < (server as any).maxLoginRejects; i++) counter.recordRejection();
      const r = await (server as any).loginAndStartBackgroundWork('boot');
      expect(r.ok).toBe(false);
      expect(client.holdLogins).toHaveBeenCalledWith(expect.stringMatching(/^Boot login skipped/));
      expect(client.ensureSession).not.toHaveBeenCalled();
      counter.reset();
    });

    it('unknown device on the shell and session routes is a 404, not a 500', async () => {
      mockRpc({});
      jest.spyOn((server as any).deviceResolver, 'resolve').mockRejectedValue(new HttpError(404, 'Device "nope" not found'));
      const status = await request(app).get('/api/sessions/nope/status');
      expect(status.status).toBe(404);
      expect(status.body.error).toBe('Device "nope" not found');
      jest.spyOn((server as any).remoteShell, 'assertReady').mockResolvedValue(undefined);
      const upload = await request(app).post('/api/devices/nope/upload').send({ file: 'QQ==', name: 'a.txt' });
      expect(upload.status).toBe(404);
    });
  });

  describe('Body limits and dashboard wiring', () => {
    it('the dashboard API enforces its own 16 KB JSON limit', async () => {
      const big = { hostId: 'pe1', filePath: '/x', reason: 'r'.repeat(20 * 1024) };
      const res = await request(app).post('/dashboard/api/requests').send(big);
      expect(res.status).toBe(413);
      expect(res.body).toEqual({ error: 'Request body too large' });
    });

    it('upload routes accept bodies above the 2mb default; other routes do not', async () => {
      const file = 'A'.repeat(3 * 1024 * 1024);
      const other = await request(app).post('/api/queue/files').send({ file });
      expect(other.status).toBe(413);
      const upload = await request(app).post('/api/queue/uploads').send({ deviceId: 'x', fileName: 'a.bin', fileContent: file });
      expect(upload.status).not.toBe(413);
    });

    it('the dashboard uses the in-process queue port and resolver lookup (no HTTP loopback)', async () => {
      const fetchSpy = jest.spyOn(globalThis, 'fetch');
      const resolver = (server as any).deviceResolver as DeviceResolver;
      jest.spyOn(resolver, 'search').mockResolvedValue({ exact: [], prefix: [] });
      const res = await request(app).get('/dashboard/api/hosts?q=web');
      expect(res.status).toBe(200);
      expect(res.body).toEqual([]);
      expect(resolver.search).toHaveBeenCalledWith('web');
      expect(fetchSpy).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });
  });
});
