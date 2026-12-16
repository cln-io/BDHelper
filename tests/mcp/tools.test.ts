/**
 * MCP tools over the endpoint (legacy stateless era, a valid token): list_hosts / get_host (local inventory),
 * list_incidents / get_incident (the REST routes' IncidentHelpers over a mocked console), get_status,
 * get_documentation; the registry's limit clamp, error mapping, `[mcp]` lines, error log and audit.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { IncidentHelpers } from '../../src/server/routes/incidents';
import type { McpDeps } from '../../src/mcp/deps';
import { errorLog } from '../../src/errorlog/recorder';
import { mcpConsoleContext } from '../../src/mcp/console';
import { ConsoleSessionUnavailableError } from '../../src/client/edr-client';

let keys: Keys;
let token: string;
let lines: string[];
const spies: jest.SpyInstance[] = [];

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa);
});
afterAll(() => { keys.server.close(); });
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
  delete process.env.INCIDENT_STATUS_MAP;
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

async function call(deps: Omit<McpDeps, 'config'>, name: string, args: Record<string, unknown> = {}, env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, env), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), msg };
}

// ---------------------------------------------------------------- hosts

const host = (over: Record<string, unknown> = {}) => ({
  protectedEntityId: 'pe-0001', endpointId: 'ep-0001', name: 'WS-0001', fqdn: 'ws-0001.corp.example.com', ip: '192.0.2.10',
  os: 'Windows 11 Enterprise', osFamily: 'windows', isOnline: true, lastSync: '2026-12-09T08:00:00.000Z', powerState: null,
  remoteAccessCapable: true, isManaged: true, groupPath: 'Computers/Example', lastUser: 'alice', users: ['alice'],
  agentVersion: '7.9.1.100', firstSeen: '2026-11-01T00:00:00.000Z', lastSeen: '2026-12-09T08:05:00.000Z', detailsFetchedAt: null, ...over,
});

function inventory(over: Record<string, unknown> = {}) {
  const store = {
    search: jest.fn(async (_f: any) => ({ rows: [{ ...host(), tags: [], matchedBy: 'substring' }], total: 37 })),
    lookup: jest.fn(async (_ref: string) => ({ byId: [], exact: [host()], ip: [], prefix: [] })),
    getFull: jest.fn(async (_id: string) => ({ ...host(), tags: [{ id: 't1', name: 'Finance', type: 0 }], raw: {}, details: { agent: { productVersion: '7.9.1.100' }, policy: { name: 'Default policy' } }, detailsError: null })),
    ...over,
  };
  const presence = jest.fn(async (ids: string[]) => Object.fromEntries(ids.map(id => [id, {
    currentState: 'online', lastOnlineAt: '2026-12-09T08:00:00.000Z',
    nextLikelyOnline: { at: '2026-12-10T07:00:00.000Z', confidence: 0.83, basis: 'bucket' },
    typicalLabel: 'Mon–Fri 08:00–18:00', typicalBasis: 'bucket', samples: 120, onlineRatio: 0.4567, timeZone: 'Europe/Amsterdam',
  }])));
  return { store: store as any, presence: presence as any, status: async () => ({ stale: false, lastSyncAt: '2026-12-09T08:00:00.000Z' }), _store: store, _presence: presence };
}

describe('list_hosts / get_host', () => {
  test('search: rows, presence, envelope; limit clamped to 50; audit carries a digest, never the query', async () => {
    const inv = inventory();
    const audit = jest.fn(async () => undefined);
    const r = await call({ inventory: inv, audit }, 'list_hosts', { query: 'ws-00', limit: 500, state: 'online' });
    expect(r.isError).toBe(false);
    expect(inv._store.search).toHaveBeenCalledWith({ q: 'ws-00', state: 'online', limit: 50, offset: 0 });
    expect(r.json).toMatchObject({ total: 37, limit: 50, returned: 1, truncated: true, indexStale: false });
    expect(r.json.items[0]).toMatchObject({
      host: 'WS-0001', fqdn: 'ws-0001.corp.example.com', ip: '192.0.2.10', group: 'Computers/Example', online: true, lastSeen: '2026-12-09T08:00:00.000Z',
      agentVersion: '7.9.1.100', endpointId: 'ep-0001', matchedBy: 'substring',
      presence: { state: 'online', usualHours: 'Mon–Fri 08:00–18:00', nextLikelyOnline: '2026-12-10T07:00:00.000Z', confidence: 0.83, onlineRatio: 0.46 },
    });
    expect(r.json.items[0].presence.summary).toContain('usually online Mon–Fri 08:00–18:00');
    expect(audit).toHaveBeenCalledTimes(1);
    const detail = (audit.mock.calls[0] as any[])[3];
    expect(detail).toMatchObject({ tool: 'list_hosts', via: 'mcp', outcome: 'ok' });
    expect(detail.args_digest).toMatch(/^[0-9a-f]{16}$/);
    expect(JSON.stringify(audit.mock.calls)).not.toContain('ws-00');
  });

  test('search default limit 10', async () => {
    const inv = inventory();
    await call({ inventory: inv }, 'list_hosts', {});
    expect(inv._store.search).toHaveBeenCalledWith({ q: null, state: null, limit: 10, offset: 0 });
  });

  test('get_host: details, tags, presence, dashboard link from MCP_RESOURCE_URL', async () => {
    const r = await call({ inventory: inventory() }, 'get_host', { host: 'ws-0001' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({
      host: 'WS-0001', managed: true, policy: 'Default policy', tags: [{ id: 't1', name: 'Finance', type: 'Custom' }],
      details: { policy: { name: 'Default policy' } },
      dashboardUrl: 'https://bdhelper.example.test/dashboard/hosts/pe-0001',
      presence: { nextLikelyOnline: '2026-12-10T07:00:00.000Z' },
    });
  });

  test('get_host: policyInfo and protection from the console details (getEntityInfo); null without details', async () => {
    const details = {
      source: 'getEntityInfo',
      policy: { id: 'p-active', name: 'Example Rule Policy', enforced: false, inheritedFrom: null, lastModified: '2026-11-01T10:00:00.000Z', confirmed: true },
      assignedPolicy: { id: 'p-group', name: 'Example Group Policy' },
      features: { edr: { installed: true, enabled: true }, atc: { installed: true, enabled: true }, sandbox: { installed: true, enabled: false }, firewall: { installed: false, enabled: false }, odd: { installed: null, enabled: null } },
      hasLiveSearch: true,
    };
    const inv = inventory({ getFull: jest.fn(async () => ({ ...host(), tags: [], raw: {}, details, detailsError: null })) });
    const r = await call({ inventory: inv }, 'get_host', { host: 'ws-0001' });
    expect(r.isError).toBe(false);
    expect(r.json.policy).toBe('Example Rule Policy');
    expect(r.json.policyInfo).toEqual({ name: 'Example Rule Policy', id: 'p-active', inheritedFrom: null, lastModified: '2026-11-01T10:00:00.000Z', enforced: false, confirmed: true, assignedPolicy: { name: 'Example Group Policy', id: 'p-group' } });
    expect(r.json.protection).toEqual({ source: 'getEntityInfo', modules: { edr: 'on', atc: 'on', sandbox: 'off', firewall: 'not installed', odd: 'unknown' }, liveSearch: true });

    const none = await call({ inventory: inventory({ getFull: jest.fn(async () => ({ ...host(), tags: [], raw: {}, details: null, detailsError: null })) }) }, 'get_host', { host: 'ws-0001' });
    expect(none.json).toMatchObject({ policy: null, policyInfo: null, protection: null });
  });

  test('get_host: policyInfo and protection from the Public API details (getManagedEndpointDetails)', async () => {
    const details = { source: 'getManagedEndpointDetails', policy: { id: 'p1', name: 'Default policy', applied: true }, modules: { antimalware: true, firewall: false, advancedThreatControl: true } };
    const inv = inventory({ getFull: jest.fn(async () => ({ ...host(), tags: [], raw: {}, details, detailsError: null })) });
    const r = await call({ inventory: inv }, 'get_host', { host: 'ws-0001' });
    expect(r.json.policyInfo).toEqual({ name: 'Default policy', id: 'p1', applied: true });
    expect(r.json.protection).toEqual({ source: 'getManagedEndpointDetails', modules: { antimalware: true, firewall: false, advancedThreatControl: true } });
  });

  test('host consoleUrl: {console origin}/#!/network/endpoint/{protectedEntityId}; null for a non-hex id or without BITDEFENDER_BASE_URL; CONSOLE_HOST_URL overrides', async () => {
    const PE = '0123456789abcdef01234567';
    const hex = () => inventory({
      search: jest.fn(async () => ({ rows: [{ ...host({ protectedEntityId: PE, endpointId: 'fedcba9876543210fedcba98' }), tags: [] }], total: 1 })),
      lookup: jest.fn(async () => ({ byId: [], exact: [host({ protectedEntityId: PE, endpointId: 'fedcba9876543210fedcba98' })], ip: [], prefix: [] })),
      getFull: jest.fn(async () => ({ ...host({ protectedEntityId: PE, endpointId: 'fedcba9876543210fedcba98' }), tags: [], raw: {}, details: null, detailsError: null })),
    });
    const env = { BITDEFENDER_BASE_URL: 'https://console.example.test/some/path' };
    const list = await call({ inventory: hex() }, 'list_hosts', {}, env);
    // Built from the protected entity id, never the endpoint id
    expect(list.json.items[0].consoleUrl).toBe(`https://console.example.test/#!/network/endpoint/${PE}`);
    expect(list.json.items[0].dashboardUrl).toBe(`https://bdhelper.example.test/dashboard/hosts/${PE}`);
    const one = await call({ inventory: hex() }, 'get_host', { host: 'ws-0001' }, env);
    expect(one.json.consoleUrl).toBe(`https://console.example.test/#!/network/endpoint/${PE}`);
    expect(one.json.dashboardUrl).toBe(`https://bdhelper.example.test/dashboard/hosts/${PE}`);
    const none = await call({ inventory: hex() }, 'get_host', { host: 'ws-0001' });
    expect(none.json.consoleUrl).toBeNull();
    const notHex = await call({ inventory: inventory() }, 'list_hosts', {}, env);
    expect(notHex.json.items[0].consoleUrl).toBeNull();
    const over = await call({ inventory: hex() }, 'get_host', { host: 'ws-0001' }, { ...env, CONSOLE_HOST_URL: '{base}/#!/network/eps/endpoint/{id}' });
    expect(over.json.consoleUrl).toBe(`https://console.example.test/#!/network/eps/endpoint/${PE}`);
  });

  test('get_host: ambiguous name and not found are isError with candidates, logged', async () => {
    const two = inventory({ lookup: jest.fn(async () => ({ byId: [], exact: [host(), host({ endpointId: 'ep-0002', protectedEntityId: 'pe-0002' })], ip: [], prefix: [] })) });
    const a = await call({ inventory: two }, 'get_host', { host: 'ws-0001' });
    expect(a.isError).toBe(true);
    expect(a.json).toMatchObject({ error: 'ambiguous_host', retryable: false });
    expect(a.json.detail.candidates).toHaveLength(2);
    const none = inventory({ lookup: jest.fn(async () => ({ byId: [], exact: [], ip: [], prefix: [host({ name: 'WS-00011' })] })) });
    const n = await call({ inventory: none }, 'get_host', { host: 'ws-0001' });
    expect(n.json).toMatchObject({ error: 'host_not_found', detail: { suggestions: [{ name: 'WS-00011' }] } });
    expect(lines.some(l => l.startsWith('[mcp] tool get_host failed (host_not_found)'))).toBe(true);
    expect(lines.some(l => /^\[mcp\] tools\/call get_host -> 200 error \(host_not_found\)/.test(l))).toBe(true);
  });

  test('a handler crash: internal_error, [mcp] line, error log record', async () => {
    const record = jest.spyOn(errorLog, 'record');
    try {
      const bad = inventory({ search: jest.fn(async () => { throw new Error('SQLITE_BUSY: database is locked'); }) });
      const r = await call({ inventory: bad }, 'list_hosts', { query: 'x' });
      expect(r.json).toEqual({ error: 'internal_error', message: 'SQLITE_BUSY: database is locked', retryable: false });
      expect(lines.some(l => l.startsWith('[mcp] tool list_hosts failed (internal_error): SQLITE_BUSY'))).toBe(true);
      expect(record).toHaveBeenCalledWith(expect.objectContaining({ source: 'mcp', severity: 'error', kind: 'internal_error', route: 'tool:list_hosts' }));
    } finally {
      record.mockRestore();
    }
  });
});

// ---------------------------------------------------------------- incidents

const CONSOLE = 'https://console.example.test';

const incident = (over: Record<string, unknown> = {}) => ({
  _id: '0123456789abcdef01234567', number: 4711, status: 1, priority: 2, score: 73, type: 2,
  created: '2026-12-08T10:00:00.000Z', lastUpdated: '2026-12-09T07:30:00.000Z',
  assignedUser: { id: null, companyId: null }, company: { _id: 'c1', name: 'Example Company' }, alerts: 3,
  entities: [{ label: 'WS-0001', type: 1 }, { label: '192.0.2.10', type: 2 }],
  mitreTags: ['T1059'], specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell', 'Credential access'] },
  ...over,
});

function consoleMock(opts: { nodesFail?: boolean } = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const makeModelRequest = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data });
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const byNumber = (data.filter as any[]).find(f => f.property === 'number');
      if (byNumber) return { result: { data: [incident({ number: byNumber.value })], total: 1 } };
      return { result: { data: [incident(), incident({ _id: 'fedcba9876543210fedcba98', number: 4710, status: 2, type: 1, assignedUser: { id: 'u1', companyId: 'c1' } })], total: 42 } };
    }
    if (action === 'EdrEvents') return { result: { data: Array.from({ length: 30 }, (_, i) => ({ _id: `a${i}`, name: `Alert ${i}`, type: 184 })), total: 30 } };
    if (action === 'EdrNodes') { if (opts.nodesFail) throw new Error('RPC timed out'); return { result: { data: [{ _id: 'n1', type: 1, name: 'WS-0001' }] } }; }
    if (action === 'EdrResponseActions') return { result: { data: [{ _id: 'ra1', type: 3, status: 1 }], total: 1 } };
    if (action === 'UnifiedIncidents' && method === 'getIncidentsEntities') return { result: [{ label: 'WS-0001', type: 1 }] };
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest } } as any);
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null as { reason: string } | null, bootLogin: () => null };
  return { port, gate, calls, makeModelRequest };
}

describe('list_incidents / get_incident', () => {
  test('search: the REST filter array, rows with status names, envelope', async () => {
    const c = consoleMock();
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { status: 'open,investigating', type: 'edr', search: 'powershell', unassigned: true, limit: 5 }, { BITDEFENDER_BASE_URL: CONSOLE });
    expect(r.isError).toBe(false);
    expect(c.calls[0]).toEqual({ action: 'UnifiedIncidents', method: 'readRecords', data: { page: 1, limit: 5, filter: [
      { property: 'status', value: [1, 2] }, { property: 'assignee', value: '000000000000000000000001' },
      { property: 'searchFields.values.alerts', value: 'powershell' }, { property: 'type', value: [2] },
    ] } });
    expect(r.json).toMatchObject({ total: 42, limit: 5, returned: 2, truncated: true });
    expect(r.json.items[0]).toEqual({
      number: 4711, id: '0123456789abcdef01234567', consoleUrl: `${CONSOLE}/#!/incidents/0123456789abcdef01234567`,
      status: 'open', severity: 'high', score: 73, priority: 2, kind: 'edr', host: 'WS-0001',
      created: '2026-12-08T10:00:00.000Z', updated: '2026-12-09T07:30:00.000Z', alertCount: 3,
      alertNames: ['Suspicious PowerShell', 'Credential access'], entities: ['WS-0001', '192.0.2.10'], assigned: false,
    });
    expect(Object.keys(r.json.items[0]).slice(0, 4)).toEqual(['number', 'id', 'consoleUrl', 'status']);
    expect(r.json.items[1]).toMatchObject({ kind: 'xdr', status: 'investigating', assigned: true, consoleUrl: `${CONSOLE}/#!/incidents/fedcba9876543210fedcba98` });
  });

  test('consoleUrl: null without BITDEFENDER_BASE_URL; CONSOLE_INCIDENT_URL overrides the template', async () => {
    const c = consoleMock();
    const none = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {});
    expect(none.json.items[0].consoleUrl).toBeNull();
    const over = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {}, {
      BITDEFENDER_BASE_URL: `${CONSOLE}/some/path`, CONSOLE_INCIDENT_URL: '{base}/console/#!/incidents/{id}?tab=overview',
    });
    expect(over.json.items[0].consoleUrl).toBe(`${CONSOLE}/console/#!/incidents/0123456789abcdef01234567?tab=overview`);
  });

  test('hostname: resolved in the inventory, then the console filtered by the host\'s incident entity', async () => {
    const c = consoleMock();
    const inv = inventory();
    const r = await call({ incidents: { port: c.port, console: c.gate }, inventory: inv }, 'list_incidents', { host: 'ws-0001.corp.example.com' });
    expect(inv._store.lookup).toHaveBeenCalledWith('ws-0001.corp.example.com');
    expect(c.calls.map(x => x.method)).toEqual(['getIncidentsEntities', 'readRecords']);
    expect(c.calls[0].data.searchString).toBe('WS-0001');
    expect(c.calls[1].data.filter).toContainEqual({ property: 'entities', value: [{ label: 'WS-0001', type: 1 }] });
    expect(c.calls[1].data.filter[0]).toEqual({ property: 'status', value: [1, 2] });
    expect(r.json).toMatchObject({ method: 'console_entity_filter', resolvedHost: { host: 'WS-0001', resolvedFrom: 'inventory', dashboardUrl: 'https://bdhelper.example.test/dashboard/hosts/pe-0001' } });
  });

  describe('organization incidents (MCP_INCLUDE_ORGANIZATION_INCIDENTS)', () => {
    const body = (types: number[]) => ({ page: 1, limit: 10, filter: [
      { property: 'status', value: [1, 2] }, { property: 'assignee', value: null },
      { property: 'searchFields.values.alerts', value: '' }, { property: 'type', value: types },
    ] });

    test('default (unset): endpoint incidents only, filtered by the console in the same readRecords request; typeDefault says so', async () => {
      const c = consoleMock();
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {});
      expect(c.calls).toEqual([{ action: 'UnifiedIncidents', method: 'readRecords', data: body([2]) }]);
      expect(r.json.filters.type).toBe('edr');
      expect(r.json.typeDefault).toBe('endpoint (organization incidents excluded by MCP_INCLUDE_ORGANIZATION_INCIDENTS=false; pass type: any to include)');
      expect(r.json.total).toBe(42);
    });

    test('a severity scan keeps the console-side type filter on every page; total counts what the console returned for it', async () => {
      const c = consoleMock();
      // A filter-aware console: 150 endpoint and 30 organization incidents, 100 per page
      const all = [
        ...Array.from({ length: 150 }, (_, i) => incident({ _id: (i + 1).toString(16).padStart(24, '0'), number: 5000 + i, type: 2, score: i % 2 ? 80 : 20 })),
        ...Array.from({ length: 30 }, (_, i) => incident({ _id: (i + 1000).toString(16).padStart(24, '0'), number: 6000 + i, type: 1, score: 95 })),
      ];
      c.makeModelRequest.mockImplementation(async (_s: string, action: string, method: string, data: any) => {
        c.calls.push({ action, method, data });
        const types = (data.filter as any[]).find(f => f.property === 'type')?.value ?? [1, 2];
        const rows = all.filter(r => types.includes(r.type));
        return { result: { data: rows.slice((data.page - 1) * data.limit, data.page * data.limit), total: rows.length } };
      });
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { severity: 'high', limit: 50 });
      expect(c.calls.map(x => x.data.page)).toEqual([1, 2]);
      for (const x of c.calls) expect(x.data.filter).toContainEqual({ property: 'type', value: [2] });
      expect(r.json).toMatchObject({ total: 75, returned: 50, consoleTotal: 150, scan_complete: true });
      expect(r.json.items.every((x: any) => x.kind === 'edr')).toBe(true);
    });

    test('nothing matched under the default: the hint names type: "any"', async () => {
      const c = consoleMock();
      c.makeModelRequest.mockImplementation(async () => ({ result: { data: [], total: 0 } }));
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { status: 'closed' });
      expect(r.json.hint).toBe('no incident matched; type: "any" includes organization incidents');
    });

    test('an explicit type wins over MCP_INCLUDE_ORGANIZATION_INCIDENTS=true', async () => {
      const c = consoleMock();
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { type: 'endpoint' }, { MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'true' });
      expect(c.calls[0].data).toEqual(body([2]));
      expect(r.json.typeDefault).toBeUndefined();
    });

    test('a host search with an explicit type: entity filter plus that type', async () => {
      const c = consoleMock();
      await call({ incidents: { port: c.port, console: c.gate }, inventory: inventory() }, 'list_incidents', { host: 'ws-0001', type: 'organization' });
      expect(c.calls[1].data.filter.slice(3)).toEqual([{ property: 'entities', value: [{ label: 'WS-0001', type: 1 }] }, { property: 'type', value: [1] }]);
    });

    test('MCP_INCLUDE_ORGANIZATION_INCIDENTS=true: both types', async () => {
      const c = consoleMock();
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {}, { MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'TRUE' });
      expect(c.calls[0].data).toEqual(body([1, 2]));
      expect(r.json.filters.type).toBe('all');
      expect(r.json.typeDefault).toBe('all (MCP_INCLUDE_ORGANIZATION_INCIDENTS=true)');
    });

    test.each([
      ['organization', [1], 'xdr'], ['xdr', [1], 'xdr'], ['any', [1, 2], 'all'], ['all', [1, 2], 'all'], ['endpoint', [2], 'edr'],
    ])('an explicit type (%s) overrides the default', async (type, types, echo) => {
      const c = consoleMock();
      const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { type });
      expect(c.calls[0].data).toEqual(body(types));
      expect(r.json.filters.type).toBe(echo);
      expect(r.json.typeDefault).toBeUndefined();
    });

    test('a host search keeps every type (entity filter without type, as the console sends it)', async () => {
      const c = consoleMock();
      const r = await call({ incidents: { port: c.port, console: c.gate }, inventory: inventory() }, 'list_incidents', { host: 'ws-0001' });
      expect(c.calls[1].data.filter.map((f: any) => f.property)).toEqual(['status', 'assignee', 'searchFields.values.alerts', 'entities']);
      expect(r.json.typeDefault).toBe('all (host searches keep organization incidents that involve the host)');
    });

    test('an unknown value: one [mcp] [CONFIG] warning, the default (excluded) applies', async () => {
      const c = consoleMock();
      await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {}, { MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'yes' });
      expect(c.calls[0].data).toEqual(body([2]));
      expect(lines.filter(l => l.startsWith('[mcp] [CONFIG] MCP_INCLUDE_ORGANIZATION_INCIDENTS="yes" is not true or false'))).toHaveLength(1);
    });
  });

  test('status names follow INCIDENT_STATUS_MAP', async () => {
    process.env.INCIDENT_STATUS_MAP = '{"closed":4,"false_positive":3}';
    const c = consoleMock();
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (s, a, m, d) => (a === 'UnifiedIncidents' && m === 'readRecords' ? { result: { data: [incident({ status: 4 })], total: 1 } } : orig(s, a, m, d)));
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { status: 'closed' });
    expect((c.makeModelRequest.mock.calls[0] as any[])[3].filter[0]).toEqual({ property: 'status', value: [4] });
    expect(r.json.items[0]).toMatchObject({ status: 'closed' });
    expect(r.json.items[0].statusCode).toBeUndefined();
  });

  test('unknown status: invalid_argument with the allowed names', async () => {
    const c = consoleMock();
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', { status: 'pending' });
    expect(r.json).toMatchObject({ error: 'invalid_argument', retryable: false, detail: { allowed: expect.arrayContaining(['open', 'all']) } });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });

  test.each([
    ['not configured', { configured: () => false }, false, 'not_configured'],
    ['login blocked', { loginBlock: () => ({ reason: 'credentials rejected' }) }, true, 'login_blocked'],
    ['boot login running', { isAuthenticated: () => false, bootLogin: () => ({ ok: false, pending: true, error: null }) }, true, 'boot_login_running'],
    ['no session', { isAuthenticated: () => false }, true, 'no_session'],
  ])('console not ready (%s): console_unavailable at once, no console call', async (_n, over, retryable, reason) => {
    const c = consoleMock();
    const r = await call({ incidents: { port: c.port, console: { ...c.gate, ...over } as any } }, 'list_incidents', {});
    expect(r.json).toMatchObject({ error: 'console_unavailable', retryable, detail: { reason } });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
    expect(lines.some(l => l.startsWith('[mcp] tool list_incidents failed (console_unavailable)'))).toBe(true);
  });

  test('a console failure: console_error, retryable, logged', async () => {
    const c = consoleMock();
    c.makeModelRequest.mockRejectedValue(new Error('request to console.example.com timed out after 15000 ms'));
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {});
    expect(r.json).toMatchObject({ error: 'console_error', retryable: true });
    expect(lines.some(l => l.startsWith('[mcp] tool list_incidents failed (console_error): incident search failed: request to console.example.com timed out'))).toBe(true);
  });

  test('a slow console: timeout after MCP_TOOL_TIMEOUT_MS', async () => {
    const c = consoleMock();
    c.makeModelRequest.mockImplementation(() => new Promise(() => undefined));
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'list_incidents', {}, { MCP_TOOL_TIMEOUT_MS: '1000' });
    expect(r.json).toMatchObject({ error: 'timeout', retryable: true });
  });

  test('get_incident by number: row, capped alerts, a failed section as {error}, actions', async () => {
    const c = consoleMock({ nodesFail: true });
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'get_incident', { incident: '4711' }, { BITDEFENDER_BASE_URL: CONSOLE });
    expect(r.isError).toBe(false);
    expect(r.json.summary.consoleUrl).toBe(`${CONSOLE}/#!/incidents/0123456789abcdef01234567`);
    expect(c.calls[0].data.filter).toContainEqual({ property: 'number', value: 4711 });
    expect(r.json.summary).toMatchObject({ number: 4711, kind: 'edr', status: 'open', severity: 'high', host: 'WS-0001', mitreTags: ['T1059'], hosts: [{ host: 'WS-0001', endpointId: 'ep-0001' }], counts: { alerts: 30, nodes: null, responseActions: 1 } });
    expect(r.json.alerts).toMatchObject({ total: 30, offset: 0, returned: 25, truncated: true, next_offset: 25 });
    expect(r.json.alerts.items).toHaveLength(25);
    expect(r.json.nodes).toEqual({ error: 'RPC timed out' });
    expect(r.json.responseActions).toMatchObject({ total: 1, returned: 1, truncated: false });
    expect(lines.some(l => l.startsWith('[mcp] tool get_incident: nodes could not be read: RPC timed out'))).toBe(true);
  });

  test('get_incident: an invalid reference is invalid_argument', async () => {
    const c = consoleMock();
    const r = await call({ incidents: { port: c.port, console: c.gate } }, 'get_incident', { incident: 'abc' });
    expect(r.json).toMatchObject({ error: 'invalid_argument' });
    expect(r.json.message).toContain('incident number');
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------- status, docs, unwired sources

describe('get_status', () => {
  test('summary from local state only (no session probe)', async () => {
    const probeSession = jest.fn(async () => 'ok' as const);
    const r = await call({
      status: {
        queue: {
          getStats: async () => ({ pendingJobs: 1, processingJobs: 0, completedJobs: 5, storedInConsoleJobs: 0, failedJobs: 1, expiredJobs: 0, cancelledJobs: 0 }),
          getWorkerState: () => ({ running: true, lastCycleAt: new Date(), nextCycleAt: new Date(Date.now() + 5000), intervalMs: 5000, cycleInProgress: false, paused: null }),
        },
        storage: async () => ({ usedBytes: 10, quotaBytes: 100, percent: 10, retentionDays: 31, jobsWithContent: 1, oldestContentAt: null, evictedCount: {} as any, lastSweepAt: null }),
        console: { baseUrl: 'https://console.example.com', isConfigured: () => true, isAuthenticated: () => true, probeSession, loginBlock: () => null, bootLogin: () => ({ at: 'x', ok: true, error: null, trigger: 'boot', backgroundStarted: true }), lastAuthAt: () => null },
        inventory: async () => ({ enabled: true, source: 'console', stale: false, lastSyncAt: '2026-12-09T08:00:00.000Z', counts: { total: 10, online: 4, offline: 6, unknown: 0 } }),
        remoteShell: () => ({ checked: true, ok: true, enforced: true, checkedAt: '2026-12-09T08:00:00.000Z' }),
        quarantine: async () => ({ enabled: true, lastReadAt: '2026-12-09T08:00:00.000Z' }),
      },
    }, 'get_status');
    expect(r.isError).toBe(false);
    expect(probeSession).not.toHaveBeenCalled();
    expect(r.json).toMatchObject({
      health: { level: 'ok', reasons: [] },
      console: { configured: true, host: 'console.example.com', sessionHeld: true, loginBlocked: null, bootLogin: { ok: true } },
      remoteShell: { ok: true, enforced: true },
      queue: { pending: 1, failed: 1, workerRunning: true },
      storage: { percent: 10 },
      lanes: { inventory: { stale: false, hosts: { total: 10, online: 4 } }, quarantine: { enabled: true } },
    });
    expect(typeof r.json.service.version).toBe('string');
  });
});

describe('unwired sources and docs', () => {
  test('a tool whose source is missing answers unavailable', async () => {
    const r = await call({}, 'list_hosts', {});
    expect(r.json).toMatchObject({ error: 'unavailable' });
  });

  test('get_documentation: overview with the topic list; a topic as markdown text', async () => {
    const o = await call({}, 'get_documentation', {});
    expect(o.json).toContain('## Topics');
    expect(o.json).toContain('https://bdhelper.example.test/dashboard');
    const t = await call({}, 'get_documentation', { topic: 'incidents' });
    expect(t.json).toContain('# Incidents');
  });
});

describe('the console as the incident tools see it (never a login)', () => {
  test('makeModelRequest goes to the no-login call; everything else is the real context', async () => {
    const noLogin = jest.fn(async () => ({ result: { ok: true } }));
    const loginCapable = jest.fn();
    const ctx = { edrClient: { makeModelRequestNoLogin: noLogin, makeModelRequest: loginCapable, isAuthenticated: () => true }, other: 1 } as any;
    const view = mcpConsoleContext(ctx);
    expect((view as any).other).toBe(1);
    expect(view.edrClient.isAuthenticated()).toBe(true);
    await view.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'readRecords', { page: 1 });
    expect(noLogin).toHaveBeenCalledWith('CCORE', 'UnifiedIncidents', 'readRecords', { page: 1 });
    expect(loginCapable).not.toHaveBeenCalled();
  });

  test('a session the console rejects mid-call: console_unavailable, no login, no retry', async () => {
    const noLogin = jest.fn(async () => { throw new ConsoleSessionUnavailableError(); });
    const port = new IncidentHelpers(mcpConsoleContext({ edrClient: { makeModelRequestNoLogin: noLogin } } as any));
    const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null };
    const r = await call({ incidents: { port, console: gate } }, 'list_incidents', {});
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'console_unavailable', retryable: true, detail: { reason: 'no_session' } });
    expect(noLogin).toHaveBeenCalledTimes(1);
  });

  test('after the tool timeout no further console read is sent', async () => {
    let release: () => void = () => {};
    const noLogin = jest.fn(() => new Promise(resolve => { release = () => resolve({ result: { data: { items: [] } } }); }));
    const port = new IncidentHelpers(mcpConsoleContext({ edrClient: { makeModelRequestNoLogin: noLogin } } as any));
    const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null };
    const r = await call({ incidents: { port, console: gate } }, 'get_incident', { incident: '42' }, { MCP_TOOL_TIMEOUT_MS: '1000' });
    expect(r.json).toMatchObject({ error: 'timeout' });
    const sent = noLogin.mock.calls.length;
    release();
    await new Promise(r2 => setTimeout(r2, 50));
    expect(noLogin.mock.calls.length).toBe(sent);
  });

  test('a host_not_found message (it quotes the argument) stays out of the log', async () => {
    const r = await call({ inventory: { store: { lookup: () => ({ byId: [], exact: [], ip: [], prefix: [] }), search: () => ({ total: 0, items: [] }), getFull: () => null } as any } }, 'get_host', { host: 'secret-host-name-77' });
    expect(r.json).toMatchObject({ error: 'host_not_found' });
    expect(JSON.stringify(r.json)).toContain('secret-host-name-77');
    for (const l of lines) expect(l).not.toContain('secret-host-name-77');
  });
});
