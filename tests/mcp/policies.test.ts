/**
 * get_policy over a mocked console (example values only, never a live call): the exact PolicyTemplates.getPolicy and
 * readRecords requests as captured, the module summary from the captured flag paths (unknown when missing), host →
 * active policy id, names through the console list (exact, unique part, ambiguous) with the inventory fallback, list
 * mode (compact, never uiSettings), the cache, hidden characters stripped, the console link, errors logged.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { clearPolicyListCache, matchPolicyName, ownerName, policyModules, POLICY_MODULE_FLAGS } from '../../src/mcp/tools/policies';
import { buildConsolePolicyUrl } from '../../src/services/console-links';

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
  clearPolicyListCache();
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const CONSOLE = 'https://console.example.test';
const COMPANY = '0123456789abcdef01234567';
const PID = 'aaaaaaaaaaaaaaaaaaaaaa01';

/** The captured uiSettings parts (example values). */
const UI = {
  antimalware: {
    antiExploit: { enable: true }, antiTampering: { vulnerableDrivers: { action: 3, enabled: true } },
    dynamicThreatDefense: { enable: true, enableGlobalReportingForFiles: true, enableGlobalReportingForNetwork: true },
    onAccess: { onAccessScanning: { enable: true, profile: 4 } },
    onExecute: { virusControl: { enable: true, profile: 2, defaultAction: 1, kernelApiMonitor: { enabled: false } } },
  },
  blocklistRules: { enabled: true },
  contentControl: { webAccess: { enable: false, profileType: 3, useExceptions: true, webRules: [], scheduler: [] } },
  deviceControl: { dataLossPrevention: { enable: true }, dataLossPreventionExceptions: { enable: false, rules: [] } },
  edrSensor: { general: { enabled: true, responseActions: { enabled: false, preExecution: false, postExecution: false } } },
  encryption: { enabled: false, mode: 0, encryptPolicy: {} },
  exchange: { blackList: { enable: false, list: [] }, quarantine: { deleteFilesOlderThan: 15 } },
  firewall: { settings: { enable: false, blockPortScan: true, allowInternetConnectionSharing: false } },
  general: { allowChangeByOtherUsers: true },
  indicatorsOfRisk: { enabled: true },
  integrityMonitor: { realTime: { enabled: false, ruleProcessingMode: 'medium', mode: 2, ruleSetIds: [] } },
  liveSearch: { enabled: true },
  networkSandboxing: { enabled: false, analysisMode: 1, remediationActions: { defaultAction: 3 } },
  patchManagement: { maintenanceWindows: [] },
  phasr: { enabled: false },
};

const policy = (over: Record<string, unknown> = {}) => ({
  _id: PID, name: 'Example_Workstations_v1', company: { id: COMPANY, name: 'Example Org' }, created: '2024-11-21T11:12:43', lastModified: '2026-11-19T18:05:14',
  default: false, readOnly: false, service: 3, ownerId: 'bbbbbbbbbbbbbbbbbbbbbb01', ownerFullName: 'Example Admin', ownerUserName: 'admin@example.com',
  inheritance: [], inheritors: [{ name: 'Example_Workstations_Test', id: 'aaaaaaaaaaaaaaaaaaaaaa02' }], uiSettings: UI, ...over,
});

const listRow = (i: number, name: string, over: Record<string, unknown> = {}) => ({
  ...policy({ _id: `cccccccccccccccccccccc${String(i).padStart(2, '0')}`, name, inheritors: [] }), applied: null, pending: null, targets: null, ...over,
});

function consoleWith(opts: { get?: (data: any) => unknown; rows?: unknown[]; total?: number; list?: (data: any) => unknown } = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const call = jest.fn(async (action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    if (action === 'PolicyTemplates' && method === 'getPolicy') return opts.get ? opts.get(data) : { result: { success: true, data: policy({ _id: data.policyTemplateId }) } };
    if (action === 'PolicyTemplates' && method === 'readRecords') {
      if (opts.list) return opts.list(data);
      const rows = opts.rows ?? [];
      const start = (data.page - 1) * data.limit;
      return { result: { total: opts.total ?? rows.length, data: rows.slice(start, start + data.limit) } };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { hunting: { port: { call, company: async () => ({ id: COMPANY, name: 'Example Org' }) }, console: gate }, calls };
}

const hostRec = { protectedEntityId: 'pe-0001', endpointId: 'ep-0001', name: 'WS-EXAMPLE-01', fqdn: null, ip: '192.0.2.10', groupPath: 'Computers' };
function inventory(details: Record<string, unknown> | null, active: Array<{ id: string; name: string | null; hosts: number }> = []) {
  return {
    store: {
      lookup: jest.fn(async () => ({ byId: [], exact: [hostRec], ip: [], prefix: [] })),
      getFull: jest.fn(async () => ({ ...hostRec, tags: [], raw: {}, details, detailsError: null })),
      activePolicies: jest.fn(async () => active),
    } as any,
  };
}

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_policy', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

describe('get_policy: one policy', () => {
  test('by id: exactly PolicyTemplates.getPolicy {policyTemplateId}; modules from the captured flags; owner full name only; link', async () => {
    const c = consoleWith();
    const r = await call({ hunting: c.hunting }, { policy: PID.toUpperCase() });
    expect(r.isError).toBe(false);
    expect(c.calls).toEqual([{ action: 'PolicyTemplates', method: 'getPolicy', data: { policyTemplateId: PID } }]);
    const p = r.json.policy;
    expect(p).toMatchObject({ name: 'Example_Workstations_v1', id: PID, owner: 'Example Admin', company: 'Example Org', created: '2024-11-21T11:12:43', lastModified: '2026-11-19T18:05:14', isDefault: null });
    expect(JSON.stringify(r.json)).not.toContain('admin@example.com');
    expect(JSON.stringify(r.json)).not.toContain('bbbbbbbbbbbbbbbbbbbbbb01');
    expect(p.timesNote).toMatch(/without a UTC offset/);
    // The console's editor for the captured policy: Sandbox OFF, Firewall OFF, Device Control ON, Incidents Sensor ON, Blocklist ON, Live Search ON
    expect(p.modules).toMatchObject({ sandboxAnalyzer: 'off', firewall: 'off', deviceControl: 'on', edrSensor: 'on', blocklist: 'on', liveSearch: 'on' });
    expect(p.modules).toMatchObject({
      onAccessScanning: 'on', onExecuteVirusControl: 'on', dynamicThreatDefense: 'on', antiExploit: 'on', antiTamperingVulnerableDrivers: 'on',
      edrResponseActions: 'off', edrResponseActionsPreExecution: 'off', edrResponseActionsPostExecution: 'off', webAccessControl: 'off',
      encryption: 'off', integrityMonitoringRealTime: 'off', riskIndicators: 'on', phasr: 'off', exchangeBlackList: 'off',
    });
    expect(p.inheritors).toMatchObject({ total: 1, items: ['Example_Workstations_Test'] });
    expect(p.consoleUrl).toBe(`${CONSOLE}/#!/policies/edit/${PID}/policy/details`);
    expect(p.consoleUrlNote).toMatch(/not to Save/);
    expect(r.json.matchedBy).toBe('id');
    expect(lines.some(l => /^\[mcp\] tool get_policy: PolicyTemplates\.getPolicy in \d+ ms/.test(l))).toBe(true);
  });

  test('a pasted console link gives its id', async () => {
    const c = consoleWith();
    const r = await call({ hunting: c.hunting }, { policy: `${CONSOLE}/#!/policies/edit/${PID}/policy/details` });
    expect(r.json.matchedBy).toBe('console_url');
    expect(c.calls[0].data).toEqual({ policyTemplateId: PID });
  });

  test('missing or non-boolean flags are unknown, never a guess; hidden characters stripped; noOwner hides the owner', async () => {
    const ui = { antimalware: { onAccess: { onAccessScanning: { enable: 1 } } }, firewall: { settings: {} }, edrSensor: { general: { enabled: 'true' } } };
    const c = consoleWith({ get: d => ({ result: { success: true, data: policy({ _id: d.policyTemplateId, name: 'Ex​ample‮', uiSettings: ui, noOwner: true, inheritors: [{ name: 'A⁦b' }] }) } }) });
    const r = await call({ hunting: c.hunting }, { policy: PID });
    const p = r.json.policy;
    expect(Object.values(p.modules).every(v => v === 'unknown')).toBe(true);
    expect(Object.keys(p.modules)).toHaveLength(POLICY_MODULE_FLAGS.length);
    expect(p.name).toBe('Example');
    expect(p.inheritors.items).toEqual(['Ab']);
    expect(p).toMatchObject({ owner: null, noOwner: true });
  });

  test('by host: the active policy id from the inventory details; assignedPolicy echoed', async () => {
    const c = consoleWith();
    const inv = inventory({ policy: { id: PID, name: 'Example_Workstations_v1' }, assignedPolicy: { id: 'aaaaaaaaaaaaaaaaaaaaaa09', name: 'Example Group Policy' } });
    const r = await call({ hunting: c.hunting, inventory: inv }, { host: 'WS-EXAMPLE-01' });
    expect(r.isError).toBe(false);
    expect(c.calls).toEqual([{ action: 'PolicyTemplates', method: 'getPolicy', data: { policyTemplateId: PID } }]);
    expect(r.json).toMatchObject({ host: 'WS-EXAMPLE-01', assignedPolicy: { id: 'aaaaaaaaaaaaaaaaaaaaaa09', name: 'Example Group Policy' } });
  });

  test('by host without a known 24-hex policy id: not_found, no console call', async () => {
    const c = consoleWith();
    const r = await call({ hunting: c.hunting, inventory: inventory({ policy: { name: 'Example policy' } }) }, { host: 'WS-EXAMPLE-01' });
    expect(r.json).toMatchObject({ error: 'not_found', detail: { reason: 'policy_id_unknown' } });
    expect(r.json.message).toMatch(/not known yet/);
    const none = await call({ hunting: c.hunting, inventory: inventory(null) }, { host: 'WS-EXAMPLE-01' });
    expect(none.json.error).toBe('not_found');
    expect(c.calls).toHaveLength(0);
  });

  test('console errors are console_error, logged at the default level; host and policy together refused', async () => {
    const c = consoleWith({ get: () => ({ type: 'exception', message: 'Example failure' }) });
    const r = await call({ hunting: c.hunting }, { policy: PID });
    expect(r.json).toMatchObject({ error: 'console_error', retryable: true });
    expect(lines.some(l => l.startsWith('[mcp] tool get_policy failed (console_error)') && l.includes('Example failure'))).toBe(true);
    const f = consoleWith({ get: () => ({ result: { success: false } }) });
    expect((await call({ hunting: f.hunting }, { policy: PID })).json.error).toBe('console_error');
    const other = consoleWith({ get: () => ({ result: { success: true, data: policy({ _id: 'aaaaaaaaaaaaaaaaaaaaaa77' }) } }) });
    expect((await call({ hunting: other.hunting }, { policy: PID })).json.error).toBe('console_error');
    // An answer that does not name the policy is never attributed to it
    const noId = consoleWith({ get: () => ({ result: { success: true, data: { name: 'Other', uiSettings: UI } } }) });
    expect((await call({ hunting: noId.hunting }, { policy: PID })).json.error).toBe('console_error');
    const both = await call({ hunting: c.hunting }, { policy: PID, host: 'WS-EXAMPLE-01' });
    expect(both.json.error).toBe('invalid_argument');
  });

  test('without a console session: console_unavailable and no call', async () => {
    const c = consoleWith();
    c.hunting.console.isAuthenticated = () => false;
    const r = await call({ hunting: c.hunting }, { policy: PID });
    expect(r.json.error).toBe('console_unavailable');
    expect(c.calls).toHaveLength(0);
  });
});

describe('get_policy: names and the list', () => {
  const ROWS = Array.from({ length: 45 }, (_, i) => listRow(i, i === 7 ? 'Example_Servers' : i === 8 ? 'Example_Servers_Test' : `Example_Policy_${String(i).padStart(2, '0')}`));

  test('list read exactly as captured (company filter with [exactMatch]), 20 per page until the end; compact rows, never uiSettings; cached', async () => {
    const c = consoleWith({ rows: ROWS });
    const r = await call({ hunting: c.hunting }, { limit: 5 });
    const lists = c.calls.filter(x => x.method === 'readRecords');
    expect(lists.map(x => x.data)).toEqual([1, 2, 3].map(page => ({ page, limit: 20, sort: 'appliedPending', dir: 'DESC', filter: [{ property: 'company.id[exactMatch]', value: COMPANY }] })));
    expect(r.json).toMatchObject({ total: 45, returned: 5, truncated: true, next_offset: 5, scan: { policiesRead: 45, consoleTotal: 45, complete: true } });
    expect(r.json.items[0]).toEqual({ id: ROWS[0]._id, name: 'Example_Policy_00', owner: 'Example Admin', lastModified: '2026-11-19T18:05:14' });
    expect(JSON.stringify(r.json)).not.toContain('uiSettings');
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/policies`);
    expect(lines.some(l => /\[mcp\] tool get_policy: PolicyTemplates\.readRecords 3 page\(s\), 45 policies of 45 in \d+ ms/.test(l))).toBe(true);
    // Second call: from the cache
    await call({ hunting: c.hunting }, { offset: 40 });
    expect(c.calls.filter(x => x.method === 'readRecords')).toHaveLength(3);
  });

  test('the page cap: at most 10 pages, then incomplete', async () => {
    const many = Array.from({ length: 230 }, (_, i) => listRow(i, `P${i}`, { _id: `dd${String(i).padStart(22, '0')}` }));
    const c = consoleWith({ rows: many });
    const r = await call({ hunting: c.hunting }, {});
    expect(c.calls).toHaveLength(10);
    expect(r.json).toMatchObject({ truncated: true, scan: { policiesRead: 200, complete: false } });
  });

  test('name: exact (case-insensitive) first, then a unique part; ambiguous lists candidates; not found', async () => {
    const c = consoleWith({ rows: ROWS });
    const exact = await call({ hunting: c.hunting }, { policy: 'example_servers' });
    expect(exact.json.matchedBy).toBe('name');
    expect(c.calls.at(-1)).toEqual({ action: 'PolicyTemplates', method: 'getPolicy', data: { policyTemplateId: ROWS[7]._id } });
    const part = await call({ hunting: c.hunting }, { policy: 'servers_te' });
    expect(part.json.matchedBy).toBe('part_of_name');
    expect(c.calls.at(-1)!.data).toEqual({ policyTemplateId: ROWS[8]._id });
    const amb = await call({ hunting: c.hunting }, { policy: 'servers' });
    expect(amb.json).toMatchObject({ error: 'ambiguous' });
    expect(amb.json.detail.candidates.map((x: any) => x.name)).toEqual(['Example_Servers', 'Example_Servers_Test']);
    const none = await call({ hunting: c.hunting }, { policy: 'Nope' });
    expect(none.json.error).toBe('not_found');
    const hidden = await call({ hunting: c.hunting }, { policy: '​' });
    expect(hidden.json.error).toBe('invalid_argument');
  });

  test('an incomplete list: an exact name is used (with a note), a part of a name only offers candidates', async () => {
    const many = Array.from({ length: 230 }, (_, i) => listRow(i, i === 3 ? 'Finance Test' : i === 4 ? 'Finance' : `P${i}`, { _id: `dd${String(i).padStart(22, '0')}` }));
    const c = consoleWith({ rows: many });
    const exact = await call({ hunting: c.hunting }, { policy: 'finance' });
    expect(exact.json).toMatchObject({ matchedBy: 'name', nameNote: expect.stringMatching(/incompletely/) });
    const part = await call({ hunting: c.hunting }, { policy: 'finance te' });
    expect(part.json).toMatchObject({ error: 'ambiguous' });
    expect(part.json.detail.candidates.map((x: any) => x.name)).toEqual(['Finance Test']);
  });

  test('a list answer with success: false is an error, never an empty list; owner e-mails never shown', async () => {
    const c = consoleWith({ list: () => ({ result: { success: false, data: [] } }) });
    const r = await call({ hunting: c.hunting }, {});
    expect(r.json.error).toBe('console_error');
    const e = consoleWith({ rows: [listRow(1, 'Example', { ownerFullName: 'admin@example.com' })] });
    const l = await call({ hunting: e.hunting }, {});
    expect(l.json.items[0].owner).toBeNull();
    expect(JSON.stringify(l.json)).not.toContain('example.com');
  });

  test('a list that cannot be read: the name is looked up among the inventory\'s active policies (logged)', async () => {
    const c = consoleWith({ list: () => ({ type: 'exception', message: 'Example list failure' }) });
    const inv = inventory(null, [{ id: PID, name: 'Example_Workstations_v1', hosts: 12 }]);
    const r = await call({ hunting: c.hunting, inventory: inv }, { policy: 'Example_Workstations_v1' });
    expect(r.isError).toBe(false);
    expect(r.json.nameSource).toMatch(/inventoried hosts/);
    expect(lines.some(l => l.includes('tool get_policy: the policy list could not be read') && l.includes('Example list failure'))).toBe(true);
  });
});

describe('get_policy: helpers', () => {
  test('policyModules on nothing: all unknown', () => {
    expect(Object.values(policyModules(undefined)).every(v => v === 'unknown')).toBe(true);
  });
  test('matchPolicyName', () => {
    const rows = [{ id: 'a', key: 'alpha' }, { id: 'b', key: 'alpha test' }, { id: 'c', key: null }];
    expect(matchPolicyName(rows, 'alpha').exact.map(r => r.id)).toEqual(['a']);
    expect(matchPolicyName(rows, 'test').partial.map(r => r.id)).toEqual(['b']);
  });
  test('ownerName: never an e-mail or the user name', () => {
    expect(ownerName({ ownerFullName: 'Example Admin', ownerUserName: 'admin@example.com' })).toBe('Example Admin');
    expect(ownerName({ ownerFullName: 'admin@example.com', ownerUserName: 'admin@example.com' })).toBeNull();
    expect(ownerName({ ownerFullName: 'exadmin', ownerUserName: 'EXADMIN' })).toBeNull();
    expect(ownerName({ ownerFullName: 'Example Admin', noOwner: true })).toBeNull();
  });
  test('buildConsolePolicyUrl: 24-hex ids only', () => {
    expect(buildConsolePolicyUrl(PID, { baseUrl: CONSOLE })).toBe(`${CONSOLE}/#!/policies/edit/${PID}/policy/details`);
    expect(buildConsolePolicyUrl('Example', { baseUrl: CONSOLE })).toBeNull();
    expect(buildConsolePolicyUrl(PID, { baseUrl: '' })).toBeNull();
  });
});
