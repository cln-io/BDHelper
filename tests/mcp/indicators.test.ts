/**
 * find_incidents_by_indicator over a mocked console and local fakes: kind detection and refanging, the exact console
 * requests (entity type-ahead, entity filter, the grid's Parameter search as verified live for IP: plain string value,
 * no alert search, insertDemoIncident; the baseline count for unverified fields), the union
 * with matchedBy, the type default with excludedOrganizationIncidents, a field the console ignores, SHA-1 (no console
 * search), the quarantine and inventory cross-checks, no console session, argument errors and the 25 KB budget.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { IncidentHelpers } from '../../src/server/routes/incidents';
import { detectKind, refang } from '../../src/mcp/tools/indicators';
import type { McpDeps } from '../../src/mcp/deps';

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

const CONSOLE = 'https://console.example.test';
const IP = '198.51.100.7';
const MD5 = '0123456789abcdef0123456789abcdef';
const SHA1 = '0123456789abcdef0123456789abcdef01234567';
const SHA256 = '0123456789abcdef'.repeat(4);

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>, env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE, ...env }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'find_incidents_by_indicator', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), bytes: Buffer.byteLength(msg.result?.content?.[0]?.text ?? '', 'utf8') };
}

const NOW = Date.now();
const iso = (hoursAgo: number) => new Date(NOW - hoursAgo * 3_600_000).toISOString();

const incident = (n: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(n).padStart(4, '0')}`, number: n, status: 1, priority: 2, score: 50, type: 2,
  created: iso(n), lastUpdated: iso(n), assignedUser: { id: null, companyId: null }, company: { _id: 'c1', name: 'Example Company' }, alerts: 2,
  entities: [], specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious connection'] }, ...over,
});

/**
 * A console: getIncidentsEntities answers `suggest`; readRecords answers by filter: `byEntity` for an entities filter,
 * `byField[<field>]` for a searchFields.values.<field> filter (a field missing there answers every incident, as a
 * console that ignores it would), and every incident otherwise.
 */
function consoleWith(all: any[], opts: { suggest?: Array<{ label: string; value?: string; type: number }>; byEntity?: any[]; byField?: Record<string, any[]> } = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const makeModelRequest = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    if (action === 'UnifiedIncidents' && method === 'getIncidentsEntities') return { result: opts.suggest ?? [] };
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const f = data.filter as Array<{ property: string; value: unknown }>;
      const field = f.find(x => x.property.startsWith('searchFields.values.') && x.property !== 'searchFields.values.alerts');
      let list = all;
      if (f.some(x => x.property === 'entities')) list = opts.byEntity ?? [];
      else if (field) list = opts.byField?.[field.property.slice('searchFields.values.'.length)] ?? all;
      const start = (data.page - 1) * data.limit;
      return { result: { data: list.slice(start, start + data.limit), total: list.length } };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest } } as any);
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { incidents: { port, console: gate }, calls, makeModelRequest };
}

const host = (over: Record<string, unknown> = {}) => ({
  protectedEntityId: 'pe-0042', endpointId: 'ep-0042', name: 'WS-0042', fqdn: 'ws-0042.corp.example.test', ip: IP,
  os: 'Windows 11 Enterprise', osFamily: 'windows', isOnline: true, lastSync: iso(1), powerState: null,
  remoteAccessCapable: true, isManaged: true, groupPath: 'Computers/Example', lastUser: 'CORP\\jdoe', users: ['CORP\\jdoe'],
  agentVersion: '7.9.1.100', firstSeen: iso(900), lastSeen: iso(1), detailsFetchedAt: null, ...over,
});

function inventory() {
  const store = {
    lookup: jest.fn(async (ref: string) => {
      const r = ref.toLowerCase();
      if (r === IP) return { byId: [], exact: [], ip: [host()], prefix: [] };
      if (r === 'ws-0042') return { byId: [], exact: [host()], ip: [], prefix: [] };
      return { byId: [], exact: [], ip: [], prefix: [] };
    }),
    search: jest.fn(async (f: { q: string }) => ({ rows: f.q.toLowerCase() === 'jdoe' ? [{ ...host(), tags: [], matchedBy: 'user' }, { ...host({ protectedEntityId: 'pe-0050', name: 'WS-0050', users: ['other'], lastUser: 'other' }), tags: [] }] : [], total: 0 })),
  };
  return { store: store as any, _store: store };
}

const qItem = (i: number, over: Record<string, unknown> = {}) => ({
  id: `aaaaaaaaaaaaaaaaaaaaaa${String(i).padStart(2, '0')}`, endpointId: 'ep-0042', endpointName: 'WS-0042', endpointIp: IP, protectedEntityId: 'pe-0042',
  company: null, filePath: 'C:\\Users\\jdoe\\Downloads\\invoice.exe', fileName: 'invoice.exe', size: 1024,
  threats: [{ name: 'Gen:Variant.Example', type: 1 }], threatName: 'Gen:Variant.Example', actionStatus: 0, statusGroup: 'quarantined',
  statusLabel: 'Quarantined', module: 1, moduleLabel: 'On-access', quarantinedDate: '2026-12-08T10:00:00', canSubmitToSandbox: false,
  retrieval: { state: 'none', archiveName: null, expiresAt: null }, ...over,
});

const quarantine = (items: any[]) => ({
  list: jest.fn(async (_actor: any, input: any) => ({
    meta: { total: items.length, page: 1, per_page: input.perPage, total_pages: 1 },
    filters: { from: '2026-11-09', to: '2026-12-10' }, window: {}, facets: { hosts: [], threats: [] }, archivePassword: 'infected',
    data: items,
  })),
});

const STATUSES_ANY = [1, 2, 3, 4];
const BASE = (statuses = STATUSES_ANY) => [
  { property: 'status', value: statuses },
  { property: 'assignee', value: null },
  { property: 'searchFields.values.alerts', value: '' },
];
/** The Incidents grid's Parameter search as the console sent it live (IP, 2026-12-09); without a field: the baseline. */
const FIELD = (field?: string, value?: string, statuses = STATUSES_ANY) => [
  { property: 'status', value: statuses },
  { property: 'assignee', value: null },
  ...(field ? [{ property: `searchFields.values.${field}`, value }] : []),
  { property: 'insertDemoIncident', value: true },
];

describe('kind detection and refanging', () => {
  test.each([
    [IP, 'ip'], ['2001:db8::7', 'ip'], ['[2001:db8::7]', 'ip'],
    [MD5, 'md5'], [SHA1, 'sha1'], [SHA256, 'sha256'],
    ['https://evil.example.test/a.php', 'url'], ['evil.example.test/login.php', 'url'],
    ['C:\\Users\\jdoe\\invoice.exe', 'path'], ['/tmp/payload.sh', 'path'], ['\\\\fileserver\\share\\a.doc', 'path'],
    ['CORP\\jdoe', 'user'], ['jdoe@example.test', 'user'],
    ['invoice.exe', 'file'], ['report.pdf', 'file'],
    ['evil.example.test', 'domain'], ['example.com', 'domain'],
    ['WS-0042', 'name'], ['jdoe', 'name'],
    // Review regressions: a dotted account, a file name with a space, a schemeless URL with a port
    ['CORP\\john.smith', 'user'], ['CORP\\invoice.exe', 'path'], ['Quarterly Report.pdf', 'file'],
    ['evil.example.test:8443/login', 'url'], ['198.51.100.7:8080/x', 'url'],
  ])('%s → %s', (v, kind) => {
    expect(detectKind(v)).toBe(kind);
  });

  test('defanged values are restored', () => {
    expect(refang('198[.]51[.]100[.]7')).toEqual({ value: IP, refanged: true });
    expect(refang('hxxps://evil[.]example[.]test/x')).toEqual({ value: 'https://evil.example.test/x', refanged: true });
    expect(refang(' "invoice.exe" ')).toEqual({ value: 'invoice.exe', refanged: false });
  });
});

describe('find_incidents_by_indicator: console searches', () => {
  test('an IP: the entity filter and the IP field search, exact requests, union with matchedBy, type default, inventory host', async () => {
    const org = incident(501, { type: 1, specifics: {} });
    const both = incident(502);
    const fieldOnly = incident(503);
    const c = consoleWith([org, both, fieldOnly, ...Array.from({ length: 7 }, (_, i) => incident(600 + i))], {
      suggest: [{ label: IP, value: 'h1-103', type: 103 }, { label: '198.51.100.70', value: 'h2-103', type: 103 }],
      byEntity: [org, both],
      byField: { ip: [both, fieldOnly] },
    });
    const inv = inventory();
    const r = await call({ incidents: c.incidents, inventory: inv }, { indicator: '198[.]51[.]100[.]7' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ indicator: IP, kind: 'ip', kindSource: 'detected', refanged: true, excludedOrganizationIncidents: 1 });
    expect(r.json.typeDefault).toContain('endpoint');
    expect(r.json.filters).toMatchObject({ status: 'any', type: 'edr' });

    // Exactly the console's requests, in order
    expect(c.calls.map(x => [x.method, x.data])).toEqual([
      ['getIncidentsEntities', { page: 1, limit: 100, searchString: IP, filters: [] }],
      ['readRecords', { page: 1, limit: 100, filter: [...BASE(), { property: 'entities', value: [{ label: IP, type: 103 }] }] }],
      // The IP search exactly as the console sent it live: plain string, no alert search, insertDemoIncident; no
      // baseline count (IP is verified)
      ['readRecords', { page: 1, limit: 100, filter: FIELD('ip', IP) }],
    ]);

    expect(r.json.incidents).toMatchObject({ total: 2, offset: 0, returned: 2, truncated: false, next_offset: null });
    expect(r.json.incidents.items.map((i: any) => [i.number, i.matchedBy])).toEqual([[502, ['entity', 'field:ip']], [503, ['field:ip']]]);
    expect(r.json.incidents.items[0].consoleUrl).toBe(`${CONSOLE}/#!/incidents/0123456789abcdef01230502`);

    const [entity, field] = r.json.consoleSearch.searches;
    expect(entity).toMatchObject({ how: 'entity', matchedEntities: [{ label: IP, type: 'ip' }], similarEntities: [{ label: '198.51.100.70', type: 'ip' }], consoleTotal: 2, scanComplete: true });
    expect(field).toMatchObject({ how: 'field', field: 'ip', consoleTotal: 2, scanComplete: true });
    expect(field.matches).toContain('verified on a live console');
    expect(field.ignored).toBeUndefined();
    expect(r.json.consoleSearch.incidentsWithoutTheIndicatorFilter).toBeUndefined();

    expect(r.json.inventory.hostsWithThisIp).toEqual([expect.objectContaining({ host: 'WS-0042', dashboardUrl: 'https://bdhelper.example.test/dashboard/hosts/pe-0042' })]);
    expect(r.json.summary).toBe(`2 incident(s) involve ${IP}; 1 organization incident(s) left out by the type default (type: "any" includes them); the address belongs to inventory host WS-0042`);
    expect(r.json.quarantine).toBeUndefined();
  });

  test('type any keeps the organization incident; an open status is sent as the console status list', async () => {
    const org = incident(501, { type: 1, specifics: {} });
    const c = consoleWith([org], { suggest: [{ label: IP, type: 103 }], byEntity: [org], byField: { ip: [] } });
    const r = await call({ incidents: c.incidents }, { indicator: IP, type: 'any', status: 'open' });
    expect(r.json.incidents.items.map((i: any) => [i.number, i.kind])).toEqual([[501, 'xdr']]);
    expect(r.json.excludedOrganizationIncidents).toBeUndefined();
    expect(r.json.typeDefault).toBeUndefined();
    expect(c.calls[1].data.filter[0]).toEqual({ property: 'status', value: [1, 2] });
  });

  test('a hash the console ignores: reported as ignored, its rows left out; the quarantine cannot check hashes', async () => {
    const all = Array.from({ length: 4 }, (_, i) => incident(700 + i));
    const c = consoleWith(all, {});
    const r = await call({ incidents: c.incidents, quarantine: quarantine([qItem(1)]) as any }, { indicator: MD5.toUpperCase() });
    expect(r.json).toMatchObject({ indicator: MD5, kind: 'md5' });
    expect(c.calls.map(x => x.data)).toEqual([
      { page: 1, limit: 100, filter: FIELD('md5', MD5) },
      { page: 1, limit: 5, filter: FIELD() },
    ]);
    expect(r.json.consoleSearch.searches[0].matches).toContain('not yet confirmed on a live console');
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ how: 'field', field: 'md5', ignored: true, consoleTotal: 4 });
    // Never "no incident found": the only search did not work
    expect(r.json.incidents).toMatchObject({ error: 'not_searchable', total: null, items: [] });
    expect(r.json.summary).toMatch(/^incidents not searched: the console ignored the search/);
    expect(r.json.quarantine).toMatchObject({ checked: false });
    expect(r.json.quarantine.reason).toContain('no file hashes');
    expect(lines.some(l => l.includes('[mcp]') && l.includes('seems to ignore the searchFields.values.md5 filter'))).toBe(true);
  });

  test('SHA-1: no console search at all, said so', async () => {
    const c = consoleWith([incident(1)]);
    const r = await call({ incidents: c.incidents }, { indicator: SHA1 });
    expect(r.json.kind).toBe('sha1');
    expect(c.makeModelRequest).not.toHaveBeenCalled();
    expect(r.json.consoleSearch.notSearched).toContain('no SHA-1 search');
    expect(r.json.incidents).toMatchObject({ total: null, items: [] });
    expect(r.json.summary).toContain('no SHA-1 search');
    // Not even a console session is needed
    c.incidents.console.isAuthenticated = () => false;
    const r2 = await call({ incidents: c.incidents }, { indicator: SHA1 });
    expect(r2.json.incidents.error).toBeUndefined();
  });

  test('one search ignored, one worked: its rows, and the total is a lower bound', async () => {
    const hit = incident(41);
    const all = [hit, incident(42), incident(43)];
    // fileName missing from byField: the mock console answers every incident (ignored); processName finds one
    const c = consoleWith(all, { byField: { processName: [hit] } });
    const r = await call({ incidents: c.incidents }, { indicator: 'invoice.exe' });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ field: 'fileName', ignored: true });
    expect(r.json.consoleSearch.searches[1].ignored).toBeUndefined();
    expect(r.json.incidents).toMatchObject({ total: 1, totalIsLowerBound: true });
    expect(r.json.summary).toBe('at least 1 incident(s) involve invoice.exe');
  });

  test('the IP field is verified live: a hit is counted without a baseline read', async () => {
    const all = [incident(44), incident(45)];
    const c = consoleWith(all, { suggest: [] });
    const r = await call({ incidents: c.incidents }, { indicator: IP, type: 'any' });
    expect(c.calls.filter(x => x.method === 'readRecords').map(x => x.data.limit)).toEqual([100]);
    expect(r.json.consoleSearch.searches[1]).toMatchObject({ field: 'ip', consoleTotal: 2 });
    expect(r.json.consoleSearch.searches[1].ignored).toBeUndefined();
    expect(r.json.incidents).toMatchObject({ total: 2 });
  });

  test('an executable name: file name and process name searches; the quarantine match is the exact file name', async () => {
    const hit = incident(801);
    const c = consoleWith([hit, incident(802), incident(803)], { byField: { fileName: [hit], processName: [] } });
    const q = quarantine([qItem(1), qItem(2, { endpointName: 'WS-0050', endpointId: 'ep-0050' }), qItem(3, { fileName: 'invoice.exe.txt', filePath: 'C:\\x\\invoice.exe.txt' })]);
    const r = await call({ incidents: c.incidents, quarantine: q as any }, { indicator: 'invoice.exe' });
    expect(r.json.kind).toBe('file');
    expect(c.calls.filter(x => x.data.limit === 100).map(x => x.data.filter)).toEqual([FIELD('fileName', 'invoice.exe'), FIELD('processName', 'invoice.exe')]);
    expect(r.json.incidents.items.map((i: any) => [i.number, i.matchedBy])).toEqual([[801, ['field:fileName']]]);
    expect(q.list).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ q: 'invoice.exe', perPage: 100, page: 1 }));
    expect(r.json.quarantine).toMatchObject({ checked: true, count: 2, hosts: ['WS-0042', 'WS-0050'], next: 'list_quarantine { text: "invoice.exe", last_days: 30 }' });
    expect(r.json.quarantine.items[0].dashboardUrl).toBe('https://bdhelper.example.test/dashboard/quarantine/aaaaaaaaaaaaaaaaaaaaaa01');
    expect(r.json.summary).toContain('quarantined 2 time(s) in the last 30 days on WS-0042, WS-0050');
  });

  test('a user: entity search on the user part, username field, hosts the user is logged on to', async () => {
    const hit = incident(901);
    const c = consoleWith([hit, incident(902), incident(903)], { suggest: [{ label: 'jdoe', type: 24 }], byEntity: [hit], byField: { username: [hit] } });
    const inv = inventory();
    const r = await call({ incidents: c.incidents, inventory: inv }, { indicator: 'CORP\\jdoe' });
    expect(r.json.kind).toBe('user');
    expect(c.calls[0].data).toEqual({ page: 1, limit: 100, searchString: 'jdoe', filters: [] });
    expect(c.calls[1].data.filter[3]).toEqual({ property: 'entities', value: [{ label: 'jdoe', type: 24 }] });
    expect(c.calls[2].data.filter).toEqual(FIELD('username', 'CORP\\jdoe'));
    expect(r.json.incidents.items.map((i: any) => [i.number, i.matchedBy])).toEqual([[901, ['entity', 'field:username']]]);
    expect(r.json.consoleSearch.searches[0].matchedEntities).toEqual([{ label: 'jdoe', type: 'user_ad' }]);
    expect(r.json.inventory.hostsUserIsLoggedOnTo.map((h: any) => h.host)).toEqual(['WS-0042']);
  });

  test('no exact entity: no entity readRecords; the similar suggestions are shown', async () => {
    const c = consoleWith([incident(1), incident(2)], { suggest: [{ label: 'evil.example.test.other', type: 104 }], byField: { name: [] } });
    const r = await call({ incidents: c.incidents }, { indicator: 'evil.example.test' });
    expect(r.json.kind).toBe('domain');
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ how: 'entity', matchedEntities: [], similarEntities: [{ label: 'evil.example.test.other', type: 'domain' }] });
    expect(c.calls.filter(x => x.method === 'readRecords').map(x => x.data.filter)).toEqual([FIELD('name', 'evil.example.test')]);
    expect(r.json.summary).toBe('no incident found for evil.example.test');
  });

  test('a time window and paging: older incidents out, next_offset', async () => {
    const recs = [incident(11, { created: iso(2) }), incident(12, { created: iso(3) }), incident(13, { created: iso(5) }), incident(14, { created: iso(2000) })];
    const c = consoleWith([...recs, incident(15)], { byField: { md5: recs } });
    const r = await call({ incidents: c.incidents }, { indicator: MD5, last_days: 30, limit: 2 });
    expect(r.json.incidents).toMatchObject({ total: 3, returned: 2, truncated: true, next_offset: 2 });
    expect(r.json.incidents.items.map((i: any) => i.number)).toEqual([11, 12]);
    expect(r.json.next).toBe('find_incidents_by_indicator with the same arguments and offset 2');
    const r2 = await call({ incidents: c.incidents }, { indicator: MD5, last_days: 30, limit: 2, offset: 2 });
    expect(r2.json.incidents.items.map((i: any) => i.number)).toEqual([13]);
  });

  test('a console failure in one search: that search says error (logged), the others still answer', async () => {
    const hit = incident(21);
    const c = consoleWith([hit, incident(22), incident(23)], { suggest: [{ label: IP, type: 103 }], byEntity: [hit] });
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (svc: string, action: string, method: string, data: any) => {
      if (method === 'readRecords' && data.filter.some((x: any) => x.property === 'searchFields.values.ip')) throw new Error('console timeout');
      return orig(svc, action, method, data);
    });
    const r = await call({ incidents: c.incidents }, { indicator: IP });
    expect(r.json.consoleSearch.searches[1]).toMatchObject({ how: 'field', field: 'ip', error: 'console timeout' });
    expect(r.json.incidents).toMatchObject({ total: 1, totalIsLowerBound: true });
    expect(r.json.summary).toBe(`at least 1 incident(s) involve ${IP}`);
    expect(lines.some(l => l.includes('[mcp]') && l.includes('the ip search failed: console timeout'))).toBe(true);
  });

  test('many large rows stay under the 25 KB budget with a correct next_offset', async () => {
    const recs = Array.from({ length: 50 }, (_, i) => incident(1000 + i, { specifics: { endpoint: { id: 'ep', name: 'WS-0001' }, distinctAlertNames: Array.from({ length: 5 }, (_, k) => `${k}`.repeat(290)) } }));
    const c = consoleWith([...recs, incident(2000)], { byField: { sha256: recs } });
    const r = await call({ incidents: c.incidents }, { indicator: SHA256, limit: 50 });
    expect(r.bytes).toBeLessThanOrEqual(25_000);
    expect(r.json.budget).toMatchObject({ reduced: true, cutSections: ['incidents'] });
    expect(r.json.incidents.next_offset).toBe(r.json.incidents.returned);
    expect(r.json.next).toBe(`find_incidents_by_indicator with the same arguments and offset ${r.json.incidents.returned}`);
  });
});

describe('find_incidents_by_indicator: errors and degraded answers', () => {
  test('no console session: incidents say console_unavailable (logged), the quarantine still answers', async () => {
    const c = consoleWith([]);
    c.incidents.console.isAuthenticated = () => false;
    const r = await call({ incidents: c.incidents, quarantine: quarantine([qItem(1)]) as any }, { indicator: 'C:\\Users\\jdoe\\Downloads\\invoice.exe' });
    expect(r.isError).toBe(false);
    expect(r.json.kind).toBe('path');
    expect(r.json.incidents).toMatchObject({ error: 'console_unavailable', retryable: true, total: null });
    expect(r.json.quarantine).toMatchObject({ checked: true, count: 1 });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
    expect(lines.some(l => l.includes('[mcp]') && l.includes('incidents not searched'))).toBe(true);
  });

  test('a kind that does not fit the value, or an unknown status: invalid_argument, no console call', async () => {
    const c = consoleWith([]);
    const a = await call({ incidents: c.incidents }, { indicator: 'abc', kind: 'md5' });
    expect(a.isError).toBe(true);
    expect(a.json).toMatchObject({ error: 'invalid_argument' });
    const b = await call({ incidents: c.incidents }, { indicator: MD5, status: 'bogus' });
    expect(b.json).toMatchObject({ error: 'invalid_argument' });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });

  test('MCP_INCLUDE_ORGANIZATION_INCIDENTS=true: organization incidents included by default', async () => {
    const org = incident(31, { type: 1, specifics: {} });
    const c = consoleWith([org, incident(32)], { byField: { md5: [org] } });
    const r = await call({ incidents: c.incidents }, { indicator: MD5 }, { MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'true' });
    expect(r.json.incidents.items.map((i: any) => i.number)).toEqual([31]);
    expect(r.json.typeDefault).toContain('MCP_INCLUDE_ORGANIZATION_INCIDENTS=true');
  });
});

describe('find_incidents_by_indicator: review regressions (no false matches, no false negatives)', () => {
  test('one incident in the console and an ignored field: not claimed as a match', async () => {
    const only = incident(51);
    const c = consoleWith([only], {});
    const r = await call({ incidents: c.incidents }, { indicator: MD5 });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ ignored: true, consoleTotal: 1 });
    expect(r.json.incidents).toMatchObject({ error: 'not_searchable', total: null });
  });

  test('the ignore check fails: the field rows are not counted (unverified), the failure is logged', async () => {
    const hit = incident(61);
    const c = consoleWith([hit, incident(62)], { byField: { md5: [hit] } });
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (svc: string, action: string, method: string, data: any) => {
      if (method === 'readRecords' && data.limit === 5) throw new Error('console busy');
      return orig(svc, action, method, data);
    });
    const r = await call({ incidents: c.incidents }, { indicator: MD5 });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ unverified: true });
    expect(r.json.incidents).toMatchObject({ error: 'not_searchable', total: null });
    expect(lines.some(l => l.includes('[mcp]') && l.includes('the baseline count failed: console busy'))).toBe(true);
  });

  test('a later page fails: the rows of the pages read are kept, the search is partial', async () => {
    const hits = Array.from({ length: 150 }, (_, i) => incident(3000 + i));
    const c = consoleWith([...hits, ...Array.from({ length: 10 }, (_, i) => incident(5000 + i))], { byField: { md5: hits } });
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (svc: string, action: string, method: string, data: any) => {
      if (method === 'readRecords' && data.page === 2) throw new Error('page 2 timeout');
      return orig(svc, action, method, data);
    });
    const r = await call({ incidents: c.incidents }, { indicator: MD5, limit: 5 });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ error: 'page 2 timeout', scanned: 100, scanComplete: false, consoleTotal: 150 });
    expect(r.json.incidents).toMatchObject({ total: 100, totalIsLowerBound: true, returned: 5, next_offset: 5 });
  });

  test('an ignored field whose page 2 fails: the kept page is still checked, its rows not claimed', async () => {
    const all = Array.from({ length: 150 }, (_, i) => incident(3000 + i));
    const c = consoleWith(all, {});
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (svc: string, action: string, method: string, data: any) => {
      if (method === 'readRecords' && data.page === 2) throw new Error('page 2 timeout');
      return orig(svc, action, method, data);
    });
    const r = await call({ incidents: c.incidents }, { indicator: MD5 });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ field: 'md5', ignored: true, error: 'page 2 timeout' });
    expect(r.json.incidents).toMatchObject({ error: 'not_searchable', total: null, items: [] });
  });

  test('rows without a usable count: an unverified field is not counted (unverified, logged); IP still is', async () => {
    const hit = incident(81);
    const c = consoleWith([hit], { byField: { md5: [hit], ip: [hit] } });
    const orig = c.makeModelRequest.getMockImplementation()!;
    c.makeModelRequest.mockImplementation(async (svc: string, action: string, method: string, data: any) => {
      const res: any = await orig(svc, action, method, data);
      if (method === 'readRecords') delete res.result.total;
      return res;
    });
    const r = await call({ incidents: c.incidents }, { indicator: MD5 });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ field: 'md5', unverified: true });
    expect(r.json.incidents).toMatchObject({ error: 'not_searchable', total: null });
    expect(lines.some(l => l.includes('[mcp]') && l.includes('no usable count to check the searchFields.values.md5 filter'))).toBe(true);
    const r2 = await call({ incidents: c.incidents }, { indicator: IP, type: 'any' });
    expect(r2.json.incidents.items.map((i: any) => i.number)).toEqual([81]);
  });

  test('an explicit user does not match an endpoint entity of the same name, nor an account of another domain', async () => {
    const c = consoleWith([incident(71), incident(72)], { suggest: [{ label: 'jdoe', type: 1 }], byField: { username: [] } });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, { indicator: 'OTHER\\jdoe' });
    expect(r.json.consoleSearch.searches[0]).toMatchObject({ how: 'entity', matchedEntities: [], similarEntities: [{ label: 'jdoe', type: 'endpoint' }] });
    expect(c.calls.filter(x => x.method === 'readRecords' && x.data.filter.some((f: any) => f.property === 'entities'))).toEqual([]);
    expect(r.json.inventory.hostsUserIsLoggedOnTo).toEqual([]);
    // The bare name matches the inventory account by its user part only, and says so
    const r2 = await call({ incidents: c.incidents, inventory: inventory() }, { indicator: 'jdoe', kind: 'user' });
    expect(r2.json.inventory.hostsUserIsLoggedOnTo).toEqual([expect.objectContaining({ host: 'WS-0042', userMatch: 'user name only (another or no domain)' })]);
  });

  test('a full quarantine page without the file: "none among the rows checked", not "not quarantined"', async () => {
    const q = {
      list: jest.fn(async () => ({
        meta: { total: 250, page: 1, per_page: 100, total_pages: 3 }, filters: { from: '2026-11-09', to: '2026-12-10' }, window: {},
        facets: { hosts: [], threats: [] }, archivePassword: 'infected',
        data: Array.from({ length: 100 }, (_, i) => qItem(i, { fileName: `other${i}.exe` })),
      })),
    };
    const c = consoleWith([incident(81), incident(82)], { byField: { fileName: [], processName: [] } });
    const r = await call({ incidents: c.incidents, quarantine: q as any }, { indicator: 'invoice.exe' });
    expect(r.json.quarantine).toMatchObject({ checked: true, count: 0, countIsLowerBound: true });
    expect(r.json.summary).toContain('no matching quarantined file among the quarantine rows checked');
  });
});
