/**
 * The investigation flow over a mocked console and local fakes: open incidents for a host (entity filter, scan
 * fallback, ambiguous / unknown host), time window and status any, get_incident paging and the 25 KB budget,
 * get_host's counts, list_quarantine through the quarantine service (ServiceError mapping), the
 * investigate_incident prompt and the documentation order.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, modern, LEGACY_VERSION, type Keys } from './helpers';
import { IncidentHelpers } from '../../src/server/routes/incidents';
import { ServiceError } from '../../src/services/actor';
import { documentation } from '../../src/mcp/docs';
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

async function call(deps: Omit<McpDeps, 'config'>, name: string, args: Record<string, unknown> = {}, env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, env), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), bytes: Buffer.byteLength(msg.result?.content?.[0]?.text ?? '', 'utf8') };
}

const host = (over: Record<string, unknown> = {}) => ({
  protectedEntityId: 'pe-0001', endpointId: 'ep-0001', name: 'WS-0001', fqdn: 'ws-0001.corp.example.com', ip: '192.0.2.10',
  os: 'Windows 11 Enterprise', osFamily: 'windows', isOnline: false, lastSync: '2026-12-09T08:00:00.000Z', powerState: null,
  remoteAccessCapable: true, isManaged: true, groupPath: 'Computers/Example', lastUser: 'alice', users: ['alice', 'bob'],
  agentVersion: '7.9.1.100', firstSeen: '2026-11-01T00:00:00.000Z', lastSeen: '2026-12-09T08:05:00.000Z', detailsFetchedAt: null, ...over,
});

function inventory(lookup?: (ref: string) => unknown) {
  const store = {
    search: jest.fn(async () => ({ rows: [], total: 0 })),
    lookup: jest.fn(lookup ?? (async (ref: string) => {
      const r = ref.toLowerCase();
      if (['ws-0001', 'ws-0001.corp.example.com', '192.0.2.10'].includes(r)) return { byId: [], exact: [host()], ip: [], prefix: [] };
      if (r === 'ep-0001') return { byId: [host()], exact: [], ip: [], prefix: [] };
      return { byId: [], exact: [], ip: [], prefix: [] };
    })),
    getFull: jest.fn(async () => ({ ...host(), tags: [{ id: 't1', name: 'Finance', type: 0 }], raw: {}, details: { policy: { name: 'Default policy' } }, detailsError: null })),
  };
  return { store: store as any, _store: store };
}

const NOW = Date.now();
const iso = (hoursAgo: number) => new Date(NOW - hoursAgo * 3_600_000).toISOString();

const incident = (n: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(n).padStart(4, '0')}`, number: n, status: 1, priority: 2, score: 50, type: 2,
  created: iso(1), lastUpdated: iso(1), assignedUser: { id: null, companyId: null }, company: { _id: 'c1', name: 'Example Company' }, alerts: 2,
  entities: [{ label: 'WS-0001', type: 1 }], mitreTags: ['T1059'],
  specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell'] }, ...over,
});

/** A console with a fixed incident list: readRecords applies the status filter (and entities when the label is known). */
function consoleWith(records: any[], opts: { entities?: Array<{ label: string; type: number }>; nodes?: unknown[]; notes?: unknown } = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const makeModelRequest = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data });
    if (action === 'UnifiedIncidents' && method === 'getIncidentsEntities') return { result: opts.entities ?? [] };
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const f = data.filter as any[];
      const byNumber = f.find(x => x.property === 'number');
      const statuses = f.find(x => x.property === 'status')?.value as number[];
      const ents = f.find(x => x.property === 'entities')?.value as Array<{ label: string }> | undefined;
      let list = records.filter(r => statuses.includes(r.status));
      if (byNumber) list = records.filter(r => r.number === byNumber.value);
      if (ents) list = list.filter(r => r.entities.some((e: any) => ents.some(x => x.label.toLowerCase() === e.label.toLowerCase())));
      const start = (data.page - 1) * data.limit;
      return { result: { data: list.slice(start, start + data.limit), total: list.length } };
    }
    if (action === 'EdrEvents') {
      // pages like the console: page / limit honoured
      const all = Array.from({ length: 60 }, (_, i) => ({ _id: `a${i}`, name: `Alert ${i}`, timestamp: iso(2) }));
      const start = (data.page - 1) * data.limit;
      return { result: { data: all.slice(start, start + data.limit), total: 60 } };
    }
    if (action === 'EdrNodes') return { result: { data: opts.nodes ?? [] } };
    if (action === 'EdrResponseActions') return { result: { data: [{ _id: 'ra1', type: 3, status: 1 }], total: 1 } };
    if (action === 'EdrNotes' && method === 'readNotes') {
      if (opts.notes instanceof Error) throw opts.notes;
      return { result: opts.notes ?? [] };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest } } as any);
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { incidents: { port, console: gate }, calls, makeModelRequest };
}

const HOST_INCIDENTS = [
  incident(101, { status: 1 }),
  incident(102, { status: 2 }),
  incident(103, { status: 3 }),
  incident(104, { status: 1, entities: [{ label: 'WS-0002', type: 1 }], specifics: { endpoint: { id: 'ep-0002', name: 'WS-0002' } } }),
];

describe('open incidents for a host', () => {
  test('2 open + 1 closed: the two not-closed ones, filtered by the host\'s incident entity', async () => {
    const c = consoleWith(HOST_INCIDENTS, { entities: [{ label: 'WS-0001', type: 1 }, { label: 'WS-0001-other', type: 1 }] });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { host: 'WS-0001' });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ total: 2, returned: 2, truncated: false, method: 'console_entity_filter', filters: { status: 'open', statuses: ['open', 'investigating'] } });
    expect(r.json.items.map((i: any) => [i.number, i.status])).toEqual([[101, 'open'], [102, 'investigating']]);
    const read = c.calls.find(x => x.method === 'readRecords')!;
    expect(read.data.filter).toContainEqual({ property: 'entities', value: [{ label: 'WS-0001', type: 1 }] });
  });

  test('the console lists no entity for the host: the newest incidents are scanned and matched by endpoint id', async () => {
    const c = consoleWith(HOST_INCIDENTS.map(r => ({ ...r, entities: [] })));
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { host: '192.0.2.10' });
    expect(r.json).toMatchObject({ total: 2, method: 'scan_by_host', scanned: 3, consoleTotal: 3, scan_complete: true });
    expect(r.json.items.map((i: any) => i.number)).toEqual([101, 102]);
  });

  test('status any and a time window: closed ones too, older ones out', async () => {
    const recs = [incident(201, { status: 3, created: iso(2) }), incident(202, { status: 1, created: iso(30) }), incident(203, { status: 2, created: iso(800) })];
    const c = consoleWith(recs, { entities: [{ label: 'WS-0001', type: 1 }] });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { host: 'ws-0001', status: 'any', last_hours: 720 });
    expect(r.json.items.map((i: any) => i.number)).toEqual([201, 202]);
    expect(r.json).toMatchObject({ method: 'console_entity_filter+scan', scan_complete: true });
    expect(r.json.filters.since).toEqual(expect.any(String));
  });

  test('ambiguous host: ambiguous_host with candidates, no console call', async () => {
    const two = inventory(async () => ({ byId: [], exact: [host(), host({ endpointId: 'ep-0009', protectedEntityId: 'pe-0009', groupPath: 'Computers/Lab' })], ip: [], prefix: [] }));
    const c = consoleWith(HOST_INCIDENTS);
    const r = await call({ incidents: c.incidents, inventory: two }, 'list_incidents', { host: 'ws-0001' });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'ambiguous_host', retryable: false });
    expect(r.json.detail.candidates.map((x: any) => x.endpointId)).toEqual(['ep-0001', 'ep-0009']);
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });

  test('unknown host: host_not_found with suggestions, no console call', async () => {
    const inv = inventory(async () => ({ byId: [], exact: [], ip: [], prefix: [host({ name: 'WS-00011' })] }));
    const c = consoleWith(HOST_INCIDENTS);
    const r = await call({ incidents: c.incidents, inventory: inv }, 'list_incidents', { host: 'ws-0001x' });
    expect(r.json).toMatchObject({ error: 'host_not_found', detail: { suggestions: [{ name: 'WS-00011' }] } });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });
});

describe('get_incident: summary, paging, budget', () => {
  test('one section with offset: the next part and next_offset', async () => {
    const nodes = Array.from({ length: 120 }, (_, i) => ({ _id: `n${i}`, type: 4, name: `proc${i}.exe`, commandLine: `C:\\Windows\\proc${i}.exe -x` }));
    const c = consoleWith([incident(4711)], { nodes });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'get_incident', { incident: '4711', section: 'nodes', offset: 50, limit: 30 });
    expect(r.json.nodes).toMatchObject({ total: 120, offset: 50, returned: 30, truncated: true, next_offset: 80 });
    expect(r.json.nodes.items[0]).toMatchObject({ _id: 'n50', commandLine: 'C:\\Windows\\proc50.exe -x' });
    expect(r.json.alerts).toBeUndefined();
    expect(r.json.summary.hosts).toEqual([{ host: 'WS-0001', endpointId: 'ep-0001', dashboardUrl: 'https://bdhelper.example.test/dashboard/hosts/pe-0001', consoleUrl: null }]);
  });

  test('a large incident stays under the 25 KB budget and says how to get the rest', async () => {
    const nodes = Array.from({ length: 200 }, (_, i) => ({ _id: `n${i}`, type: 4, name: `proc${i}.exe`, commandLine: 'x'.repeat(1500) }));
    const c = consoleWith([incident(4711)], { nodes });
    const r = await call({ incidents: c.incidents }, 'get_incident', { incident: '4711' }, { BITDEFENDER_BASE_URL: CONSOLE });
    expect(r.bytes).toBeLessThanOrEqual(25_000);
    expect(r.json.summary.consoleUrl).toBe(`${CONSOLE}/#!/incidents/0123456789abcdef01234711`);
    expect(r.json.budget).toMatchObject({ reduced: true, cutSections: expect.arrayContaining(['nodes']) });
    expect(r.json.budget.howToGetMore[0]).toContain('section: "nodes", offset');
    expect(r.json.nodes.next_offset).toBe(r.json.nodes.returned);
    expect(r.json.alerts).toMatchObject({ total: 60 });
  });
});

describe('get_incident: notes (read-only)', () => {
  const note = (i: number, text = `Note ${i}`) => ({
    _id: `c0c0c0c0c0c0c0c0c0c0c0${String(i).padStart(2, '0')}`, text, incidentId: '0123456789abcdef01234711',
    user: { _id: 'u1', name: 'analyst.one', company: { _id: 'c1', name: 'Example Company' } },
    created: new Date(Date.UTC(2026, 11, 1, i)).toISOString(), lastUpdated: new Date(Date.UTC(2026, 11, 1, i)).toISOString(),
  });

  test('section notes: newest first, paged with offset, author name only, count in the summary', async () => {
    const c = consoleWith([incident(4711)], { notes: Array.from({ length: 12 }, (_, i) => note(i)) });
    const r = await call({ incidents: c.incidents }, 'get_incident', { incident: '4711', section: 'notes', offset: 5, limit: 5 });
    expect(r.json.notes).toMatchObject({ total: 12, offset: 5, returned: 5, truncated: true, next_offset: 10 });
    expect(r.json.notes.items[0]).toEqual({ id: 'c0c0c0c0c0c0c0c0c0c0c006', author: 'analyst.one', created: '2026-12-01T06:00:00.000Z', text: 'Note 6' });
    expect(JSON.stringify(r.json.notes)).not.toContain('Example Company');
    expect(r.json.summary.counts.notes).toBe(12);
    expect(c.calls.filter(x => x.action === 'EdrNotes')).toEqual([{ action: 'EdrNotes', method: 'readNotes', data: { incidentId: '0123456789abcdef01234711' } }]);
    expect(c.calls.every(x => !/^(create|update|delete)/i.test(x.method))).toBe(true);
  });

  test('all: a failing notes read is that section\'s error only (and a [mcp] line); long notes stay inside the budget', async () => {
    const c = consoleWith([incident(4711)], { notes: new Error('RPC failure in readNotes') });
    const r = await call({ incidents: c.incidents }, 'get_incident', { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.notes).toEqual({ error: 'RPC failure in readNotes' });
    expect(r.json.alerts).toMatchObject({ total: 60 });
    expect(lines.some(l => l.includes('tool get_incident: notes could not be read'))).toBe(true);
    const big = consoleWith([incident(4711)], { notes: Array.from({ length: 20 }, (_, i) => note(i, 'n'.repeat(5000))) });
    const r2 = await call({ incidents: big.incidents }, 'get_incident', { incident: '4711', section: 'notes', limit: 20 });
    expect(r2.bytes).toBeLessThanOrEqual(25_000);
    expect(r2.json.notes.items[0].text.length).toBeLessThanOrEqual(2000);
    // A huge console error message is clipped in the answer
    const loud = consoleWith([incident(4711)], { notes: new Error(`RPC failure ${'e'.repeat(40_000)}`) });
    const r3 = await call({ incidents: loud.incidents }, 'get_incident', { incident: '4711', section: 'notes' });
    expect(r3.bytes).toBeLessThanOrEqual(25_000);
    expect(r3.json.notes.error.length).toBeLessThanOrEqual(500);
  });
});

describe('get_host counts and list_quarantine', () => {
  const qItem = (i: number) => ({
    id: `aaaaaaaaaaaaaaaaaaaaaa${String(i).padStart(2, '0')}`, endpointId: 'ep-0001', endpointName: 'WS-0001', endpointIp: '192.0.2.10', protectedEntityId: 'pe-0001',
    company: null, filePath: `C:\\Users\\alice\\Downloads\\invoice${i}.exe`, fileName: `invoice${i}.exe`, size: 1024,
    threats: [{ name: 'Gen:Variant.Example', type: 1 }], threatName: 'Gen:Variant.Example', actionStatus: 0, statusGroup: 'quarantined',
    statusLabel: 'Quarantined', module: 1, moduleLabel: 'On-access', quarantinedDate: '2026-12-08T10:00:00', canSubmitToSandbox: false,
    retrieval: { state: 'none', archiveName: null, expiresAt: null },
  });
  const quarantine = (n = 3) => ({
    list: jest.fn(async (_actor: any, input: any) => ({
      meta: { total: n, page: input.page ?? 1, per_page: input.perPage ?? 25, total_pages: 1 },
      filters: { from: '2026-11-09', to: '2026-12-10' }, window: {}, facets: { hosts: [], threats: [] }, archivePassword: 'infected',
      data: Array.from({ length: Math.min(n, input.perPage ?? 25) }, (_, i) => qItem(i)),
    })),
  });

  test('get_host: users, policy, open incident count with the newest, quarantine count, next calls', async () => {
    const c = consoleWith(HOST_INCIDENTS, { entities: [{ label: 'WS-0001', type: 1 }] });
    const q = quarantine(3);
    const r = await call({ incidents: c.incidents, inventory: inventory(), quarantine: q as any }, 'get_host', { host: 'ws-0001.corp.example.com' }, { BITDEFENDER_BASE_URL: CONSOLE });
    expect(r.json).toMatchObject({
      host: 'WS-0001', users: ['alice', 'bob'], policy: 'Default policy', details: { policy: { name: 'Default policy' } },
      openIncidents: { count: 2, next: 'list_incidents { host: "WS-0001" }' },
      quarantine: { count: 3, next: 'list_quarantine { host: "WS-0001", last_days: 30 }' },
    });
    expect(r.json.openIncidents.newest.map((x: any) => x.number)).toEqual([101, 102]);
    expect(r.json.openIncidents.newest.map((x: any) => x.consoleUrl)).toEqual([`${CONSOLE}/#!/incidents/0123456789abcdef01230101`, `${CONSOLE}/#!/incidents/0123456789abcdef01230102`]);
    expect(q.list.mock.calls[0][0]).toMatchObject({ via: 'mcp', user: { username: 'alice' } });
  });

  test('get_host without a console session: count null with the reason, never fatal', async () => {
    const c = consoleWith(HOST_INCIDENTS);
    const r = await call({ incidents: { ...c.incidents, console: { ...c.incidents.console, isAuthenticated: () => false } }, inventory: inventory() }, 'get_host', { host: 'ws-0001' });
    expect(r.isError).toBe(false);
    expect(r.json.openIncidents).toMatchObject({ count: null, reason: expect.stringContaining('console_unavailable') });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });

  test('get_host: a list_risks { host: <endpoint id> } pointer only for an index row holding the console endpoint id; no Risk management call', async () => {
    const c = consoleWith(HOST_INCIDENTS);
    const call1 = jest.fn(async () => { throw new Error('no console call expected'); });
    const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
    const hunting = { port: { call: call1, company: async () => null } as any, console: gate as any };
    const EP = '00000000000000000000002a';
    const consoleRow = inventory(async () => ({ byId: [], exact: [host({ endpointId: EP, protectedEntityId: '0000000000000000000010a2' })], ip: [], prefix: [] }));
    const r = await call({ incidents: c.incidents, inventory: consoleRow, hunting }, 'get_host', { host: 'ws-0001' });
    expect(r.json.riskManagement).toEqual({ next: `list_risks { host: "${EP}" }` });
    expect(call1).not.toHaveBeenCalled();
    // A Public API row (one id in both fields): no pointer; no hunting deps: no pointer
    const apiRow = inventory(async () => ({ byId: [], exact: [host({ endpointId: EP, protectedEntityId: EP })], ip: [], prefix: [] }));
    expect((await call({ incidents: c.incidents, inventory: apiRow, hunting }, 'get_host', { host: 'ws-0001' })).json.riskManagement).toBeUndefined();
    expect((await call({ incidents: c.incidents, inventory: consoleRow }, 'get_host', { host: 'ws-0001' })).json.riskManagement).toBeUndefined();
  });

  test('list_quarantine: arguments through the service as the user, compact rows with dashboard links, next page', async () => {
    const q = quarantine(45);
    const r = await call({ inventory: inventory(), quarantine: q as any }, 'list_quarantine', { host: 'WS-0001.corp.example.com', text: 'invoice', last_days: 7, limit: 20 });
    const [actor, input] = q.list.mock.calls[0];
    expect(actor).toMatchObject({ via: 'mcp', user: { username: 'alice' } });
    expect(input).toMatchObject({ host: 'WS-0001', q: 'invoice', perPage: 20, page: 1, sort: 'date', dir: 'desc' });
    expect(input.from).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(r.json).toMatchObject({ total: 45, returned: 20, truncated: true, next: 'list_quarantine with the same arguments and page 2' });
    expect(r.json.items[0]).toEqual({
      id: 'aaaaaaaaaaaaaaaaaaaaaa00', created: '2026-12-08T10:00:00', host: 'WS-0001', ip: '192.0.2.10', file: 'invoice0.exe',
      path: 'C:\\Users\\alice\\Downloads\\invoice0.exe', size: 1024, threats: ['Gen:Variant.Example'], status: 'Quarantined', statusGroup: 'quarantined',
      module: 'On-access', retrieval: 'none', dashboardUrl: 'https://bdhelper.example.test/dashboard/quarantine/aaaaaaaaaaaaaaaaaaaaaa00',
      hostConsoleUrl: null,
    });
    expect(JSON.stringify(r.json)).not.toContain('infected');
  });

  test('list_quarantine: hostConsoleUrl from the record\'s protected entity id (24 hex) when the console URL is known', async () => {
    const PE = '0123456789abcdef01234567';
    const q = quarantine(1);
    const base = q.list.getMockImplementation()!;
    q.list.mockImplementation(async (actor: any, input: any) => {
      const out: any = await base(actor, input);
      return { ...out, data: out.data.map((it: any) => ({ ...it, protectedEntityId: PE })) };
    });
    const r = await call({ inventory: inventory(), quarantine: q as any }, 'list_quarantine', {}, { BITDEFENDER_BASE_URL: CONSOLE });
    expect(r.json.items[0].hostConsoleUrl).toBe(`${CONSOLE}/#!/network/endpoint/${PE}`);
  });

  test('a host gone from the inventory still matches its quarantine records by name', async () => {
    const q = quarantine(1);
    const r = await call({ inventory: inventory(), quarantine: q as any }, 'list_quarantine', { hostname: 'old-laptop.corp.example.com' });
    expect(q.list.mock.calls[0][1]).toMatchObject({ host: 'old-laptop' });
    expect(r.json.note).toContain('not in the inventory');
  });

  test('a ServiceError maps in one place: { error: code, message, retryable, retry_after_sec }', async () => {
    const q = { list: jest.fn(async () => { throw new ServiceError('rate_limited', 429, 'Too many requests: try again in 12 s', { retryAfterSec: 12 }); }) };
    const r = await call({ quarantine: q as any }, 'list_quarantine', {});
    expect(r.isError).toBe(true);
    expect(r.json).toEqual({ error: 'rate_limited', message: 'Too many requests: try again in 12 s', retryable: true, retry_after_sec: 12 });
  });
});

describe('review fixes: host identity, statuses, paging, budget, no login', () => {
  const twin = (n: number, status = 1) => incident(n, { status, specifics: { endpoint: { id: 'ep-0777', name: 'WS-0001' } } });

  test('another endpoint with the same name: left out of the entity-filtered answer', async () => {
    const c = consoleWith([incident(101), twin(150)], { entities: [{ label: 'WS-0001', type: 1 }] });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { host: 'ep-0001' });
    expect(r.json.items.map((i: any) => i.number)).toEqual([101]);
    expect(r.json).toMatchObject({ total: 1, excludedOtherEndpoints: 1 });
  });

  test('another endpoint with the same name: not matched by the scan either', async () => {
    const c = consoleWith([incident(101, { entities: [] }), { ...twin(150), entities: [] }]);
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { host: 'WS-0001' });
    expect(r.json.items.map((i: any) => i.number)).toEqual([101]);
  });

  test('an FQDN of another domain does not resolve to a host with a known FQDN', async () => {
    const inv = inventory(async (ref: string) => (ref === 'ws-0001' ? { byId: [], exact: [host()], ip: [], prefix: [] } : { byId: [], exact: [], ip: [], prefix: [] }));
    const r = await call({ inventory: inv }, 'get_host', { host: 'ws-0001.lab.example.test' });
    expect(r.json).toMatchObject({ error: 'host_not_found' });
  });

  test('the alias hostname still filters by host', async () => {
    const c = consoleWith(HOST_INCIDENTS, { entities: [{ label: 'WS-0001', type: 1 }] });
    const r = await call({ incidents: c.incidents, inventory: inventory() }, 'list_incidents', { hostname: 'WS-0001' });
    expect(r.json).toMatchObject({ total: 2, resolvedHost: { host: 'WS-0001' } });
  });

  test('INCIDENT_STATUS_MAP: an added status counts as open and any; an alias of a closed code stays closed', async () => {
    process.env.INCIDENT_STATUS_MAP = '{"triage":5,"resolved":3}';
    const c = consoleWith([]);
    await call({ incidents: c.incidents }, 'list_incidents', {});
    await call({ incidents: c.incidents }, 'list_incidents', { status: 'any' });
    const reads = c.calls.filter(x => x.method === 'readRecords').map(x => (x.data.filter[0].value as number[]).slice().sort());
    expect(reads[0]).toEqual([1, 2, 5]);
    expect(reads[1]).toEqual([1, 2, 3, 4, 5]);
  });

  test('alerts at a non-aligned offset: read in console pages, next_offset continues', async () => {
    const c = consoleWith([incident(4711)]);
    const r = await call({ incidents: c.incidents }, 'get_incident', { incident: '4711', section: 'alerts', offset: 45, limit: 10 });
    expect(r.json.alerts).toMatchObject({ total: 60, offset: 45, returned: 10, next_offset: 55 });
    expect(r.json.alerts.items.map((a: any) => a._id)).toEqual(Array.from({ length: 10 }, (_, i) => `a${45 + i}`));
    const pages = c.calls.filter(x => x.action === 'EdrEvents').map(x => [x.data.page, x.data.limit]);
    expect(pages).toEqual([[5, 10], [6, 10]]);
    const end = await call({ incidents: c.incidents }, 'get_incident', { incident: '4711', section: 'alerts', offset: 55, limit: 10 });
    expect(end.json.alerts).toMatchObject({ returned: 5, truncated: false, next_offset: null });
  });

  test('fitBudget: oversized extras and strings still end under the budget, with the size as sent', async () => {
    const { fitBudget } = await import('../../src/mcp/tools/util');
    const out: Record<string, unknown> = {
      summary: { a: 1 },
      nodes: { total: 3, offset: 0, returned: 3, truncated: false, next_offset: null, items: [{ x: 'y'.repeat(9000) }, { x: 'y'.repeat(9000) }, { x: 'y'.repeat(9000) }], extra: { transitions: Array.from({ length: 100 }, () => 'z'.repeat(500)) } },
    };
    const r = fitBudget(out, ['nodes'], k => `more ${k}`, 5000) as any;
    const size = Buffer.byteLength(JSON.stringify(r), 'utf8');
    expect(size).toBeLessThanOrEqual(5000);
    expect(r.budget.bytes).toBe(size);
    expect(r.nodes.next_offset).toBe(r.nodes.offset + r.nodes.returned);
  });

  test('inside a tool call the quarantine console view never logs in and stops after the timeout', async () => {
    const { inMcpToolCall, mcpSessionCheck, mcpQuarantineRead } = await import('../../src/mcp/console');
    const { defineTool } = await import('../../src/mcp/registry');
    const { z } = await import('zod');
    expect(inMcpToolCall()).toBe(false);
    const listQuarantine = jest.fn(async () => ({ items: [], total: 0 }));
    const probe = defineTool({
      name: 'probe', title: 'probe', description: 'test', input: z.object({}), readOnly: true, role: 'user',
      handler: async () => {
        const inside = inMcpToolCall();
        await mcpQuarantineRead({ listQuarantine } as any, {} as any);
        await mcpSessionCheck({ isAuthenticated: () => false });
        return { inside };
      },
    });
    const { app } = makeApp(baseEnv(keys), {}, [probe]);
    const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'probe', arguments: {} } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
    expect(toolJson(rpcBody(res))).toMatchObject({ error: 'console_unavailable', retryable: true });
    expect(listQuarantine).toHaveBeenCalledWith({}, { noLogin: true });
  });
});

describe('investigate_incident prompt and documentation', () => {
  test('the prompt carries the procedure for the incident', async () => {
    const { app } = makeApp(baseEnv(keys), {});
    const m = modern('prompts/get', { name: 'investigate_incident', arguments: { incident: '4711' } });
    const res = await post(app, m.body, token, m.headers);
    expect(res.status).toBe(200);
    const text = rpcBody(res).result.messages[0].content.text as string;
    expect(text).toContain('Investigate incident 4711');
    expect(text).toContain('investigate_incident { incident: "4711" }');
    expect(text).toContain('get_incident');
    expect(text).toContain('list_quarantine');
    expect(text).toContain('https://bdhelper.example.test/dashboard');
  });

  test('the overview names the investigation flow and the host flow first', () => {
    const o = documentation(undefined, 'https://bdhelper.example.test');
    const chain = o.slice(o.indexOf('## How to chain the tools'));
    const firstItems = chain.split('\n').filter(l => l.startsWith('- ')).slice(0, 2).join('\n');
    expect(firstItems).toContain('Investigate an incident');
    expect(firstItems).toContain('investigate_incident');
    expect(firstItems).toContain('Incidents of a host');
    expect(o).toContain('list_incidents { host: "WS-0042" }');
  });
});
