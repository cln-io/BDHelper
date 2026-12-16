/**
 * investigate_incident (the tool) over a mocked console and local fakes: the full bundle, a partial answer without a
 * console session (local parts still there, the host from the rules scan's stored copy), parts failing on their
 * own, not_found / invalid_argument, and the 25 KB budget. Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { IncidentHelpers } from '../../src/server/routes/incidents';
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

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>, env: Record<string, string> = { BITDEFENDER_BASE_URL: CONSOLE }) {
  const { app } = makeApp(baseEnv(keys, env), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'investigate_incident', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), bytes: Buffer.byteLength(msg.result?.content?.[0]?.text ?? '', 'utf8') };
}

const host = (over: Record<string, unknown> = {}) => ({
  protectedEntityId: 'pe-0042', endpointId: 'ep-0042', name: 'WS-0042', fqdn: 'ws-0042.corp.example.com', ip: '192.0.2.42',
  os: 'Windows 11 Enterprise', osFamily: 'windows', isOnline: true, lastSync: '2026-12-09T08:00:00.000Z', powerState: null,
  remoteAccessCapable: true, isManaged: true, groupPath: 'Computers/Example', lastUser: 'alice', users: ['alice', 'bob'],
  agentVersion: '7.9.1.100', firstSeen: '2026-11-01T00:00:00.000Z', lastSeen: '2026-12-09T08:05:00.000Z', detailsFetchedAt: null, ...over,
});

function inventory() {
  const store = {
    search: jest.fn(async () => ({ rows: [], total: 0 })),
    lookup: jest.fn(async (ref: string) => {
      const r = ref.toLowerCase();
      if (r === 'ep-0042') return { byId: [host()], exact: [], ip: [], prefix: [] };
      if (r === 'ws-0042') return { byId: [], exact: [host()], ip: [], prefix: [] };
      return { byId: [], exact: [], ip: [], prefix: [] };
    }),
    getFull: jest.fn(async () => ({ ...host(), tags: [{ id: 't1', name: 'Finance', type: 0 }], raw: {}, details: { policy: { name: 'Default policy' } }, detailsError: null })),
  };
  return { store: store as any, _store: store };
}

const NOW = Date.now();
const iso = (hoursAgo: number) => new Date(NOW - hoursAgo * 3_600_000).toISOString();

const incident = (n: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(n).padStart(4, '0')}`, number: n, status: 1, priority: 2, score: 75, type: 2,
  created: iso(1), lastUpdated: iso(1), assignedUser: { id: null, companyId: null }, alerts: 2,
  entities: [{ label: 'WS-0042', type: 1 }], mitreTags: ['T1059'],
  specifics: { endpoint: { id: 'ep-0042', name: 'WS-0042' }, distinctAlertNames: ['Suspicious PowerShell'] }, ...over,
});

const RECORDS = [
  incident(4711),
  incident(4702, { status: 2, created: iso(48) }),
  incident(4650, { status: 3, created: iso(24 * 10) }),
  incident(4400, { status: 3, created: iso(24 * 60) }), // older than 30 days
  incident(4712, { entities: [{ label: 'WS-0099', type: 1 }], specifics: { endpoint: { id: 'ep-0099', name: 'WS-0099' } } }),
];

const NOTES = [
  { _id: 'b1b1b1b1b1b1b1b1b1b1b1b1', text: 'Checked with the user: expected admin script.', incidentId: 'x', user: { _id: 'u1', name: 'analyst.one', company: { _id: 'c1', name: 'Example Company' } }, created: '2026-12-09T08:00:00.000Z', lastUpdated: '2026-12-09T08:00:00.000Z' },
  { _id: 'b2b2b2b2b2b2b2b2b2b2b2b2', text: `Escalated. ${'z'.repeat(2000)}`, incidentId: 'x', user: { _id: 'u2', name: 'analyst.two', company: { _id: 'c1', name: 'Example Company' } }, created: '2026-12-09T09:30:00.000Z', lastUpdated: '2026-12-09T10:00:00.000Z' },
];

function consoleWith(records: any[], notes: unknown = NOTES) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const makeModelRequest = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data });
    if (action === 'UnifiedIncidents' && method === 'getIncidentsEntities') return { result: [{ label: 'WS-0042', type: 1 }] };
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const f = data.filter as any[];
      const byNumber = f.find(x => x.property === 'number');
      const statuses = f.find(x => x.property === 'status')?.value as number[];
      const ents = f.find(x => x.property === 'entities')?.value as Array<{ label: string }> | undefined;
      let list = records.filter(r => statuses.includes(r.status));
      if (byNumber) list = records.filter(r => r.number === byNumber.value);
      if (ents) list = list.filter(r => r.entities.some((e: any) => ents.some(x => x.label === e.label)));
      const start = (data.page - 1) * data.limit;
      return { result: { data: list.slice(start, start + data.limit), total: list.length } };
    }
    if ((action === 'EdrNotes' || action === 'XdrNotes') && method === 'readNotes') {
      if (notes instanceof Error) throw notes;
      return { result: notes };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest } } as any);
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { incidents: { port, console: gate }, calls, makeModelRequest };
}

const qItem = (i: number) => ({
  id: `aaaaaaaaaaaaaaaaaaaaaa${String(i).padStart(2, '0')}`, endpointId: 'ep-0042', endpointName: 'WS-0042', endpointIp: '192.0.2.42', protectedEntityId: 'pe-0042',
  company: null, filePath: `C:\\Users\\alice\\Downloads\\invoice${i}.exe`, fileName: `invoice${i}.exe`, size: 1024,
  threats: [{ name: 'Gen:Variant.Example', type: 1 }], threatName: 'Gen:Variant.Example', actionStatus: 0, statusGroup: 'quarantined',
  statusLabel: 'Quarantined', module: 1, moduleLabel: 'On-access', quarantinedDate: '2026-12-08T10:00:00', canSubmitToSandbox: false,
  retrieval: { state: 'none', archiveName: null, expiresAt: null },
});
const quarantine = (n: number) => ({
  list: jest.fn(async (_actor: any, input: any) => ({
    meta: { total: n, page: 1, per_page: input.perPage, total_pages: 1 },
    filters: { from: input.from, to: input.to }, window: {}, facets: { hosts: [], threats: [] }, archivePassword: 'infected',
    data: Array.from({ length: Math.min(n, input.perPage) }, (_, i) => qItem(i)),
  })),
});

const RULE_ID = 'a1a1a1a1a1a1a1a1a1a1a1a1';
const rulesFake = (stored: Record<string, unknown> | null = { id: '0123456789abcdef01234711', number: 4711, host: 'WS-0042', endpointId: 'ep-0042', status: 'open', score: 75, created: null, lastUpdated: null }) => ({
  list: jest.fn(), get: jest.fn(), resolveName: jest.fn(),
  forIncident: jest.fn(async () => ({
    incident: stored,
    rules: [{ id: RULE_ID, name: 'Script written to a scripts-share folder', status: 'enabled' as const, severity: 'High', alerts: 2, lastAt: '2026-12-09T07:00:00', linkedBy: ['rule_id_filter'] }],
    total: 1,
    windowDays: 30,
  })),
});

describe('investigate_incident', () => {
  test('full: summary, host facts, other incidents of 30 days, quarantine, linked rules, next calls; no alert / node reads', async () => {
    const c = consoleWith(RECORDS);
    const inv = inventory();
    const q = quarantine(3);
    const rules = rulesFake();
    const r = await call({ incidents: c.incidents, inventory: inv, quarantine: q as any, rules: rules as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.incident).toMatchObject({ number: 4711, status: 'open', severity: 'high', host: 'WS-0042', mitreTags: ['T1059'], hosts: [{ host: 'WS-0042', endpointId: 'ep-0042' }] });
    const h = r.json.hosts[0];
    expect(h).toMatchObject({
      host: 'WS-0042', online: true, lastUser: 'alice', policy: 'Default policy', tags: ['Finance'],
      dashboardUrl: 'https://bdhelper.example.test/dashboard/hosts/pe-0042',
    });
    // Other incidents of the same host in the last 30 days, any status, without the incident itself
    expect(h.otherIncidents).toMatchObject({ days: 30, count: 2, next: 'list_incidents { host: "WS-0042", status: "any", last_days: 30 }' });
    expect(h.otherIncidents.items.map((x: any) => x.number)).toEqual([4702, 4650]);
    expect(r.json.incident.consoleUrl).toBe(`${CONSOLE}/#!/incidents/0123456789abcdef01234711`);
    // Host-scoped: every type is kept (MCP_INCLUDE_ORGANIZATION_INCIDENTS only changes list_incidents without a host); kind tells them apart
    for (const x of h.otherIncidents.items) expect(['edr', 'xdr', 'unknown']).toContain(x.kind);
    for (const x of h.otherIncidents.items) expect(x.consoleUrl).toBe(`${CONSOLE}/#!/incidents/${RECORDS.find((rec: any) => rec.number === x.number)!._id}`);
    expect(h.quarantine).toMatchObject({ count: 3, next: 'list_quarantine { host: "WS-0042", last_days: 30 }' });
    expect(h.quarantine.items).toHaveLength(3);
    expect(h.quarantine.items[0]).toMatchObject({ host: 'WS-0042', file: 'invoice0.exe', created: '2026-12-08T10:00:00' });
    // A whole page (other endpoints with the same name are filtered before counting), over the stored list's own 30-day window
    expect(q.list.mock.calls[0][1]).toMatchObject({ host: 'WS-0042', perPage: 100, sort: 'date', dir: 'desc' });
    const { resolveWindow } = await import('../../src/dashboard/quarantine');
    const def = resolveWindow(null, null);
    expect({ from: q.list.mock.calls[0][1].from, to: q.list.mock.calls[0][1].to }).toEqual(def);
    expect(rules.forIncident).toHaveBeenCalledWith(expect.objectContaining({ via: 'mcp' }), '4711');
    expect(r.json.rules).toMatchObject({ count: 1, items: [{ id: RULE_ID, next: `get_detection_rule { id: "${RULE_ID}" }` }] });
    expect(r.json.next).toEqual(expect.arrayContaining([expect.stringMatching(/^get_host_timeline \{ incident: "4711" \}/)]));
    expect(r.json.next).toEqual(expect.arrayContaining([
      expect.stringContaining('get_incident { incident: "4711", section: "alerts" }'),
      expect.stringContaining('get_incident { incident: "4711", section: "nodes" }'),
      expect.stringContaining('get_incident { incident: "4711", section: "actions" }'),
    ]));
    expect(r.json.overview).toContain('Incident 4711 is open, severity high, on WS-0042.');
    expect(r.json.overview).toContain('2 other incident(s), 3 quarantined file(s) in the last 30 days');
    // Only incident list reads and the notes read: get_incident's sections are left to the follow-up calls
    expect(new Set(c.calls.map(x => x.action))).toEqual(new Set(['UnifiedIncidents', 'EdrNotes']));
    expect(c.calls.filter(x => x.action === 'EdrNotes')).toEqual([{ action: 'EdrNotes', method: 'readNotes', data: { incidentId: '0123456789abcdef01234711' } }]);
    // Notes preview: newest first, texts clipped, the follow-up call
    expect(r.json.notes).toMatchObject({ count: 2, next: 'get_incident { incident: "4711", section: "notes" }' });
    expect(r.json.notes.items.map((x: any) => x.author)).toEqual(['analyst.two', 'analyst.one']);
    expect(r.json.notes.items[0].text.length).toBeLessThanOrEqual(300);
    expect(r.json.notes.items[0].updated).toBe('2026-12-09T10:00:00.000Z');
    expect(r.json.notes.items[1].updated).toBeNull();
    expect(r.json.overview).toContain('2 analyst note(s)');
    expect(r.json.next).toEqual(expect.arrayContaining([expect.stringContaining('section: "notes" }: every analyst note (texts up to 2,000 characters)')]));
    expect(JSON.stringify(r.json)).not.toContain('infected');
  });

  test('no console session: the incident and related incidents say console_unavailable, the local parts are still there', async () => {
    const c = consoleWith(RECORDS);
    const noSession = { ...c.incidents, console: { ...c.incidents.console, isAuthenticated: () => false } };
    const stored = { id: '0123456789abcdef01234711', number: 4711, host: 'WS-0042', endpointId: 'ep-0042', status: 'open', score: 75, created: iso(1), lastUpdated: iso(1) };
    const r = await call({ incidents: noSession, inventory: inventory(), quarantine: quarantine(1) as any, rules: rulesFake(stored) as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(c.makeModelRequest).not.toHaveBeenCalled();
    expect(r.json.incident).toMatchObject({ error: 'console_unavailable', retryable: true, stored: { number: 4711, consoleUrl: `${CONSOLE}/#!/incidents/0123456789abcdef01234711`, host: 'WS-0042', severity: 'high' } });
    expect(r.json.hosts[0]).toMatchObject({ host: 'WS-0042', policy: 'Default policy', otherIncidents: { error: 'console_unavailable' }, quarantine: { count: 1 } });
    expect(r.json.rules.count).toBe(1);
    expect(r.json.next[0]).toMatch(/^get_status/);
    expect(lines.some(l => l.startsWith('[mcp] tool investigate_incident: incident could not be read (console_unavailable)'))).toBe(true);
  });

  test('no console session and nothing stored: still an answer, no host, the rules note', async () => {
    const rules = { ...rulesFake(), forIncident: jest.fn(async () => ({ incident: null, rules: [], total: 0, windowDays: 30 })) };
    const r = await call({ quarantine: quarantine(0) as any, rules: rules as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.incident).toMatchObject({ error: 'unavailable' });
    expect(r.json.hosts).toEqual([]);
    expect(r.json.rules).toMatchObject({ count: null, note: expect.stringContaining('has not stored this incident') });
    expect(r.json.overview).not.toContain('No custom detection rule');
  });

  test('notes: an organization incident reads XdrNotes; a failing notes read degrades alone; no notes says so', async () => {
    const xdr = consoleWith([incident(4711, { type: 1 })]);
    const r1 = await call({ incidents: xdr.incidents, inventory: inventory(), quarantine: quarantine(0) as any }, { incident: '4711' });
    expect(xdr.calls.filter(x => x.method === 'readNotes').map(x => x.action)).toEqual(['XdrNotes']);
    expect(r1.json.notes.count).toBe(2);
    const bad = consoleWith(RECORDS, new Error('RPC failure in readNotes'));
    const r2 = await call({ incidents: bad.incidents, inventory: inventory(), quarantine: quarantine(0) as any }, { incident: '4711' });
    expect(r2.isError).toBe(false);
    expect(r2.json.incident.number).toBe(4711);
    expect(r2.json.notes).toMatchObject({ error: 'console_error', message: expect.stringContaining('RPC failure in readNotes') });
    expect(lines.some(l => l.startsWith('[mcp] tool investigate_incident: notes could not be read (console_error)'))).toBe(true);
    const odd = consoleWith(RECORDS, { unexpected: true });
    const r3 = await call({ incidents: odd.incidents, inventory: inventory(), quarantine: quarantine(0) as any }, { incident: '4711' });
    expect(r3.json.notes).toMatchObject({ error: 'console_error' });
    const none = consoleWith(RECORDS, []);
    const r4 = await call({ incidents: none.incidents, inventory: inventory(), quarantine: quarantine(0) as any }, { incident: '4711' });
    expect(r4.json.notes).toEqual({ count: 0, items: [] });
    expect(r4.json.overview).toContain('No analyst notes.');
    // Never a write method
    for (const c of [xdr, bad, odd, none]) expect(c.calls.every(x => !/^(create|update|delete)/i.test(x.method))).toBe(true);
  });

  test('a failing part degrades alone: quarantine and rules errors, the rest answers', async () => {
    const c = consoleWith(RECORDS);
    const q = { list: jest.fn(async () => { throw new Error('quarantine list read failed'); }) };
    const rules = { ...rulesFake(), forIncident: jest.fn(async () => { throw new Error('SQLITE_BUSY: database is locked'); }) };
    const r = await call({ incidents: c.incidents, inventory: inventory(), quarantine: q as any, rules: rules as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.incident.number).toBe(4711);
    expect(r.json.hosts[0].quarantine).toMatchObject({ count: null, error: 'quarantine_error', message: 'quarantine list read failed' });
    expect(lines.some(l => l.startsWith('[mcp] tool investigate_incident: quarantine could not be read: quarantine list read failed'))).toBe(true);
    expect(r.json.hosts[0].otherIncidents.count).toBe(2);
    expect(r.json.rules).toMatchObject({ error: 'internal_error', message: 'SQLITE_BUSY: database is locked' });
    expect(lines.some(l => l.startsWith('[mcp] tool investigate_incident: custom detection rules could not be read (internal_error)'))).toBe(true);
  });

  test('unknown incident: not_found that names list_incidents; a bad reference: invalid_argument without a console call', async () => {
    const c = consoleWith(RECORDS);
    const nf = await call({ incidents: c.incidents, inventory: inventory() }, { incident: '9999' });
    expect(nf.isError).toBe(true);
    expect(nf.json).toMatchObject({ error: 'not_found' });
    expect(nf.json.message).toContain('list_incidents');
    const c2 = consoleWith(RECORDS);
    const bad = await call({ incidents: c2.incidents }, { incident: 'WS-0042' });
    expect(bad.json).toMatchObject({ error: 'invalid_argument' });
    expect(c2.makeModelRequest).not.toHaveBeenCalled();
  });

  test('huge console texts: rows are clipped and the answer stays under the 25 KB budget', async () => {
    const big = incident(4711, {
      specifics: { endpoint: { id: 'ep-0042', name: 'WS-0042' }, distinctAlertNames: Array.from({ length: 15 }, (_, i) => `Alert ${i} ${'x'.repeat(3000)}`) },
      entities: Array.from({ length: 20 }, (_, i) => ({ label: `entity-${i}-${'y'.repeat(1000)}`, type: 1 })),
    });
    const c = consoleWith([big]);
    const q = quarantine(5);
    const orig = q.list.getMockImplementation()!;
    q.list.mockImplementation(async (a: any, input: any) => {
      const ans = await orig(a, input);
      return { ...ans, data: ans.data.map((it: any) => ({ ...it, filePath: `C:\\${'p'.repeat(9000)}` })) };
    });
    const r = await call({ incidents: c.incidents, inventory: inventory(), quarantine: q as any, rules: rulesFake() as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.bytes).toBeLessThanOrEqual(25_000);
    expect(r.json.budget).toMatchObject({ reduced: true });
    expect(r.json.incident.alertNames[0].length).toBeLessThanOrEqual(300);
    expect(r.json.incident.number).toBe(4711);
    expect(r.json.next.length).toBeGreaterThanOrEqual(3);
  });

  test('capToBudget: a notes preview cut to fewer rows says truncated', async () => {
    const { capToBudget } = await import('../../src/mcp/tools/investigate');
    const note = (i: number) => ({ id: `n${i}`, author: 'analyst.one', created: iso(i), text: 'q'.repeat(300) });
    const out = capToBudget({ overview: 'x', incident: { number: 4711 }, notes: { count: 3, items: [note(1), note(2), note(3)] }, hosts: [], rules: { count: 0 }, next: [] }, 1600);
    expect((out.notes as any).items).toHaveLength(2);
    expect((out.notes as any)).toMatchObject({ count: 3, truncated: true });
  });

  test('the investigated incident is left out of the related count even past the preview rows', async () => {
    const newer = Array.from({ length: 8 }, (_, i) => incident(4800 + i, { created: iso(0.5) }));
    const c = consoleWith([...newer, incident(4711), incident(4702, { status: 2, created: iso(48) })]);
    const r = await call({ incidents: c.incidents, inventory: inventory() }, { incident: '4711' });
    expect(r.json.hosts[0].otherIncidents.count).toBe(9);
    expect(r.json.hosts[0].otherIncidents.items.map((x: any) => x.number)).not.toContain(4711);
  });

  test('a same-name host with another endpoint id is not taken for the incident\'s host', async () => {
    const inv = inventory();
    inv._store.lookup.mockImplementation(async (ref: string) => (ref.toLowerCase() === 'ws-0042'
      ? { byId: [], exact: [host({ endpointId: 'ep-0777', protectedEntityId: 'pe-0777' })], ip: [], prefix: [] }
      : { byId: [], exact: [], ip: [], prefix: [] }));
    const c = consoleWith(RECORDS);
    const r = await call({ incidents: c.incidents, inventory: inv, quarantine: quarantine(1) as any }, { incident: '4711' });
    expect(r.json.hosts[0]).toMatchObject({ host: 'WS-0042', endpointId: 'ep-0042', inInventory: false });
    expect(inv._store.getFull).not.toHaveBeenCalled();
  });

  test('host resolved but its facts missing: the host keeps its dashboard and console links', async () => {
    const inv = inventory();
    inv._store.getFull.mockImplementation(async () => null);
    const c = consoleWith(RECORDS);
    const r = await call({ incidents: c.incidents, inventory: inv }, { incident: '4711' });
    expect(r.json.hosts[0]).toMatchObject({ host: 'WS-0042', inInventory: false, dashboardUrl: expect.stringContaining('/dashboard/hosts/') });
    expect(r.json.hosts[0]).toHaveProperty('consoleUrl');
  });

  test('an incident the console does not find but the rules scan stored: answered from the stored copy', async () => {
    const c = consoleWith(RECORDS.filter(x => x.number !== 4711));
    const r = await call({ incidents: c.incidents, inventory: inventory(), rules: rulesFake() as any }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.incident).toMatchObject({ error: 'not_found', stored: { number: 4711, host: 'WS-0042' } });
    expect(r.json.hosts[0]).toMatchObject({ host: 'WS-0042', policy: 'Default policy' });
  });

  test('a console miss whose stored copy cannot be checked: not_found, retryable, the storage error named', async () => {
    const c = consoleWith(RECORDS.filter(x => x.number !== 4711));
    const rules = { ...rulesFake(), forIncident: jest.fn(async () => { throw new Error('SQLITE_BUSY: database is locked'); }) };
    const r = await call({ incidents: c.incidents, inventory: inventory(), rules: rules as any }, { incident: '4711' });
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'not_found', retryable: true });
    expect(r.json.message).toContain('SQLITE_BUSY');
  });

  test('a part that hangs answers timeout at the part deadline; the other parts are returned', async () => {
    const c = consoleWith(RECORDS);
    const q = { list: jest.fn(() => new Promise(() => undefined)) };
    const { app } = makeApp(baseEnv(keys, { MCP_TOOL_TIMEOUT_MS: '1000' }), { incidents: c.incidents, inventory: inventory(), quarantine: q as any, rules: rulesFake() as any });
    const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'investigate_incident', arguments: { incident: '4711' } } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
    const json = toolJson(rpcBody(res));
    expect(json.incident.number).toBe(4711);
    expect(json.hosts[0].quarantine).toMatchObject({ error: 'timeout' });
    expect(json.hosts[0].otherIncidents.count).toBe(2);
    // Only the part that ran out is logged as a timeout
    const timeouts = lines.filter(l => l.includes('could not be read (timeout)'));
    expect(timeouts).toHaveLength(1);
    expect(timeouts[0]).toContain('quarantine');
  });

  test('the budget cap always ends under the limit, even when every string is huge', async () => {
    const { capToBudget } = await import('../../src/mcp/tools/investigate');
    const huge = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${i}`, 'z'.repeat(5000)]));
    const out = capToBudget({ overview: 'o', incident: { number: 1, ...huge(200) }, hosts: [{ host: 'WS-0042', ...huge(200) }], rules: huge(50), next: ['a'] }, 25_000);
    expect(Buffer.byteLength(JSON.stringify(out), 'utf8')).toBeLessThanOrEqual(25_000);
    expect(out).toMatchObject({ incident: { number: 1 }, budget: { reduced: true } });
  });

  test('the budget cap keeps the incident\'s consoleUrl whole, even past the 80-character string cut', async () => {
    const { capToBudget } = await import('../../src/mcp/tools/investigate');
    const huge = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${i}`, 'z'.repeat(5000)]));
    const url = `https://console-with-a-rather-long-host-name.example.test/#!/incidents/0123456789abcdef01234711`;
    expect(url.length).toBeGreaterThan(80);
    const out = capToBudget({ overview: 'o', incident: { number: 1, consoleUrl: url, stored: { number: 1, consoleUrl: url }, ...huge(200) }, hosts: [{ host: 'WS-0042', ...huge(200) }], rules: huge(50), next: ['a'] }, 25_000);
    expect(Buffer.byteLength(JSON.stringify(out), 'utf8')).toBeLessThanOrEqual(25_000);
    expect((out.incident as any).consoleUrl).toBe(url);
  });

  test('the budget cap keeps every retained link whole: related incidents, hosts, quarantine rows', async () => {
    const { capToBudget } = await import('../../src/mcp/tools/investigate');
    const url = (n: number) => `https://console-with-a-rather-long-host-name.example.test/#!/incidents/0123456789abcdef0123${String(n).padStart(4, '0')}`;
    const dash = 'https://bdhelper-with-a-rather-long-host-name.example.test/dashboard/hosts/pe-0042-with-a-long-id';
    expect(url(1).length).toBeGreaterThan(80);
    const row = (n: number) => ({ number: n, consoleUrl: url(n), note: 'z'.repeat(3000) });
    const out = capToBudget({
      overview: 'o', incident: { number: 1, consoleUrl: url(1), big: 'z'.repeat(3000) },
      hosts: [{ host: 'WS-0042', dashboardUrl: dash, otherIncidents: { count: 5, items: [row(2), row(3), row(4), row(5), row(6)] }, quarantine: { count: 1, items: [{ file: 'a.exe', dashboardUrl: `${dash}/q`, note: 'q'.repeat(3000) }] }, pad: 'p'.repeat(9000) }],
      rules: { count: 0 }, next: ['a'],
    }, 8_000);
    expect(Buffer.byteLength(JSON.stringify(out), 'utf8')).toBeLessThanOrEqual(8_000);
    const h = (out.hosts as any[])[0];
    expect(h.dashboardUrl).toBe(dash);
    const kept = (h.otherIncidents.items ?? []).filter((x: unknown) => x && typeof x === 'object');
    expect(kept.length).toBeGreaterThan(0);
    for (const x of kept) expect(x.consoleUrl).toBe(url(x.number));
    expect((out.incident as any).consoleUrl).toBe(url(1));
  });
});
