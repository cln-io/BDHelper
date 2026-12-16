/**
 * search_events and the Live Search tools over a mocked console: the exact request bodies (EdrStandardEvents.readRecords;
 * LiveSearchSmartViews.addRecentView → LiveSearchQueryExecutions.getLastQueryExecution → LiveSearchResults.readRecords
 * with a 0-based page), the guards (flag off = tools absent, empty / too many / unknown / ambiguous hosts, non-SELECT
 * SQL, the run limit, no audit = no run), the audit events, the timeout path that returns `next`, the row shape
 * fallback, and the SQL tokenizer on its own.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, accessClaims, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { checkLiveSql, LIVE_TIMING, LiveRunLimiter, liveRunRequest, resetLiveQueryLibrary } from '../../src/mcp/tools/live-search';
import { liveSearchSettings } from '../../src/mcp/config';
import { RPCException } from '../../src/types';

let keys: Keys;
let token: string;
let lines: string[];
const spies: jest.SpyInstance[] = [];
const timing = { ...LIVE_TIMING };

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
  Object.assign(LIVE_TIMING, { pollMs: 20, firstPollMs: 10, marginMs: 8000 });
  resetLiveQueryLibrary();
});
afterEach(() => {
  while (spies.length) spies.pop()!.mockRestore();
  Object.assign(LIVE_TIMING, timing);
});

const CONSOLE = 'https://console.example.test';
const COMPANY = '0123456789abcdef01234567';
const EP1 = 'aaaaaaaaaaaaaaaaaaaaaa01';
const PE1 = 'aaaaaaaaaaaaaaaaaaaaaa00';
const EP2 = 'aaaaaaaaaaaaaaaaaaaaaa03';
const SV = 'bbbbbbbbbbbbbbbbbbbbbb01';
const QE = 'cccccccccccccccccccccc01';

const invHost = (name: string, endpointId: string | null, protectedEntityId: string, over: Record<string, unknown> = {}) => ({
  name, fqdn: `${name.toLowerCase()}.corp.example.test`, ip: '192.0.2.10', endpointId, protectedEntityId, isOnline: true, groupPath: 'Computers', ...over,
});

const HOSTS = [
  invHost('WS-0042', EP1, PE1),
  invHost('WS-0043', EP2, 'aaaaaaaaaaaaaaaaaaaaaa02', { isOnline: false }),
  invHost('DUP', 'aaaaaaaaaaaaaaaaaaaaaa05', 'aaaaaaaaaaaaaaaaaaaaaa04'),
  invHost('DUP', 'aaaaaaaaaaaaaaaaaaaaaa07', 'aaaaaaaaaaaaaaaaaaaaaa06'),
  invHost('NOID', null, 'aaaaaaaaaaaaaaaaaaaaaa08'),
];

function inventory() {
  return {
    store: {
      lookup: jest.fn(async (ref: string) => {
        const r = ref.toLowerCase();
        return {
          byId: HOSTS.filter(h => h.endpointId === r || h.protectedEntityId === r),
          exact: HOSTS.filter(h => h.name.toLowerCase() === r || h.fqdn === r),
          ip: [], prefix: [],
        };
      }),
    } as any,
  };
}

interface Script {
  events?: any;
  addView?: any;
  executions?: any[];
  rows?: (page: number) => any;
  metadata?: any;
  views?: any;
}

/** A console answering by action.method; every call is recorded with a deep copy of its data. */
function consoleWith(script: Script) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  let polls = 0;
  const call = jest.fn(async (action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    const key = `${action}.${method}`;
    if (key === 'EdrStandardEvents.readRecords') return { result: script.events };
    if (key === 'LiveSearchSmartViews.addRecentView') return { result: script.addView ?? { _id: SV, type: 2, category: 'recent' } };
    if (key === 'LiveSearchQueryExecutions.getLastQueryExecution') {
      const list = script.executions ?? [];
      const x = list[Math.min(polls++, list.length - 1)];
      return { result: { success: true, data: x ?? null } };
    }
    if (key === 'LiveSearchResults.readRecords') return { result: script.rows ? script.rows(data.page) : { success: true, total: 0, data: [] } };
    if (key === 'LiveSearchResultsMetadata.readRecords') return { result: script.metadata ?? { success: true, total: 0, data: [] } };
    if (key === 'LiveSearchSmartViews.readViews') return { result: script.views ?? [] };
    throw new Error(`unexpected ${key}`);
  });
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { hunting: { port: { call, company: async () => ({ id: COMPANY, name: 'Example Org' }) }, console: gate }, calls };
}

function auditSink() {
  const events: Array<{ subject: string; type: string; actor: string; detail: any; at: number }> = [];
  const audit = jest.fn(async (subject: string, type: any, actor: string, detail: any) => { events.push({ subject, type, actor, detail, at: Date.now() }); });
  // The run store reads the same events, as DashboardStore.liveSearchRunOwner / liveSearchRunsSince do
  const liveRunStore = {
    owner: jest.fn(async (id: string) => {
      const e = events.find(x => x.type === 'mcp_live_search' && x.detail.phase === 'sent' && x.detail.smartViewId === id);
      return e ? { username: e.actor, uid: e.detail.uid ?? null } : null;
    }),
    requestedSince: jest.fn(async (since: string) => events.filter(x => x.type === 'mcp_live_search' && x.detail.phase === 'requested' && x.at >= Date.parse(since)).map(x => ({ username: x.actor, uid: x.detail.uid ?? null }))),
  };
  return { events, audit, liveRunStore };
}

/** Deps of a Live Search call: console, inventory, and one audit sink that is also the run store. */
function liveDeps(c: ReturnType<typeof consoleWith>, a = auditSink(), over: Partial<McpDeps> = {}): Omit<McpDeps, 'config'> {
  return { hunting: c.hunting, inventory: inventory(), audit: a.audit, liveRunStore: a.liveRunStore, ...over };
}

async function call(deps: Omit<McpDeps, 'config'>, tool: string, args: Record<string, unknown>, env: Record<string, string> = {}, as = token) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE, ...env }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: tool, arguments: args } }, as, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  // A JSON-RPC error (unknown tool, arguments the schema refuses) counts as an error too
  if (msg.error) return { isError: true, json: { error: 'rpc_error', rpc: msg.error }, msg };
  return { isError: msg.result?.isError === true, json: toolJson(msg), msg };
}

async function listTools(env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, env), {});
  const res = await post(app, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  return rpcBody(res).result.tools as Array<{ name: string; annotations: Record<string, unknown> }>;
}

const LIVE = { MCP_LIVE_SEARCH_ENABLED: 'true' };

// ---------------------------------------------------------------- search_events

describe('search_events', () => {
  const event = (n: number) => ({
    event_time: `2026-12-09T08:0${n}:00Z`, protectedEntity: { _id: PE1 },
    other: { hostname: 'WS-0042', os: 'windows', event_type: 'process', event_name: 'process_create', sensor_name: 'edr' },
    process: { name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', command_line: 'powershell -enc AAAA', pid: 4242, sha256: '0'.repeat(64), ignored_field: 'x' },
  });

  test('sends EdrStandardEvents.readRecords exactly as the console grid (page 1, limit, filter {companyId, startDate, endDate, query}) and trims rows', async () => {
    const c = consoleWith({ events: { total: 2, data: [event(1), event(2)] } });
    const before = Date.now();
    const r = await call({ hunting: c.hunting }, 'search_events', { query: 'process.name: powershell.exe', last_hours: 6 });
    expect(r.isError).toBe(false);
    expect(c.calls).toHaveLength(1);
    const { action, method, data } = c.calls[0];
    expect([action, method]).toEqual(['EdrStandardEvents', 'readRecords']);
    expect(Object.keys(data).sort()).toEqual(['filter', 'limit', 'page']);
    expect(data.page).toBe(1);
    expect(data.limit).toBe(20);
    expect(Object.keys(data.filter).sort()).toEqual(['companyId', 'endDate', 'query', 'startDate']);
    expect(data.filter.companyId).toBe(COMPANY);
    expect(data.filter.query).toBe('process.name: powershell.exe');
    expect(data.filter.endDate - data.filter.startDate).toBe(6 * 3_600_000);
    expect(data.filter.endDate).toBeGreaterThanOrEqual(before);
    expect(r.json.events.total).toBe(2);
    expect(r.json.events.totalCapped).toBe(false);
    expect(r.json.events.items[0]).toMatchObject({ host: 'WS-0042', endpointId: PE1, event_name: 'process_create', process: { name: 'powershell.exe', command_line: 'powershell -enc AAAA', pid: '4242' } });
    expect(r.json.events.items[0].process.ignored_field).toBeUndefined();
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/xdr/${encodeURIComponent('process.name: powershell.exe')}`);
    // Never the UI's recent-view call
    expect(c.calls.some(x => x.action.endsWith('SmartViews'))).toBe(false);
  });

  test('a host adds other.hostname with the inventory name; page 2 and the 10,000 cap', async () => {
    const c = consoleWith({ events: { total: 10000, data: [event(1)] } });
    const r = await call({ hunting: c.hunting, inventory: inventory() }, 'search_events', { query: 'process.name: cmd.exe OR process.name: pwsh.exe', host: 'ws-0042.corp.example.test', page: 2, limit: 1 });
    expect(c.calls[0].data.filter.query).toBe('(process.name: cmd.exe OR process.name: pwsh.exe) AND other.hostname: "WS-0042"');
    expect(c.calls[0].data).toMatchObject({ page: 2, limit: 1 });
    expect(r.json.events).toMatchObject({ total: 10000, totalCapped: true, offset: 1, truncated: true });
    expect(r.json.next).toBe('search_events with the same arguments and page 3');
    expect(r.json.resolvedHost.host).toBe('WS-0042');
  });

  test('a window older than the 3-day retention is refused without a console call; a rejected query is invalid_argument with the console\'s errors', async () => {
    const c = consoleWith({ events: { total: 0, data: [], errors: [{ from: 1, to: 14, type: 'Unexpected token' }] } });
    const old = await call({ hunting: c.hunting }, 'search_events', { query: 'process.name: x', since: new Date(Date.now() - 5 * 86_400_000).toISOString() });
    expect(old.isError).toBe(true);
    expect(old.json.error).toBe('invalid_argument');
    expect(old.json.message).toMatch(/72 hours/);
    expect(c.calls).toHaveLength(0);
    const bad = await call({ hunting: c.hunting }, 'search_events', { query: 'process.name: (' });
    expect(bad.isError).toBe(true);
    expect(bad.json.error).toBe('invalid_argument');
    expect(bad.json.message).toContain('line 1, column 14: Unexpected token');
    // Logged (fixed text: the arguments stay out of the log)
    expect(lines.some(l => l.startsWith('[mcp] tool search_events failed (invalid_argument)'))).toBe(true);
  });

  test('no console session: console_unavailable, nothing sent', async () => {
    const c = consoleWith({});
    c.hunting.console.isAuthenticated = () => false;
    const r = await call({ hunting: c.hunting }, 'search_events', { query: 'other.event_type: alert' });
    expect(r.json.error).toBe('console_unavailable');
    expect(c.calls).toHaveLength(0);
  });
});

// ---------------------------------------------------------------- Live Search: flag and registration

describe('Live Search flag', () => {
  test('off by default: the three tools are not listed, and a call is an unknown tool (nothing sent)', async () => {
    const names = (await listTools()).map(t => t.name);
    for (const n of ['run_live_query', 'get_live_query_results', 'list_live_queries']) expect(names).not.toContain(n);
    expect(names).toContain('search_events');
    const c = consoleWith({});
    const r = await call(liveDeps(c), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] });
    expect(r.isError).toBe(true);
    expect(c.calls).toHaveLength(0);
  });

  test('on: listed; run_live_query is not read-only and carries the conservative destructive hint', async () => {
    const tools = await listTools(LIVE);
    const run = tools.find(t => t.name === 'run_live_query')!;
    expect(run.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true, idempotentHint: false });
    expect(tools.find(t => t.name === 'get_live_query_results')!.annotations).toMatchObject({ readOnlyHint: true });
  });

  test('settings: only "true" enables; bad numbers keep the safe defaults with a problem', () => {
    expect(liveSearchSettings({}).enabled).toBe(false);
    expect(liveSearchSettings({ MCP_LIVE_SEARCH_ENABLED: 'yes' })).toMatchObject({ enabled: false, problems: [expect.stringContaining('stays off')] });
    expect(liveSearchSettings({ MCP_LIVE_SEARCH_ENABLED: 'TRUE' }).enabled).toBe(true);
    expect(liveSearchSettings({ MCP_LIVE_SEARCH_MAX_ENDPOINTS: '0' })).toMatchObject({ maxEndpoints: 5, problems: [expect.any(String)] });
    expect(liveSearchSettings({ MCP_LIVE_SEARCH_MAX_ENDPOINTS: '500' }).maxEndpoints).toBe(5);
    expect(liveSearchSettings({ MCP_LIVE_SEARCH_MAX_ENDPOINTS: '2', MCP_LIVE_SEARCH_MAX_RUNS: '3' })).toMatchObject({ maxEndpoints: 2, maxRunsPer10Min: 3, problems: [] });
  });
});

// ---------------------------------------------------------------- Live Search: the run

const unfinished = { _id: QE, smartViewId: SV, companyId: COMPANY, content: 'SELECT * FROM os_version;', doNotStoreResultsAfterTimestamp: Math.floor(Date.now() / 1000) + 120, deleteResultsAtTimestamp: Math.floor(Date.now() / 1000) + 1800, hasExpiredResults: false, hasFinishedStoringResults: false, endpointsStatistics: { totalCount: 1, withDeliveredResultsCount: 0, withDismissedResultsCount: 0, withDeliveryErrorCount: 0, withFailedSessionStartCount: 0 } };
const finished = { ...unfinished, hasFinishedStoringResults: true, resultsFields: { name: 'TEXT', version: 'TEXT' }, endpointsStatistics: { ...unfinished.endpointsStatistics, withDeliveredResultsCount: 1 } };
const resultRow = (i: number) => ({ queryExecutionId: QE, endpoint: { id: EP1, name: 'WS-0042' }, data: { name: 'Microsoft Windows 11 Enterprise', version: `10.0.${i}` } });

describe('run_live_query', () => {
  test('run → poll → rows: the exact bodies (endpointId targets, never empty; 0-based result page), audit before and after, console line', async () => {
    const c = consoleWith({ executions: [unfinished, finished], rows: () => ({ success: true, total: 2, data: [resultRow(1), resultRow(2)] }) });
    const a = auditSink();
    const r = await call(liveDeps(c, a), 'run_live_query', { sql: 'SELECT * FROM os_version;', hosts: ['WS-0042'], reason: 'triage of incident 4711' }, LIVE);
    expect(r.isError).toBe(false);
    const run = c.calls.find(x => x.method === 'addRecentView')!;
    expect(run).toEqual({
      action: 'LiveSearchSmartViews', method: 'addRecentView',
      data: { details: { category: 'recent', type: 2, specifics: { queryContent: 'SELECT * FROM os_version;', isQueryEdited: true, targetFilters: { companyId: COMPANY, companyName: 'Example Org', endpoints: [EP1], tags: [], operatingSystems: ['3', '4', '6'] } } } },
    });
    // The endpointId, not the protectedEntityId
    expect(run.data.details.specifics.targetFilters.endpoints).not.toContain(PE1);
    const polls = c.calls.filter(x => x.method === 'getLastQueryExecution');
    expect(polls.length).toBe(2);
    expect(polls[0]).toEqual({ action: 'LiveSearchQueryExecutions', method: 'getLastQueryExecution', data: { smartViewId: SV } });
    expect(c.calls.find(x => x.action === 'LiveSearchResults')).toEqual({ action: 'LiveSearchResults', method: 'readRecords', data: { page: 0, limit: 50, filter: [], queryExecutionId: QE } });
    // No other smart-view call
    expect(c.calls.filter(x => x.action === 'LiveSearchSmartViews').map(x => x.method)).toEqual(['addRecentView']);
    expect(r.json).toMatchObject({ ran: true, smartViewId: SV, queryExecutionId: QE, status: { state: 'finished', endpoints: { targeted: 1, delivered: 1 }, columns: ['name', 'version'] } });
    expect(r.json.rows).toMatchObject({ total: 2, returned: 2, truncated: false });
    expect(r.json.rows.items[0]).toEqual({ host: 'WS-0042', endpointId: EP1, name: 'Microsoft Windows 11 Enterprise', version: '10.0.1' });
    expect(r.json.next).toBeUndefined();
    expect(r.json.targets).toEqual([expect.objectContaining({ host: 'WS-0042', endpointId: EP1, online: true })]);
    // Audit: requested (with the SQL) before the run, sent (with the view id) after; plus the registry's tool-call event
    const live = a.events.filter(e => e.type === 'mcp_live_search');
    expect(live.map(e => e.detail.phase)).toEqual(['requested', 'sent']);
    expect(live[0]).toMatchObject({ actor: 'alice', detail: { hosts: ['WS-0042'], endpointIds: [EP1], sql: 'SELECT * FROM os_version;', reason: 'triage of incident 4711', via: 'mcp' } });
    expect(live[0].detail.sql_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(live[1].detail.smartViewId).toBe(SV);
    expect(live[0].subject).toBe(live[1].subject);
    await new Promise(r => setImmediate(r)); // the registry's event is written after the answer (best-effort)
    expect(a.events.some(e => e.type === 'mcp_tool_call' && e.detail.tool === 'run_live_query')).toBe(true);
    // The order: audit written before the console saw the run
    const auditOrder = a.audit.mock.invocationCallOrder[0];
    const runOrder = (c.hunting.port.call as jest.Mock).mock.invocationCallOrder[c.calls.findIndex(x => x.method === 'addRecentView')];
    expect(auditOrder).toBeLessThan(runOrder);
    expect(lines.some(l => l.startsWith('[mcp] Live Search run by alice on 1 endpoint(s) WS-0042') && l.includes('SELECT * FROM os_version;'))).toBe(true);
  });

  test('not finished within the wait: queryExecutionId, status and the next call; get_live_query_results then reads the rows', async () => {
    const c = consoleWith({ executions: [unfinished] });
    const a = auditSink();
    const r = await call(liveDeps(c, a), 'run_live_query', { sql: 'select name from processes', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE);
    expect(r.isError).toBe(false);
    expect(r.json.status.state).toBe('in_progress');
    expect(r.json.queryExecutionId).toBe(QE);
    expect(r.json.next).toBe(`get_live_query_results { smart_view_id: "${SV}", wait_seconds: 30 } (endpoints have 2 minutes to answer; results are kept 30 minutes)`);
    expect(c.calls.some(x => x.action === 'LiveSearchResults')).toBe(false);

    const c2 = consoleWith({ executions: [finished], rows: page => ({ success: true, total: 120, data: Array.from({ length: 50 }, (_, i) => resultRow(page * 50 + i)) }) });
    const g = await call(liveDeps(c2, a), 'get_live_query_results', { smart_view_id: SV, page: 2 }, LIVE);
    expect(g.isError).toBe(false);
    expect(c2.calls.find(x => x.action === 'LiveSearchResults')!.data).toEqual({ page: 1, limit: 50, filter: [], queryExecutionId: QE });
    expect(g.json.rows).toMatchObject({ total: 120, offset: 50, returned: 50, truncated: true });
    expect(g.json.next).toBe(`get_live_query_results { smart_view_id: "${SV}", page: 3 }`);
    // Read-only: no run
    expect(c2.calls.some(x => x.method === 'addRecentView')).toBe(false);
  });

  describe('get_live_query_results: only the caller\'s own runs (admins: any)', () => {
    async function ranByAlice() {
      const c = consoleWith({ executions: [finished], rows: () => ({ success: true, total: 1, data: [resultRow(1)] }) });
      const a = auditSink();
      expect((await call(liveDeps(c, a), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE)).isError).toBe(false);
      expect(a.events.find(e => e.detail?.phase === 'sent')!.detail.uid).toBe('u-123');
      c.calls.length = 0;
      return { c, a };
    }

    test('another user\'s run and an unknown id get the same not_found, logged, nothing read from the console', async () => {
      const { c, a } = await ranByAlice();
      const bob = await mint(keys.rsa, accessClaims({ sub: 'u-456', preferred_username: 'bob' }));
      const other = await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: SV }, LIVE, bob);
      const unknown = await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: 'eeeeeeeeeeeeeeeeeeeeee01' }, LIVE, bob);
      expect(other.json).toMatchObject({ error: 'not_found' });
      expect(unknown.json).toMatchObject({ error: 'not_found' });
      expect(other.json.message).toBe(unknown.json.message);
      expect(c.calls).toHaveLength(0);
      expect(lines.some(l => l.includes('tool get_live_query_results refused') && l.includes('another user\'s run') && l.includes('user bob'))).toBe(true);
      // The same name with another subject is not the owner either
      const fakeAlice = await mint(keys.rsa, accessClaims({ sub: 'u-999', preferred_username: 'alice' }));
      expect((await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: SV }, LIVE, fakeAlice)).json.error).toBe('not_found');
    });

    test('the owner and an administrator read it; a query_execution_id of another run is refused', async () => {
      const { c, a } = await ranByAlice();
      const own = await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: SV, query_execution_id: QE }, LIVE);
      expect(own.isError).toBe(false);
      expect(own.json.rows.total).toBe(1);
      const admin = await mint(keys.rsa, accessClaims({ sub: 'u-777', preferred_username: 'carol', groups: ['edr-admins'] }));
      expect((await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: SV }, LIVE, admin)).isError).toBe(false);
      c.calls.length = 0;
      const wrong = await call(liveDeps(c, a), 'get_live_query_results', { smart_view_id: SV, query_execution_id: 'cccccccccccccccccccccc99' }, LIVE);
      expect(wrong.json.error).toBe('not_found');
      expect(c.calls.some(x => x.action === 'LiveSearchResults')).toBe(false);
    });
  });

  test('polls at the console\'s interval until the wait ends, then answers in_progress', async () => {
    const c = consoleWith({ executions: [unfinished] });
    const r = await call(liveDeps(c), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 1 }, LIVE);
    expect(r.json.status.state).toBe('in_progress');
    expect(c.calls.filter(x => x.method === 'getLastQueryExecution').length).toBeGreaterThan(2);
    expect(r.json.next).toContain('get_live_query_results');
  });

  test('a row without a data object: its other keys come back as columns, with a note and a log line', async () => {
    const c = consoleWith({ executions: [finished], rows: () => ({ success: true, total: 1, data: [{ queryExecutionId: QE, endpoint: { id: EP1, name: 'WS-0042' }, name: 'x', version: 'y' }] }) });
    const r = await call(liveDeps(c), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] }, LIVE);
    expect(r.json.rows.items[0]).toEqual({ host: 'WS-0042', endpointId: EP1, name: 'x', version: 'y' });
    expect(r.json.rows.shapeNote).toContain('without a data object');
    expect(lines.some(l => l.includes('result row has no data object'))).toBe(true);
  });

  test('endpoints that did not deliver: the per-endpoint status is read', async () => {
    const failed = { ...unfinished, endpointsStatistics: { totalCount: 1, withDeliveredResultsCount: 0, withDismissedResultsCount: 0, withDeliveryErrorCount: 1, withFailedSessionStartCount: 0 } };
    const c = consoleWith({ executions: [failed], metadata: { success: true, total: 1, data: [{ endpoint: { id: EP1, name: 'WS-0042' }, status: 3, errorReason: 'no such table: nope' }] } });
    const r = await call(liveDeps(c), 'run_live_query', { sql: 'select * from nope', hosts: ['WS-0042'] }, LIVE);
    expect(r.json.status.state).toBe('finished');
    expect(c.calls.find(x => x.action === 'LiveSearchResultsMetadata')!.data).toEqual({ page: 0, limit: 50, filter: [], queryExecutionId: QE });
    expect(r.json.endpointStatus.items[0]).toEqual({ host: 'WS-0042', status: 'error', error: 'no such table: nope', rowsSent: null, rowsAvailable: null });
  });

  describe('guards (nothing is sent to the console, no audit event)', () => {
    const refused = async (args: Record<string, unknown>, env: Record<string, string> = LIVE, deps: Partial<McpDeps> = {}) => {
      const c = consoleWith({ executions: [finished] });
      const a = auditSink();
      const r = await call(liveDeps(c, a, deps), 'run_live_query', args, env);
      expect(r.isError).toBe(true);
      expect(c.calls.filter(x => x.method === 'addRecentView')).toHaveLength(0);
      expect(a.events.filter(e => e.type === 'mcp_live_search')).toHaveLength(0);
      return r.json;
    };

    test('empty hosts', async () => {
      // Refused by the argument schema (min 1 host) before the handler runs
      expect(JSON.stringify(await refused({ sql: 'select 1', hosts: [] }))).toMatch(/hosts|validation/i);
      expect(JSON.stringify(await refused({ sql: 'select 1' }))).toMatch(/hosts|validation/i);
      expect((await refused({ sql: 'select 1', hosts: ['  '] })).error).toBe('invalid_argument');
    });

    test('too many hosts (MCP_LIVE_SEARCH_MAX_ENDPOINTS)', async () => {
      const j = await refused({ sql: 'select 1', hosts: ['WS-0042', 'WS-0043'] }, { ...LIVE, MCP_LIVE_SEARCH_MAX_ENDPOINTS: '1' });
      expect(j).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('at most 1') });
    });

    test('unknown, ambiguous and id-less hosts', async () => {
      expect((await refused({ sql: 'select 1', hosts: ['WS-9999'] })).error).toBe('host_not_found');
      expect((await refused({ sql: 'select 1', hosts: ['DUP'] })).error).toBe('ambiguous_host');
      expect((await refused({ sql: 'select 1', hosts: ['NOID'] })).error).toBe('invalid_argument');
      // One bad host refuses the whole run
      expect((await refused({ sql: 'select 1', hosts: ['WS-0042', 'WS-9999'] })).error).toBe('host_not_found');
      // No inventory: no endpoint ids, no run
      expect((await refused({ sql: 'select 1', hosts: ['WS-0042'] }, LIVE, { inventory: undefined })).error).toBe('unavailable');
    });

    test('non-SELECT SQL and two statements', async () => {
      for (const sql of ['DELETE FROM processes', 'ATTACH DATABASE \'/tmp/x\' AS x', 'PRAGMA table_info(processes)', 'select 1; select 2', 'WITH x AS (select 1) INSERT INTO t SELECT * FROM x', 'select * from carves where carve = 1', 'select * from curl where url = \'http://example.test\'']) {
        expect([sql, (await refused({ sql, hosts: ['WS-0042'] })).error]).toEqual([sql, 'invalid_argument']);
      }
      expect((await refused({ sql: 'select 1', query_id: '0123456789abcdef01234567', hosts: ['WS-0042'] })).message).toContain('exactly one of sql or query_id');
    });

    test('disabled flag: also refused inside the handler when the tool is wired anyway', async () => {
      const { runLiveQuery } = await import('../../src/mcp/tools/live-search');
      const ctx: any = { user: { username: 'alice' }, deps: { config: { liveSearch: { enabled: false } } } };
      await expect(runLiveQuery.handler(ctx, { sql: 'select 1', hosts: ['WS-0042'] } as any)).rejects.toMatchObject({ code: 'disabled' });
    });

    test('no audit trail = no run; an audit write failure = no run', async () => {
      expect((await refused({ sql: 'select 1', hosts: ['WS-0042'] }, LIVE, { audit: undefined })).error).toBe('unavailable');
      expect((await refused({ sql: 'select 1', hosts: ['WS-0042'] }, LIVE, { liveRunStore: undefined })).error).toBe('unavailable');
      const c = consoleWith({ executions: [finished] });
      let fail = true;
      const failing = jest.fn(async (_s: string, type: string) => { if (type === 'mcp_live_search' && fail) throw new Error('disk full'); });
      const limiter = new LiveRunLimiter(1);
      const deps = liveDeps(c, auditSink(), { audit: failing as any, liveRuns: limiter });
      const r = await call(deps, 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] }, LIVE);
      expect(r.json.error).toBe('audit_failed');
      expect(c.calls.filter(x => x.method === 'addRecentView')).toHaveLength(0);
      // The refused run gave its slot back: with a limit of 1 the next run goes through
      fail = false;
      expect((await call(deps, 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE)).isError).toBe(false);
    });
  });

  test('per-user run limit (MCP_LIVE_SEARCH_MAX_RUNS per 10 minutes)', async () => {
    const c = consoleWith({ executions: [finished] });
    const deps = liveDeps(c, auditSink(), { liveRuns: new LiveRunLimiter(2) });
    for (let i = 0; i < 2; i++) expect((await call(deps, 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE)).isError).toBe(false);
    const third = await call(deps, 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE);
    expect(third.json).toMatchObject({ error: 'rate_limited', retryable: true });
    expect(third.json.retry_after_sec).toBeGreaterThan(0);
    expect(c.calls.filter(x => x.method === 'addRecentView')).toHaveLength(2);
  });

  test('a status read failing after the run was sent still answers with the smartViewId (never a bare error that invites a re-run)', async () => {
    const c = consoleWith({});
    const real = c.hunting.port.call as jest.Mock;
    const inner = real.getMockImplementation()!;
    real.mockImplementation(async (action: string, method: string, data: any) => {
      if (method === 'getLastQueryExecution') throw new Error('socket hang up');
      return inner(action, method, data);
    });
    const r = await call(liveDeps(c), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'], wait_seconds: 0 }, LIVE);
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ ran: true, smartViewId: SV, error: 'console_error', next: `get_live_query_results { smart_view_id: "${SV}", wait_seconds: 30 }` });
    expect(lines.some(l => l.includes('failed after it was sent'))).toBe(true);
  });

  test('the persisted run count (audit table) also limits: restarts and other instances do not reset it', async () => {
    const c = consoleWith({ executions: [finished] });
    const a = auditSink();
    for (let i = 0; i < 2; i++) await a.audit('mcp:live:x', 'mcp_live_search', 'alice', { phase: 'requested', uid: 'u-123' });
    // A fresh in-memory limiter (as after a restart), MCP_LIVE_SEARCH_MAX_RUNS=2
    const r = await call(liveDeps(c, a, { liveRuns: new LiveRunLimiter(2) }), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] }, { ...LIVE, MCP_LIVE_SEARCH_MAX_RUNS: '2' });
    expect(r.json.error).toBe('rate_limited');
    expect(c.calls.filter(x => x.method === 'addRecentView')).toHaveLength(0);
  });

  test('no answer to the run (network error): dispatch_unknown, not retryable, audited as unknown', async () => {
    const c = consoleWith({});
    const real = c.hunting.port.call as jest.Mock;
    const inner = real.getMockImplementation()!;
    real.mockImplementation(async (action: string, method: string, data: any) => {
      if (method === 'addRecentView') throw new Error('socket hang up');
      return inner(action, method, data);
    });
    const a = auditSink();
    const r = await call(liveDeps(c, a), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] }, LIVE);
    expect(r.json).toMatchObject({ error: 'dispatch_unknown', retryable: false });
    expect(r.json.message).toContain('may have run');
    expect(a.events.filter(e => e.type === 'mcp_live_search').map(e => e.detail.phase)).toEqual(['requested', 'unknown']);
  });

  test('a console refusal of the run is logged, audited as failed, and returned', async () => {
    const c = consoleWith({});
    (c.hunting.port.call as jest.Mock).mockImplementationOnce(async () => { throw new RPCException('Live Search is not available', 1, 'Exceptions\\LiveSearch\\LicenseException'); });
    const a = auditSink();
    const r = await call(liveDeps(c, a), 'run_live_query', { sql: 'select 1', hosts: ['WS-0042'] }, LIVE);
    expect(r.json.error).toBe('console_error');
    expect(a.events.filter(e => e.type === 'mcp_live_search').map(e => e.detail.phase)).toEqual(['requested', 'failed']);
    expect(lines.some(l => l.startsWith('[mcp] tool run_live_query failed (console_error)'))).toBe(true);
  });
});

describe('list_live_queries', () => {
  const view = (id: string, label: string, category: string, sql: string, os = ['3']) => ({ _id: id, label, category, type: 2, isReadOnly: true, specifics: { queryContent: sql, targetFilters: { operatingSystems: os } } });

  test('built-in queries only (no recent views), searchable; a query_id run sends the library SQL', async () => {
    const views = [
      view('dddddddddddddddddddddd01', 'Suspicious scheduled tasks', 'featured', '/* Scheduled tasks running cmd or powershell. Tags: persistence */ SELECT name, action FROM scheduled_tasks WHERE action LIKE \'%powershell.exe%\''),
      view('dddddddddddddddddddddd02', 'Successful RDP connections', 'default', 'select datetime from windows_eventlog where channel = \'Security\' and eventid = 4624'),
      { ...view('dddddddddddddddddddddd03', '[date] my own run', 'recent', 'select 1'), isRecent: true },
    ];
    const c = consoleWith({ views, executions: [finished], rows: () => ({ success: true, total: 0, data: [] }) });
    const l = await call({ hunting: c.hunting }, 'list_live_queries', { query: 'scheduled' }, LIVE);
    expect(l.json.libraryQueries).toBe(2);
    expect(l.json.queries.items).toEqual([{ id: 'dddddddddddddddddddddd01', label: 'Suspicious scheduled tasks', featured: true, os: ['windows'], tables: ['scheduled_tasks'], description: 'Scheduled tasks running cmd or powershell. Tags: persistence' }]);
    expect(c.calls.filter(x => x.action === 'LiveSearchSmartViews').map(x => [x.method, x.data])).toEqual([['readViews', {}]]);
    const one = await call({ hunting: c.hunting }, 'list_live_queries', { id: 'dddddddddddddddddddddd02' }, LIVE);
    expect(one.json.sql).toContain('windows_eventlog');
    const run = await call(liveDeps(c), 'run_live_query', { query_id: 'dddddddddddddddddddddd02', hosts: ['WS-0042'] }, LIVE);
    expect(run.isError).toBe(false);
    expect(c.calls.find(x => x.method === 'addRecentView')!.data.details.specifics.queryContent).toBe('select datetime from windows_eventlog where channel = \'Security\' and eventid = 4624');
    expect(run.json.source).toMatchObject({ kind: 'built_in', label: 'Successful RDP connections' });
    // The library was read once (cached)
    expect(c.calls.filter(x => x.method === 'readViews')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------- the SQL guard and the request builder

describe('checkLiveSql', () => {
  const ok = (sql: string) => checkLiveSql(sql);
  const bad = (sql: string) => expect(() => checkLiveSql(sql)).toThrow(/SQL refused/);

  test('accepts read-only queries, including the library\'s comments, strings with ; and -- and keywords inside strings', () => {
    expect(ok('SELECT * FROM os_version;').sql).toBe('SELECT * FROM os_version;');
    expect(ok('/* desc; Tags: x */ select name from processes where cmdline like \'%;%\'').tables).toEqual(['processes']);
    expect(ok('select * from edr_process_create p join edr_user_cache u on u.uid = p.user_dbuid where p.command_line like \'%--enc%\' and p.path like \'%delete%\'').tables).toEqual(['edr_process_create', 'edr_user_cache']);
    expect(ok('WITH x AS (select pid from processes) select * from x').tables).toContain('processes');
    expect(ok('select name, version, release from rpm_packages').tables).toEqual(['rpm_packages']);
    expect(ok('select it\'\'s from processes where name = \'it\'\'s; drop\'').sql).toContain('drop');
    expect(ok('select * from edr_file_delete').tables).toEqual(['edr_file_delete']);
    expect(ok('select * from yara where path like \'C:\\Users\\%%\'').warnings.length).toBe(2);
    // A value is rephrased with LIKE (a denied name anywhere refuses, fail closed)
    expect(ok('select pid, path from processes where name like \'cur_\' or name = \'wget\'').tables).toEqual(['processes']);
    expect(ok('select * from processes where path like \'%curl.exe\'').tables).toEqual(['processes']);
  });

  test('refuses writes, extra statements, hidden statements and tricks', () => {
    bad('');
    bad('-- only a comment');
    bad('/* unterminated');
    bad('select \'unterminated');
    bad('select 1; select 2');
    bad('select 1 -- ok\n; drop table x');
    bad('select \'--\'; attach database \'x\' as y');
    bad('select "a"; delete from t');
    bad('select [x; delete from t');
    bad('delete from processes');
    bad('update t set a = 1');
    bad('insert into t values (1)');
    bad('replace into t values (1)');
    bad('pragma table_info(x)');
    bad('attach \'x\' as y');
    bad('values (1)');
    bad('explain select 1');
    bad('WITH a AS (select 1) DELETE FROM t');
    bad('WITH a AS (select 1) REPLACE INTO t select * from a');
    bad('select load_extension(\'x\')');
    bad('select * from carves');
    bad('select * from "carves"');
    bad('select * from \'carves\'');
    bad('select * from `curl` where url = \'x\'');
    bad('select * from [curl] where url = \'x\'');
    bad('select * from processes, curl_certificate');
    bad('select * from processes p join users u on p.uid = u.uid, \'carves\'');
    bad('select * from main.\'carves\'');
    bad('select "load_extension"(\'x\')');
    // Fail closed: aliases, comma joins, JOIN ... ON, subqueries, CTEs, values and aliases with a denied name
    bad('select * from processes p, carves');
    bad('select * from processes as p, carves c');
    bad('select * from processes AS p JOIN "carves" on 1 = 1');
    bad('select * from processes p join users u on p.uid = u.uid join curl on 1 = 1');
    bad('WITH x AS (SELECT * FROM curl WHERE url = \'http://example.test\') SELECT * FROM x');
    bad('select * from (select * from carves)');
    bad('select * from (select * from processes) as p, (select * from curl_certificate) c');
    bad('select * from processes group by name, carves');
    bad('select * from processes where name = \'curl\'');
    bad('select 1 as curl');
    bad('select * from CaRvEs');
    bad('select `readfile`(\'/etc/shadow\')');
    bad('select 1\u0000');
    bad(`select '${'x'.repeat(20_001)}'`);
  });
});

describe('liveRunRequest', () => {
  const company = { id: COMPANY, name: 'Example Org' };
  test('never an empty, oversized, malformed or duplicate target list', () => {
    expect(() => liveRunRequest(company, [], 'select 1', 5)).toThrow(/every endpoint/);
    expect(() => liveRunRequest(company, ['all'], 'select 1', 5)).toThrow(/24-hex/);
    expect(() => liveRunRequest(company, [EP1, EP2], 'select 1', 1)).toThrow(/at most 1/);
    expect(() => liveRunRequest(company, [EP1, EP1.toUpperCase()], 'select 1', 5)).toThrow(/twice/);
    expect(liveRunRequest(company, [EP1], 'select 1', 5)).toEqual({ details: { category: 'recent', type: 2, specifics: { queryContent: 'select 1', isQueryEdited: true, targetFilters: { companyId: COMPANY, companyName: 'Example Org', endpoints: [EP1], tags: [], operatingSystems: ['3', '4', '6'] } } } });
  });

  test('LiveRunLimiter: a sliding window per user', () => {
    let t = 0;
    const l = new LiveRunLimiter(2, 600_000, () => t);
    expect([l.take('a'), l.take('a'), l.take('b')]).toEqual([0, 0, 0]);
    expect(l.take('a')).toBe(600);
    t = 600_001;
    expect(l.take('a')).toBe(0);
  });
});
