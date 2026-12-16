/**
 * get_host_timeline over a mocked console: the exact EdrStandardEvents.readRecords bodies (window around the centre,
 * host query by name and FQDN, console pages of 50), the incident path (host and centre from the incident, the
 * best-effort getAdvancedSearchIncidentEvents pivot and its failure logged), events sorted oldest first with minutes
 * from the centre, the time-zone note, and the argument errors. Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { eventWhat, filterIsSelfContained, incidentCentre } from '../../src/mcp/tools/timeline';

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
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const CONSOLE = 'https://console.example.test';
const COMPANY = '0123456789abcdef01234567';
const EP = 'aaaaaaaaaaaaaaaaaaaaaa01';
const PE = 'aaaaaaaaaaaaaaaaaaaaaa00';
const INC_ID = '0123456789abcdef01234711';
const CENTRE = Date.now() - 2 * 3_600_000;
const isoAt = (minFromCentre: number) => new Date(CENTRE + minFromCentre * 60_000).toISOString();

const HOST = { name: 'WS-0042', fqdn: 'ws-0042.corp.example.test', ip: '192.0.2.10', endpointId: EP, protectedEntityId: PE, isOnline: true, groupPath: 'Computers' };

function inventory() {
  return {
    store: {
      lookup: jest.fn(async (ref: string) => {
        const r = ref.toLowerCase();
        return {
          byId: [HOST].filter(h => h.endpointId === r || h.protectedEntityId === r),
          exact: [HOST].filter(h => h.name.toLowerCase() === r || h.fqdn === r),
          ip: [], prefix: [],
        };
      }),
    } as any,
  };
}

const ev = (min: number, over: Record<string, unknown> = {}) => ({
  event_time: isoAt(min),
  protectedEntity: { _id: EP },
  other: { hostname: 'WS-0042', event_type: 'process', event_name: 'process_create' },
  process: { name: 'cmd.exe', command_line: `cmd.exe /c echo ${min}`, parent_path: 'C:\\Windows\\explorer.exe', user: 'EXAMPLE\\alice' },
  ...over,
});

interface Script { events?: (page: number, limit: number) => any; pivot?: any }

function consoleWith(script: Script = {}) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const call = jest.fn(async (action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    if (action === 'EdrStandardEvents' && method === 'readRecords') return { result: script.events ? script.events(data.page, data.limit) : { total: 0, data: [] } };
    if (action === 'UnifiedIncidents' && method === 'getAdvancedSearchIncidentEvents') {
      if (script.pivot instanceof Error) throw script.pivot;
      return { result: script.pivot ?? { query: 'alert.incident_number: 4711', timeFrame: { startDate: 1, endDate: 2 }, company: { _id: COMPANY, name: 'Example Org' } } };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { hunting: { port: { call, company: async () => ({ id: COMPANY, name: 'Example Org' }) }, console: gate }, gate, calls };
}

const incidentRec = (over: Record<string, unknown> = {}) => ({
  _id: INC_ID, number: 4711, status: 1, priority: 2, score: 75, type: 2, created: isoAt(0), lastUpdated: isoAt(5),
  assignedUser: { id: null, companyId: null }, specifics: { endpoint: { id: EP, name: 'WS-0042' } }, ...over,
});

function incidentsDep(gate: any, rec: any) {
  return { port: { findIncident: jest.fn(async (ref: string) => (ref === '4711' || ref === INC_ID ? rec : null)) } as any, console: gate };
}

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_host_timeline', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  if (msg.error) return { isError: true, json: { error: 'rpc_error', rpc: msg.error } as any };
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

describe('get_host_timeline', () => {
  test('host + at: one window around the centre, host by name and FQDN, sorted oldest first with minutes and one-line what', async () => {
    // The console sends newest first (any order): the tool sorts
    const c = consoleWith({ events: () => ({ total: 3, data: [
      ev(30),
      ev(-45, { other: { hostname: 'WS-0042', event_type: 'alert', event_name: 'alert' }, alert: { name: 'Suspicious PowerShell', severity_score: 80, 'att&ck_technique_id': 'T1059', incident_number: 4711 }, process: undefined }),
      ev(-10, { other: { hostname: 'ws-0042.corp.example.test', event_type: 'network', event_name: 'network_connection' }, process: undefined, network: { direction: 'outbound', protocol: 'tcp', source_ip: '192.0.2.10', source_port: 50000, destination_ip: '198.51.100.7', destination_port: 443, domain_name: 'updates.example.net' } }),
    ] }) });
    const r = await call({ hunting: c.hunting, inventory: inventory() }, { host: 'WS-0042', at: isoAt(0) });
    expect(r.isError).toBe(false);
    expect(c.calls).toEqual([{ action: 'EdrStandardEvents', method: 'readRecords', data: {
      page: 1, limit: 50,
      filter: { companyId: COMPANY, startDate: CENTRE - 3_600_000, endDate: CENTRE + 3_600_000, query: '(other.hostname: "WS-0042" OR other.hostname: "ws-0042.corp.example.test")' },
    } }]);
    const items = r.json.events.items;
    expect(items.map((i: any) => i.min)).toEqual([-45, -10, 30]);
    expect(items[0]).toMatchObject({ type: 'alert', incident: '4711', what: 'ALERT Suspicious PowerShell (severity 80, T1059)' });
    expect(items[1].what).toBe('network outbound tcp 192.0.2.10:50000 -> 198.51.100.7:443 (updates.example.net)');
    expect(items[1].host).toBeUndefined();
    expect(items[2].what).toBe('process cmd.exe: cmd.exe /c echo 30 (parent explorer.exe) as EXAMPLE\\alice');
    expect(r.json.counts).toEqual({ byEvent: { alert: 1, network_connection: 1, process_create: 1 }, alerts: 1 });
    expect(r.json.centre).toEqual({ time: isoAt(0), source: 'at' });
    expect(r.json.host).toMatchObject({ host: 'WS-0042', endpointId: EP });
    expect(r.json.events).toMatchObject({ total: 3, returned: 3, truncated: false });
    expect(r.json.consoleUrl).toMatch(/^https:\/\/console\.example\.test\/#!\/xdr\//);
    expect(r.json.next).toBeUndefined();
  });

  test('incident: host and centre from the incident, the console pivot reported, filter ANDed, pages of 50 and next', async () => {
    const c = consoleWith({ events: (page: number) => ({ total: 400, data: Array.from({ length: 50 }, (_, i) => ev(-60 + page + i / 100)) }) });
    const rec = incidentRec();
    const r = await call({ hunting: c.hunting, incidents: incidentsDep(c.gate, rec), inventory: inventory() }, { incident: '4711', filter: 'other.event_type: process', limit: 120, page: 2 });
    expect(r.isError).toBe(false);
    const reads = c.calls.filter(x => x.action === 'EdrStandardEvents');
    // limit 120 → 150 = 3 console pages; page 2 = console pages 4..6
    expect(reads.map(x => [x.data.page, x.data.limit])).toEqual([[4, 50], [5, 50], [6, 50]]);
    expect(reads[0].data.filter.query).toBe('(other.hostname: "WS-0042" OR other.hostname: "ws-0042.corp.example.test") AND (other.event_type: process)');
    expect(reads[0].data.filter.startDate).toBe(CENTRE - 3_600_000);
    expect(c.calls.find(x => x.method === 'getAdvancedSearchIncidentEvents')?.data).toEqual({ incidentId: INC_ID });
    expect(r.json.centre.source).toBe('incident_created');
    expect(r.json.incident).toEqual({ number: 4711, id: INC_ID, consoleUrl: `${CONSOLE}/#!/incidents/${INC_ID}` });
    expect(r.json.incidentEvents).toMatchObject({ consoleUrl: `${CONSOLE}/#!/xdr/events/${INC_ID}`, query: 'alert.incident_number: 4711', timeFrame: { startDate: 1, endDate: 2 } });
    expect(r.json.events).toMatchObject({ total: 400, offset: 150, truncated: true });
    // 150 compact rows exceed the 25 KB budget: this page again with a smaller aligned limit (never skip the dropped rows)
    expect(r.json.budget).toBeDefined();
    expect(r.json.events.next_offset).toBe(150);
    expect(r.json.events.cut).toMatch(/read this page again/);
    const m = /page: (\d+), limit: (\d+) }$/.exec(r.json.next)!;
    expect((Number(m[1]) - 1) * Number(m[2])).toBe(150);
    expect(Number(m[2])).toBeLessThanOrEqual(r.json.events.returned);
    // Sorted oldest first over everything read (the budget may have cut the tail)
    const mins = r.json.events.items.map((i: any) => i.min);
    expect([...mins].sort((a, b) => a - b)).toEqual(mins);
  });

  test('a page that fits: next is the following page with the same arguments', async () => {
    const c = consoleWith({ events: () => ({ total: 120, data: Array.from({ length: 50 }, (_, i) => ev(i - 25)) }) });
    const r = await call({ hunting: c.hunting, inventory: inventory() }, { host: 'WS-0042', at: isoAt(0), limit: 50, window_minutes: 30 });
    expect(r.json.budget).toBeUndefined();
    expect(r.json.events).toMatchObject({ total: 120, offset: 0, returned: 50, truncated: true, next_offset: 50 });
    expect(r.json.next).toBe(`get_host_timeline { host: "${EP}", at: "${isoAt(0)}", window_minutes: 30, limit: 50, page: 2 }`);
    expect(c.calls[0].data.filter.startDate).toBe(CENTRE - 30 * 60_000);
    // Following next reads the console's page 2 of 50 (rows 51-100): nothing skipped
    const r2 = await call({ hunting: c.hunting, inventory: inventory() }, { host: EP, at: isoAt(0), window_minutes: 30, limit: 50, page: 2 });
    expect(r2.isError).toBe(false);
    expect(c.calls[1].data).toMatchObject({ page: 2, limit: 50 });
    expect(r2.json.events).toMatchObject({ offset: 50 });
  });

  test('an incident time without a zone is read as UTC and said so; a failing pivot is logged and reported, the timeline still answers', async () => {
    const c = consoleWith({ events: () => ({ total: 1, data: [ev(1)] }), pivot: new Error('pivot exploded') });
    const created = isoAt(0).replace(/\.\d{3}Z$/, '');
    const r = await call({ hunting: c.hunting, incidents: incidentsDep(c.gate, incidentRec({ created })), inventory: inventory() }, { incident: '4711' });
    expect(r.isError).toBe(false);
    expect(r.json.centre.note).toMatch(/without a time zone/);
    expect(Math.abs(Date.parse(r.json.centre.time) - CENTRE)).toBeLessThan(1000);
    expect(r.json.incidentEvents).toMatchObject({ error: 'console_error', consoleUrl: `${CONSOLE}/#!/xdr/events/${INC_ID}` });
    expect(lines.some(l => l.startsWith('[mcp] tool get_host_timeline: incident events query could not be read (console_error)'))).toBe(true);
    expect(r.json.events.items).toHaveLength(1);
  });

  test('argument errors: nothing to centre on, organization incident without host, too old, unknown incident', async () => {
    const c = consoleWith();
    const deps = { hunting: c.hunting, inventory: inventory() };
    const injected = await call(deps, { host: 'WS-0042', at: isoAt(0), filter: 'process.name: x) OR (other.hostname: *' });
    expect(injected.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('one expression') });
    const unclosed = await call(deps, { host: 'WS-0042', at: isoAt(0), filter: 'process.command_line: "abc' });
    expect(unclosed.json.error).toBe('invalid_argument');
    const soon = await call(deps, { host: 'WS-0042', at: new Date(Date.now() + 30 * 60_000).toISOString() });
    expect(soon.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('future') });
    const far = await call(deps, { host: 'WS-0042', at: isoAt(0), page: 101, limit: 100 });
    expect(far.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('10000') });
    const none = await call(deps, {});
    expect(none.json.error).toBe('invalid_argument');
    const noAt = await call(deps, { host: 'WS-0042' });
    expect(noAt.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('at') });
    const old = await call(deps, { host: 'WS-0042', at: new Date(Date.now() - 100 * 86_400_000).toISOString() });
    expect(old.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('90 days') });
    const future = await call(deps, { host: 'WS-0042', at: new Date(Date.now() + 3 * 3_600_000).toISOString() });
    expect(future.json.error).toBe('invalid_argument');
    const org = await call({ ...deps, incidents: incidentsDep(c.gate, incidentRec({ specifics: {} })) }, { incident: '4711' });
    expect(org.json).toMatchObject({ error: 'invalid_argument', message: expect.stringContaining('give host') });
    const missing = await call({ ...deps, incidents: incidentsDep(c.gate, incidentRec()) }, { incident: '4799' });
    expect(missing.json.error).toBe('not_found');
    expect(c.calls.filter(x => x.action === 'EdrStandardEvents')).toHaveLength(0);
    expect(lines.some(l => l.startsWith('[mcp] tool get_host_timeline failed (invalid_argument)'))).toBe(true);
  });

  test('a window past the 3-day raw retention is allowed and flagged; a filter the console rejects is invalid_argument', async () => {
    const c = consoleWith({ events: () => ({ total: 0, data: [], errors: [{ from: 1, to: 5, type: 'syntax' }] }) });
    const r = await call({ hunting: c.hunting, inventory: inventory() }, { host: 'WS-0042', at: new Date(Date.now() - 5 * 86_400_000).toISOString(), filter: 'process.name: AND' });
    expect(r.json).toMatchObject({ error: 'invalid_argument', detail: { errors: [{ from: 1, to: 5, type: 'syntax' }] } });
    const ok = consoleWith({ events: () => ({ total: 0, data: [] }) });
    const r2 = await call({ hunting: ok.hunting, inventory: inventory() }, { host: 'WS-0042', at: new Date(Date.now() - 5 * 86_400_000).toISOString() });
    expect(r2.json.retention).toMatch(/past the 3-day raw-event retention/);
    const mixed = consoleWith({ events: () => ({ total: 1, data: [ev(0)], errors: [{ from: 1, to: 2, type: 'warning' }] }) });
    const r3 = await call({ hunting: mixed.hunting, inventory: inventory() }, { host: 'WS-0042', at: isoAt(0) });
    expect(r3.json.queryErrors).toHaveLength(1);
    expect(lines.some(l => l.startsWith('[mcp] tool get_host_timeline: the console answered with 1 query remark(s)'))).toBe(true);
    expect(r2.json.summary).toMatch(/only alerts may remain/);
  });
});

describe('helpers', () => {
  test('incidentCentre: zone kept, zone-less ISO read as UTC, junk null', () => {
    expect(incidentCentre({ created: '2026-12-01T08:00:00Z' })).toEqual({ ms: Date.parse('2026-12-01T08:00:00Z'), zoneKnown: true });
    expect(incidentCentre({ created: '2026-12-01T08:00:00+01:00' })).toEqual({ ms: Date.parse('2026-12-01T07:00:00Z'), zoneKnown: true });
    expect(incidentCentre({ created: '2026-12-01T08:00:00' })).toEqual({ ms: Date.parse('2026-12-01T08:00:00Z'), zoneKnown: false });
    expect(incidentCentre({ created: 'not a date' })).toBeNull();
  });
  test('filterIsSelfContained: balanced groups and quotes only (escapes and parentheses inside quotes allowed)', () => {
    expect(filterIsSelfContained('(process.name: a OR process.name: b) AND NOT file.path: "C:\\\\x (1)"')).toBe(true);
    expect(filterIsSelfContained('process.command_line: "say \\"hi\\" )"')).toBe(true);
    expect(filterIsSelfContained('a: x) OR (b: y')).toBe(false);
    expect(filterIsSelfContained('(a: x')).toBe(false);
    expect(filterIsSelfContained('a: "x')).toBe(false);
  });
  test('eventWhat: file and registry lines, empty event', () => {
    expect(eventWhat({ file: { operation: 'write', path: 'C:\\Users\\alice\\Downloads\\invoice.exe' } })).toBe('file write C:\\Users\\alice\\Downloads\\invoice.exe');
    expect(eventWhat({ registry: { operation: 'write', key: 'HKCU\\Software\\Example\\Run', value: 'x', data: 'y' } })).toBe('registry write HKCU\\Software\\Example\\Run\\x = y');
    expect(eventWhat({})).toBe('');
  });
});
