/**
 * list_incidents `sort` (severity / updated sorted here within the bounded scan; the console has no sort option in
 * the captured requests), severity synonyms, and summarize_incidents (counts over a window from the same scan).
 * Exact console request bodies are checked: no sort field is ever sent, and the filter is list_incidents' own.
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

async function call(deps: Omit<McpDeps, 'config'>, name: string, args: Record<string, unknown> = {}, env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE, ...env }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), msg, bytes: Buffer.byteLength(JSON.stringify(toolJson(msg) ?? null), 'utf8') };
}

const hex = (n: number) => n.toString(16).padStart(24, '0');
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
const H = 3_600_000;

const incident = (over: Record<string, unknown> = {}) => ({
  _id: hex(1), number: 4711, status: 1, priority: 2, score: 73, type: 2,
  created: iso(2 * H), lastUpdated: iso(H),
  assignedUser: { id: null, companyId: null }, alerts: 3,
  entities: [{ label: 'WS-0001', type: 1 }],
  specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell'] },
  ...over,
});

/** A console that honours page / limit and the status and type filters, over the given incidents (console order). */
function consoleOver(all: any[]) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const makeModelRequest = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data });
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const types = (data.filter as any[]).find(f => f.property === 'type')?.value ?? [1, 2];
      const statuses = (data.filter as any[]).find(f => f.property === 'status')?.value ?? [1, 2, 3, 4];
      const rows = all.filter(r => types.includes(r.type) && statuses.includes(r.status));
      return { result: { data: rows.slice((data.page - 1) * data.limit, data.page * data.limit), total: rows.length } };
    }
    if (action === 'UnifiedIncidents' && method === 'getIncidentsEntities') return { result: [{ label: 'WS-0001', type: 1 }] };
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest } } as any);
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null as { reason: string } | null, bootLogin: () => null };
  return { deps: { incidents: { port, console: gate } }, calls, makeModelRequest, gate, port };
}

const body = (page: number, limit: number, statuses: number[], types: number[], search = '') => ({ page, limit, filter: [
  { property: 'status', value: statuses }, { property: 'assignee', value: null },
  { property: 'searchFields.values.alerts', value: search }, { property: 'type', value: types },
] });

describe('list_incidents sort', () => {
  // Console order (newest first): scores not sorted
  const rows = [
    incident({ _id: hex(1), number: 105, score: 40, created: iso(1 * H), lastUpdated: iso(50 * H) }),
    incident({ _id: hex(2), number: 104, score: 95, created: iso(2 * H), lastUpdated: iso(40 * H) }),
    incident({ _id: hex(3), number: 103, score: 10, created: iso(3 * H), lastUpdated: iso(1 * H) }),
    incident({ _id: hex(4), number: 102, score: 95, created: iso(4 * H), lastUpdated: iso(30 * H) }),
    incident({ _id: hex(5), number: 101, score: undefined, created: iso(5 * H), lastUpdated: iso(20 * H) }),
  ];

  test('severity: scanned in pages of 100 with the same console filter (no sort field), most severe first, ties newest created; sortedWithin', async () => {
    const c = consoleOver(rows);
    const r = await call(c.deps, 'list_incidents', { sort: 'severity', limit: 3 });
    expect(r.isError).toBe(false);
    expect(c.calls).toEqual([{ action: 'UnifiedIncidents', method: 'readRecords', data: body(1, 100, [1, 2], [2]) }]);
    expect(r.json.items.map((x: any) => x.number)).toEqual([104, 102, 105]);
    expect(r.json.items[0].consoleUrl).toBe(`${CONSOLE}/#!/incidents/${hex(2)}`);
    expect(r.json).toMatchObject({
      total: 5, returned: 3, truncated: true, page: 1, next: 'list_incidents with the same arguments and page 2',
      filters: { sort: 'severity' }, scan_complete: true,
      sortedWithin: { incidentsRead: 5, cap: 500, scan_complete: true },
    });
    // Page 2 continues the same order; the incident without a score comes last
    const p2 = await call(c.deps, 'list_incidents', { sort: 'severity', limit: 3, page: 2 });
    expect(p2.json.items.map((x: any) => x.number)).toEqual([103, 101]);
    expect(p2.json).toMatchObject({ total: 5, returned: 2, truncated: false });
    expect(p2.json.next).toBeUndefined();
  });

  test('updated: last updated first', async () => {
    const c = consoleOver(rows);
    const r = await call(c.deps, 'list_incidents', { sort: 'updated' });
    expect(r.json.items.map((x: any) => x.number)).toEqual([103, 101, 102, 104, 105]);
    expect(r.json.sortedWithin.by).toBe('last update, newest first');
  });

  test('newest (default): one console page with the asked limit, console order, no sortedWithin', async () => {
    const c = consoleOver(rows);
    const r = await call(c.deps, 'list_incidents', { sort: 'Newest', limit: 2 });
    expect(c.calls.map(x => x.data)).toEqual([body(1, 2, [1, 2], [2])]);
    expect(r.json.items.map((x: any) => x.number)).toEqual([105, 104]);
    expect(r.json.sortedWithin).toBeUndefined();
    expect(r.json.filters.sort).toBe('newest');
  });

  test('a scan that hits the cap: sorted within the newest 500 read, said so', async () => {
    const many = Array.from({ length: 700 }, (_, i) => incident({ _id: hex(i + 1), number: 9000 - i, score: i % 100 }));
    const c = consoleOver(many);
    const r = await call(c.deps, 'list_incidents', { sort: 'severity', severity: 'High' });
    expect(c.calls.map(x => x.data)).toEqual([1, 2, 3, 4, 5].map(p => body(p, 100, [1, 2], [2])));
    expect(r.json.sortedWithin).toMatchObject({ incidentsRead: 500, cap: 500, scan_complete: false });
    expect(r.json.sortedWithin.note).toContain('newest 500 incidents read');
    expect(r.json.items[0].score).toBe(99);
    expect(r.json.filters.severity).toBe('high');
  });
});

describe('severity synonyms', () => {
  test.each([
    ['critical', 'critical'], ['CRIT', 'critical'], [' High ', 'high'], ['hi', 'high'], ['Medium', 'medium'], ['med', 'medium'],
    ['moderate', 'medium'], ['low', 'low'], ['info', 'low'],
  ])('%p means %s (same minimum score)', async (word, canonical) => {
    const scores: Record<string, number> = { low: 0, medium: 40, high: 70, critical: 90 };
    const c = consoleOver([10, 45, 75, 92].map((s, i) => incident({ _id: hex(i + 1), number: 100 + i, score: s })));
    const r = await call(c.deps, 'list_incidents', { severity: word });
    expect(r.isError).toBe(false);
    expect(r.json.filters.severity).toBe(canonical);
    expect(r.json.items.every((x: any) => x.score >= scores[canonical])).toBe(true);
    expect(r.json.total).toBe([10, 45, 75, 92].filter(s => s >= scores[canonical]).length);
  });

  test('an unknown word is refused before any console call; summarize_incidents takes the same words', async () => {
    const c = consoleOver([incident()]);
    const bad = await call(c.deps, 'list_incidents', { severity: 'urgent' });
    expect(bad.isError).toBe(true);
    expect(c.makeModelRequest).not.toHaveBeenCalled();
    const ok = await call(c.deps, 'summarize_incidents', { severity: 'Crit' });
    expect(ok.json.filters.severity).toBe('critical');
  });
});

describe('summarize_incidents', () => {
  const week = [
    incident({ _id: hex(1), number: 210, status: 1, score: 95, created: iso(1 * H), specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell', 'Credential access'] } }),
    incident({ _id: hex(2), number: 209, status: 2, score: 91, created: iso(5 * H), specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell'] }, assignedUser: { id: 'u1' } }),
    incident({ _id: hex(3), number: 208, status: 3, score: 72, created: iso(30 * H), specifics: { endpoint: { id: 'ep-0002', name: 'WS-0002' }, distinctAlertNames: ['Ransomware behaviour'] } }),
    incident({ _id: hex(4), number: 207, status: 4, score: 20, created: iso(50 * H), specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell'] } }),
    incident({ _id: hex(5), number: 206, status: 1, score: 50, created: iso(100 * H), specifics: { endpoint: { id: 'ep-0003', name: 'SRV-0001' }, distinctAlertNames: [] } }),
    // Outside the default 7-day window
    incident({ _id: hex(6), number: 150, status: 1, score: 99, created: iso(9 * 24 * H) }),
    // An organization incident: excluded by default, as in list_incidents
    incident({ _id: hex(7), number: 211, type: 1, status: 1, score: 99, created: iso(H), specifics: {} }),
  ];

  test('default: the last 7 days, any status, endpoint incidents; exact request; counts, tops, newest critical, next', async () => {
    const c = consoleOver(week);
    const r = await call(c.deps, 'summarize_incidents', {});
    expect(r.isError).toBe(false);
    expect(c.calls).toEqual([{ action: 'UnifiedIncidents', method: 'readRecords', data: body(1, 100, [1, 2, 3, 4], [2]) }]);
    expect(Date.parse(r.json.window.since)).toBeGreaterThan(Date.now() - 7 * 24 * H - 60_000);
    expect(r.json).toMatchObject({
      total: 5, open: 3, unassignedOpen: 2,
      byStatus: { open: 2, investigating: 1, closed: 1, false_positive: 1 },
      bySeverity: { critical: 2, high: 1, medium: 1, low: 1, unknown: 0 },
      byType: { endpoint: 5, organization: 0 },
      filters: { status: 'any', type: 'edr', severity: null },
      scan: { incidentsRead: 6, consoleTotal: 6, cap: 1000, scan_complete: true },
    });
    expect(r.json.typeDefault).toContain('organization incidents excluded');
    expect(r.json.topHosts[0]).toEqual({ host: 'WS-0001', endpointId: 'ep-0001', count: 3, open: 2, maxScore: 95, maxSeverity: 'critical', dashboardUrl: null, consoleUrl: null });
    expect(r.json.topAlertNames[0]).toEqual({ name: 'Suspicious PowerShell', count: 3 });
    expect(r.json.newestCritical.map((x: any) => [x.number, x.consoleUrl])).toEqual([[210, `${CONSOLE}/#!/incidents/${hex(1)}`], [209, `${CONSOLE}/#!/incidents/${hex(2)}`]]);
    expect(r.json.mostSevere).toMatchObject({ number: 210, severity: 'critical' });
    expect(r.json.next).toEqual([
      'list_incidents { last_days: 7, status: "any", type: "endpoint", sort: "severity" } for the incidents behind these counts, most severe first',
      'investigate_incident { incident: "210" } for the newest critical one',
      'list_incidents { host: "ep-0001", last_days: 7, status: "any", type: "endpoint" } for the busiest host',
      'list_detection_rules { fired_last_days: 7 } for the custom rules that fired',
      'list_quarantine { last_days: 8 } for the files quarantined (calendar days in UTC)',
    ]);
  });

  test('type any and last_hours: organization incidents counted; the window passes through to next', async () => {
    const c = consoleOver(week);
    const r = await call(c.deps, 'summarize_incidents', { type: 'any', last_hours: 24, status: 'open' });
    expect(c.calls[0].data).toEqual(body(1, 100, [1, 2], [1, 2]));
    expect(r.json).toMatchObject({ total: 3, byType: { endpoint: 2, organization: 1 } });
    expect(r.json.typeDefault).toBeUndefined();
    expect(r.json.next[0]).toBe('list_incidents { last_hours: 24, status: "open", type: "any", sort: "severity" } for the incidents behind these counts, most severe first');
  });

  test('next carries every filter of the summary: until with last_days, severity, status, the effective type on the host call', async () => {
    const c = consoleOver(week);
    const until = new Date(Date.now() - 2 * H).toISOString();
    const r = await call(c.deps, 'summarize_incidents', { last_days: 3, until, severity: 'HIGH', status: 'open' });
    expect(r.json.total).toBe(1);
    expect(r.json.next[0]).toBe(`list_incidents { last_days: 3, until: "${until}", status: "open", severity: "high", type: "endpoint", sort: "severity" } for the incidents behind these counts, most severe first`);
    expect(r.json.next[2]).toBe(`list_incidents { host: "ep-0001", last_days: 3, until: "${until}", status: "open", severity: "high", type: "endpoint" } for the busiest host`);
    // The drill-down lists exactly the incidents counted
    const inventory = {
      store: { lookup: jest.fn(async () => ({ byId: [{ name: 'WS-0001', fqdn: null, ip: null, endpointId: 'ep-0001', protectedEntityId: 'pe-0001' }], exact: [], ip: [], prefix: [] })) },
      presence: jest.fn(async () => ({})), status: async () => ({ stale: false, lastSyncAt: null }),
    } as any;
    const drill = await call({ ...c.deps, inventory }, 'list_incidents', { host: 'ep-0001', last_days: 3, until, status: 'open', severity: 'high', type: 'endpoint' });
    expect(drill.json.items.map((x: any) => x.number)).toEqual([209]);
  });

  test('top hosts in the inventory carry their dashboard and console links', async () => {
    const c = consoleOver(week);
    const inventory = {
      store: { lookup: jest.fn(async (ref: string) => ({ byId: ref === 'ep-0001' ? [{ name: 'WS-0001', endpointId: 'ep-0001', protectedEntityId: '0123456789abcdef01234567' }] : [], exact: [], ip: [], prefix: [] })) },
      presence: jest.fn(async () => ({})), status: async () => ({ stale: false, lastSyncAt: null }),
    } as any;
    const r = await call({ ...c.deps, inventory }, 'summarize_incidents', {});
    expect(r.json.topHosts[0].dashboardUrl).toBe('https://bdhelper.example.test/dashboard/hosts/0123456789abcdef01234567');
    expect(r.json.topHosts[0].consoleUrl).toMatch(/^https:\/\/console\.example\.test\/.*0123456789abcdef01234567/);
    expect(r.json.topHosts[1]).toMatchObject({ host: 'WS-0002', dashboardUrl: null, consoleUrl: null });
  });

  test('alert names are counted by their full text (clipped for display only), past the 50th name too', async () => {
    const prefix = 'P'.repeat(200);
    const c = consoleOver([
      incident({ _id: hex(1), number: 1, specifics: { endpoint: { id: 'ep-1', name: 'WS-1' }, distinctAlertNames: [...Array.from({ length: 60 }, (_, i) => `Filler ${i}`), 'Late alert'] } }),
      incident({ _id: hex(2), number: 2, specifics: { endpoint: { id: 'ep-1', name: 'WS-1' }, distinctAlertNames: ['Late alert', `${prefix} A`] } }),
      incident({ _id: hex(3), number: 3, specifics: { endpoint: { id: 'ep-1', name: 'WS-1' }, distinctAlertNames: [`${prefix} B`] } }),
    ]);
    const r = await call(c.deps, 'summarize_incidents', { top: 1 });
    expect(r.json.topAlertNames).toEqual([{ name: 'Late alert', count: 2 }]);
    // Two names sharing a long prefix are two names of one incident each, not one name of two
    const only = await call(consoleOver([
      incident({ _id: hex(2), number: 2, specifics: { distinctAlertNames: [`${prefix} A`] } }),
      incident({ _id: hex(3), number: 3, specifics: { distinctAlertNames: [`${prefix} B`] } }),
    ]).deps, 'summarize_incidents', {});
    expect(only.json.topAlertNames.map((a: any) => a.count)).toEqual([1, 1]);
    expect(only.json.topAlertNames[0].name.length).toBeLessThanOrEqual(120);
  });

  test('ten critical incidents with long multi-byte names stay under 25 KB', async () => {
    const wide = '\u6f22'.repeat(400);
    const c = consoleOver(Array.from({ length: 40 }, (_, i) => incident({
      _id: hex(i + 1), number: 300 + i, score: 95, created: iso(H + i * 1000),
      specifics: { endpoint: { id: `ep-${i}`, name: `${wide}-${i}` }, distinctAlertNames: [`${wide} a${i}`, `${wide} b${i}`, `${wide} c${i}`, `${wide} d${i}`] },
    })));
    const r = await call(c.deps, 'summarize_incidents', { top: 10 });
    expect(r.isError).toBe(false);
    expect(r.bytes).toBeLessThan(25_000);
    expect(r.json.newestCritical.length).toBeGreaterThan(0);
    for (const x of r.json.newestCritical) expect(x.consoleUrl).toMatch(/^https:\/\/console\.example\.test\/#!\/incidents\/[0-9a-f]{24}$/);
  });

  test('an empty result of an incomplete scan says so instead of "nothing in the window"', async () => {
    // 1,000 newer incidents (outside an old window) read first; the one inside the window sits on page 11
    const old = new Date(Date.now() - 30 * 24 * H);
    const rows = [
      ...Array.from({ length: 1000 }, (_, i) => incident({ _id: hex(i + 1), number: 50000 - i, created: iso(H) })),
      incident({ _id: hex(5000), number: 1, created: old.toISOString() }),
    ];
    const c = consoleOver(rows);
    const r = await call(c.deps, 'summarize_incidents', { since: new Date(old.getTime() - H).toISOString(), until: new Date(old.getTime() + H).toISOString() });
    expect(c.calls).toHaveLength(10);
    expect(r.json.total).toBe(0);
    expect(r.json.scan.scan_complete).toBe(false);
    expect(r.json.hint).toMatch(/^no incident matched among the newest 1000 read; older ones in the window were not read/);
    const f = await call(consoleOver([incident({ score: 10 })]).deps, 'summarize_incidents', { severity: 'critical' });
    expect(f.json.hint).toMatch(/^no incident in the window matched the filters/);
  });

  test('a busy console: at most 10 pages, counts are lower bounds, said so', async () => {
    const many = Array.from({ length: 1500 }, (_, i) => incident({ _id: hex(i + 1), number: 20000 - i, created: iso(H), specifics: { endpoint: { id: `ep-${i % 40}`, name: `WS-${i % 40} ${'x'.repeat(2000)}` }, distinctAlertNames: [`Alert ${i % 30} ${'y'.repeat(3000)}`] } }));
    const c = consoleOver(many);
    const r = await call(c.deps, 'summarize_incidents', { top: 10 });
    expect(c.calls.map(x => x.data.page)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    expect(r.json.scan).toMatchObject({ incidentsRead: 1000, consoleTotal: 1500, cap: 1000, scan_complete: false });
    expect(r.json.scan.note).toContain('lower bound');
    expect(r.bytes).toBeLessThan(25_000);
  });

  test('nothing in the window: hint names type "any"; no console session: console_unavailable, logged, no console call', async () => {
    const c = consoleOver([]);
    const r = await call(c.deps, 'summarize_incidents', { last_days: 1 });
    expect(r.json.total).toBe(0);
    expect(r.json.hint).toBe('no incident was created in the window; type: "any" includes organization incidents');
    expect(r.json.newestCritical).toEqual([]);
    const off = consoleOver([incident()]);
    const u = await call({ incidents: { port: off.port, console: { ...off.gate, isAuthenticated: () => false } as any } }, 'summarize_incidents', {});
    expect(u.json).toMatchObject({ error: 'console_unavailable', retryable: true });
    expect(off.makeModelRequest).not.toHaveBeenCalled();
    expect(lines.some(l => l.startsWith('[mcp] tool summarize_incidents failed (console_unavailable)'))).toBe(true);
  });

  test('a console failure: console_error, logged to the console', async () => {
    const c = consoleOver([]);
    c.makeModelRequest.mockRejectedValue(new Error('request timed out after 15000 ms'));
    const r = await call(c.deps, 'summarize_incidents', {});
    expect(r.json).toMatchObject({ error: 'console_error', retryable: true });
    expect(lines.some(l => l.startsWith('[mcp] tool summarize_incidents failed (console_error): incident summary failed: request timed out'))).toBe(true);
  });

  test('since after until: invalid_argument', async () => {
    const c = consoleOver([]);
    const r = await call(c.deps, 'summarize_incidents', { since: '2026-12-08', until: '2026-12-01' });
    expect(r.json).toMatchObject({ error: 'invalid_argument' });
    expect(c.makeModelRequest).not.toHaveBeenCalled();
  });
});
