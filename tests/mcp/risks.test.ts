/**
 * list_risks over a mocked console (example values only, never a live call): the exact readRecords request of each
 * grid (as captured 2026-12-10), compact rows (no affected-device id lists, no e-mail / SID), resolved finding names
 * from the cached dictionary (HTML stripped, hidden characters removed), "code N" for unseen codes, the heavy-grid
 * limit cap, "no vulnerability data" wording, hosts of one finding through the inventory (capped, flagged), the
 * bounded scan, console errors (logged), static risk page links, and only read methods called.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { affectedCounts, codeWord, consoleEndpointId, continueAt, htmlToText, resetRiskDictionary, riskFindingRequest, riskHostRequest, riskRequest, RISK_FINDING_SCAN_PAGES } from '../../src/mcp/tools/risks';
import { buildConsoleRiskPageUrl } from '../../src/services/console-links';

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
  resetRiskDictionary();
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const CONSOLE = 'https://console.example.test';
const COMPANY = '0123456789abcdef01234567';
const hex = (n: number) => n.toString(16).padStart(24, '0');

const DICTIONARY = {
  short_name: { 72: 'Example Service Enabled', 15: 'Example Firewall Off', 17: 'Example Old Protocol' },
  description: { 72: '<p>The example service is <b>enabled</b> &amp; reachable.</p>' },
  action: { 72: '<ul><li>Disable the example service</li><li>Reboot​</li></ul><script>evil()</script>' },
  category: {},
  compliance: { 72: { 'cis-v8': [['4', '4.1']], 'nis-2': [['21.2', '21.2.e']] } },
  rule_id: {},
};

/** Six names sharing "example scan": a name part matching more ids than the filter reads (5), so the bounded scan runs. */
const SCAN_DICTIONARY = { ...DICTIONARY, short_name: { 72: 'Example Scan Service', 501: 'Example Scan A', 502: 'Example Scan B', 503: 'Example Scan C', 504: 'Example Scan D', 505: 'Example Scan E' } };

function finding(indicatorId: number, score: number, ids: string[], extra: Record<string, unknown> = {}) {
  return {
    _id: hex(1000 + indicatorId), companyId: COMPANY, company: { _id: COMPANY, name: 'Example Org' }, indicatorId,
    affectedDevices: [{ type: 1, count: ids.length + 100, ids }, { type: 2, count: 7, ids: [hex(9999)] }],
    compliance: [3, 1], mitigation: 2, operatingSystem: 3, regions: [],
    scoreBreakdown: { baseScore: 30, multiplier: { endpoints: 69.9 }, finalScore: score },
    severity: 3, state: 1, status: 2, subcategory: 3, watchlist: 2, ...extra,
  };
}

const RESOURCE = {
  _id: hex(1), appId: 12, companyId: COMPANY, company: { name: 'Example Org' }, cveCount: 0, endpointId: hex(42), endpointName: 'WS-0042', endpointType: 1,
  fqdn: 'ws-0042.example.org', ip: '192.0.2.10', isIsolated: null, lastScan: '2026-12-10T07:04:25', macs: ['0a1b2c3d4e5f'],
  misconfigurationIds: [15, 17, 25], operatingSystem: 3, protectedEntityId: hex(4242), region: '', resourceId: '',
  scoreBreakdown: { baseScore: 12, multiplier: { applications: 0, users: 4 }, finalScore: 16 }, state: 1, status: 2, tags: ['Example tag'], watchlist: 2,
};

const ACCOUNT = {
  _id: hex(2), companyId: COMPANY, company: { name: 'Example Org' }, department: 'EXAMPLE.DEPT.001', devices: [{ type: 1, count: 1, items: [{ endpointId: hex(42) }] }],
  email: 'user@example.org', lastScan: '2026-12-03T04:10:43', operatingSystems: [3], region: '', resourceId: '',
  scoreBreakdown: { baseScore: 20.3, multiplier: [], finalScore: 20 }, state: 1, status: 2, uniqueIdentifier: 'AD_S-1-5-21-0000', userType: [2], username: 'EXAMPLE\\jdoe', watchlist: 2,
};

const ACCOUNT_RISK = {
  _id: hex(3), companyId: COMPANY, company: { _id: COMPANY, name: 'Example Org' }, indicatorId: 15,
  affectedUsers: [{ type: 1, count: 280, ids: ['AD_S-1-5-21-0-1001', 'AD_S-1-5-21-0-1002', 'AD_S-1-5-21-0-1003'] }, { type: 2, count: 0, ids: [] }],
  compliance: [5, 9], mitigation: 1, operatingSystem: 3, regions: [],
  scoreBreakdown: { baseScore: 50, multiplier: { endpoints: 48.5 }, finalScore: 99 }, state: 1, status: 2, watchlist: 2,
};

type Answer = (data: any) => unknown;

/** A console answering the risk grids and the dictionary; every call recorded. */
function consoleWith(grids: Partial<Record<string, Answer>>, dict: unknown = DICTIONARY) {
  const calls: Array<{ action: string; method: string; data: any }> = [];
  const call = jest.fn(async (action: string, method: string, data: any) => {
    calls.push({ action, method, data: JSON.parse(JSON.stringify(data)) });
    if (action === 'RiskManagementTexts' && method === 'getTranslationDictionary') {
      if (dict instanceof Error) throw dict;
      return { result: dict };
    }
    const g = grids[action];
    if (method !== 'readRecords' || !g) throw new Error(`unexpected ${action}.${method}`);
    return { result: g(data) };
  });
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  return { hunting: { port: { call, company: async () => ({ id: COMPANY, name: 'Example Org' }) }, console: gate }, calls };
}

const paged = (rows: unknown[]) => (d: any) => {
  const start = (d.page - 1) * d.limit;
  return { data: rows.slice(start, start + d.limit), total: rows.length, extraDetails: { company: { id: COMPANY, name: 'Example Org', iorUsable: true } } };
};

/** A grid that honours the indicatorId filter (as the console did for Account risks). */
const byIndicator = (rows: any[]) => (d: any) => {
  const f = (d.filter as any[]).find(x => x.property === 'indicatorId');
  const hit = f ? rows.filter(r => f.value.includes(r.indicatorId)) : rows;
  return { data: hit.slice((d.page - 1) * d.limit, d.page * d.limit), total: hit.length };
};

function inventory(known: Record<string, string>) {
  const lookup = jest.fn(async (ref: string) => {
    const name = known[ref];
    const host = name ? { name, fqdn: `${name.toLowerCase()}.example.org`, ip: null, isOnline: true, endpointId: ref, protectedEntityId: hex(parseInt(ref, 16) + 1) } : null;
    return { byId: host ? [host] : [], exact: [], ip: [], prefix: [] };
  });
  return { store: { lookup } as any, lookup };
}

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_risks', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  if (msg.error) return { isError: true, json: { error: 'rpc_error', rpc: msg.error } as any };
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

const READ_METHODS = new Set(['Misconfigurations.readRecords', 'RiskManagementDevices.readRecords', 'UserBehaviorRisks.readRecords', 'RiskManagementUsers.readRecords', 'Vulnerabilities.readRecords', 'RiskManagementTexts.getTranslationDictionary', 'RiskManagementUsers.getDropdownUsernames']);

describe('list_risks: requests as captured', () => {
  test('findings: Misconfigurations.readRecords with the score + subcategory filter, sorted by final score DESC; the dictionary with en_US', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(72, 100, [hex(42)])]) });
    const r = await call({ hunting: c.hunting }, {});
    expect(r.isError).toBe(false);
    const grid = c.calls.find(x => x.action === 'Misconfigurations')!;
    expect(grid.data).toEqual({ page: 1, limit: 10, sort: 'scoreBreakdown.finalScore', dir: 'DESC', filter: [
      { property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } },
      { property: 'subcategory', value: [1, 2, 4, 3, 5, 6, 7, 8, 10, 11] },
    ] });
    expect(c.calls.find(x => x.action === 'RiskManagementTexts')!.data).toEqual({ language: 'en_US' });
    for (const x of c.calls) expect(READ_METHODS.has(`${x.action}.${x.method}`)).toBe(true);
  });

  test('each kind sends its own grid and filter', () => {
    expect(riskRequest('resource', 2, 20, 60, 100)).toEqual({ page: 2, limit: 20, sort: 'scoreBreakdown.finalScore', dir: 'DESC', filter: [{ property: 'scoreBreakdown.finalScore', value: { min: 60, max: 100 } }] });
    expect(riskRequest('account_risk', 1, 5, 0, 100).filter).toEqual([{ property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } }, { property: 'mitigation', value: [1, 2] }]);
    expect(riskRequest('account', 1, 5, 0, 100).filter).toEqual([{ property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } }, { property: 'userType', value: [1, 2, 1000, 1002, 1005, 1006] }]);
    expect(riskRequest('vulnerability', 1, 5, 60, 100).filter).toEqual([{ property: 'scoreBreakdown.finalScore', value: { min: 60, max: 100 } }]);
  });

  test('findings and account risks are capped at 25 rows per page (heavy rows); others go to 50', async () => {
    const c = consoleWith({ Misconfigurations: paged([]), RiskManagementDevices: paged([]) });
    const r = await call({ hunting: c.hunting }, { kind: 'finding', limit: 50 });
    expect(c.calls.find(x => x.action === 'Misconfigurations')!.data.limit).toBe(25);
    expect(r.json.limitNote).toMatch(/at most 25/);
    await call({ hunting: c.hunting }, { kind: 'resource', limit: 50 });
    expect(c.calls.find(x => x.action === 'RiskManagementDevices')!.data.limit).toBe(50);
  });

  test('min_score above max_score is refused before any console call', async () => {
    const c = consoleWith({});
    const r = await call({ hunting: c.hunting }, { min_score: 80, max_score: 20 });
    expect(r.isError).toBe(true);
    expect(r.json.error).toBe('invalid_argument');
    expect(c.calls).toHaveLength(0);
  });
});

describe('list_risks: rows', () => {
  test('finding rows: names from the dictionary, words for seen codes, counts without device ids, console page link', async () => {
    const ids = Array.from({ length: 300 }, (_, i) => hex(50_000 + i));
    const c = consoleWith({ Misconfigurations: paged([finding(72, 100, ids, { severity: 4, state: 9 })]) });
    const r = await call({ hunting: c.hunting }, {});
    const row = r.json.risks.items[0];
    expect(row).toMatchObject({
      indicatorId: 72, name: 'Example Service Enabled', score: 100, baseScore: 30, severity: 'code 4', status: 'detected', state: 'code 9',
      mitigation: 'automatic', findingType: 'OS', os: 'windows', inWatchlist: 'no',
      affected: { total: 407, byType: [{ type: 'code 1', count: 400 }, { type: 'code 2', count: 7 }] },
      compliance: ['cis-v8', 'nis-2'],
      description: 'The example service is enabled & reachable.',
    });
    expect(JSON.stringify(r.json)).not.toContain(hex(50_000));
    expect(JSON.stringify(r.json)).not.toContain('Example Org');
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/risk-management-findings`);
    expect(r.json.risks.total).toBe(1);
    expect(r.json.howToGetHosts).toMatch(/finding: "<indicatorId>"/);
    expect(lines.some(l => /\[mcp\] tool list_risks: Misconfigurations\.readRecords page 1 limit 10 score 0-100: 1 row\(s\) of 1 in \d+ ms/.test(l))).toBe(true);
  });

  test('resource rows: host, findings named, host links from the protected entity id; no MAC addresses', async () => {
    const c = consoleWith({ RiskManagementDevices: paged([RESOURCE]) });
    const r = await call({ hunting: c.hunting }, { kind: 'resource' });
    const row = r.json.risks.items[0];
    expect(row).toMatchObject({
      host: 'WS-0042', fqdn: 'ws-0042.example.org', score: 16, cveCount: 0, lastScan: '2026-12-10T07:04:25', isolated: null, tags: ['Example tag'],
      findings: { count: 3, names: ['Example Firewall Off', 'Example Old Protocol', 'indicator 25'] }, endpointId: hex(42),
      consoleUrl: `${CONSOLE}/#!/network/endpoint/${hex(4242)}`,
    });
    expect(row.dashboardUrl).toContain(`/dashboard/hosts/${hex(4242)}`);
    expect(JSON.stringify(r.json)).not.toContain('0a1b2c3d4e5f');
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/risk-management-resources`);
  });

  test('account rows: user name and department, never the e-mail or SID; no dictionary read', async () => {
    const c = consoleWith({ RiskManagementUsers: paged([ACCOUNT]) });
    const r = await call({ hunting: c.hunting }, { kind: 'account' });
    expect(r.json.risks.items[0]).toEqual({
      username: 'EXAMPLE\\jdoe', department: 'EXAMPLE.DEPT.001', userType: ['active directory'], score: 20, baseScore: 20.3, devices: 1, os: ['windows'],
      lastScan: '2026-12-03T04:10:43', status: 'detected', state: 'active', inWatchlist: 'no',
    });
    const all = JSON.stringify(r.json);
    expect(all).not.toContain('user@example.org');
    expect(all).not.toContain('S-1-5-21');
    expect(c.calls.some(x => x.action === 'RiskManagementTexts')).toBe(false);
    expect(r.json.personalData).toMatch(/e-mail/);
  });

  test('a user name that is an e-mail address or an account SID is left out too', async () => {
    const c = consoleWith({ RiskManagementUsers: paged([{ ...ACCOUNT, username: 'jdoe@example.org' }, { ...ACCOUNT, username: 'S-1-5-21-0000-1001' }]) });
    const r = await call({ hunting: c.hunting }, { kind: 'account' });
    for (const row of r.json.risks.items) {
      expect(row.username).toBeNull();
      expect(row.usernameNote).toMatch(/left out/);
    }
    expect(JSON.stringify(r.json)).not.toMatch(/jdoe@|S-1-5-21/);
  });

  test('a cut answer continues exactly after the last row returned', async () => {
    const long = 'x'.repeat(190);
    const rows = Array.from({ length: 80 }, (_, i) => ({ ...RESOURCE, endpointName: `WS-${i}`, tags: [long, long, long, long, long], fqdn: `${long}.example.org` }));
    const c = consoleWith({ RiskManagementDevices: paged(rows) });
    const r = await call({ hunting: c.hunting }, { kind: 'resource', limit: 30, page: 2 });
    expect(r.json.budget).toBeDefined();
    const n = r.json.risks.returned;
    expect(n).toBeLessThan(30);
    const m = /limit (\d+) and page (\d+)/.exec(r.json.next)!;
    const [lim, pg] = [Number(m[1]), Number(m[2])];
    expect((pg - 1) * lim).toBe(30 + n);
  });

  test('account risks: the verified row shape (affectedUsers as counts, mitigation 1 = manual), no id lists', async () => {
    const c = consoleWith({ UserBehaviorRisks: paged([ACCOUNT_RISK]) });
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk' });
    expect(r.json.unverified).toBeUndefined();
    expect(r.json.risks.items[0]).toMatchObject({ indicatorId: 15, name: 'Example Firewall Off', score: 99, baseScore: 50, mitigation: 'manual', status: 'detected', state: 'active', inWatchlist: 'no', affectedUsers: { total: 280 } });
    expect(JSON.stringify(r.json)).not.toContain('AD_S-1-5');
    expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/risk-management-account-risks`);
  });

  test('vulnerabilities: total 0 over the full range says the console has no vulnerability data, never "no vulnerabilities"', async () => {
    const c = consoleWith({ Vulnerabilities: () => ({ data: [], total: 0 }) });
    const r = await call({ hunting: c.hunting }, { kind: 'vulnerability' });
    expect(r.json.noData).toBe(true);
    expect(r.json.summary).toMatch(/NO vulnerability data/);
    expect(r.json.summary).toMatch(/not evidence that there are no vulnerabilities/);
    const narrow = await call({ hunting: c.hunting }, { kind: 'vulnerability', min_score: 60 });
    expect(narrow.json.summary).toMatch(/may hold no vulnerability data at all/);
  });

  test('vulnerability rows of unknown shape: generic, id lists counted, personal / company fields dropped', async () => {
    const c = consoleWith({ Vulnerabilities: paged([{
      _id: hex(3), company: { name: 'Example Org' }, cve: 'CVE-2026-0001', cves: ['CVE-2026-0001', 'CVE-2026-0002'], scoreBreakdown: { finalScore: 70 },
      affected: [{ type: 1, count: 2, ids: [hex(4), hex(5)] }], affectedDeviceIds: [hex(6)], emailAddress: 'user@example.org', sid: 'S-1-5-21-1',
      names: ['example-a', 'example-b'], nested: { secret: 'x' },
    }]) });
    const r = await call({ hunting: c.hunting }, { kind: 'vulnerability' });
    const row = r.json.risks.items[0];
    expect(row).toEqual({ cve: 'CVE-2026-0001', cves: { count: 2, first: ['CVE-2026-0001', 'CVE-2026-0002'] }, score: 70, baseScore: null, affected: { total: 2, byType: [{ type: 'code 1', count: 2 }] }, namesCount: 2 });
    expect(r.json.unverified).toBe(true);
  });

  test('a dictionary that cannot be read: rows without names, the error logged and stated', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(72, 90, [])]) }, new Error('example failure'));
    const r = await call({ hunting: c.hunting }, {});
    expect(r.isError).toBe(false);
    expect(r.json.risks.items[0].name).toBeNull();
    expect(r.json.namesUnavailable).toMatch(/example failure/);
    expect(lines.some(l => /\[mcp\] tool list_risks: the risk dictionary .* could not be read: example failure/.test(l))).toBe(true);
    // No new read within 2 minutes after a failure
    await call({ hunting: c.hunting }, {});
    expect(c.calls.filter(x => x.action === 'RiskManagementTexts')).toHaveLength(1);
  });

  test('a dictionary without names is a failure, not a cached empty copy', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(72, 90, [])]) }, { short_name: [] });
    const r = await call({ hunting: c.hunting }, {});
    expect(r.json.namesUnavailable).toMatch(/no finding names/);
    const byName = await call({ hunting: c.hunting }, { finding: 'example' });
    expect(byName.json.error).toBe('unavailable');
    expect(lines.some(l => /finding names unavailable \(the last read failed/.test(l))).toBe(true);
  });

  test('the dictionary is cached: a second call does not read it again', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(72, 90, [])]) });
    await call({ hunting: c.hunting }, {});
    await call({ hunting: c.hunting }, {});
    expect(c.calls.filter(x => x.action === 'RiskManagementTexts')).toHaveLength(1);
  });
});

describe('list_risks: one finding and its hosts', () => {
  test('by indicatorId: detail with recommendation (HTML and hidden characters removed), a capped host sample from the inventory', async () => {
    const ids = [hex(42), hex(43), hex(44), hex(45)];
    const inv = inventory({ [hex(42)]: 'WS-0042', [hex(44)]: 'WS-0044' });
    const c = consoleWith({ Misconfigurations: byIndicator([finding(15, 100, []), finding(72, 90, ids)]) });
    const r = await call({ hunting: c.hunting, inventory: { store: inv.store } }, { finding: '72', hosts_limit: 3 });
    expect(r.isError).toBe(false);
    expect(r.json.found).toBe(true);
    expect(r.json.finding).toMatchObject({ indicatorId: 72, name: 'Example Service Enabled', compliance: ['cis-v8 4.1', 'nis-2 21.2.e'] });
    expect(r.json.finding.recommendation).toBe('- Disable the example service\n- Reboot');
    expect(r.json.hosts).toMatchObject({ totalAffected: 111, checked: 3, inInventory: 2, notInInventory: 1, truncated: true, unverified: true });
    expect(r.json.hosts.items.map((h: any) => h.host)).toEqual(['WS-0042', 'WS-0044']);
    expect(r.json.hosts.items[0].consoleUrl).toBe(`${CONSOLE}/#!/network/endpoint/${hex(43)}`);
    expect(inv.lookup).toHaveBeenCalledTimes(3);
    // Findings are read in pages of 25, never 100
    for (const x of c.calls.filter(y => y.action === 'Misconfigurations')) expect(x.data.limit).toBe(25);
  });

  test('by name: exact name through the dictionary', async () => {
    const c = consoleWith({ Misconfigurations: byIndicator([finding(72, 90, [hex(42)])]) });
    const r = await call({ hunting: c.hunting, inventory: { store: inventory({}).store } }, { finding: 'example service enabled' });
    expect(r.json.found).toBe(true);
    expect(r.json.matchedBy).toBe('exact_name');
  });

  test('an unknown name is not_found before any grid read', async () => {
    const c = consoleWith({ Misconfigurations: paged([]) });
    const r = await call({ hunting: c.hunting }, { finding: 'no such check' });
    expect(r.json.error).toBe('not_found');
    expect(c.calls.some(x => x.action === 'Misconfigurations')).toBe(false);
  });

  test('a name part matching more than 5 findings: the scan is bounded, not found among the rows read is "unknown", never absent', async () => {
    const rows = Array.from({ length: 200 }, (_, i) => finding(1000 + i, 100 - (i % 100), []));
    const c = consoleWith({ Misconfigurations: paged(rows) }, SCAN_DICTIONARY);
    const r = await call({ hunting: c.hunting }, { finding: 'example scan' });
    expect(r.json.found).toBe(false);
    expect(r.json.scan).toEqual({ rowsRead: 75, consoleTotal: 200, complete: false, cap: 75 });
    expect(r.json.summary).toMatch(/never "absent"/);
    // No indicatorId filter read for 6 ids: the bounded scan only
    const grid = c.calls.filter(x => x.action === 'Misconfigurations');
    expect(grid).toHaveLength(RISK_FINDING_SCAN_PAGES);
    expect(grid.some(x => (x.data.filter as any[]).some(f => f.property === 'indicatorId'))).toBe(false);
    expect(r.json.lookup).toMatchObject({ method: 'bounded scan', fallbackReason: expect.stringMatching(/6 indicator ids match/) });
    expect(lines.some(l => /reading the 75 highest-scoring rows instead/.test(l))).toBe(true);
  });

  test('without a console total, a full page is never "the whole range"', async () => {
    const rows = Array.from({ length: 100 }, (_, i) => finding(2000 + i, 90, []));
    const c = consoleWith({ Misconfigurations: (d: any) => ({ data: rows.slice((d.page - 1) * d.limit, d.page * d.limit) }) }, SCAN_DICTIONARY);
    const r = await call({ hunting: c.hunting }, { finding: 'example scan' });
    expect(r.json.scan.complete).toBe(false);
    expect(r.json.scan.rowsRead).toBe(75);
  });

  test('an oversized console page is cut to the rows asked for', async () => {
    const rows = Array.from({ length: 60 }, (_, i) => finding(3000 + i, 90, []));
    rows[40] = finding(72, 90, [hex(42)]);
    const c = consoleWith({ Misconfigurations: () => ({ data: rows, total: 1000 }) }, SCAN_DICTIONARY);
    const r = await call({ hunting: c.hunting, inventory: { store: inventory({}).store } }, { finding: 'example scan' });
    // Row 41 of an answer to a 25-row request is not used: each page counts 25 at most
    expect(r.json.scan.rowsRead).toBe(75);
  });

  test('without an inventory the hosts part says so and it is logged', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(72, 90, [hex(42)])]) });
    const r = await call({ hunting: c.hunting }, { finding: '72' });
    expect(r.json.hosts.error).toBe('unavailable');
    expect(lines.some(l => /no host inventory on this server/.test(l))).toBe(true);
  });

  test('finding with kind resource is refused', async () => {
    const c = consoleWith({});
    const r = await call({ hunting: c.hunting }, { kind: 'resource', finding: '72' });
    expect(r.json.error).toBe('invalid_argument');
  });
});

/** An inventory with hosts by name (exact) or id; `publicApi` rows carry one id in both fields. */
function hostIndex(hosts: Array<{ name: string; endpointId: string | null; protectedEntityId: string }>) {
  const lookup = jest.fn(async (ref: string) => {
    const q = ref.toLowerCase();
    const full = hosts.map(h => ({ ...h, fqdn: `${h.name.toLowerCase()}.example.org`, ip: '192.0.2.10', isOnline: true, groupPath: 'Example' }));
    return {
      byId: full.filter(h => h.endpointId === q || h.protectedEntityId === q),
      exact: full.filter(h => h.name.toLowerCase() === q),
      ip: [], prefix: [],
    };
  });
  return { store: { lookup } as any, lookup };
}

describe('list_risks: risk of one host', () => {
  const EP = hex(42);
  const PE = hex(4242);
  const index = () => hostIndex([{ name: 'WS-0042', endpointId: EP, protectedEntityId: PE }]);

  test('sends the captured Resource name filter with the console endpoint id; answers score, breakdown, CVEs, findings with names', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [RESOURCE], total: 1 }) });
    const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'ws-0042' });
    expect(r.isError).toBe(false);
    const grid = c.calls.find(x => x.action === 'RiskManagementDevices')!;
    expect(grid.data).toEqual({ page: 1, limit: 100, filter: [
      { property: 'endpointId', value: [EP] },
      { property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } },
    ], sort: 'scoreBreakdown.finalScore', dir: 'DESC' });
    expect(riskHostRequest(EP)).toEqual(grid.data);
    expect(r.json).toMatchObject({
      kind: 'resource', found: true, score: 16, cveCount: 0, lastScan: '2026-12-10T07:04:25',
      scoreBreakdown: { finalScore: 16, baseScore: 12, multipliers: { applications: 0, users: 4 } },
      host: { name: 'WS-0042', endpointId: EP, consoleUrl: `${CONSOLE}/#!/network/endpoint/${PE}` },
      consoleUrl: `${CONSOLE}/#!/risk-management-resources`,
    });
    expect(r.json.host.dashboardUrl).toMatch(new RegExp(`/dashboard/hosts/${PE}$`));
    expect(r.json.lastScanNote).toMatch(/zone is unknown/);
    expect(r.json.findings).toMatchObject({ total: 3, returned: 3, truncated: false, next_offset: null });
    expect(r.json.findings.items.map((f: any) => f.name)).toEqual(['Example Firewall Off', 'Example Old Protocol', null]);
    expect(r.json.findings.items[2].indicatorId).toBe(25);
    // No id list, no company, no MAC in the answer
    const body = JSON.stringify(r.json);
    expect(body).not.toContain('0a1b2c3d4e5f');
    expect(body).not.toContain('Example Org');
    for (const x of c.calls) expect(READ_METHODS.has(`${x.action}.${x.method}`)).toBe(true);
  });

  test('findings are paged with page / limit; the total stays exact', async () => {
    const row = { ...RESOURCE, misconfigurationIds: Array.from({ length: 30 }, (_, i) => i + 1).concat([72]) };
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [row], total: 1 }) });
    const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: EP, limit: 10, page: 4 });
    expect(r.json.findings).toMatchObject({ offset: 30, returned: 1, total: 31, truncated: false });
    expect(r.json.findings.items[0]).toMatchObject({ indicatorId: 72, name: 'Example Service Enabled', recommendation: '- Disable the example service\n- Reboot' });
    const first = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: EP, limit: 10 });
    expect(first.json.findings).toMatchObject({ total: 31, returned: 10, truncated: true, next_offset: 10 });
    expect(first.json.next).toBe(`list_risks { host: "${EP}", page: 2, limit: 10 }`);
  });

  test('zero rows: the host has no risk record, never "no risks"', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [], total: 0 }) });
    const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'WS-0042' });
    expect(r.isError).toBe(false);
    expect(r.json.found).toBe(false);
    expect(r.json.summary).toMatch(/NO Risk management record/);
    expect(r.json.summary).toMatch(/not "no risks"/);
  });

  test('an inconsistent answer (no usable row but a total, or unreadable rows) is console_error, never "no record"', async () => {
    for (const answer of [{ data: [], total: 1 }, { data: [null], total: 1 }]) {
      const c = consoleWith({ RiskManagementDevices: () => answer });
      const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'WS-0042' });
      expect(r.json.error).toBe('console_error');
    }
  });

  test('a row without a readable finding list: count unknown, never zero', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [{ ...RESOURCE, misconfigurationIds: undefined }], total: 1 }) });
    const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'WS-0042' });
    expect(r.json.findings.total).toBeNull();
    expect(r.json.summary).toMatch(/unknown number of finding/);
    expect(lines.some(l => /no misconfigurationIds list/.test(l))).toBe(true);
  });

  test('a row for another endpoint (filter not applied) is never shown as this host\'s risk', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [{ ...RESOURCE, endpointId: hex(77) }], total: 12070 }) });
    const r = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'WS-0042' });
    expect(r.json.error).toBe('console_error');
    expect(lines.some(l => /\[mcp\] tool list_risks failed \(console_error\)/.test(l))).toBe(true);
  });

  test('a Public API index row (one id in both fields) is not sent as an endpoint id: not_found with a hint, nothing read', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [RESOURCE], total: 1 }) });
    const inv = hostIndex([{ name: 'WS-0042', endpointId: PE, protectedEntityId: PE }]);
    const r = await call({ hunting: c.hunting, inventory: { store: inv.store } }, { host: 'WS-0042' });
    expect(r.json.error).toBe('not_found');
    expect(r.json.hint ?? r.json.detail?.hint ?? JSON.stringify(r.json)).toMatch(/Resource name/);
    expect(c.calls.some(x => x.action === 'RiskManagementDevices')).toBe(false);
    expect(lines.some(l => /tool list_risks failed \(not_found\)/.test(l))).toBe(true);
  });

  test('unknown host: host_not_found from the index; no inventory: unavailable; nothing read', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ data: [RESOURCE], total: 1 }) });
    const r1 = await call({ hunting: c.hunting, inventory: { store: index().store } }, { host: 'WS-9999' });
    expect(r1.json.error).toBe('host_not_found');
    const r2 = await call({ hunting: c.hunting }, { host: 'WS-0042' });
    expect(r2.json.error).toBe('unavailable');
    expect(c.calls.some(x => x.action === 'RiskManagementDevices')).toBe(false);
  });

  test('host with finding, another kind or a score range is refused', async () => {
    const c = consoleWith({});
    const inv = { store: index().store };
    expect((await call({ hunting: c.hunting, inventory: inv }, { host: 'WS-0042', finding: '72' })).json.error).toBe('invalid_argument');
    expect((await call({ hunting: c.hunting, inventory: inv }, { host: 'WS-0042', kind: 'account' })).json.error).toBe('invalid_argument');
    expect((await call({ hunting: c.hunting, inventory: inv }, { host: 'WS-0042', min_score: 60 })).json.error).toBe('invalid_argument');
    expect(c.calls).toHaveLength(0);
  });

  test('continueAt: page x limit lands on the offset; never past page 500', () => {
    expect(continueAt('host: "x"', 10, 10)).toBe('list_risks { host: "x", page: 2, limit: 10 }');
    expect(continueAt('host: "x"', 15, 10)).toBe('list_risks { host: "x", page: 4, limit: 5 }');
    expect(continueAt('host: "x"', 0, 5)).toBe('list_risks { host: "x", page: 1, limit: 5 }');
    expect(continueAt('host: "x"', 50_001, 50)).toMatch(/page 500 is the last/);
  });

  test('consoleEndpointId: only a distinct 24-hex endpoint id', () => {
    expect(consoleEndpointId({ endpointId: EP.toUpperCase(), protectedEntityId: PE })).toBe(EP);
    expect(consoleEndpointId({ endpointId: PE, protectedEntityId: PE })).toBeNull();
    expect(consoleEndpointId({ endpointId: null, protectedEntityId: PE })).toBeNull();
    expect(consoleEndpointId({ endpointId: 'abc', protectedEntityId: PE })).toBeNull();
  });
});

describe('list_risks: one finding / account risk through the indicatorId filter', () => {
  test('account risk by name: the captured filter (indicatorId, score, mitigation; limit 100), one read, verified', async () => {
    const c = consoleWith({ UserBehaviorRisks: byIndicator([ACCOUNT_RISK, { ...ACCOUNT_RISK, indicatorId: 72 }]), RiskManagementUsers: () => ({}) });
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: 'Example Firewall Off', hosts_limit: 1 });
    const grid = c.calls.filter(x => x.action === 'UserBehaviorRisks');
    expect(grid).toHaveLength(1);
    expect(grid[0].data).toEqual({ page: 1, limit: 100, filter: [
      { property: 'indicatorId', value: [15] },
      { property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } },
      { property: 'mitigation', value: [1, 2] },
    ], sort: 'scoreBreakdown.finalScore', dir: 'DESC' });
    expect(riskFindingRequest('account_risk', 15, 0, 100, 100)).toEqual(grid[0].data);
    expect(r.json).toMatchObject({ found: true, lookup: { method: 'indicatorId filter', verifiedOnWire: true } });
    expect(r.json.scan).toBeUndefined();
    expect(r.json.finding).toMatchObject({ indicatorId: 15, mitigation: 'manual', affectedUsers: { total: 280 } });
  });

  test('account risk: affected accounts named through getDropdownUsernames in batches of 10; names only, never the ids', async () => {
    const ids = Array.from({ length: 23 }, (_, i) => `AD_S-1-5-21-0-${2000 + i}`);
    const row = { ...ACCOUNT_RISK, affectedUsers: [{ type: 1, count: 280, ids }] };
    const lookups: any[] = [];
    const c = consoleWith({
      UserBehaviorRisks: byIndicator([row]),
    });
    const base = c.hunting.port.call;
    c.hunting.port.call = jest.fn(async (action: string, method: string, data: any) => {
      if (action === 'RiskManagementUsers' && method === 'getDropdownUsernames') {
        lookups.push(JSON.parse(JSON.stringify(data)));
        const named = (data.userIds as string[]).filter(u => !u.endsWith('5'));
        return { result: { count: named.length, data: named.map(u => ({ label: u.endsWith('7') ? 'jdoe@example.org' : `EXAMPLE\\user${u.slice(-4)}`, value: u })) } };
      }
      return base(action, method, data);
    }) as any;
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: '15', hosts_limit: 15 });
    expect(lookups).toHaveLength(2);
    expect(lookups[0]).toEqual({ limit: 10, companyId: COMPANY, userIds: ids.slice(0, 10) });
    expect(lookups[1]).toEqual({ limit: 10, companyId: COMPANY, userIds: ids.slice(10, 15) });
    expect(r.json.accounts).toMatchObject({ totalAffected: 280, checked: 15, notNamed: 1, leftOut: 1, truncated: true });
    expect(r.json.accounts.items[0]).toEqual({ username: 'EXAMPLE\\user2000' });
    expect(r.json.accounts.items).toHaveLength(13);
    const body = JSON.stringify(r.json);
    expect(body).not.toContain('AD_S-1-5');
    expect(body).not.toContain('jdoe@example.org');
  });

  test('account risk: a failed name lookup keeps the exact count, says why and is logged', async () => {
    const c = consoleWith({ UserBehaviorRisks: byIndicator([ACCOUNT_RISK]) });
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: '15' });
    expect(r.isError).toBe(false);
    expect(r.json.accounts).toMatchObject({ totalAffected: 280, error: 'console_error' });
    expect(lines.some(l => /affected accounts could not be named/.test(l))).toBe(true);
  });

  test('account risk: a label that is the account id (any prefix) is left out; a failed batch logs no ids and counts only what was asked', async () => {
    const ids = Array.from({ length: 15 }, (_, i) => `AD_S-1-5-21-0-${3000 + i}`);
    const row = { ...ACCOUNT_RISK, affectedUsers: [{ type: 1, count: 15, ids }] };
    const c = consoleWith({ UserBehaviorRisks: byIndicator([row]) });
    const base = c.hunting.port.call;
    let n = 0;
    c.hunting.port.call = jest.fn(async (action: string, method: string, data: any) => {
      if (method === 'getDropdownUsernames') {
        n++;
        if (n === 2) throw new Error(`bad userIds ${data.userIds.join(',')}`);
        return { result: { data: data.userIds.map((u: string, i: number) => ({ label: i === 0 ? u : i === 1 ? `x${u.slice(3)}` : `EXAMPLE\\u${i}`, value: u })) } };
      }
      return base(action, method, data);
    }) as any;
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: '15', hosts_limit: 15 });
    expect(r.json.accounts).toMatchObject({ checked: 10, notRequested: 5, named: 8, leftOut: 2, truncated: true, error: 'console_error' });
    const body = JSON.stringify(r.json);
    expect(body).not.toMatch(/S-1-5-21/);
    expect(lines.some(l => /getDropdownUsernames batch 2 failed/.test(l))).toBe(true);
    expect(lines.join('\n')).not.toMatch(/S-1-5-21/);
  });

  test('account risk: an inconsistent filter answer (no row, total 1) is console_error, never "not found"', async () => {
    const c = consoleWith({ UserBehaviorRisks: () => ({ data: [], total: 1 }) });
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: '15' });
    expect(r.json.error).toBe('console_error');
  });

  test('finding by name part: one filter read per id; an id the filter answers nothing for is simply not in the range (no scan)', async () => {
    const rows = [finding(15, 100, []), finding(72, 90, [])];
    const c = consoleWith({ Misconfigurations: byIndicator(rows) });
    const r = await call({ hunting: c.hunting, inventory: { store: inventory({}).store } }, { finding: 'example' });
    const grid = c.calls.filter(x => x.action === 'Misconfigurations');
    expect(grid.map(x => x.data.filter[0].value[0]).sort((a: number, b: number) => a - b)).toEqual([15, 17, 72]);
    expect(r.json).toMatchObject({ found: true, matchedBy: 'name_part', lookup: { method: 'indicatorId filter', indicatorIds: expect.arrayContaining([15, 17, 72]), verifiedOnWire: true } });
    expect(r.json.scan).toBeUndefined();
    expect(r.json.finding.indicatorId).toBe(15);
    expect(r.json.otherMatches.map((m: any) => m.indicatorId)).toEqual([72]);
  });

  test('finding: a filter answer with rows of other findings (filter not applied) is console_error, never a guess', async () => {
    const c = consoleWith({ Misconfigurations: paged([finding(15, 100, []), finding(72, 90, [])]) });
    const r = await call({ hunting: c.hunting }, { finding: '17' });
    expect(r.json.error).toBe('console_error');
    expect(JSON.stringify(r.json)).toMatch(/other findings \(filter not applied\?\)/);
    expect(c.calls.filter(x => x.action === 'Misconfigurations')).toHaveLength(1);
  });

  test('finding: a failed filter read is the error, without a scan', async () => {
    const c = consoleWith({ Misconfigurations: () => { throw new Error('boom'); } });
    const r = await call({ hunting: c.hunting }, { finding: '72' });
    expect(r.isError).toBe(true);
    expect(c.calls.filter(x => x.action === 'Misconfigurations')).toHaveLength(1);
  });

  test('finding scan: a row without a readable indicatorId keeps the scan incomplete (never "all rows read")', async () => {
    const c = consoleWith({ Misconfigurations: () => ({ data: [{}], total: 1 }) }, SCAN_DICTIONARY);
    const r = await call({ hunting: c.hunting }, { finding: 'example scan' });
    expect(r.json.found).toBe(false);
    expect(r.json.scan.complete).toBe(false);
  });

  test('account risk: the filter answering 0 rows is "no such account risk in the range", without a scan', async () => {
    const c = consoleWith({ UserBehaviorRisks: byIndicator([]) });
    const r = await call({ hunting: c.hunting }, { kind: 'account_risk', finding: '15' });
    expect(r.json.found).toBe(false);
    expect(r.json.summary).toMatch(/indicatorId filter answered no account risk/);
    expect(c.calls.filter(x => x.action === 'UserBehaviorRisks')).toHaveLength(1);
  });

  test('finding by name: the captured Finding name filter (indicatorId next to score and subcategory; limit 25), one read, verified', async () => {
    const c = consoleWith({ Misconfigurations: byIndicator([finding(15, 100, []), finding(72, 90, [hex(42)])]) });
    const r = await call({ hunting: c.hunting, inventory: { store: inventory({}).store } }, { finding: 'Example Service Enabled' });
    const grid = c.calls.filter(x => x.action === 'Misconfigurations');
    expect(grid).toHaveLength(1);
    expect(grid[0].data).toEqual({ page: 1, limit: 25, filter: [
      { property: 'indicatorId', value: [72] },
      { property: 'scoreBreakdown.finalScore', value: { min: 0, max: 100 } },
      { property: 'subcategory', value: [1, 2, 4, 3, 5, 6, 7, 8, 10, 11] },
    ], sort: 'scoreBreakdown.finalScore', dir: 'DESC' });
    expect(riskFindingRequest('finding', 72, 0, 100, 25)).toEqual(grid[0].data);
    expect(r.json).toMatchObject({ found: true, matchedBy: 'exact_name', lookup: { method: 'indicatorId filter', indicatorIds: [72], verifiedOnWire: true } });
    expect(r.json.lookup.note).toBeUndefined();
    expect(r.json.scan).toBeUndefined();
    expect(r.json.finding.indicatorId).toBe(72);
  });

  test('finding: the filter answering nothing is "no such finding in the range", without a scan', async () => {
    const c = consoleWith({ Misconfigurations: byIndicator([finding(15, 100, [])]) });
    const r = await call({ hunting: c.hunting }, { finding: '72', min_score: 60, max_score: 100 });
    expect(r.json.found).toBe(false);
    expect(r.json.summary).toMatch(/indicatorId filter answered no finding with this indicator id and a risk score in 60-100/);
    expect(r.json.scan).toBeUndefined();
    expect(c.calls.filter(x => x.action === 'Misconfigurations')).toHaveLength(1);
  });
});

describe('list_risks: grid without a total', () => {
  test('a full page without a console total: total unknown, a next page offered; vulnerabilities never "no data"', async () => {
    const rows = Array.from({ length: 10 }, (_, i) => ({ ...RESOURCE, endpointId: hex(100 + i) }));
    const c = consoleWith({ RiskManagementDevices: () => ({ data: rows }), Vulnerabilities: () => ({ data: [] }) });
    const r = await call({ hunting: c.hunting }, { kind: 'resource' });
    expect(r.json.risks).toMatchObject({ total: null, truncated: true, next_offset: 10 });
    const v = await call({ hunting: c.hunting }, { kind: 'vulnerability' });
    expect(v.json.noData).toBeUndefined();
  });
});

describe('list_risks: errors', () => {
  test('a console timeout becomes console_error with the smaller-limit hint, and is logged', async () => {
    const c = consoleWith({ Misconfigurations: () => { throw new Error('request to console.example.test timed out after 15000 ms (Misconfigurations.readRecords)'); } });
    const r = await call({ hunting: c.hunting }, {});
    expect(r.isError).toBe(true);
    expect(r.json.error).toBe('console_error');
    expect(r.json.message).toMatch(/smaller limit/);
    expect(lines.some(l => /\[mcp\] tool list_risks failed \(console_error\)/.test(l))).toBe(true);
  });

  test('an answer without a data list is console_error', async () => {
    const c = consoleWith({ RiskManagementDevices: () => ({ total: 3 }) });
    const r = await call({ hunting: c.hunting }, { kind: 'resource' });
    expect(r.json.error).toBe('console_error');
  });

  test('no console session: console_unavailable, nothing sent', async () => {
    const c = consoleWith({});
    const hunting = { ...c.hunting, console: { ...c.hunting.console, isAuthenticated: () => false } };
    const r = await call({ hunting }, {});
    expect(r.json.error).toBe('console_unavailable');
    expect(c.calls).toHaveLength(0);
  });
});

describe('helpers', () => {
  test('codeWord: seen codes as words, others as "code N"', () => {
    expect(codeWord({ 3: 'high' }, 3)).toBe('high');
    expect(codeWord({ 3: 'high' }, 5)).toBe('code 5');
    expect(codeWord({}, null)).toBeNull();
  });

  test('affectedCounts counts without ids', () => {
    expect(affectedCounts([{ type: 1, count: 10, ids: ['a'] }, { type: 2, ids: ['b', 'c'] }])).toEqual({ total: 12, byType: [{ type: 'code 1', count: 10 }, { type: 'code 2', count: 2 }] });
    expect(affectedCounts('x')).toBeNull();
    const many = Array.from({ length: 30 }, (_, i) => ({ type: i, count: 1 }));
    expect(affectedCounts(many)).toMatchObject({ total: 30 });
    expect(affectedCounts(many)!.byType).toHaveLength(20);
  });

  test('htmlToText: tags, scripts, entities, hidden characters', () => {
    expect(htmlToText('<p>a &lt;b&gt; &#65;&#x42;</p><script>x()</script>‮ok​', 100)).toBe('a <b> AB\nok');
    expect(htmlToText('&#0;&#xD800;x', 10)).toBe('x');
  });

  test('risk page links: fixed routes on the console origin, null without a console URL', () => {
    expect(buildConsoleRiskPageUrl('account', { baseUrl: `${CONSOLE}/some/path` })).toBe(`${CONSOLE}/#!/risk-management-accounts`);
    expect(buildConsoleRiskPageUrl('vulnerability', { baseUrl: '' })).toBeNull();
    expect(buildConsoleRiskPageUrl('nope' as any, { baseUrl: CONSOLE })).toBeNull();
  });
});
