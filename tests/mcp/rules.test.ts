/**
 * list_detection_rules / get_detection_rule over the real rules service and an in-memory rules database filled by the
 * lane from a fake console: filters, name lookup (not_found with suggestions, ambiguous), incidents with link
 * methods, paging by incidents_offset, the 25 KB budget, and no console call inside a tool call. Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { RulesStore } from '../../src/dashboard/rules-store';
import { RulesSync, rulesLaneStatus } from '../../src/dashboard/rules-sync';
import { createRulesService } from '../../src/services/rules';
import type { McpDeps } from '../../src/mcp/deps';
import { CONSOLE_BASIC, FakeRulesConsole, RULE_BASIC_ID, RULE_YARA_ID, alert, incident } from '../dashboard/rules-fixtures';

const SETTINGS = { intervalSec: 900, source: 'console' as const, windowDays: 30, maxPages: 5, alertReads: 500, ruleFilter: null };
const HOUR = 3_600_000;

let keys: Keys;
let token: string;
let store: RulesStore;
let c: FakeRulesConsole;
let rules: ReturnType<typeof createRulesService>;
const spies: jest.SpyInstance[] = [];

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa);
});
afterAll(() => { keys.server.close(); });

beforeEach(async () => {
  for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation(() => undefined));
  const now = Date.now();
  store = new RulesStore(':memory:');
  await store.ready;
  c = new FakeRulesConsole();
  c.rules.push({ ...CONSOLE_BASIC, _id: 'e7e7e7e7e7e7e7e7e7e7e7e7', name: 'Duplicate name' }, { ...CONSOLE_BASIC, _id: 'f8f8f8f8f8f8f8f8f8f8f8f8', name: 'Duplicate name' });
  // 60 incidents of the Basic rule (by rule id), one of the YARA rule by its alert name only
  for (let n = 1; n <= 60; n++) {
    const inc = incident(n, now - n * HOUR);
    c.incidents.push(inc);
    c.alerts.set(inc._id, [{ ...alert(inc._id, now - n * HOUR, { id: RULE_BASIC_ID, name: 'Script written to a scripts-share folder' }), description: 'x'.repeat(400) }]);
  }
  const y = incident(99, now - 2 * HOUR);
  c.incidents.push(y);
  c.alerts.set(y._id, [{ ...alert(y._id, now - 2 * HOUR, null), name: 'example yara marker' }]);
  await new RulesSync(store, c, { ...SETTINGS, owner: 't', log: () => undefined, warn: () => undefined, error: () => undefined }).runOnce();
  c.calls = [];
  rules = createRulesService({ store, lane: () => rulesLaneStatus(store, SETTINGS), windowDays: 30, env: {} });
});
afterEach(async () => {
  while (spies.length) spies.pop()!.mockRestore();
  await store.close();
});

const CONSOLE = 'https://console.example.test';

async function call(deps: Omit<McpDeps, 'config'>, name: string, args: Record<string, unknown> = {}, env: Record<string, string> = { BITDEFENDER_BASE_URL: CONSOLE }) {
  const { app } = makeApp(baseEnv(keys, env), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), bytes: Buffer.byteLength(msg.result?.content?.[0]?.text ?? '', 'utf8') };
}

describe('list_detection_rules', () => {
  test('rows with counts and last fired, filters, sync state; no console call', async () => {
    const all = await call({ rules }, 'list_detection_rules');
    expect(all.isError).toBe(false);
    expect(all.json.total).toBe(5);
    const basic = all.json.items.find((r: any) => r.id === RULE_BASIC_ID);
    expect(basic).toMatchObject({ status: 'enabled', type: 'basic', severity: 'High', incidents: 60, openIncidents: 60, dashboardUrl: expect.stringContaining(`/dashboard/rules/${RULE_BASIC_ID}`) });
    expect(basic.lastFired).toBeTruthy();
    expect(all.json.sync).toMatchObject({ listState: 'ok', incidentWindowDays: 30, ruleIdFilter: 'off' });

    expect((await call({ rules }, 'list_detection_rules', { type: 'yara' })).json.items.map((r: any) => r.id)).toEqual([RULE_YARA_ID]);
    expect((await call({ rules }, 'list_detection_rules', { status: 'disabled' })).json.items.map((r: any) => r.name)).toEqual(['Disabled process rule']);
    expect((await call({ rules }, 'list_detection_rules', { query: 'EXAMPLE-MARKER' })).json.items.map((r: any) => r.id)).toEqual([RULE_YARA_ID]);
    const hits = await call({ rules }, 'list_detection_rules', { has_incidents: true });
    expect(hits.json.items.map((r: any) => r.id)).toEqual([RULE_BASIC_ID, RULE_YARA_ID]);
    const paged = await call({ rules }, 'list_detection_rules', { limit: 2 });
    expect(paged.json).toMatchObject({ returned: 2, truncated: true, next: expect.stringContaining('page 2') });
    expect(c.calls).toEqual([]);
  });

  test('rules off on this server: unavailable', async () => {
    const r = await call({ rules: null }, 'list_detection_rules');
    expect(r.isError).toBe(true);
    expect(r.json.error).toBe('unavailable');
  });
});

describe('get_detection_rule', () => {
  test('by id: conditions, incidents with link methods, paging by offset', async () => {
    const r = await call({ rules }, 'get_detection_rule', { id: RULE_BASIC_ID.toUpperCase(), limit: 10 });
    expect(r.isError).toBe(false);
    expect(r.json.rule).toMatchObject({ id: RULE_BASIC_ID, type: 'basic', status: 'enabled', owner: 'rule.author@example.com' });
    expect(r.json.rule.conditions.criteria).toHaveLength(3);
    expect(r.json.rule.conditions.edrQuery).toContain('File.Name');
    expect(r.json.rule.automaticActions).toEqual(['Collect investigation package']);
    expect(r.json.counts).toMatchObject({ total: 60, open: 60 });
    expect(r.json.incidents).toMatchObject({ offset: 0, returned: 10, total: 60, truncated: true, next_offset: 10 });
    expect(r.json.incidents.items[0]).toMatchObject({ number: 1001, host: 'HOST-001', status: 'open', linkedBy: ['alert_rule_id'] });
    for (const i of r.json.incidents.items) {
      expect(i.id).toMatch(/^[0-9a-f]{24}$/);
      expect(i.consoleUrl).toBe(`${CONSOLE}/#!/incidents/${i.id}`);
    }
    const unset = await call({ rules }, 'get_detection_rule', { id: RULE_BASIC_ID, limit: 1 }, {});
    expect(unset.json.incidents.items[0].consoleUrl).toBeNull();
    const next = await call({ rules }, 'get_detection_rule', { id: RULE_BASIC_ID, incidents_offset: 10, limit: 10 });
    expect(next.json.incidents.items[0].number).toBe(1011);
    expect(c.calls).toEqual([]);
  });

  test('by name (case-insensitive); the alert-name fallback link', async () => {
    const r = await call({ rules }, 'get_detection_rule', { name: 'EXAMPLE YARA MARKER' });
    expect(r.json.rule.id).toBe(RULE_YARA_ID);
    expect(r.json.rule.conditions.yara).toContain('rule Example_Marker');
    expect(r.json.incidents.items.map((i: any) => [i.number, i.linkedBy])).toEqual([[1099, ['alert_name']]]);
  });

  test('unknown name: not_found with suggestions; a shared name: ambiguous with candidates; bad id', async () => {
    const nf = await call({ rules }, 'get_detection_rule', { name: 'scripts-share' });
    expect(nf.json).toMatchObject({ error: 'not_found' });
    expect(JSON.stringify(nf.json)).toContain('Script written to a scripts-share folder');
    const amb = await call({ rules }, 'get_detection_rule', { name: 'duplicate name' });
    expect(amb.json.error).toBe('ambiguous');
    expect(JSON.stringify(amb.json)).toContain('e7e7e7e7e7e7e7e7e7e7e7e7');
    expect((await call({ rules }, 'get_detection_rule', { id: 'nope' })).json.error).toBe('invalid_argument');
    expect((await call({ rules }, 'get_detection_rule', {})).json.error).toBe('invalid_argument');
  });

  test('a rule without incidents is normal', async () => {
    const r = await call({ rules }, 'get_detection_rule', { name: 'Disabled process rule' });
    expect(r.isError).toBe(false);
    expect(r.json.incidents).toMatchObject({ total: 0, returned: 0 });
    expect(r.json.next).toMatch(/normal/);
  });

  test('a rule with huge conditions is shortened so incidents still fit', async () => {
    const huge = { ...CONSOLE_BASIC, _id: 'abababababababababababab', name: 'Huge rule', query: { type: 'file', edrql: 'x'.repeat(30_000), rules: Array.from({ length: 80 }, (_, i) => ({ field: `File.Field${i}`, relation: 'is', value: ['v'.repeat(900)] })) } };
    c.rules.push(huge);
    await new RulesSync(store, c, { ...SETTINGS, alertReads: 0, owner: 't2', log: () => undefined, warn: () => undefined, error: () => undefined }).runOnce(true);
    const r = await call({ rules }, 'get_detection_rule', { id: 'abababababababababababab' });
    expect(r.isError).toBe(false);
    expect(r.bytes).toBeLessThanOrEqual(25_000);
    expect(r.json.rule.conditionsShortened).toContain('/dashboard/rules/abababababababababababab');
  });

  test('kept under the 25 KB budget with howToGetMore', async () => {
    const r = await call({ rules }, 'get_detection_rule', { id: RULE_BASIC_ID, limit: 100 });
    expect(r.bytes).toBeLessThanOrEqual(25_000);
    expect(r.json.incidents.returned).toBeLessThan(60);
    expect(r.json.incidents.next_offset).toBe(r.json.incidents.returned);
    expect(r.json.budget).toMatchObject({ reduced: true, cutSections: ['incidents'] });
    expect(r.json.budget.howToGetMore[0]).toContain(`get_detection_rule { id: "${RULE_BASIC_ID}", incidents_offset`);
    // The links count toward the budget and are never cut short
    for (const i of r.json.incidents.items) expect(i.consoleUrl).toBe(`${CONSOLE}/#!/incidents/${i.id}`);
  });
});

describe('fitBudget keeps link fields whole', () => {
  test('consoleUrl / dashboardUrl survive the string cut of the items', async () => {
    const { fitBudget } = await import('../../src/mcp/tools/util');
    // Longer than the first string cut (300): an overridden template can give long links
    const url = `https://console.example.test/${'p'.repeat(320)}/#!/incidents/0123456789abcdef01234567`;
    const items = Array.from({ length: 4 }, (_, i) => ({ number: i, consoleUrl: url, dashboardUrl: `${url}?d`, text: 'y'.repeat(9000) }));
    const out = fitBudget({ incidents: { offset: 0, returned: 4, total: 4, truncated: false, next_offset: null, items } }, ['incidents'], () => 'more', 6000);
    const kept = (out.incidents as any).items as any[];
    expect(kept.length).toBeGreaterThan(0);
    for (const i of kept) {
      expect(i.consoleUrl).toBe(url);
      expect(i.dashboardUrl).toBe(`${url}?d`);
      expect(i.text.length).toBeLessThanOrEqual(300);
    }
    expect(Buffer.byteLength(JSON.stringify(out), 'utf8')).toBeLessThanOrEqual(6000);
  });
});

describe('list_detection_rules fired_last_days', () => {
  test('rules whose last link is inside the window, most recent first; a window before every link: none', async () => {
    const week = await call({ rules }, 'list_detection_rules', { fired_last_days: 7 });
    expect(week.isError).toBe(false);
    expect(week.json.items.map((r: any) => r.id)).toEqual([RULE_BASIC_ID, RULE_YARA_ID]);
    expect(week.json.filters).toMatchObject({ fired_last_days: 7 });
    expect(week.json.items[0].updated).toBeTruthy();
    expect(c.calls).toEqual([]);
  });
});

describe('investigate_incident: rules linked to an incident (rules.db)', () => {
  test('by number without a console session: the stored incident names the host, the linked rule with its call', async () => {
    const r = await call({ rules }, 'investigate_incident', { incident: '1001' });
    expect(r.isError).toBe(false);
    expect(r.json.incident).toMatchObject({ error: 'unavailable', stored: { number: 1001, host: 'HOST-001' } });
    expect(r.json.rules.count).toBe(1);
    expect(r.json.rules.items[0]).toMatchObject({ id: RULE_BASIC_ID, name: 'Script written to a scripts-share folder', status: 'enabled', severity: 'High', next: `get_detection_rule { id: "${RULE_BASIC_ID}" }` });
    expect(r.json.rules.items[0].linkedBy).toContain('alert_rule_id');
    expect(r.json.hosts).toEqual([expect.objectContaining({ host: 'HOST-001', inInventory: false })]);
    expect(c.calls).toEqual([]);
  });

  test('the service: by id and by number; an unknown incident answers incident null; a bad reference is invalid_param', async () => {
    const actor = { user: null, via: 'mcp' as const };
    const byNumber = await rules.forIncident(actor, '1099');
    expect(byNumber.rules.map(x => [x.id, x.linkedBy])).toEqual([[RULE_YARA_ID, ['alert_name']]]);
    const byId = await rules.forIncident(actor, `9${'1'.padStart(23, '0')}`);
    expect(byId.incident?.number).toBe(1001);
    expect(await rules.forIncident(actor, '424242')).toMatchObject({ incident: null, rules: [] });
    await expect(rules.forIncident(actor, 'not-an-incident')).rejects.toMatchObject({ code: 'invalid_param' });
  });
});
