/**
 * list_tasks over a mocked console (never a live call): the shared ConsoleTasksService sends only the captured
 * Tasks.readRecords body; the answer's rows, notes, console / dashboard links, paging, filters, the matched bdhelper
 * action, and the errors (no session = console_unavailable, an exception answer = console_error, logged; no wiring =
 * unavailable). Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, accessClaims, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { ConsoleTasksService } from '../../src/services/console-tasks';
import { ConsoleSessionUnavailableError } from '../../src/client/edr-client';
import type { PendingAction } from '../../src/actions/types';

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
const NOW = Date.parse('2026-12-10T18:40:00Z');
const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };

const row = (i: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(i).padStart(4, '0')}`, taskName: 'Isolate endpoint 2026-12-10', type: 1281, status: 0, progress: 0,
  startDate: '2026-12-10T19:32:03', ownerUserName: 'analyst@example.org', specifics: { isolate: true }, targets: [], targetsCount: 1, hasFailedTasks: false, ...over,
});

function service(rows: unknown[], over: { call?: (d: any) => Promise<unknown>; actions?: PendingAction[] } = {}) {
  const bodies: any[] = [];
  const call = jest.fn(over.call ?? (async (data: any) => { bodies.push(data); return { result: { success: true, total: rows.length, data: rows.slice((data.page - 1) * 100, data.page * 100) } }; }));
  const svc = new ConsoleTasksService({
    call, zone: 'Europe/Amsterdam', now: () => NOW, serviceAccount: () => 'svc@example.org',
    approvedActions: over.actions ? async () => over.actions! : null,
  });
  return { svc, call, bodies };
}

async function run(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>, tok?: string) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: CONSOLE }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_tasks', arguments: args } }, tok ?? token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

test('lists the tasks: captured request only, rows, notes, links', async () => {
  const s = service([row(1), row(2, { status: 3, progress: 1, type: 9999, taskName: 'Kill process 2026-12-10', ownerUserName: 'svc@example.org', hasFailedTasks: true })]);
  const r = await run({ tasks: { service: s.svc, console: gate } }, {});
  expect(r.isError).toBe(false);
  expect(s.bodies).toHaveLength(1);
  expect(Object.keys(s.bodies[0]).sort()).toEqual(['dir', 'filter', 'limit', 'page', 'sort']);
  expect(s.bodies[0]).toMatchObject({ page: 1, limit: 100, sort: 'startDate', dir: 'DESC' });
  expect(s.bodies[0].filter.map((f: any) => f.property)).toEqual(['startDate[min]', 'startDate[max]']);
  expect(r.json.summary).toMatch(/2 task\(s\); 1 pending or in progress/);
  expect(r.json.tasks.items[0]).toMatchObject({ type: 'Isolate endpoint', statusText: 'Pending (0/1)', targetHost: null });
  expect(r.json.tasks.items[1]).toMatchObject({ type: 'type 9999', typeFromName: 'Kill process', statusText: 'Finished (1/1)', failed: true, owner: 'bdhelper service account' });
  expect(r.json.consoleUrl).toBe(`${CONSOLE}/#!/tasks`);
  expect(r.json.targetNote).toMatch(/list_tasks { task/);
  expect(r.json.timesNote).toMatch(/without a UTC offset/);
  expect(r.json.window).toMatchObject({ min: '2026-12-02T00:00:00', max: '2026-12-11T23:59:59' });
  expect(r.json.dashboardUrl).toMatch(/\/dashboard\/tasks$/);
});

test('filters, paging and the dashboard link carry the arguments', async () => {
  const rows = Array.from({ length: 30 }, (_, i) => row(i, { status: i % 2 ? 3 : 0 }));
  const s = service(rows);
  const r = await run({ tasks: { service: s.svc, console: gate } }, { status: 'pending', days: 14, limit: 5, offset: 5 });
  expect(r.json.tasks).toMatchObject({ total: 15, offset: 5, returned: 5, next_offset: 10 });
  expect(r.json.next).toMatch(/offset 10/);
  expect(r.json.dashboardUrl).toMatch(/\/dashboard\/tasks\?days=14&status=pending$/);
});

describe('matchedAction follows the action visibility rule of /dashboard/actions (MCP caller = token sub)', () => {
  // The default token's sub is u-123 (helpers.accessClaims)
  const action = (proposerUid: string): PendingAction => ({
    id: '11111111-1111-4111-8111-111111111111', type: 'endpoint_isolate', status: 'done',
    target: { kind: 'endpoint', id: 'cccccccccccccccccccccccc', label: 'WS-EXAMPLE-01', consoleUrl: null }, params: {}, changes: [], reason: null,
    proposer: { username: 'alice', name: null, uid: proposerUid }, createdAt: '2026-12-10T18:20:00.000Z', expiresAt: '2026-12-10T19:20:00.000Z',
    approver: { username: 'bob', uid: 'u-b' }, decidedAt: '2026-12-10T18:31:30.000Z', finishedAt: null, result: null, error: null,
  });

  test('the owner (same uid) sees proposer, approver and the action link', async () => {
    const s = service([row(1)], { actions: [action('u-123')] });
    const r = await run({ tasks: { service: s.svc, console: gate } }, {});
    expect(r.json.tasks.items[0].matchedAction).toMatchObject({ viaBdhelper: true, proposer: 'alice', approver: 'bob', matchedBy: 'time' });
    expect(r.json.tasks.items[0].matchedAction.dashboardUrl).toMatch(/\/dashboard\/actions\/11111111-1111-4111-8111-111111111111$/);
    expect(r.json.summary).toMatch(/1 likely started by a bdhelper action/);
  });

  test('another user sees only the flag: no proposer, approver, id or link', async () => {
    const s = service([row(1)], { actions: [action('u-someone-else')] });
    const r = await run({ tasks: { service: s.svc, console: gate } }, {});
    const m = r.json.tasks.items[0].matchedAction;
    expect(m).toMatchObject({ viaBdhelper: true, matchedBy: 'time' });
    expect(Object.keys(m).sort()).toEqual(['matchedBy', 'note', 'viaBdhelper']);
    expect(JSON.stringify(r.json)).not.toMatch(/11111111-1111|"alice"|"bob"/);
  });

  test('a dashboard admin sees every match', async () => {
    const admin = await mint(keys.rsa, accessClaims({ sub: 'u-admin', preferred_username: 'root', groups: ['edr-analysts', 'edr-admins'] }));
    const s = service([row(1)], { actions: [action('u-someone-else')] });
    const r = await run({ tasks: { service: s.svc, console: gate } }, {}, admin);
    expect(r.json.tasks.items[0].matchedAction).toMatchObject({ proposer: 'alice', approver: 'bob' });
  });
});

test('no session: console_unavailable without a console call', async () => {
  const s = service([row(1)]);
  const r = await run({ tasks: { service: s.svc, console: { ...gate, isAuthenticated: () => false } } }, {});
  expect(r.isError).toBe(true);
  expect(r.json.error).toBe('console_unavailable');
  expect(s.call).not.toHaveBeenCalled();
});

test('session lost during the read: console_unavailable', async () => {
  const s = service([], { call: async () => { throw new ConsoleSessionUnavailableError(); } });
  const r = await run({ tasks: { service: s.svc, console: gate } }, {});
  expect(r.json.error).toBe('console_unavailable');
});

test('an exception answer is a console_error, logged', async () => {
  const s = service([], { call: async () => ({ type: 'exception', message: 'Internal error' }) });
  const r = await run({ tasks: { service: s.svc, console: gate } }, {});
  expect(r.isError).toBe(true);
  expect(r.json.error).toBe('console_error');
  expect(r.json.message).toMatch(/Tasks\.readRecords page 1/);
  expect(lines.join('\n')).toMatch(/list_tasks/);
});

test('task: its target hosts (subtasks) with status and the host console link', async () => {
  const sub = { _id: 'fedcba9876543210fedc0001', status: 0, progress: 0, targetsCount: 1, startDate: '2026-12-10T19:40:00', type: 1282,
    targets: [{ protectedEntityId: 'aaaabbbbccccddddeeeeffff', type: 260, name: 'WS-EXAMPLE-01' }], specifics: { errorMessage: null, errorCode: null } };
  const subBodies: any[] = [];
  const s = new ConsoleTasksService({
    call: async () => ({ result: { total: 1, data: [row(1)] } }),
    callSubTasks: async (d: any) => { subBodies.push(d); return { result: { data: [sub], total: 1 } }; },
    zone: 'Europe/Amsterdam', now: () => NOW,
  });
  const r = await run({ tasks: { service: s, console: gate } }, { task: '0123456789abcdef01230001' });
  expect(r.isError).toBe(false);
  expect(subBodies[0]).toMatchObject({ internalId: '0123456789abcdef01230001', sort: 'companies.name' });
  expect(r.json.summary).toMatch(/1 target host\(s\): 1 pending/);
  expect(r.json.task).toMatchObject({ id: '0123456789abcdef01230001', type: 'Isolate endpoint' });
  expect(r.json.targets.items[0]).toMatchObject({ host: 'WS-EXAMPLE-01', statusText: 'Pending (0/1)' });
  expect(r.json.targets.items[0].hostConsoleUrl).toBe(`${CONSOLE}/#!/network/endpoint/aaaabbbbccccddddeeeeffff`);
  expect(r.json.dashboardUrl).toMatch(/\/dashboard\/tasks\/0123456789abcdef01230001$/);
});

test('not wired: unavailable', async () => {
  const r = await run({}, {});
  expect(r.json.error).toBe('unavailable');
});
