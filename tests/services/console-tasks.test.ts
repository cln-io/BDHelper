/**
 * src/services/console-tasks.ts over a mocked console (no live call): the exact captured Tasks.readRecords body
 * (page / limit 100 / startDate[min] / startDate[max] / sort / dir, never another method), the widened offset-less
 * window, paging and the 5-page cap, exceptions, the row shape (verified labels 1281 / 1283, "type <n>" plus derived
 * typeFromName otherwise, status words with progress, presumably-failed flag, service account, hidden characters
 * stripped), local filters, the short cache and shared read, and matching with approved bdhelper actions (by code /
 * derived name and time, each used once, never on rejected or unapproved ones). Example values only.
 */
import {
  ConsoleTasksError, ConsoleTasksService, labelFromTaskName, matchActions, taskRow, tasksRequest, tasksWindow, TASKS_MAX_PAGES,
} from '../../src/services/console-tasks';
import { buildConsoleTasksUrl } from '../../src/services/console-links';
import type { PendingAction } from '../../src/actions/types';

const ZONE = 'Europe/Amsterdam';
// 2026-12-10T18:40:00Z = 19:40 in Amsterdam
const NOW = Date.parse('2026-12-10T18:40:00Z');

const row = (i: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(i).padStart(4, '0')}`, taskName: 'Isolate endpoint 2026-12-10', type: 1281, status: 0, progress: 0,
  startDate: '2026-12-10T19:32:03', ownerId: '89abcdef0123456789abcdef', ownerUserName: 'analyst@example.org',
  companies: [{ id: 'abcdef0123456789abcdef01', name: 'Example Org' }], specifics: { company: { id: 'abcdef0123456789abcdef01', name: 'Example Org' }, isolate: true },
  targets: [], targetsCount: 1, hasContainers: false, hasFailedTasks: false, recordSource: 3, ...over,
});

function consoleWith(rows: unknown[], total: number | null = rows.length) {
  const bodies: any[] = [];
  const call = jest.fn(async (data: Record<string, unknown>) => {
    bodies.push(JSON.parse(JSON.stringify(data)));
    const p = data.page as number;
    return { result: { success: true, ...(total !== null ? { total } : {}), data: rows.slice((p - 1) * 100, p * 100) } };
  });
  return { call, bodies };
}

const quiet = { info: () => undefined, warn: () => undefined };

const action = (over: Partial<PendingAction>): PendingAction => ({
  id: '11111111-1111-4111-8111-111111111111', type: 'endpoint_isolate', status: 'done',
  target: { kind: 'endpoint', id: 'cccccccccccccccccccccccc', label: 'WS-EXAMPLE-01', consoleUrl: null }, params: {}, changes: [], reason: null,
  proposer: { username: 'alice', name: null, uid: 'u-alice' }, createdAt: '2026-12-10T18:20:00.000Z', expiresAt: '2026-12-10T19:20:00.000Z',
  // 18:31:30Z = 19:31:30 Amsterdam: the task at 19:32:03 started 33 s later
  approver: { username: 'bob', uid: 'u-bob' }, decidedAt: '2026-12-10T18:31:30.000Z', finishedAt: '2026-12-10T18:31:31.000Z',
  result: null, error: null, ...over,
});

describe('request and window', () => {
  test('the body is exactly the captured one', () => {
    expect(tasksRequest(2, { min: '2026-12-02T00:00:00', max: '2026-12-11T23:59:59' })).toEqual({
      page: 2, limit: 100,
      filter: [{ property: 'startDate[min]', value: '2026-12-02T00:00:00' }, { property: 'startDate[max]', value: '2026-12-11T23:59:59' }],
      sort: 'startDate', dir: 'DESC',
    });
  });

  test('the window is offset-less and one day wider on each side', () => {
    expect(tasksWindow(7, NOW, ZONE)).toEqual({ min: '2026-12-02T00:00:00', max: '2026-12-11T23:59:59' });
    // 23:30Z on the 10th is already the 11th in Amsterdam
    expect(tasksWindow(1, Date.parse('2026-12-10T23:30:00Z'), ZONE)).toEqual({ min: '2026-12-09T00:00:00', max: '2026-12-12T23:59:59' });
  });

  test('console link: the static #!/tasks route on the console origin', () => {
    expect(buildConsoleTasksUrl({ baseUrl: 'https://console.example.test/path' })).toBe('https://console.example.test/#!/tasks');
    expect(buildConsoleTasksUrl({ baseUrl: '' })).toBeNull();
    expect(buildConsoleTasksUrl({ baseUrl: 'ftp://x' })).toBeNull();
  });
});

describe('rows', () => {
  test('captured isolate row: verified label, status text with progress, safe specifics only, no target host', () => {
    const r = taskRow(row(1), null);
    expect(r).toMatchObject({
      name: 'Isolate endpoint 2026-12-10', type: 'Isolate endpoint', typeCode: 1281, typeLabelSource: 'verified', typeFromName: null,
      status: 'pending', statusText: 'Pending (0/1)', progress: '0/1', startDate: '2026-12-10T19:32:03', owner: 'analyst@example.org',
      ownerIsServiceAccount: false, failed: false, specifics: { isolate: true }, targetHost: null,
    });
    expect(JSON.stringify(r)).not.toContain('Example Org');
    expect(JSON.stringify(r)).not.toContain('89abcdef0123456789abcdef');
  });

  test('1283 is Remove from isolation; an uncaptured code is "type <n>" with a derived name, never a guessed label', () => {
    expect(taskRow(row(1, { type: 1283, taskName: 'Remove endpoint from isolation 2026-12-10' }), null)).toMatchObject({ type: 'Remove from isolation', typeLabelSource: 'verified' });
    expect(taskRow(row(1, { type: 9999, taskName: 'Kill process 2026-12-10' }), null)).toMatchObject({ type: 'type 9999', typeLabelSource: 'unknown', typeFromName: 'Kill process' });
    expect(labelFromTaskName('Suspend endpoint protection 2026-12-10 14:05')).toBe('Suspend endpoint protection');
    expect(labelFromTaskName(null)).toBeNull();
  });

  test('status words and unknown codes', () => {
    expect(taskRow(row(1, { status: 1 }), null).statusText).toBe('In Progress (0/1)');
    expect(taskRow(row(1, { status: 3, progress: 1, hasFailedTasks: true }), null)).toMatchObject({ status: 'finished', statusText: 'Finished (1/1)', failed: true });
    expect(taskRow(row(1, { status: 2 }), null)).toMatchObject({ status: 'code 2', statusText: 'code 2 (0/1)' });
  });

  test('the service account is named as such; hidden characters are stripped', () => {
    expect(taskRow(row(1, { ownerUserName: 'Svc@Example.org' }), 'svc@example.org')).toMatchObject({ owner: 'bdhelper service account', ownerIsServiceAccount: true });
    expect(taskRow(row(1, { taskName: 'Isolate​ endpoint‮ 2026-12-10' }), null).name).toBe('Isolate endpoint 2026-12-10');
  });
});

describe('ConsoleTasksService', () => {
  test('one page, only Tasks.readRecords bodies, filters applied locally, logged', async () => {
    const c = consoleWith([row(1), row(2, { status: 3, progress: 1, type: 9999, taskName: 'Kill process 2026-12-10', ownerUserName: 'other@example.org' })]);
    const lines: string[] = [];
    const s = new ConsoleTasksService({ call: c.call, zone: ZONE, now: () => NOW, log: { info: l => lines.push(l), warn: l => lines.push(l) } });
    const all = await s.list({ days: 7 });
    expect(c.bodies).toEqual([tasksRequest(1, { min: '2026-12-02T00:00:00', max: '2026-12-11T23:59:59' })]);
    expect(all).toMatchObject({ read: 2, days: 7, scan: { complete: true, consoleTotal: 2, pages: 1 } });
    expect((await s.list({ days: 7, status: 'pending' })).rows.map(r => r.type)).toEqual(['Isolate endpoint']);
    expect((await s.list({ days: 7, type: 'kill' })).rows.map(r => r.typeCode)).toEqual([9999]);
    expect((await s.list({ days: 7, owner: 'OTHER' })).rows).toHaveLength(1);
    // Cached: one console call for the four lists
    expect(c.call).toHaveBeenCalledTimes(1);
    expect(lines.join('\n')).toMatch(/Tasks\.readRecords 1 page\(s\), 2 task\(s\) of 2/);
  });

  test('pages until the total, at most 5 pages; a cut list is not complete', async () => {
    const many = Array.from({ length: 650 }, (_, i) => row(i));
    const c = consoleWith(many);
    const out = await new ConsoleTasksService({ call: c.call, zone: ZONE, now: () => NOW, log: quiet }).list({});
    expect(c.call).toHaveBeenCalledTimes(TASKS_MAX_PAGES);
    expect(c.bodies.map(b => b.page)).toEqual([1, 2, 3, 4, 5]);
    expect(out.read).toBe(500);
    expect(out.scan.complete).toBe(false);
    expect(out.scan.problems.join(' ')).toMatch(/only the newest 500/);
  });

  test('concurrent callers share one read; the cache expires; a failed read is not cached', async () => {
    let now = NOW;
    const c = consoleWith([row(1)]);
    const s = new ConsoleTasksService({ call: c.call, zone: ZONE, now: () => now, log: quiet, cacheMs: 1000 });
    await Promise.all([s.list({}), s.list({}), s.list({})]);
    expect(c.call).toHaveBeenCalledTimes(1);
    now += 1500;
    await s.list({});
    expect(c.call).toHaveBeenCalledTimes(2);
    const bad = new ConsoleTasksService({ call: jest.fn().mockResolvedValueOnce({ type: 'exception', message: 'boom' }).mockResolvedValueOnce({ result: { total: 0, data: [] } }), zone: ZONE, now: () => NOW, log: quiet });
    await expect(bad.list({})).rejects.toBeInstanceOf(ConsoleTasksError);
    await expect(bad.list({})).resolves.toMatchObject({ read: 0 });
  });

  test('an answer without a list throws (never read as "no tasks")', async () => {
    const s = new ConsoleTasksService({ call: async () => ({ result: { success: true } }), zone: ZONE, now: () => NOW, log: quiet });
    await expect(s.list({})).rejects.toThrow(/without a task list/);
  });

  test('days are clamped to 1..31', async () => {
    const c = consoleWith([]);
    const s = new ConsoleTasksService({ call: c.call, zone: ZONE, now: () => NOW, log: quiet });
    expect((await s.list({ days: 400 })).days).toBe(31);
    expect((await s.list({ days: 0 })).days).toBe(1);
  });

  test('actions that cannot be read: the list is shown without matches, the problem logged', async () => {
    const warn = jest.fn();
    const s = new ConsoleTasksService({ call: consoleWith([row(1)]).call, zone: ZONE, now: () => NOW, log: { info: () => undefined, warn }, approvedActions: async () => { throw new Error('no table'); } });
    const out = await s.list({});
    expect(out.matched).toBe(0);
    expect(out.matchingProblem).toMatch(/could not be read/);
    expect(warn).toHaveBeenCalled();
  });
});

describe('matching with approved bdhelper actions', () => {
  test('isolate approved 33 s before the task started: matched by time, with proposer and approver', () => {
    const rows = [taskRow(row(1), null)];
    expect(matchActions(rows, [action({})], ZONE, () => true)).toBe(1);
    expect(rows[0].matchedAction).toMatchObject({ proposer: 'alice', approver: 'bob', matchedBy: 'time', dashboardUrl: '/dashboard/actions/11111111-1111-4111-8111-111111111111' });
    expect(rows[0].matchedAction!.note).toMatch(/not certain/);
  });

  test('too late, other type, rejected / pending / failed actions: no match', () => {
    const rows = () => [taskRow(row(1), null)];
    const r1 = rows(); matchActions(r1, [action({ decidedAt: '2026-12-10T18:20:00.000Z' })], ZONE, () => true); expect(r1[0].matchedAction).toBeUndefined();
    const r2 = rows(); matchActions(r2, [action({ type: 'process_kill' })], ZONE, () => true); expect(r2[0].matchedAction).toBeUndefined();
    for (const status of ['rejected', 'pending', 'failed', 'expired'] as const) {
      const r = rows(); matchActions(r, [action({ status })], ZONE, () => true); expect(r[0].matchedAction).toBeUndefined();
    }
    const r3 = rows(); matchActions(r3, [action({ type: 'incident_note' })], ZONE, () => true); expect(r3[0].matchedAction).toBeUndefined();
  });

  test('kill process (code not captured) matches on the derived name; remove isolation on 1283', () => {
    const kill = [taskRow(row(1, { type: 9999, taskName: 'Kill process 2026-12-10' }), null)];
    expect(matchActions(kill, [action({ type: 'process_kill' })], ZONE, () => true)).toBe(1);
    const restore = [taskRow(row(1, { type: 1283, taskName: 'Remove endpoint from isolation 2026-12-10' }), null)];
    expect(matchActions(restore, [action({ type: 'endpoint_restore' })], ZONE, () => true)).toBe(1);
  });

  test('each action and each task is used once, the closest pair first', () => {
    const rows = [taskRow(row(1, { startDate: '2026-12-10T19:33:20' }), null), taskRow(row(2, { startDate: '2026-12-10T19:31:40' }), null)];
    const a1 = action({});
    const a2 = action({ id: '22222222-2222-4222-8222-222222222222', decidedAt: '2026-12-10T18:33:00.000Z' });
    expect(matchActions(rows, [a1, a2], ZONE, () => true)).toBe(2);
    expect(rows[1].matchedAction!.actionId).toBe(a1.id);
    expect(rows[0].matchedAction!.actionId).toBe(a2.id);
    // One action, two candidate tasks: only the closer one
    const two = [taskRow(row(3, { startDate: '2026-12-10T19:33:00' }), null), taskRow(row(4, { startDate: '2026-12-10T19:31:35' }), null)];
    expect(matchActions(two, [a1], ZONE, () => true)).toBe(1);
    expect(two[1].matchedAction).toBeDefined();
    expect(two[0].matchedAction).toBeUndefined();
  });

  test('a task that started before the approval (beyond clock rounding) never wins over one after it', () => {
    // approval 19:31:30 local: one task 10 s before, one 20 s after
    const rows = [taskRow(row(1, { startDate: '2026-12-10T19:31:20' }), null), taskRow(row(2, { startDate: '2026-12-10T19:31:50' }), null)];
    expect(matchActions(rows, [action({})], ZONE, () => true)).toBe(1);
    expect(rows[0].matchedAction).toBeUndefined();
    expect(rows[1].matchedAction).toBeDefined();
  });

  test('visibility: without mayView (fail closed) or for another user only the flag', () => {
    const r1 = [taskRow(row(1), null)];
    matchActions(r1, [action({})], ZONE);
    expect(r1[0].matchedAction).toEqual({ viaBdhelper: true, matchedBy: 'time', note: expect.any(String) });
    const r2 = [taskRow(row(1), null)];
    matchActions(r2, [action({})], ZONE, () => { throw new Error('boom'); });
    expect(r2[0].matchedAction!.proposer).toBeUndefined();
  });
});

describe('viewer rule in ConsoleTasksService.list (same as /dashboard/actions)', () => {
  const svc = (proposerUid: string) => new ConsoleTasksService({
    call: consoleWith([row(1)]).call, zone: ZONE, now: () => NOW, log: quiet,
    approvedActions: async () => [action({ proposer: { username: 'alice', name: null, uid: proposerUid } })],
  });
  const user = (uid: string, groups: string[] = ['edr-analysts']) => ({ username: uid, name: uid, email: '', groups, uid });

  test('owner sees the details, another user only the flag, a named admin everything, no viewer only the flag', async () => {
    expect((await svc('u-alice').list({ viewer: user('u-alice') })).rows[0].matchedAction).toMatchObject({ proposer: 'alice', approver: 'bob' });
    const other = (await svc('u-alice').list({ viewer: user('u-carol') })).rows[0].matchedAction!;
    expect(other.viaBdhelper).toBe(true);
    expect(other.proposer).toBeUndefined();
    expect(other.actionId).toBeUndefined();
    expect((await svc('u-alice').list({ viewer: user('u-root', ['edr-admins']) })).rows[0].matchedAction).toMatchObject({ proposer: 'alice' });
    expect((await svc('u-alice').list({ viewer: null })).rows[0].matchedAction!.proposer).toBeUndefined();
  });

  test('filters run after matching: filtering out the closest task does not hand its approval to another', async () => {
    const rows = [row(1, { startDate: '2026-12-10T19:31:40', status: 3, progress: 1 }), row(2, { startDate: '2026-12-10T19:33:00' })];
    const s = new ConsoleTasksService({ call: consoleWith(rows).call, zone: ZONE, now: () => NOW, log: quiet, approvedActions: async () => [action({})] });
    const pending = await s.list({ status: 'pending', viewer: user('u-alice', ['edr-admins']) });
    expect(pending.rows).toHaveLength(1);
    expect(pending.rows[0].matchedAction).toBeUndefined();
    expect(pending.matched).toBe(0);
  });
});

describe('completeness, period and errors', () => {
  test('the period asked is cut locally (the console window is wider)', async () => {
    const rows = [row(1), row(2, { startDate: '2026-12-02T23:00:00' }), row(3, { startDate: '2026-12-03T00:00:00' })];
    const out = await new ConsoleTasksService({ call: consoleWith(rows).call, zone: ZONE, now: () => NOW, log: quiet }).list({ days: 7 });
    expect(out.rows.map(r => r.startDate)).toEqual(['2026-12-10T19:32:03', '2026-12-03T00:00:00']);
    expect(out.scan.from).toBe('2026-12-03T00:00:00');
    // Calendar days, not 24-hour steps: 00:30 on 30 March (the day after the DST change) minus one day is 29 March
    const dst = await new ConsoleTasksService({ call: consoleWith([]).call, zone: ZONE, now: () => Date.parse('2026-03-29T22:30:00Z'), log: quiet }).list({ days: 1 });
    expect(dst.scan.from).toBe('2026-03-29T00:00:00');
  });

  test('closest pair first, also when the closer task is a second before the approval (clock rounding)', () => {
    // approval 19:31:30 local: task A 3 s before, task B 1 s after
    const rows = [taskRow(row(1, { startDate: '2026-12-10T19:31:27' }), null), taskRow(row(2, { startDate: '2026-12-10T19:31:31' }), null)];
    matchActions(rows, [action({})], ZONE, () => true);
    expect(rows[1].matchedAction).toBeDefined();
    expect(rows[0].matchedAction).toBeUndefined();
  });

  test('a short page while the console counts more is reported incomplete and logged', async () => {
    const warn = jest.fn();
    const out = await new ConsoleTasksService({ call: consoleWith([row(1)], 120).call, zone: ZONE, now: () => NOW, log: { info: () => undefined, warn } }).list({});
    expect(out.scan.complete).toBe(false);
    expect(out.scan.problems.join(' ')).toMatch(/counts 120 tasks but gave 1/);
    expect(warn).toHaveBeenCalled();
  });

  test('a rejected call (RPCException text) becomes a ConsoleTasksError with hidden characters stripped', async () => {
    const err = Object.assign(new Error('bad‮ request​'), { name: 'RPCException' });
    const s = new ConsoleTasksService({ call: async () => { throw err; }, zone: ZONE, now: () => NOW, log: quiet });
    const e = await s.list({}).catch(x => x);
    expect(e).toBeInstanceOf(ConsoleTasksError);
    expect(e.message).toMatch(/bad request/);
    expect(e.message).not.toMatch(/[​‮]/);
  });
});

describe('subtasks (per-task detail)', () => {
  const sub = (over: Record<string, unknown> = {}) => ({
    _id: 'fedcba9876543210fedc0001', companies: [{ id: 'abcdef0123456789abcdef01', name: 'Example Org' }], ownerUserName: 'analyst@example.org', progress: 0,
    specifics: { errorMessageParams: { meta: {}, code: 0, credentials: [] }, errorMessage: null, errorCode: null }, startDate: '2026-12-10T19:40:00', status: 0,
    targets: [{ protectedEntityId: 'AAAABBBBCCCCDDDDEEEEFFFF', type: 260, name: 'WS-EXAMPLE-01' }], targetsCount: 1, taskName: 'Remove endpoint from isolation 2026-12-10(sub-task)', type: 1282, ...over,
  });

  test('the captured body, the host, its status and error; cached; bad ids refused before any call', async () => {
    const bodies: any[] = [];
    const callSubTasks = jest.fn(async (d: any) => { bodies.push(d); return { result: { data: [sub(), sub({ _id: 'fedcba9876543210fedc0002', status: 3, progress: 1, specifics: { errorMessage: 'The endpoint​ is offline', errorCode: 'E42' } })], total: 2 } }; });
    const s = new ConsoleTasksService({ call: jest.fn(), callSubTasks, zone: ZONE, now: () => NOW, log: quiet });
    const out = await s.subTasks('0123456789ABCDEF01230001');
    expect(bodies).toEqual([{ page: 1, limit: 100, filter: [], sort: 'companies.name', dir: 'DESC', internalId: '0123456789abcdef01230001' }]);
    expect(out.complete).toBe(true);
    expect(out.rows[0]).toMatchObject({ host: 'WS-EXAMPLE-01', protectedEntityId: 'aaaabbbbccccddddeeeeffff', status: 'pending', statusText: 'Pending (0/1)', error: null, errorCode: null, typeCode: 1282, moreTargets: 0 });
    expect(out.rows[1]).toMatchObject({ status: 'finished', error: 'The endpoint is offline', errorCode: 'E42' });
    await s.subTasks('0123456789abcdef01230001');
    expect(callSubTasks).toHaveBeenCalledTimes(1);
    await expect(s.subTasks('nope')).rejects.toBeInstanceOf(ConsoleTasksError);
    expect(callSubTasks).toHaveBeenCalledTimes(1);
  });

  test('a host failure in a fresh read is logged once (not again from the cache)', async () => {
    const warn = jest.fn();
    const s = new ConsoleTasksService({
      call: jest.fn(), zone: ZONE, now: () => NOW, log: { info: () => undefined, warn },
      callSubTasks: async () => ({ result: { data: [sub({ status: 3, specifics: { errorMessage: 'Endpoint unreachable', errorCode: 'E7' } })], total: 1 } }),
    });
    await s.subTasks('0123456789abcdef01230001');
    await s.subTasks('0123456789abcdef01230001');
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toMatch(/WS-EXAMPLE-01: Endpoint unreachable \(error code E7\)/);
  });

  test('not wired / exception answers are ConsoleTasksErrors', async () => {
    await expect(new ConsoleTasksService({ call: jest.fn(), log: quiet }).subTasks('0123456789abcdef01230001')).rejects.toThrow(/not wired/);
    const s = new ConsoleTasksService({ call: jest.fn(), callSubTasks: async () => ({ type: 'exception', message: 'x' }), log: quiet });
    await expect(s.subTasks('0123456789abcdef01230001')).rejects.toThrow(/Tasks\.readSubTasks page 1/);
  });
});
