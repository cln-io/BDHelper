/**
 * Console tasks page: /dashboard/api/tasks over a mocked console (rows, filters, 503 / 502 / 400 answers each logged,
 * user group gate), the page path (PAGE_ROUTE), the router (app.js), the navbar entry, and tasks.js URL state
 * (days / status / type / owner in the query string, restored) evaluated without a DOM. Read-only: no write method
 * name appears in the page or the route. Example values only.
 */
import fs from 'fs';
import path from 'path';
import express from 'express';
import request from 'supertest';
import { createTasksRouter } from '../../src/dashboard/tasks-routes';
import { ConsoleTasksService } from '../../src/services/console-tasks';
import { PAGE_ROUTE } from '../../src/dashboard/index';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const read = (f: string): string => fs.readFileSync(path.join(PUB, f), 'utf8');
const USER = { 'X-Authentik-Username': 'alice', 'X-Authentik-Uid': 'u-alice', 'X-Authentik-Groups': 'edr-analysts' };
const NOW = Date.parse('2026-12-10T18:40:00Z');

let logs: string[];
const spies: jest.SpyInstance[] = [];
beforeEach(() => {
  logs = [];
  for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); }));
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const row = (i: number, over: Record<string, unknown> = {}) => ({
  _id: `0123456789abcdef0123${String(i).padStart(4, '0')}`, taskName: 'Isolate endpoint 2026-12-10', type: 1281, status: 0, progress: 0,
  startDate: '2026-12-10T19:32:03', ownerUserName: 'analyst@example.org', targets: [], targetsCount: 1, hasFailedTasks: false, ...over,
});

const SUB = {
  _id: 'fedcba9876543210fedc0001', companies: [{ id: 'abcdef0123456789abcdef01', name: 'Example Org' }], ownerUserName: 'analyst@example.org', progress: 0, recordSource: 3,
  specifics: { errorMessageParams: { meta: {}, code: 0, credentials: [] }, errorMessage: null, errorCode: null }, startDate: '2026-12-10T19:40:00', status: 0,
  targets: [{ protectedEntityId: 'aaaabbbbccccddddeeeeffff', type: 260, name: 'WS-EXAMPLE-01' }], targetsCount: 1, taskName: 'Remove endpoint from isolation 2026-12-10(sub-task)', type: 1282,
};

function appWith(call: (d: any) => Promise<unknown>, why: string | null = null, callSubTasks: ((d: any) => Promise<unknown>) | null = null) {
  const svc = new ConsoleTasksService({ call, callSubTasks, zone: 'Europe/Amsterdam', now: () => NOW });
  const app = express();
  app.use('/dashboard/api/tasks', createTasksRouter({ service: svc, unavailableReason: () => why, baseUrl: () => 'https://console.example.test' }));
  return app;
}

describe('/dashboard/api/tasks', () => {
  test('lists the tasks with anyPending, notes and the console link', async () => {
    const call = jest.fn(async () => ({ result: { success: true, total: 2, data: [row(1), row(2, { status: 3, progress: 1 })] } }));
    const res = await request(appWith(call)).get('/dashboard/api/tasks?days=14').set(USER);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ total: 2, days: 14, anyPending: true, consoleUrl: 'https://console.example.test/#!/tasks' });
    expect(res.body.tasks[1].statusText).toBe('Finished (1/1)');
    expect(res.body.notes.target).toMatch(/target hosts/);
    expect(res.headers['cache-control']).toBe('no-store');
    const status = await request(appWith(call)).get('/dashboard/api/tasks?status=finished').set(USER);
    expect(status.body).toMatchObject({ total: 1, anyPending: false });
  });

  test('one task: its subtasks (target hosts) through the captured readSubTasks body, with the parent row', async () => {
    const parentId = '0123456789abcdef01230001';
    const sub = jest.fn(async () => ({ result: { data: [SUB], total: 1 } }));
    const call = jest.fn(async () => ({ result: { success: true, total: 1, data: [row(1, { type: 1283, taskName: 'Remove endpoint from isolation 2026-12-10' })] } }));
    const res = await request(appWith(call, null, sub)).get(`/dashboard/api/tasks/${parentId}`).set(USER);
    expect(res.status).toBe(200);
    expect(sub).toHaveBeenCalledWith({ page: 1, limit: 100, filter: [], sort: 'companies.name', dir: 'DESC', internalId: parentId });
    expect(res.body.task).toMatchObject({ id: parentId, type: 'Remove from isolation' });
    expect(res.body.subtasks[0]).toMatchObject({ host: 'WS-EXAMPLE-01', protectedEntityId: 'aaaabbbbccccddddeeeeffff', status: 'pending', statusText: 'Pending (0/1)', error: null, typeCode: 1282 });
    expect(JSON.stringify(res.body.subtasks)).not.toContain('Example Org');
    const bad = await request(appWith(call, null, sub)).get('/dashboard/api/tasks/nothex').set(USER);
    expect(bad.status).toBe(400);
  });

  test('no console session: 503 with the reason, logged, no console call', async () => {
    const call = jest.fn();
    const res = await request(appWith(call, 'the console login is still running')).get('/dashboard/api/tasks').set(USER);
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: 'console_unavailable', message: 'the console login is still running' });
    expect(call).not.toHaveBeenCalled();
    expect(logs.join('\n')).toMatch(/\[tasks\] GET \/dashboard\/api\/tasks -> 503 console_unavailable/);
  });

  test('a console answer that is not a list: 502, logged', async () => {
    const res = await request(appWith(async () => ({ type: 'exception', message: 'boom' }))).get('/dashboard/api/tasks').set(USER);
    expect(res.status).toBe(502);
    expect(res.body.error).toBe('console_error');
    expect(logs.join('\n')).toMatch(/502 console_error/);
  });

  test('a bad status: 400, logged', async () => {
    const res = await request(appWith(jest.fn())).get('/dashboard/api/tasks?status=deleted').set(USER);
    expect(res.status).toBe(400);
    expect(logs.join('\n')).toMatch(/400 invalid_argument/);
  });

  test('outside the dashboard user group: refused', async () => {
    const prev = process.env.DASHBOARD_USER_GROUP;
    process.env.DASHBOARD_USER_GROUP = 'edr-analysts';
    try {
      const res = await request(appWith(jest.fn())).get('/dashboard/api/tasks').set({ ...USER, 'X-Authentik-Groups': 'someone-else' });
      expect(res.status).toBe(403);
    } finally {
      if (prev === undefined) delete process.env.DASHBOARD_USER_GROUP; else process.env.DASHBOARD_USER_GROUP = prev;
    }
  });
});

describe('matched bdhelper actions follow the /dashboard/actions visibility rule', () => {
  const action = {
    id: '11111111-1111-4111-8111-111111111111', type: 'endpoint_isolate', status: 'done' as const,
    target: { kind: 'endpoint' as const, id: 'cccccccccccccccccccccccc', label: 'WS-EXAMPLE-01', consoleUrl: null }, params: {}, changes: [], reason: null,
    proposer: { username: 'alice', name: null, uid: 'u-alice' }, createdAt: '2026-12-10T18:20:00.000Z', expiresAt: '2026-12-10T19:20:00.000Z',
    approver: { username: 'bob', uid: 'u-bob' }, decidedAt: '2026-12-10T18:31:30.000Z', finishedAt: null, result: null, error: null,
  };
  function appMatching() {
    const svc = new ConsoleTasksService({ call: async () => ({ result: { total: 1, data: [row(1)] } }), zone: 'Europe/Amsterdam', now: () => NOW, approvedActions: async () => [action] });
    const app = express();
    app.use('/dashboard/api/tasks', createTasksRouter({ service: svc, unavailableReason: () => null, baseUrl: () => '' }));
    return app;
  }

  test('owner: proposer, approver and link', async () => {
    const res = await request(appMatching()).get('/dashboard/api/tasks').set(USER);
    expect(res.body.tasks[0].matchedAction).toMatchObject({ proposer: 'alice', approver: 'bob', dashboardUrl: '/dashboard/actions/11111111-1111-4111-8111-111111111111' });
  });

  test('another user: only viaBdhelper', async () => {
    const res = await request(appMatching()).get('/dashboard/api/tasks').set({ ...USER, 'X-Authentik-Username': 'carol', 'X-Authentik-Uid': 'u-carol' });
    expect(Object.keys(res.body.tasks[0].matchedAction).sort()).toEqual(['matchedBy', 'note', 'viaBdhelper']);
    expect(JSON.stringify(res.body)).not.toMatch(/11111111-1111|"alice"|"bob"/);
  });

  test('a named admin: everything', async () => {
    const res = await request(appMatching()).get('/dashboard/api/tasks').set({ 'X-Authentik-Username': 'root', 'X-Authentik-Uid': 'u-root', 'X-Authentik-Groups': 'edr-analysts|edr-admins' });
    expect(res.body.tasks[0].matchedAction).toMatchObject({ proposer: 'alice' });
  });
});

describe('Console tasks page front-end', () => {
  const app = read('app.js');
  const tasks = read('tasks.js');

  function loadRouter() {
    const start = app.indexOf('  var REQ_ID = ');
    const end = app.indexOf('  function currentRoute()');
    return new Function('console', "var BASE = '/dashboard/';\n" + app.slice(start, end)
      + '\nreturn { parseRoute: parseRoute, routePath: routePath, isRoutePath: isRoutePath };')(console) as {
      parseRoute: (p: string) => Record<string, unknown>; routePath: (r: Record<string, unknown>) => string; isRoutePath: (p: string) => boolean;
    };
  }

  function loadTasksUrl(search: string, pathname = '/dashboard/tasks') {
    const win: Record<string, unknown> = { location: { pathname, search }, addEventListener: () => undefined };
    new Function('window', 'document', 'history', 'console', 'setTimeout', 'clearTimeout', 'URLSearchParams', tasks)(win, {}, {}, console, setTimeout, clearTimeout, URLSearchParams);
    return win.EdrTasks as { _readUrl: () => Record<string, string>; _listQs: (v: Record<string, string>) => string; _consoleDate: (s: string) => string };
  }

  test('the server serves the page path; the router knows it', () => {
    expect(PAGE_ROUTE.test('/dashboard/tasks')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tasks/')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tasks/x')).toBe(false);
    expect(PAGE_ROUTE.test('/dashboard/tasks/0123456789abcdef01230001/x')).toBe(false);
    const r = loadRouter();
    expect(r.parseRoute('/dashboard/tasks')).toEqual({ view: 'tasks', task: null });
    expect(r.parseRoute('/dashboard/tasks/0123456789ABCDEF01230001')).toEqual({ view: 'tasks', task: '0123456789abcdef01230001' });
    expect(r.routePath({ view: 'tasks', task: '0123456789abcdef01230001' })).toBe('/dashboard/tasks/0123456789abcdef01230001');
    expect(PAGE_ROUTE.test('/dashboard/tasks/0123456789abcdef01230001')).toBe(true);
    expect(r.routePath({ view: 'tasks' })).toBe('/dashboard/tasks');
    expect(r.isRoutePath('/dashboard/tasks')).toBe(true);
  });

  test('URL state: filters read from the query string, invalid values dropped, default days left out', () => {
    const t = loadTasksUrl('?days=14&status=pending&type=isolate&owner=alice');
    expect(t._readUrl()).toEqual({ days: '14', status: 'pending', type: 'isolate', owner: 'alice', task: null });
    expect(loadTasksUrl('', '/dashboard/tasks/0123456789ABCDEF01230001')._readUrl().task).toBe('0123456789abcdef01230001');
    expect(t._listQs({ days: '14', status: 'pending', type: 'isolate', owner: 'alice' })).toBe('days=14&status=pending&type=isolate&owner=alice');
    expect(t._listQs({ days: '7', status: '', type: '', owner: '' })).toBe('');
    expect(loadTasksUrl('?days=999&status=deleted')._readUrl()).toEqual({ days: '', status: '', type: '', owner: '', task: null });
    expect(t._consoleDate('2026-12-10T19:32:03')).toBe('10/12/2026, 19:32');
  });

  test('navbar entry, page container, script; read-only page, text via textContent', () => {
    expect(read('components/edr-navbar.js')).toMatch(/id: 'tasks', label: 'Console tasks'.*href: '\/dashboard\/tasks'.*paths: \['\/dashboard\/tasks', '\/dashboard\/tasks\/:id'\]/);
    expect(read('index.html')).toMatch(/<div id="tasks-page"[^>]*hidden><\/div>/);
    expect(read('index.html')).toMatch(/<script src="\/dashboard\/tasks\.js" defer><\/script>/);
    expect(tasks).not.toMatch(/innerHTML/);
    expect(tasks).not.toMatch(/removeRecords|createTasks|restartTask/i);
    expect(tasks).toMatch(/console\.error\('\[tasks\] list failed/);
  });
});
