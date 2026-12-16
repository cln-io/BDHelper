/**
 * /dashboard/api/actions: owner-only views (same not_found for others), approve / reject only as a confirmed
 * same-origin POST (header, JSON body naming the id, no cross-site / cross-origin), never through a GET, one console
 * write per action, and the confirmation page paths. Console calls are mocks only.
 */
import express from 'express';
import request from 'supertest';
import { DashboardStore } from '../../src/dashboard/store';
import { ActionService } from '../../src/actions/service';
import { createActionsRouter } from '../../src/dashboard/actions-routes';
import { writeActionSettings } from '../../src/mcp/config';
import { PAGE_ROUTE } from '../../src/dashboard/index';
import { ACTION_TYPES } from '../../src/actions/registry';
import { errorResponseLogger } from '../../src/server/error-log';

const INC = 'aaaaaaaaaaaaaaaaaaaaaa01';
const as = (username: string, uid: string, groups = 'edr-analysts') => ({ 'X-Authentik-Username': username, 'X-Authentik-Uid': uid, 'X-Authentik-Groups': groups });
const ALICE = as('alice', 'u-alice-1');
const BOB = as('bob', 'u-bob-2');
const utc = (iso: string) => `${iso.slice(0, 19).replace('T', ' ')} UTC`;

let store: DashboardStore;
let svc: ActionService;
let calls: unknown[];
let app: express.Application;
let logs: string[];
const spies: jest.SpyInstance[] = [];

function build(enabled = true) {
  store = new DashboardStore(':memory:');
  calls = [];
  svc = new ActionService({
    store: store.actions,
    settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: enabled ? 'true' : 'false' }),
    audit: (id, type, actor, detail) => store.addEvent(id, type, actor, detail),
    console: { call: async (...a) => { calls.push(a); return { result: { _id: 'bbbbbbbbbbbbbbbbbbbbbb01' } }; } },
  });
  app = express();
  app.use('/dashboard/api/actions', createActionsRouter(svc));
}

async function propose(): Promise<string> {
  const a = await svc.propose({
    type: 'incident_note', target: { kind: 'incident', id: INC, label: 'Incident #4711 (EDR)', consoleUrl: null },
    params: { incidentId: INC, incidentType: 2, number: 4711, text: '<script>alert(1)</script> checked' }, reason: null,
    proposer: { username: 'alice', name: 'Alice', email: '', groups: [], uid: 'u-alice-1' },
  });
  return a.id;
}

const post = (id: string, what: string, headers: Record<string, string>, body: unknown = { id }) =>
  request(app).post(`/dashboard/api/actions/${id}/${what}`).set(headers).set('X-Bdhelper-Confirm', '1').set('Content-Type', 'application/json').send(JSON.stringify(body));

beforeEach(() => {
  logs = [];
  for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); }));
  build();
});
afterEach(async () => {
  while (spies.length) spies.pop()!.mockRestore();
  await store.ready;
  await store.close();
});

test('the owner lists and opens it (the request shown verbatim as data); another user gets the same 404 as an unknown id', async () => {
  const id = await propose();
  const list = await request(app).get('/dashboard/api/actions').set(ALICE);
  expect(list.status).toBe(200);
  expect(list.body.actions.map((a: { id: string }) => a.id)).toEqual([id]);
  const one = await request(app).get(`/dashboard/api/actions/${id}`).set(ALICE);
  expect(one.status).toBe(200);
  expect(one.headers['cache-control']).toBe('no-store');
  expect(one.body.request.data.text).toBe(`[bdhelper MCP · proposed and approved by alice · action ${id.slice(0, 8)} · ${utc(one.body.createdAt)}]\n<script>alert(1)</script> checked`);
  // The page's console text is the request's text
  expect(one.body.consoleText).toBe(one.body.request.data.text);
  const other = await request(app).get(`/dashboard/api/actions/${id}`).set(BOB);
  const unknown = await request(app).get('/dashboard/api/actions/00000000-0000-4000-8000-000000000000').set(BOB);
  expect(other.status).toBe(404);
  expect(other.body).toEqual(unknown.body);
  expect((await request(app).get('/dashboard/api/actions').set(BOB)).body.actions).toEqual([]);
  expect((await post(id, 'approve', BOB)).status).toBe(404);
  expect(calls).toHaveLength(0);
});

test('GET never approves; approve needs the confirmation header, a JSON body naming the id, and same origin', async () => {
  const id = await propose();
  expect((await request(app).get(`/dashboard/api/actions/${id}/approve`).set(ALICE)).status).toBe(404);
  const noHeader = await request(app).post(`/dashboard/api/actions/${id}/approve`).set(ALICE).set('Content-Type', 'application/json').send(JSON.stringify({ id }));
  expect(noHeader.status).toBe(403);
  const form = await request(app).post(`/dashboard/api/actions/${id}/approve`).set(ALICE).set('X-Bdhelper-Confirm', '1').type('form').send({ id });
  expect(form.status).toBe(403);
  expect((await post(id, 'approve', ALICE, { id: 'other' })).status).toBe(403);
  expect((await post(id, 'approve', { ...ALICE, 'Sec-Fetch-Site': 'cross-site' })).status).toBe(403);
  expect((await post(id, 'approve', { ...ALICE, 'Sec-Fetch-Site': 'same-site' })).status).toBe(403);
  expect((await post(id, 'approve', { ...ALICE, Origin: 'https://evil.example.test' })).status).toBe(403);
  expect(calls).toHaveLength(0);
  expect(logs.some(l => l.includes('[actions]') && l.includes('refused: missing confirmation header'))).toBe(true);
  expect((await request(app).get(`/dashboard/api/actions/${id}`).set(ALICE)).body.status).toBe('pending');
});

test('approve once: done, one console write; again = 409; reject after = 409', async () => {
  const id = await propose();
  const before = (await request(app).get(`/dashboard/api/actions/${id}`).set(ALICE)).body;
  // Without the digest of the shown request: refused, nothing sent
  const blind = await post(id, 'approve', { ...ALICE, 'Sec-Fetch-Site': 'same-origin' });
  expect(blind.status).toBe(409);
  expect(blind.body.error).toBe('preview_changed');
  expect(calls).toHaveLength(0);
  const r = await post(id, 'approve', { ...ALICE, 'Sec-Fetch-Site': 'same-origin' }, { id, shown: before.requestSha256 });
  expect(r.status).toBe(200);
  expect(r.body).toMatchObject({ status: 'done', approver: { username: 'alice' } });
  // Shown equals sent: the text the page showed before approval is the text the console got
  expect((calls[0] as unknown[])[3]).toEqual(before.request.data);
  expect(((calls[0] as unknown[])[3] as { text: string }).text).toBe(before.consoleText);
  const a = await store.actions.get(id);
  expect(calls).toEqual([['CCORE', 'EdrNotes', 'createNote', { text: `[bdhelper MCP · proposed and approved by alice · action ${id.slice(0, 8)} · ${utc(a!.createdAt)}]\n<script>alert(1)</script> checked`, incidentId: INC }]]);
  const again = await post(id, 'approve', ALICE);
  expect(again.status).toBe(409);
  expect(again.body.error).toBe('already_decided');
  expect((await post(id, 'reject', ALICE)).status).toBe(409);
  expect(calls).toHaveLength(1);
  const audit = await store.listEvents(`action:${id}`);
  expect(audit.map(e => e.detail!.phase)).toEqual(['proposed', 'approved', 'done']);
});

test('an admin approves another user\'s; direct access (no Authentik headers) sees nothing and cannot approve', async () => {
  const id = await propose();
  expect((await request(app).get('/dashboard/api/actions')).status).toBe(401);
  expect((await request(app).get(`/dashboard/api/actions/${id}`)).status).toBe(404);
  const anon = await post(id, 'approve', {});
  expect(anon.status).toBe(404);
  const carol = as('carol', 'u-carol-3', 'edr-admins');
  const shown = (await request(app).get(`/dashboard/api/actions/${id}`).set(carol)).body.requestSha256;
  const r = await post(id, 'approve', carol, { id, shown });
  expect(r.status).toBe(200);
  expect(r.body.approver.username).toBe('carol');
});

test('reject: nothing sent', async () => {
  const id = await propose();
  const r = await post(id, 'reject', ALICE);
  expect(r.status).toBe(200);
  expect(r.body.status).toBe('rejected');
  expect(calls).toHaveLength(0);
});

test('off: 404 disabled everywhere', async () => {
  await store.ready;
  await store.close();
  build(false);
  const r = await request(app).get('/dashboard/api/actions').set(ALICE);
  expect(r.status).toBe(404);
  expect(r.body.error).toBe('disabled');
});

test('off: the disabled answer is an expected state (console line, no error-log record); a real 404 is still recorded', async () => {
  const recorded: Array<{ status?: number; message: string }> = [];
  const warns: string[] = [];
  const withLog = (enabled: boolean) => {
    build(enabled);
    const a = express();
    a.use(errorResponseLogger({ record: ev => recorded.push({ status: ev.status, message: ev.message }), warn: l => warns.push(l), error: l => warns.push(l), quiet: fn => fn() }));
    a.use('/dashboard/api/actions', createActionsRouter(svc));
    return a;
  };
  await store.ready;
  await store.close();
  const off = withLog(false);
  expect((await request(off).get('/dashboard/api/actions?status=pending').set(ALICE)).status).toBe(404);
  expect(recorded).toEqual([]);
  expect(warns).toEqual([expect.stringContaining('[http] 404 GET /dashboard/api/actions by alice: disabled')]);
  await store.ready;
  await store.close();
  const on = withLog(true);
  expect((await request(on).get('/dashboard/api/actions/11111111-1111-4111-8111-111111111111').set(ALICE)).status).toBe(404);
  expect(recorded).toHaveLength(1);
});

test('page paths: /dashboard/actions and /dashboard/actions/<uuid> are dashboard views, nothing else under it', () => {
  expect(PAGE_ROUTE.test('/dashboard/actions')).toBe(true);
  expect(PAGE_ROUTE.test('/dashboard/actions/11111111-1111-4111-8111-111111111111')).toBe(true);
  expect(PAGE_ROUTE.test('/dashboard/actions/<x>')).toBe(false);
  expect(PAGE_ROUTE.test('/dashboard/actions/11111111-1111-4111-8111-111111111111/approve')).toBe(false);
});

test('response action (test-only enabled copy): the typed host name travels in the approve body; a mismatch is 400, nothing sent', async () => {
  const types = ACTION_TYPES.map(t => (t.group === 'response' ? { ...t, availability: { enabled: true as const, evidence: 'test fixture only' } } : t));
  await store.ready;
  await store.close();
  store = new DashboardStore(':memory:');
  calls = [];
  svc = new ActionService({
    store: store.actions, settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true', MCP_RESPONSE_ACTIONS_ENABLED: 'true' }),
    audit: (id, type, actor, detail) => store.addEvent(id, type, actor, detail), types,
    console: { call: async (...a) => { calls.push(a); return { result: { success: true, data: {} } }; } },
  });
  app = express();
  app.use('/dashboard/api/actions', createActionsRouter(svc));
  const EP = 'cccccccccccccccccccccc01';
  const a = await svc.propose({
    type: 'endpoint_isolate', target: { kind: 'endpoint', id: EP, label: 'WS-TEST-01', consoleUrl: 'https://console.example.test/x' },
    params: { incidentId: INC, incidentNumber: 4711, nodeId: 'eeeeeeeeeeeeeeeeeeeeee01', endpointId: EP, hostName: 'WS-TEST-01' }, reason: null,
    proposer: { username: 'carol', name: 'Carol', email: '', groups: ['edr-admins'], uid: 'u-carol-3' },
  });
  const ADMIN = as('carol', 'u-carol-3', 'edr-admins');
  const view = await request(app).get(`/dashboard/api/actions/${a.id}`).set(ADMIN);
  expect(view.body).toMatchObject({ confirmPhrase: 'WS-TEST-01', group: 'response', effect: expect.stringMatching(/^HIGH IMPACT\. This cuts the host WS-TEST-01 off from the network .*runs when the host is online/) });
  expect(view.body.followUp).toMatchObject({ model: 'EdrNotes', method: 'createNote', data: { incidentId: INC } });
  // An analyst never sees an admin's proposal
  expect((await request(app).get(`/dashboard/api/actions/${a.id}`).set(ALICE)).status).toBe(404);
  const wrong = await post(a.id, 'approve', ADMIN, { id: a.id, confirm: 'WS-TEST-02' });
  expect(wrong.status).toBe(400);
  expect(wrong.body.error).toBe('confirm_mismatch');
  expect((await post(a.id, 'approve', ADMIN)).status).toBe(400);
  expect(calls).toHaveLength(0);
  // A response action needs the digest of the page (request + follow-up note) even without console text
  const noDigest = await post(a.id, 'approve', ADMIN, { id: a.id, confirm: 'WS-TEST-01' });
  expect([noDigest.status, noDigest.body.error]).toEqual([409, 'preview_changed']);
  expect(calls).toHaveLength(0);
  const ok = await post(a.id, 'approve', ADMIN, { id: a.id, confirm: 'WS-TEST-01', shown: view.body.requestSha256 });
  expect(ok.status).toBe(200);
  expect(ok.body.status).toBe('done');
  expect(calls).toHaveLength(2);
  expect(ok.body.result.followUpNote).toMatchObject({ status: 'done', rpc: 'EdrNotes.createNote' });
});
