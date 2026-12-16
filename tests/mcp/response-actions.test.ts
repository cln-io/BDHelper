/**
 * Response actions (src/actions/response.ts, propose_response_action): absent unless BOTH MCP_WRITE_ACTIONS_ENABLED and
 * MCP_RESPONSE_ACTIONS_ENABLED are true; administrators only; enabled are exactly the types captured live (kill a
 * process, isolate, remove from isolation), quarantine / blocklist stay not_captured. The node is resolved by the server
 * from a fresh graph read, remove_isolation's request from a fresh Network-grid row; one host per action; deny list;
 * typed host name + page digest to approve; the follow-up incident note never changes the action's outcome. Console
 * calls are mocks only; all names and ids are made up.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, accessClaims, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { DashboardStore } from '../../src/dashboard/store';
import { ActionService, type ProposeInput } from '../../src/actions/service';
import { writeActionSettings } from '../../src/mcp/config';
import { ACTION_TYPES } from '../../src/actions/registry';
import {
  BLOCKLIST_NOTE_MAX, RESPONSE_ACTIONS, RESPONSE_TYPES, TEST_HOST_NOTE, blocklistNote, createTasksResult, deniedBy, nodeActionResult, restoreRequestData, restoreTaskName,
  type ResponseParams, type RestoreParams,
} from '../../src/actions/response';
import type { ActionType, AnyActionType } from '../../src/actions/types';
import type { DashboardUser } from '../../src/dashboard/authentik';

const INC = 'aaaaaaaaaaaaaaaaaaaaaa01';
const OTHER_INC = 'aaaaaaaaaaaaaaaaaaaaaa02';
const EP = 'cccccccccccccccccccccc01';
const EP2 = 'cccccccccccccccccccccc02';
const PE = 'dddddddddddddddddddddd01';
const COMPANY = 'bbbbbbbbbbbbbbbbbbbbbb01';
const N_EP = 'eeeeeeeeeeeeeeeeeeeeee01';
const N_PROC = 'eeeeeeeeeeeeeeeeeeeeee02';
const N_FILE = 'eeeeeeeeeeeeeeeeeeeeee03';
const N_DOMAIN = 'eeeeeeeeeeeeeeeeeeeeee04';
const N_PROC2 = 'eeeeeeeeeeeeeeeeeeeeee05';
const SHA = 'ab'.repeat(32);
const MD5 = 'cd'.repeat(16);
const BOTH = { MCP_WRITE_ACTIONS_ENABLED: 'true', MCP_RESPONSE_ACTIONS_ENABLED: 'true' };
const ROOMY = { ...BOTH, MCP_RESPONSE_ACTIONS_MAX_PER_HOUR: '50', MCP_RESPONSE_ACTIONS_MAX_PENDING: '10' };
const PATH = `/${COMPANY}/ffffffffffffffffffffff01/ffffffffffffffffffffff02/`;

const endpoint = { id: EP, name: 'WS-TEST-01', hardwareId: 'x', ip: '192.0.2.10' };
const NODES = [
  { _id: N_EP, incidentId: INC, type: 2, details: { endpoint } },
  { _id: N_PROC, incidentId: INC, type: 1, details: { process: { id: 4242, name: 'notepad.exe', commandLine: 'notepad.exe C:\\temp\\a.txt', parent: { id: 1, name: 'explorer.exe' }, user: { name: 'LAB\\tester' } }, file: { path: 'C:\\Windows\\notepad.exe', hashes: { sha256: SHA, md5: MD5 } }, endpoint } },
  { _id: N_FILE, incidentId: INC, type: 4, details: { file: { path: 'C:\\temp\\a.txt', hashes: { sha256: SHA, md5: MD5 } }, endpoint } },
  { _id: N_DOMAIN, incidentId: INC, type: 8, details: { domain: { requestedURL: 'http://example.test/' }, endpoint } },
  { _id: N_PROC2, incidentId: INC, type: 1, details: { process: { id: 5151, name: 'notepad.exe' }, file: { path: 'C:\\Windows\\notepad.exe' }, endpoint } },
];

/** A Network-grid row (ProtectedEntitiesEPS.readRecordsNirvana) as captured, made-up values. */
const ROW = {
  _id: PE, name: 'WS-TEST-01', upperName: 'WS-TEST-01', type: 260, path: PATH, parentId: 'ffffffffffffffffffffff02',
  company: { id: COMPANY, name: 'Example Org' }, locked: false, readOnly: false, serviceId: 1,
  specifics: { endpointId: EP, fqdn: 'ws-test-01.example.test', isSva: false, isolationFeature: true, isOnline: false },
};

/** Test-only DISABLED copies of the response types (every real one is enabled in this build). */
const disabledCopy = <T extends AnyActionType>(t: T): T => ({ ...t, availability: { enabled: false, reason: 'test fixture: not captured', capture: ['step one', TEST_HOST_NOTE] } });
const DISABLED_TYPES: AnyActionType[] = ACTION_TYPES.map(t => (t.group === 'response' ? disabledCopy(t) : t));
const ENABLED_TYPES: readonly AnyActionType[] = ACTION_TYPES;
const SESSION_COMPANY = { id: 'bbbbbbbbbbbbbbbbbbbbbb09', name: 'Example Org' };

let keys: Keys;
let adminToken: string;
let analystToken: string;
const spies: jest.SpyInstance[] = [];
const logs: string[] = [];

beforeAll(async () => {
  keys = await startJwks();
  adminToken = await mint(keys.rsa, accessClaims({ sub: 'u-admin-1', preferred_username: 'carol', groups: ['edr-admins'] }));
  analystToken = await mint(keys.rsa, accessClaims({ sub: 'u-alice-1' }));
});
afterAll(() => { keys.server.close(); });
beforeEach(() => { logs.length = 0; for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); })); });
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

type Answer = (model: string, method: string) => unknown;
const defaultAnswer: Answer = (model, method) => model === 'Tasks' && method === 'createTasks' ? { result: 2 }
  : method === 'createNote' ? { result: { _id: 'ffffffffffffffffffffff99' } }
    : { result: { success: true, data: { status: model === 'EdrKillNodes' ? 2 : 3 } } };

function setup(opts: { env?: Record<string, string>; types?: readonly AnyActionType[]; nodes?: unknown[]; incidentType?: number; inventory?: boolean; rows?: { data: unknown[]; total: number } | null; answer?: Answer; inventoryName?: string; blocklist?: unknown[] } = {}) {
  const store = new DashboardStore(':memory:');
  const consoleCalls: unknown[][] = [];
  const answer = opts.answer ?? defaultAnswer;
  const svc = new ActionService({
    store: store.actions, settings: writeActionSettings(opts.env ?? ROOMY), audit: (id, t, a, d) => store.addEvent(id, t, a, d),
    console: { call: async (...a) => { consoleCalls.push(a); const r = answer(a[1], a[2]); if (r instanceof Error) throw r; return r as { result?: unknown }; } },
    types: opts.types ?? ACTION_TYPES,
  });
  const reads: string[] = [];
  const port = {
    findIncident: async (ref: string) => { reads.push(`incident ${ref}`); return ref === '4711' || ref === INC ? { _id: INC, number: 4711, type: opts.incidentType ?? 2 } : null; },
    getIncidentNodes: async (id: string) => { reads.push(`nodes ${id}`); return { data: opts.nodes ?? NODES, extra: {} }; },
  };
  const host = { name: opts.inventoryName ?? 'WS-TEST-01', fqdn: opts.inventoryName ? null : 'ws-test-01.example.test', ip: '192.0.2.10', endpointId: EP, protectedEntityId: PE, groupPath: 'Lab' };
  const inventory = {
    store: { lookup: async (ref: string) => ({ byId: ref === EP ? [host] : [], exact: ref.toLowerCase() === host.name.toLowerCase() ? [host] : [], ip: [], prefix: [] }) },
  };
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  const rows = opts.rows === undefined ? { data: [ROW], total: 1 } : opts.rows;
  const deps: Omit<McpDeps, 'config'> = {
    incidents: { port: port as never, console: gate },
    ...(opts.inventory === false ? {} : { inventory: inventory as never }),
    actions: { settings: svc.settings, type: n => svc.type(n), propose: i => svc.propose(i) },
    hostRows: rows === null ? null : { byName: async (name: string) => { reads.push(`rows ${name}`); return rows; } },
    hunting: {
      port: {
        call: async (action: string, method: string) => { reads.push(`${action}.${method}`); return { result: { data: opts.blocklist ?? [], total: (opts.blocklist ?? []).length } }; },
        company: async () => SESSION_COMPANY,
      },
      console: gate,
    },
    audit: async () => undefined,
  };
  return { store, svc, deps, reads, consoleCalls };
}

async function listTools(env: Record<string, string>, token = adminToken) {
  const { app } = makeApp(baseEnv(keys, env), {});
  const res = await post(app, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  return (rpcBody(res).result.tools as Array<{ name: string; annotations: Record<string, unknown> }>);
}

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown>, env: Record<string, string> = ROOMY, token = adminToken) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: 'https://console.example.test', ...env }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'propose_response_action', arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  const msg = rpcBody(res);
  if (msg.error) return { isError: true, json: { error: 'rpc_error' } as Record<string, unknown> };
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

const pendingCount = async (store: DashboardStore) => (await store.actions.list({ ownerUid: null, limit: 50, offset: 0 })).total;
const REASON = 'the user asked for it after the review';

const ADMIN: DashboardUser = { username: 'carol', name: 'Carol', email: '', groups: ['edr-admins'], uid: 'u-admin-1' };
const ADMIN2: DashboardUser = { username: 'dave', name: 'Dave', email: '', groups: ['edr-admins'], uid: 'u-admin-2' };
const ANALYST: DashboardUser = { username: 'alice', name: 'Alice', email: '', groups: ['edr-analysts'], uid: 'u-alice-1' };

const isolateInput = (p: DashboardUser, extra: Partial<ResponseParams> = {}): ProposeInput => ({
  type: 'endpoint_isolate', target: { kind: 'endpoint', id: EP, label: 'WS-TEST-01', consoleUrl: null },
  params: { incidentId: INC, incidentNumber: 4711, incidentType: 2, nodeId: N_EP, endpointId: EP, hostName: 'WS-TEST-01', ...extra }, reason: REASON, proposer: p,
});

/** Approve as the page does: the typed host name and the digest the page showed. */
async function approveLikePage(svc: ActionService, who: DashboardUser, id: string, confirm = 'WS-TEST-01') {
  const v = await svc.get(who, id);
  return svc.approve(who, id, { confirm, shown: v.requestSha256 });
}

describe('flag gating', () => {
  test('absent unless BOTH flags are true; settings report a lone response flag', async () => {
    for (const env of [{}, { MCP_WRITE_ACTIONS_ENABLED: 'true' }, { MCP_RESPONSE_ACTIONS_ENABLED: 'true' }, { ...BOTH, MCP_RESPONSE_ACTIONS_ENABLED: 'yes' }]) {
      expect((await listTools(env)).map(t => t.name)).not.toContain('propose_response_action');
    }
    const on = await listTools(BOTH);
    expect(on.find(t => t.name === 'propose_response_action')!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
    expect(writeActionSettings({ MCP_RESPONSE_ACTIONS_ENABLED: 'true' })).toMatchObject({ responseActions: false, problems: [expect.stringMatching(/no effect without MCP_WRITE_ACTIONS_ENABLED/)] });
    expect(writeActionSettings(BOTH)).toMatchObject({ responseActions: true, responseMaxPending: 2, responseMaxPerHour: 3, isolateDenyHosts: [] });
    expect(writeActionSettings({ ...BOTH, MCP_RESPONSE_ACTIONS_MAX_PER_HOUR: '1000' })).toMatchObject({ responseMaxPerHour: 3 });
  });

  test('calling it with only the write flag: not registered, nothing read or stored', async () => {
    const s = setup({ env: { MCP_WRITE_ACTIONS_ENABLED: 'true' } });
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON }, { MCP_WRITE_ACTIONS_ENABLED: 'true' });
    expect(r.isError).toBe(true);
    expect(s.reads).toHaveLength(0);
    expect(await pendingCount(s.store)).toBe(0);
    await s.store.close();
  });

  test('service: a response type with the response flag off is refused at proposal and at approval', async () => {
    const on = setup();
    const a = await on.svc.propose(isolateInput(ADMIN));
    const off = new ActionService({ store: on.store.actions, settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true' }), audit: async () => undefined, console: { call: async () => { throw new Error('must not be called'); } }, log: { info: () => undefined, warn: () => undefined, error: () => undefined } });
    await expect(off.propose(isolateInput(ADMIN))).rejects.toMatchObject({ code: 'disabled' });
    await expect(off.approve(ADMIN, a.id, { confirm: 'WS-TEST-01' })).rejects.toMatchObject({ code: 'disabled', status: 409 });
    expect((await off.get(ADMIN, a.id))).toMatchObject({ status: 'pending', canDecide: false, decideHint: expect.stringMatching(/MCP_RESPONSE_ACTIONS_ENABLED/) });
    await on.store.close();
  });
});

describe('admin only', () => {
  test('a non-admin gets a clear refusal before anything is read', async () => {
    const s = setup();
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON }, ROOMY, analystToken);
    expect(r.isError).toBe(true);
    expect(r.json).toMatchObject({ error: 'forbidden', message: expect.stringMatching(/administrators only/) });
    expect(s.reads).toHaveLength(0);
    expect(await pendingCount(s.store)).toBe(0);
    expect(logs.some(l => l.includes('refused') && l.includes('admin'))).toBe(true);
    await s.store.close();
  });

  test('service: a non-admin can neither propose nor approve a response type (the owner neither)', async () => {
    const s = setup();
    await expect(s.svc.propose(isolateInput(ANALYST))).rejects.toMatchObject({ code: 'forbidden' });
    const a = await s.svc.propose(isolateInput(ADMIN));
    await expect(s.svc.approve({ ...ANALYST, uid: 'u-admin-1' }, a.id, { confirm: 'WS-TEST-01' })).rejects.toMatchObject({ code: 'forbidden' });
    expect(s.consoleCalls).toHaveLength(0);
    await s.store.close();
  });
});

describe('availability (this build)', () => {
  test('every response type is enabled with its live capture as evidence', () => {
    expect(RESPONSE_TYPES.map(t => t.type)).toEqual(['endpoint_isolate', 'endpoint_restore', 'process_kill', 'file_quarantine', 'file_blocklist']);
    for (const t of RESPONSE_TYPES) {
      expect(t).toMatchObject({ role: 'admin', group: 'response', availability: { enabled: true } });
      if (t.availability.enabled) expect(t.availability.evidence).toMatch(/captured on the wire \(2026-12-10/);
    }
    expect(TEST_HOST_NOTE).toMatch(/designated test host chosen by the user/);
    // Never the uncaptured variants
    expect(RESPONSE_ACTIONS.remove_isolation.request(restoreParams(), { username: 'x', name: '' }, { id: 'x', createdAt: '', proposer: { username: 'x', name: null, uid: 'x' } }).model).toBe('Tasks');
  });

  test('a disabled type (test-only copy): not_captured with the capture list; nothing read, stored or sent', async () => {
    const s = setup({ types: DISABLED_TYPES });
    for (const action of Object.keys(RESPONSE_ACTIONS)) {
      const r = await call(s.deps, { action, incident: '4711', node: N_FILE, reason: REASON });
      expect(r.json).toMatchObject({ error: 'not_captured', message: expect.stringMatching(/Nothing was proposed/) });
      expect(JSON.stringify(r.json)).toContain('designated test host');
    }
    expect(s.reads).toHaveLength(0);
    expect(await pendingCount(s.store)).toBe(0);
    await s.store.close();
  });
});

describe('isolate_host', () => {
  test('one host from the incident\'s endpoint node; plain HIGH IMPACT effect, task wording, exact request and follow-up note on the view', async () => {
    const s = setup();
    const r = await call(s.deps, { action: 'isolate_host', incident: '#4711', reason: REASON });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ written: false, status: 'pending_approval', action: 'isolate_host', host: { name: 'WS-TEST-01', endpointId: EP }, target: { kind: 'endpoint', id: EP, label: 'WS-TEST-01' }, impact: expect.stringMatching(/HIGH/) });
    expect(s.reads).toEqual(['incident 4711', `nodes ${INC}`]);
    expect(s.consoleCalls).toHaveLength(0);
    const v = await s.svc.get(ADMIN, r.json.actionId as string);
    expect(v.effect).toMatch(/^HIGH IMPACT\. This cuts the host WS-TEST-01 off from the network/);
    expect(v.effect).toMatch(/runs when the host is online: while the host is offline the task stays Pending/);
    expect(v.request).toEqual({ service: 'CCORE', model: 'EdrIsolateNodes', method: 'setEndpointIsolation', data: { nodeId: N_EP, isIsolated: true } });
    expect(v.facts).toEqual(expect.arrayContaining([{ label: 'Host', value: 'WS-TEST-01' }, { label: 'Endpoint id', value: EP }, { label: 'Incident', value: '#4711' }, { label: 'Incident graph node', value: N_EP }, { label: 'Host IP (incident graph)', value: '192.0.2.10' }]));
    expect(v).toMatchObject({ confirmPhrase: 'WS-TEST-01', group: 'response', canDecide: true });
    expect(v.followUp).toMatchObject({ model: 'EdrNotes', method: 'createNote', data: { incidentId: INC } });
    expect(v.followUpText).toMatch(/^\[bdhelper MCP · proposed and approved by carol · action [0-9a-f]{8} · .* UTC\]\nResponse action approved on the bdhelper dashboard and sent to the console: isolate the host WS-TEST-01/);
    expect(v.followUpText).toContain(`Reason given: ${REASON}`);
    await s.store.close();
  });

  test('approval: typed host name AND the page digest; ONE action request, then the note; never twice; data.status recorded as answered', async () => {
    const s = setup();
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON });
    const id = r.json.actionId as string;
    for (const confirm of [undefined, '', 'WS-TEST-02', ['WS-TEST-01'], 'WS-TEST-01x']) {
      await expect(s.svc.approve(ADMIN2, id, { confirm })).rejects.toMatchObject({ code: 'confirm_mismatch', status: 400 });
    }
    // The right name without the digest of the page (or another approver's page): refused, nothing sent
    await expect(s.svc.approve(ADMIN2, id, { confirm: 'WS-TEST-01' })).rejects.toMatchObject({ code: 'preview_changed' });
    const other = await s.svc.get(ADMIN, id);
    await expect(s.svc.approve(ADMIN2, id, { confirm: 'WS-TEST-01', shown: other.requestSha256 })).rejects.toMatchObject({ code: 'preview_changed' });
    expect(s.consoleCalls).toHaveLength(0);
    const done = await approveLikePage(s.svc, ADMIN2, id, '  ws-test-01 ');
    expect(done).toMatchObject({ status: 'done', result: { data: { status: 3 }, followUpNote: { status: 'done', rpc: 'EdrNotes.createNote', noteId: 'ffffffffffffffffffffff99' } }, approver: { username: 'dave' }, confirmPhrase: null });
    expect(s.consoleCalls[0]).toEqual(['CCORE', 'EdrIsolateNodes', 'setEndpointIsolation', { nodeId: N_EP, isIsolated: true }]);
    expect(s.consoleCalls[1]).toEqual(['CCORE', 'EdrNotes', 'createNote', { incidentId: INC, text: expect.stringMatching(/^\[bdhelper MCP · proposed by .+ · approved by dave · /) }]);
    await expect(approveLikePage(s.svc, ADMIN2, id)).rejects.toMatchObject({ code: 'already_decided' });
    expect(s.consoleCalls).toHaveLength(2);
    await s.store.close();
  });

  test('a failed follow-up note is logged and shown; the action stays done and nothing is retried', async () => {
    const s = setup({ answer: (model, method) => method === 'createNote' ? new Error('socket hang up') : defaultAnswer(model, method) });
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON });
    const done = await approveLikePage(s.svc, ADMIN2, r.json.actionId as string);
    expect(done.status).toBe('done');
    expect(done.result).toMatchObject({ data: { status: 3 }, followUpNote: { status: 'unknown', error: expect.stringMatching(/stays recorded as done.*not retried/) } });
    expect(logs.some(l => l.includes('follow-up incident note UNKNOWN'))).toBe(true);
    expect(s.consoleCalls).toHaveLength(2);
    expect((await s.store.actions.get(r.json.actionId as string))!.status).toBe('done');
    await s.store.close();
  });

  test('the action\'s own refusal is failed, an unclear answer unknown; no note after either', async () => {
    for (const [answer, status] of [[{ result: { success: false } }, 'failed'], [{ result: true }, 'unknown']] as const) {
      const s = setup({ answer: () => answer });
      const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON });
      const out = await approveLikePage(s.svc, ADMIN2, r.json.actionId as string);
      expect(out.status).toBe(status);
      expect(s.consoleCalls).toHaveLength(1);
      await s.store.close();
    }
  });

  test('deny list (MCP_RESPONSE_ISOLATE_DENY_HOSTS): refused at proposal; checked again at approval; a bad entry denies all', async () => {
    expect(writeActionSettings({ ...BOTH, MCP_RESPONSE_ISOLATE_DENY_HOSTS: 'DC-*, ws-test-0?  srv01' }).isolateDenyHosts).toEqual(['DC-*', 'ws-test-0?', 'srv01']);
    const bad = writeActionSettings({ ...BOTH, MCP_RESPONSE_ISOLATE_DENY_HOSTS: 'dc-*,(.*)' });
    expect(bad.isolateDenyHosts).toEqual(['*']);
    expect(bad.problems).toEqual([expect.stringMatching(/every isolation through MCP is refused/)]);
    expect(deniedBy(['ws-test-0?'], ['WS-TEST-01'])).toBe('ws-test-0?');
    expect(deniedBy(['ws-test-01'], [null, 'ws-test-01.example.test'])).toBe('ws-test-01');
    expect(deniedBy(['ws.test'], ['wsXtest'])).toBeNull();
    expect(deniedBy(['dc-*'], ['WS-TEST-01'])).toBeNull();

    const s = setup({ env: { ...ROOMY, MCP_RESPONSE_ISOLATE_DENY_HOSTS: 'ws-test-*' } });
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON }, { ...ROOMY, MCP_RESPONSE_ISOLATE_DENY_HOSTS: 'ws-test-*' });
    expect(r.json).toMatchObject({ error: 'host_denied', message: expect.stringMatching(/MCP_RESPONSE_ISOLATE_DENY_HOSTS/) });
    expect(await pendingCount(s.store)).toBe(0);
    // Removing isolation is not affected by the deny list
    expect((await call(s.deps, { action: 'remove_isolation', host: 'WS-TEST-01', reason: REASON })).isError).toBe(false);
    await s.store.close();

    // Proposed while allowed, the list changed before approval: refused, nothing sent
    const t = setup();
    const a = await t.svc.propose(isolateInput(ADMIN));
    const strict = new ActionService({ store: t.store.actions, settings: writeActionSettings({ ...ROOMY, MCP_RESPONSE_ISOLATE_DENY_HOSTS: 'WS-*' }), audit: async () => undefined, console: { call: async () => { throw new Error('must not be called'); } }, log: { info: () => undefined, warn: () => undefined, error: () => undefined } });
    expect(await strict.get(ADMIN2, a.id)).toMatchObject({ canDecide: false, decideHint: expect.stringMatching(/Refused by this server/) });
    await expect(strict.approve(ADMIN2, a.id, { confirm: 'WS-TEST-01' })).rejects.toMatchObject({ code: 'host_denied' });
    expect((await t.store.actions.get(a.id))!.status).toBe('pending');
    await t.store.close();
  });
});

describe('kill_process', () => {
  test('by node, by pid, by process name: the server picks the node from the fresh graph; facts show what is killed', async () => {
    const s = setup();
    for (const sel of [{ node: N_PROC }, { pid: 4242 }, { process: 'NOTEPAD.EXE', pid: 4242 }, { node: N_PROC, pid: 4242 }]) {
      const r = await call(s.deps, { action: 'kill_process', incident: '4711', reason: REASON, ...sel });
      expect([sel, r.isError]).toEqual([sel, false]);
      const v = await s.svc.get(ADMIN, r.json.actionId as string);
      expect(v.request).toEqual({ service: 'CCORE', model: 'EdrKillNodes', method: 'killProcess', data: { nodeId: N_PROC } });
      expect(v.facts).toEqual(expect.arrayContaining([
        { label: 'Host', value: 'WS-TEST-01' }, { label: 'Process', value: 'notepad.exe' }, { label: 'PID', value: '4242' }, { label: 'File path', value: 'C:\\Windows\\notepad.exe' },
        { label: 'Command line', value: 'notepad.exe C:\\temp\\a.txt' }, { label: 'Parent process', value: 'explorer.exe' }, { label: 'SHA-256', value: SHA },
      ]));
      expect(v.effect).toMatch(/^This ends the process notepad\.exe \(PID 4242\) on the host WS-TEST-01\..*Kill Process <date>/);
      await s.svc.reject(ADMIN, v.id);
    }
    const r = await call(s.deps, { action: 'kill_process', incident: '4711', node: N_PROC, reason: REASON });
    const done = await approveLikePage(s.svc, ADMIN2, r.json.actionId as string);
    expect(done).toMatchObject({ status: 'done', result: { data: { status: 2 } } });
    expect(s.consoleCalls[0]).toEqual(['CCORE', 'EdrKillNodes', 'killProcess', { nodeId: N_PROC }]);
    await s.store.close();
  });

  test('refusals: ambiguous name, unknown pid, pid not matching the node, wrong node kind, node of another incident, duplicate node, graph host name not the index\'s', async () => {
    const cases: Array<[Parameters<typeof setup>[0], Record<string, unknown>, string]> = [
      [{}, { process: 'notepad.exe' }, 'invalid_argument'],
      [{}, { pid: 9999 }, 'not_found'],
      [{}, { node: N_PROC, pid: 5151 }, 'invalid_argument'],
      [{}, { node: N_FILE }, 'invalid_argument'],
      [{}, {}, 'invalid_argument'],
      [{}, { node: 'ffffffffffffffffffffff99' }, 'not_found'],
      [{ nodes: [{ ...NODES[1], incidentId: OTHER_INC }] }, { node: N_PROC }, 'not_found'],
      [{ nodes: [NODES[1], NODES[1]] }, { node: N_PROC }, 'invalid_argument'],
      [{ inventoryName: 'OTHER-HOST' }, { node: N_PROC }, 'invalid_argument'],
      [{ incidentType: 1 }, { node: N_PROC }, 'invalid_argument'],
      [{ nodes: [{ _id: N_PROC, type: 1, details: { process: { name: 'evil\u202Eexe.txt', id: 1 }, file: { path: 'C:\\a' }, endpoint } }] }, { node: N_PROC }, 'invalid_argument'],
    ];
    for (const [opts, sel, code] of cases) {
      const s = setup(opts);
      const r = await call(s.deps, { action: 'kill_process', incident: '4711', reason: REASON, ...sel });
      expect([opts, sel, r.json.error]).toEqual([opts, sel, code]);
      expect(await pendingCount(s.store)).toBe(0);
      await s.store.close();
    }
  });
});

const restoreParams = (over: Partial<RestoreParams> = {}): RestoreParams => ({
  incidentId: null, incidentNumber: null, incidentType: null, endpointId: EP, protectedEntityId: PE, hostName: 'WS-TEST-01', hostFqdn: null,
  entityType: 260, path: PATH, isSva: false, companyId: COMPANY, companyName: 'Example Org', taskName: 'Remove endpoint from isolation 2026-12-10', ...over,
});

describe('remove_isolation', () => {
  test('every field of the captured Tasks.createTasks request comes from the fresh Network row; no incident = no note', async () => {
    const s = setup();
    const r = await call(s.deps, { action: 'remove_isolation', host: 'ws-test-01', reason: REASON });
    expect(r.isError).toBe(false);
    expect(s.reads).toEqual(['rows WS-TEST-01']);
    expect(r.json).toMatchObject({ host: { name: 'WS-TEST-01', endpointId: EP, protectedEntityId: PE }, task: { type: 1283 }, isolationState: expect.stringMatching(/not read/) });
    const v = await s.svc.get(ADMIN, r.json.actionId as string);
    const task = (v.request!.data as { settings: { taskName: string } }).settings.taskName;
    expect(task).toMatch(/^Remove endpoint from isolation \d{4}-\d{2}-\d{2}$/);
    expect(v.request).toEqual({
      service: 'CCORE', model: 'Tasks', method: 'createTasks', data: {
        settings: {
          specifics: { endpointIds: [EP], isolate: false }, taskName: task,
          targets: [{ protectedEntityId: PE, name: 'WS-TEST-01', type: 260, path: PATH, isSva: false, company: { id: COMPANY, name: 'Example Org' } }],
          type: 1283, source: 1,
        },
      },
    });
    expect(v.followUp).toBeNull();
    expect(v.effect).toMatch(/^HIGH IMPACT\. This removes the network isolation of the host WS-TEST-01.*runs when the host is online/);
    expect(v.facts).toEqual(expect.arrayContaining([{ label: 'Protected entity id (targets[0])', value: PE }, { label: 'Endpoint id (endpointIds[0])', value: EP }]));
    const done = await approveLikePage(s.svc, ADMIN2, v.id);
    expect(done).toMatchObject({ status: 'done', result: { result: 2 } });
    expect(s.consoleCalls).toHaveLength(1);
    await s.store.close();
  });

  test('with an incident: the host is its endpoint, and the note follows a successful send', async () => {
    const s = setup();
    const r = await call(s.deps, { action: 'remove_isolation', incident: '4711', reason: REASON });
    expect(r.isError).toBe(false);
    const v = await s.svc.get(ADMIN, r.json.actionId as string);
    expect(v.followUpText).toMatch(/remove the isolation of the host WS-TEST-01/);
    const done = await approveLikePage(s.svc, ADMIN2, v.id);
    expect(done.result).toMatchObject({ result: 2, followUpNote: { status: 'done' } });
    expect(s.consoleCalls.map(c => `${c[1]}.${c[2]}`)).toEqual(['Tasks.createTasks', 'EdrNotes.createNote']);
    // A host that is not the incident's endpoint: refused
    s.deps.inventory = { store: { lookup: async () => ({ byId: [], exact: [{ name: 'WS-TEST-02', fqdn: null, ip: null, endpointId: EP2, protectedEntityId: PE, groupPath: '' }], ip: [], prefix: [] }) } } as never;
    expect((await call(s.deps, { action: 'remove_isolation', incident: '4711', host: 'WS-TEST-02', reason: REASON })).json.error).toBe('invalid_argument');
    await s.store.close();
  });

  test('answer check: a bare number = done; anything else unknown (no retry)', async () => {
    expect(createTasksResult({ result: 2 })).toMatchObject({ result: 2 });
    for (const a of [{ result: true }, { result: '2' }, {}, { result: { success: true } }]) expect(() => createTasksResult(a)).toThrow(/not the captured bare number/);
    const s = setup({ answer: () => ({ result: { success: true } }) });
    const r = await call(s.deps, { action: 'remove_isolation', host: 'WS-TEST-01', reason: REASON });
    expect((await approveLikePage(s.svc, ADMIN2, r.json.actionId as string)).status).toBe('unknown');
    await s.store.close();
  });

  test('refused when a field cannot be taken from exactly one matching row', async () => {
    const variants: Array<[string, { data: unknown[]; total: number } | null, string]> = [
      ['no row', { data: [], total: 0 }, 'host_not_found'],
      ['prefix only', { data: [{ ...ROW, name: 'WS-TEST-010' }], total: 1 }, 'host_not_found'],
      ['two exact', { data: [ROW, { ...ROW, _id: 'dddddddddddddddddddddd02' }], total: 2 }, 'ambiguous_host'],
      ['more pages', { data: [ROW], total: 150 }, 'ambiguous_host'],
      ['SVA', { data: [{ ...ROW, specifics: { ...ROW.specifics, isSva: true } }], total: 1 }, 'invalid_argument'],
      ['isSva missing', { data: [{ ...ROW, specifics: { ...ROW.specifics, isSva: undefined } }], total: 1 }, 'invalid_argument'],
      ['no isolation feature', { data: [{ ...ROW, specifics: { ...ROW.specifics, isolationFeature: false } }], total: 1 }, 'invalid_argument'],
      ['feature missing', { data: [{ ...ROW, specifics: { ...ROW.specifics, isolationFeature: undefined } }], total: 1 }, 'invalid_argument'],
      ['other type', { data: [{ ...ROW, type: 258 }], total: 1 }, 'invalid_argument'],
      ['bad path', { data: [{ ...ROW, path: 'Lab/WS' }], total: 1 }, 'invalid_argument'],
      ['other endpoint', { data: [{ ...ROW, specifics: { ...ROW.specifics, endpointId: EP2 } }], total: 1 }, 'invalid_argument'],
      ['same ids', { data: [{ ...ROW, _id: EP }], total: 1 }, 'invalid_argument'],
      ['no company', { data: [{ ...ROW, company: { id: COMPANY } }], total: 1 }, 'invalid_argument'],
      ['not wired', null, 'unavailable'],
    ];
    for (const [what, rows, code] of variants) {
      const s = setup({ rows });
      const r = await call(s.deps, { action: 'remove_isolation', host: 'WS-TEST-01', reason: REASON });
      expect([what, r.json.error]).toEqual([what, code]);
      expect(await pendingCount(s.store)).toBe(0);
      await s.store.close();
    }
    expect(logs.some(l => l.includes('remove_isolation refused'))).toBe(true);
  });

  test('request builder re-checks every value at approval; task name is the captured form', () => {
    expect(restoreTaskName(new Date('2026-12-10T22:30:00Z'), 'Europe/Amsterdam')).toBe('Remove endpoint from isolation 2026-12-10');
    expect(restoreTaskName(new Date('2026-12-10T23:30:00Z'), 'Europe/Amsterdam')).toBe('Remove endpoint from isolation 2026-12-11');
    expect(restoreTaskName(new Date('2026-12-10T23:30:00Z'), 'UTC')).toBe('Remove endpoint from isolation 2026-12-10');
    expect(() => restoreRequestData(restoreParams())).not.toThrow();
    for (const bad of [{ isSva: true }, { entityType: 258 }, { path: '/x/' }, { protectedEntityId: EP }, { taskName: 'Something else 2026-12-10' }, { companyName: '' }]) {
      expect(() => restoreRequestData(restoreParams(bad as Partial<RestoreParams>))).toThrow();
    }
  });
});

describe('quarantine_file', () => {
  test('process node only: file path, hashes, signature on the page; the captured request; data recorded as answered', async () => {
    const nodes = [NODES[0], { ...NODES[1], details: { ...NODES[1].details, file: { ...NODES[1].details.file, digitalSignature: { signed: 2 } } } }, NODES[2]];
    const s = setup({ nodes, answer: (model, method) => model === 'EdrQuarantineNodes' ? { result: { data: { status: 3, record: null }, success: true } } : defaultAnswer(model, method) });
    expect((await call(s.deps, { action: 'quarantine_file', incident: '4711', node: N_FILE, reason: REASON })).json.error).toBe('invalid_argument');
    expect((await call(s.deps, { action: 'quarantine_file', incident: '4711', reason: REASON })).json.error).toBe('invalid_argument');
    const r = await call(s.deps, { action: 'quarantine_file', incident: '4711', node: N_PROC, reason: REASON });
    expect(r.isError).toBe(false);
    const v = await s.svc.get(ADMIN, r.json.actionId as string);
    expect(v.request).toEqual({ service: 'CCORE', model: 'EdrQuarantineNodes', method: 'addToQuarantine', data: { nodeId: N_PROC } });
    expect(v.facts).toEqual(expect.arrayContaining([{ label: 'File path', value: 'C:\\Windows\\notepad.exe' }, { label: 'SHA-256', value: SHA }, { label: 'Digital signature (incident graph)', value: 'not signed (signed: 2 in the incident graph)' }, { label: 'Process', value: 'notepad.exe' }]));
    expect(v.effect).toMatch(/into the GravityZone quarantine.*runs when the host is online/);
    const done = await approveLikePage(s.svc, ADMIN2, v.id);
    expect(done.result).toMatchObject({ data: { status: 3, record: null }, followUpNote: { status: 'done' } });
    expect(s.consoleCalls[0]).toEqual(['CCORE', 'EdrQuarantineNodes', 'addToQuarantine', { nodeId: N_PROC }]);
    await s.store.close();
  });

  test('a signed file is not refused (what greys the console button out is not known): the console answer decides', async () => {
    const signed = { ...NODES[1], details: { ...NODES[1].details, file: { ...NODES[1].details.file, digitalSignature: { signed: 1, specifics: { signer: 'Example Corp' } } } } };
    const s = setup({ nodes: [NODES[0], signed] });
    const r = await call(s.deps, { action: 'quarantine_file', incident: '4711', node: N_PROC, reason: REASON });
    expect(r.isError).toBe(false);
    expect((await s.svc.get(ADMIN, r.json.actionId as string)).facts).toEqual(expect.arrayContaining([{ label: 'Digital signature (incident graph)', value: 'signed: 1, signer Example Corp' }]));
    await s.store.close();
  });
});

describe('blocklist_file', () => {
  const unsigned = { ...NODES[1], company: { id: SESSION_COMPANY.id }, details: { ...NODES[1].details, file: { ...NODES[1].details.file, digitalSignature: { signed: 2 } } } };
  test('the captured addHashRecords request: SHA-256, Manual source, the attribution line + reason as the rule note (capped), the session company', async () => {
    const s = setup({ nodes: [NODES[0], unsigned] });
    const r = await call(s.deps, { action: 'blocklist_file', incident: '4711', sha256: SHA.toUpperCase(), reason: REASON });
    expect(r.isError).toBe(false);
    expect(r.json).toMatchObject({ impact: expect.stringMatching(/COMPANY-WIDE/), company: SESSION_COMPANY, blocklistCheck: expect.stringMatching(/not on the Blocklist/) });
    expect(s.reads).toContain('BlockedFiles.readRecords');
    const v = await s.svc.get(ADMIN2, r.json.actionId as string);
    expect(v.request).toEqual({
      service: 'CCORE', model: 'BlockedFiles', method: 'addHashRecords',
      data: { source: 3, items: [{ type: 1, specifics: { hash: SHA, algorithm: 1 }, source: { description: expect.stringMatching(new RegExp(`^\\[bdhelper MCP · proposed by .+ · approved by dave · action [0-9a-f]{8} · .+ UTC\\] ${REASON}$`)) } }], protectedEntityIds: [SESSION_COMPANY.id] },
    });
    expect(v.consoleText!.length).toBeLessThanOrEqual(BLOCKLIST_NOTE_MAX);
    expect(v.effect).toMatch(/^COMPANY-WIDE\. .*EVERY endpoint of the company/);
    const done = await approveLikePage(s.svc, ADMIN2, v.id);
    expect(done).toMatchObject({ status: 'done', result: { followUpNote: { status: 'done' } } });
    expect(s.consoleCalls.map(c => `${c[1]}.${c[2]}`)).toEqual(['BlockedFiles.addHashRecords', 'EdrNotes.createNote']);
    await s.store.close();
  });

  test('refusals: signed file, already blocked, MD5, hash not in the graph, node without SHA-256, another company; unknown signature = warning', async () => {
    const signed = { ...unsigned, details: { ...unsigned.details, file: { ...unsigned.details.file, digitalSignature: { signed: 1, specifics: { signer: 'Example Corp' } } } } };
    const md5only = { ...unsigned, details: { ...unsigned.details, file: { path: 'C:\\x.exe', hashes: { md5: MD5 } } } };
    const otherCo = { ...unsigned, company: { id: 'bbbbbbbbbbbbbbbbbbbbbb77' } };
    const cases: Array<[Parameters<typeof setup>[0], Record<string, unknown>, string]> = [
      [{ nodes: [NODES[0], signed] }, { node: N_PROC }, 'signed_file'],
      [{ nodes: [NODES[0], unsigned], blocklist: [{ _id: 'ffffffffffffffffffffff42', type: 1, specifics: { hash: SHA, algorithm: 1 } }] }, { node: N_PROC }, 'already_blocked'],
      [{ nodes: [NODES[0], unsigned] }, { sha256: MD5 }, 'invalid_argument'],
      [{ nodes: [NODES[0], unsigned] }, { sha256: 'ef'.repeat(32) }, 'not_found'],
      [{ nodes: [NODES[0], unsigned] }, { node: N_PROC, sha256: 'ef'.repeat(32) }, 'invalid_argument'],
      [{ nodes: [NODES[0], md5only] }, { node: N_PROC }, 'invalid_argument'],
      [{ nodes: [NODES[0], otherCo] }, { node: N_PROC }, 'invalid_argument'],
      [{ nodes: [NODES[0], unsigned] }, {}, 'invalid_argument'],
    ];
    for (const [opts, sel, code] of cases) {
      const s = setup(opts);
      const r = await call(s.deps, { action: 'blocklist_file', incident: '4711', reason: REASON, ...sel });
      expect([sel, r.json.error]).toEqual([sel, code]);
      expect(await pendingCount(s.store)).toBe(0);
      await s.store.close();
    }
    const s = setup({ nodes: [NODES[0], { ...unsigned, details: { ...unsigned.details, file: { ...unsigned.details.file, digitalSignature: undefined } } }] });
    const r = await call(s.deps, { action: 'blocklist_file', incident: '4711', node: N_PROC, reason: REASON });
    expect(r.json.signatureWarning).toMatch(/^WARNING: the signature state of this file is not known/);
    expect((await s.svc.get(ADMIN, r.json.actionId as string)).effect).toMatch(/WARNING: the signature state/);
    await s.store.close();
  });

  test('the rule note never exceeds the cap; the reason is shortened visibly', () => {
    const meta = { id: '12345678-aaaa-bbbb-cccc-1234567890ab', createdAt: '2026-12-10T10:00:00Z', proposer: { username: 'carol', name: 'Carol', uid: 'u1' } };
    const note = blocklistNote(meta, { username: 'd'.repeat(80), name: '', uid: 'u2' }, 'r'.repeat(500));
    expect(Array.from(note).length).toBe(BLOCKLIST_NOTE_MAX);
    expect(note.endsWith('…')).toBe(true);
    expect(blocklistNote(meta, { username: 'dave', name: '', uid: 'u2' }, 'short reason here')).toMatch(/\] short reason here$/);
  });
});

describe('common checks', () => {
  test('reason 10-500 characters, hidden characters refused, one host only, kill / isolate need an incident', async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ action: 'isolate_host', incident: '4711', reason: 'too short' }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', reason: 'x'.repeat(501) }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', reason: `hidden\u{E0041} ${REASON}` }, 'invalid_argument'],
      [{ action: 'isolate_host', reason: REASON }, 'invalid_argument'],
      [{ action: 'kill_process', pid: 4242, reason: REASON }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', node: `${N_EP},${N_PROC}`, reason: REASON }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', node: N_PROC, reason: REASON }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', pid: 1, reason: REASON }, 'invalid_argument'],
      [{ action: 'isolate_host', incident: '4711', host: 'WS-TEST-02', reason: REASON }, 'invalid_argument'],
      [{ action: 'remove_isolation', reason: REASON }, 'invalid_argument'],
    ];
    for (const [args, code] of cases) {
      const s = setup();
      const r = await call(s.deps, args);
      expect([args, r.json.error]).toEqual([args, code]);
      expect(await pendingCount(s.store)).toBe(0);
      await s.store.close();
    }
    // Several endpoint nodes: give node
    const s = setup({ nodes: [...NODES, { _id: 'eeeeeeeeeeeeeeeeeeeeee09', incidentId: INC, type: 2, details: { endpoint: { ...endpoint, id: EP2 } } }] });
    expect((await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON })).json.error).toBe('invalid_argument');
    expect((await call(s.deps, { action: 'isolate_host', incident: '4711', node: N_EP, reason: REASON })).isError).toBe(false);
    await s.store.close();
    const noInv = setup({ inventory: false });
    expect((await call(noInv.deps, { action: 'isolate_host', incident: '4711', reason: REASON })).json.error).toBe('host_not_found');
    await noInv.store.ready;
    await noInv.store.close();
  });

  test('service: one endpoint per action (target and params must name the same single endpoint)', async () => {
    const s = setup();
    const base = isolateInput(ADMIN);
    for (const bad of [
      { ...base, params: { ...base.params, endpointId: [EP, EP2] } },
      { ...base, params: { ...base.params, endpointId: EP2 } },
      { ...base, target: { ...base.target, kind: 'incident' as const } },
      { ...base, params: { ...base.params, endpointId: 'WS-TEST-01' } },
    ]) await expect(s.svc.propose(bad)).rejects.toMatchObject({ code: 'invalid_argument' });
    expect(await pendingCount(s.store)).toBe(0);
    await s.store.close();
  });

  test('rate limit: per admin, lower than notes (default 2 pending / 3 per hour), other admins unaffected', async () => {
    const s = setup({ env: BOTH });
    const a1 = await s.svc.propose(isolateInput(ADMIN));
    await s.svc.propose(isolateInput(ADMIN));
    await expect(s.svc.propose(isolateInput(ADMIN))).rejects.toMatchObject({ code: 'rate_limited', message: expect.stringMatching(/MCP_RESPONSE_ACTIONS_MAX_PENDING/) });
    await s.svc.reject(ADMIN, a1.id);
    await s.svc.propose(isolateInput(ADMIN));
    await s.svc.reject(ADMIN, (await s.svc.list(ADMIN, { status: 'pending' })).actions[0].id);
    await expect(s.svc.propose(isolateInput(ADMIN))).rejects.toMatchObject({ code: 'rate_limited', message: expect.stringMatching(/MCP_RESPONSE_ACTIONS_MAX_PER_HOUR/) });
    await s.svc.propose({ type: 'incident_note', target: { kind: 'incident', id: INC, label: 'Incident #4711 (EDR)', consoleUrl: null }, params: { incidentId: INC, incidentType: 2, number: 4711, text: 'n' }, reason: null, proposer: ADMIN });
    await s.svc.propose(isolateInput(ADMIN2));
    await s.store.close();
  });

  test('node action answer check: success true = done, false = failed, anything else = unknown', () => {
    expect(nodeActionResult({ result: { success: true, data: { status: 1 } } })).toEqual({ data: { status: 1 } });
    expect(() => nodeActionResult({ result: { success: false } })).toThrow(/success: false/);
    expect(() => nodeActionResult({ result: true })).toThrow(/no success flag/);
    expect(() => nodeActionResult({})).toThrow(/no success flag/);
  });

  test('facts show hidden characters visibly if any reach the store', async () => {
    const s = setup({ types: ENABLED_TYPES });
    const t = ENABLED_TYPES.find(x => x.type === 'file_quarantine') as ActionType<ResponseParams>;
    expect(t.facts!({ incidentId: INC, incidentNumber: 1, nodeId: N_FILE, endpointId: EP, hostName: 'h', path: 'a\u202Eb' }).find(f => f.label === 'File path')!.value).toBe('a\u202Eb');
    const a = await s.svc.propose({
      type: 'file_quarantine', target: { kind: 'endpoint', id: EP, label: 'h', consoleUrl: null },
      params: { incidentId: INC, incidentNumber: 1, nodeId: N_FILE, endpointId: EP, hostName: 'h', path: 'a\u202Eb' }, reason: null, proposer: ADMIN,
    });
    expect((await s.svc.get(ADMIN, a.id)).facts.find(f => f.label === 'File path')!.value).toBe('a<U+202E>b');
    await s.store.close();
  });
});

describe('review fixes', () => {
  test('a duplicated node _id is refused on every selection path (pid, endpoint default, sha256)', async () => {
    const dupProc = { ...NODES[1], type: 4 };
    const dupEp = { ...NODES[0], type: 1, details: { process: { id: 1, name: 'x.exe' }, endpoint } };
    const unsignedProc = { ...NODES[1], company: { id: SESSION_COMPANY.id }, details: { ...NODES[1].details, file: { ...NODES[1].details.file, digitalSignature: { signed: 2 } } } };
    const cases: Array<[unknown[], Record<string, unknown>]> = [
      [[NODES[0], NODES[1], dupProc], { action: 'kill_process', pid: 4242 }],
      [[NODES[0], dupEp], { action: 'isolate_host' }],
      [[NODES[0], unsignedProc, { ...unsignedProc, type: 8 }], { action: 'blocklist_file', sha256: SHA }],
    ];
    for (const [nodes, args] of cases) {
      const s = setup({ nodes });
      const r = await call(s.deps, { incident: '4711', reason: REASON, ...args });
      expect([args, r.json.error, String(r.json.message)]).toEqual([args, 'invalid_argument', expect.stringMatching(/more than once/)]);
      await s.store.ready;
      await s.store.close();
    }
  });

  test('graph FQDN must equal the index\'s; a graph-only name is kept as an alias for the deny list', async () => {
    const other = setup({ nodes: [{ ...NODES[0], details: { endpoint: { ...endpoint, name: 'ws-test-01.other.test' } } }] });
    expect((await call(other.deps, { action: 'isolate_host', incident: '4711', reason: REASON })).json.error).toBe('invalid_argument');
    await other.store.ready;
    await other.store.close();
    // The index knows only the short name; the graph gives an FQDN in a protected domain
    const env = { ...ROOMY, MCP_RESPONSE_ISOLATE_DENY_HOSTS: '*.secure.test' };
    const s = setup({ env, inventoryName: 'WS-TEST-01', nodes: [{ ...NODES[0], details: { endpoint: { ...endpoint, name: 'ws-test-01.secure.test' } } }] });
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON }, env);
    expect(r.json.error).toBe('host_denied');
    await s.store.ready;
    await s.store.close();
  });

  test('blocklist: no company on the node = refused; a signed observation elsewhere in the graph = refused', async () => {
    const base = { ...NODES[1], details: { ...NODES[1].details, file: { ...NODES[1].details.file, digitalSignature: { signed: 2 } } } };
    const noCo = setup({ nodes: [NODES[0], base] });
    expect((await call(noCo.deps, { action: 'blocklist_file', incident: '4711', node: N_PROC, reason: REASON })).json.error).toBe('invalid_argument');
    await noCo.store.ready;
    await noCo.store.close();
    const withCo = { ...base, company: { id: SESSION_COMPANY.id } };
    const signedFile = { _id: N_FILE, incidentId: INC, type: 4, company: { id: SESSION_COMPANY.id }, details: { file: { path: 'C:\\other\\copy.exe', hashes: { sha256: SHA }, digitalSignature: { signed: 1, specifics: { signer: 'Example Corp' } } }, endpoint } };
    const s = setup({ nodes: [NODES[0], withCo, signedFile] });
    const r = await call(s.deps, { action: 'blocklist_file', incident: '4711', node: N_PROC, reason: REASON });
    expect(r.json).toMatchObject({ error: 'signed_file', message: expect.stringMatching(/another node/) });
    await s.store.ready;
    await s.store.close();
  });

  test('a follow-up note answered success: false is failed (the action stays done)', async () => {
    const s = setup({ answer: (model, method) => method === 'createNote' ? { result: { success: false } } : defaultAnswer(model, method) });
    const r = await call(s.deps, { action: 'isolate_host', incident: '4711', reason: REASON });
    const done = await approveLikePage(s.svc, ADMIN2, r.json.actionId as string);
    expect(done).toMatchObject({ status: 'done', result: { followUpNote: { status: 'failed' } } });
    await s.store.close();
  });

  test('deny-list globs: whole-string, linear time, no regex', () => {
    expect(deniedBy(['ws-*'], ['WS-TEST-01'])).toBe('ws-*');
    expect(deniedBy(['*-01'], ['ws-test-01.example.test'])).toBe('*-01');
    expect(deniedBy(['ws'], ['ws-test-01'])).toBeNull();
    const t0 = Date.now();
    expect(deniedBy(['*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b'], ['a'.repeat(200)])).toBeNull();
    expect(Date.now() - t0).toBeLessThan(500);
  });
});

test('workflow prompts never name propose_response_action, even when it is registered', async () => {
  const { app } = makeApp(baseEnv(keys, BOTH), {});
  const list = await post(app, { jsonrpc: '2.0', id: 4, method: 'prompts/list', params: {} }, adminToken, { 'MCP-Protocol-Version': LEGACY_VERSION });
  const prompts = rpcBody(list).result.prompts as Array<{ name: string; arguments?: Array<{ name: string }> }>;
  const sample: Record<string, string> = { incident: '4711', indicator: '192.0.2.10', last_hours: '24' };
  expect(prompts.length).toBeGreaterThan(0);
  for (const p of prompts) {
    const args = Object.fromEntries((p.arguments ?? []).map(a => [a.name, sample[a.name] ?? '1']));
    const res = await post(app, { jsonrpc: '2.0', id: 5, method: 'prompts/get', params: { name: p.name, arguments: args } }, adminToken, { 'MCP-Protocol-Version': LEGACY_VERSION });
    const text = JSON.stringify(rpcBody(res).result ?? rpcBody(res).error);
    expect([p.name, text.includes('propose_')]).toEqual([p.name, false]);
  }
});
