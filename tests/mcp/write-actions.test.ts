/**
 * MCP write-back tools: absent unless MCP_WRITE_ACTIONS_ENABLED=true; propose_incident_note only stores a pending
 * action owned by the token's sub and says plainly nothing was written (confirmUrl is the dashboard page, a GET that
 * only shows); there is no tool that approves; propose_incident_update stores one pending status / assignee change per
 * field (current → new, closed incidents never reopened, assignees resolved from the console's user list only).
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, accessClaims, LEGACY_VERSION, type Keys } from './helpers';
import type { McpDeps } from '../../src/mcp/deps';
import { DashboardStore } from '../../src/dashboard/store';
import { ActionService } from '../../src/actions/service';
import { writeActionSettings } from '../../src/mcp/config';
import { TOOLS, toolsFor, toolsForConfig } from '../../src/mcp/server';
import { WRITE_TOOL_NAMES as ALL_WRITE_TOOL_NAMES, RESPONSE_TOOL_NAMES } from '../../src/mcp/tools/write-actions';

// The note / update proposals (propose_response_action has its own flag: tests/mcp/response-actions.test.ts)
const WRITE_TOOL_NAMES = new Set([...ALL_WRITE_TOOL_NAMES].filter(n => !RESPONSE_TOOL_NAMES.has(n)));

const INC = 'aaaaaaaaaaaaaaaaaaaaaa01';
const ON = { MCP_WRITE_ACTIONS_ENABLED: 'true' };

let keys: Keys;
let token: string;
const spies: jest.SpyInstance[] = [];

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa, accessClaims({ sub: 'U-Alice-1' }));
});
afterAll(() => { keys.server.close(); });
beforeEach(() => { for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation(() => undefined)); });
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const USER_A = 'cccccccccccccccccccccc01';
const USER_B = 'cccccccccccccccccccccc02';
const SERVICE_USER = 'cccccccccccccccccccccc09';
/** UnifiedIncidents.getAvailableUsersForAssigningIncident as captured: {_id, profile: {fullName}, company}, the session's account first with its real id. */
const ASSIGNABLE = [
  { _id: SERVICE_USER, profile: { fullName: 'SERVICE Account' }, company: { id: 'dddddddddddddddddddddd01', name: 'Example' } },
  { _id: USER_A, profile: { fullName: 'DOE Jane' }, company: { id: 'dddddddddddddddddddddd01', name: 'Example' } },
  { _id: USER_B, profile: { fullName: 'ROE Rick' }, company: { id: 'dddddddddddddddddddddd01', name: 'Example' } },
  { _id: 'cccccccccccccccccccccc03', profile: { fullName: 'ROE Rick' }, company: { id: 'dddddddddddddddddddddd01', name: 'Example' } },
];
const USERS = ASSIGNABLE.map(u => ({ id: u._id, name: u.profile.fullName, companyId: u.company.id }));

function setup(enabled = true, incident: Record<string, unknown> = { status: 1, assignedUser: { id: null, companyId: null } }) {
  const store = new DashboardStore(':memory:');
  const consoleCalls: unknown[] = [];
  const svc = new ActionService({
    store: store.actions, settings: writeActionSettings(enabled ? ON : {}), audit: (id, t, a, d) => store.addEvent(id, t, a, d),
    console: { call: async (...a) => { consoleCalls.push(a); return { result: {} }; } },
  });
  const reads: string[] = [];
  const port = {
    findIncident: async (ref: string) => { reads.push(ref); return ref === '4711' || ref === INC ? { _id: INC, number: 4711, type: 2, ...incident } : null; },
    getAssignableUsers: async () => { reads.push('users'); return USERS; },
    getAssigneeFilterUsers: async () => { throw new Error('the filter list must not be used for assigning'); },
  };
  const gate = { configured: () => true, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => null };
  const deps: Omit<McpDeps, 'config'> = {
    incidents: { port: port as never, console: gate },
    actions: { settings: svc.settings, type: n => svc.type(n), propose: i => svc.propose(i) },
    audit: async () => undefined,
  };
  return { store, svc, deps, reads, consoleCalls };
}

async function listTools(env: Record<string, string> = {}) {
  const { app } = makeApp(baseEnv(keys, env), {});
  const res = await post(app, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  return rpcBody(res).result.tools as Array<{ name: string; annotations: Record<string, unknown> }>;
}

async function call(deps: Omit<McpDeps, 'config'>, tool: string, args: Record<string, unknown>, env: Record<string, string> = ON) {
  const { app } = makeApp(baseEnv(keys, { BITDEFENDER_BASE_URL: 'https://console.example.test', ...env }), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: tool, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  const msg = rpcBody(res);
  if (msg.error) return { isError: true, json: { error: 'rpc_error' } as Record<string, unknown> };
  return { isError: msg.result?.isError === true, json: toolJson(msg) };
}

test('off by default: no propose tool is listed or callable', async () => {
  const names = (await listTools()).map(t => t.name);
  for (const n of WRITE_TOOL_NAMES) expect(names).not.toContain(n);
  const s = setup();
  const r = await call(s.deps, 'propose_incident_note', { incident: '4711', text: 'x' }, {});
  expect(r.isError).toBe(true);
  expect(await s.store.actions.list({ ownerUid: null, limit: 5, offset: 0 })).toMatchObject({ total: 0 });
  await s.store.close();
});

test('on: exactly two new tools, neither read-only nor destructive, and no tool can approve or execute', async () => {
  const tools = await listTools(ON);
  const names = tools.map(t => t.name);
  expect(names).toEqual(expect.arrayContaining([...WRITE_TOOL_NAMES]));
  expect(toolsFor(TOOLS, false, true).length - toolsFor(TOOLS, false, false).length).toBe(2);
  for (const n of WRITE_TOOL_NAMES) expect(tools.find(t => t.name === n)!.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: false });
  expect(names.filter(n => /approve|confirm|execute|reject/i.test(n))).toEqual([]);
});

test('propose_incident_note: stores a pending note for the token\'s user, writes nothing, says so', async () => {
  const s = setup();
  const r = await call(s.deps, 'propose_incident_note', { incident: '#4711', text: 'Benign:\r\n admin\u00a0script  \n\n\n\n.', reason: 'asked by the user' });
  expect(r.isError).toBe(false);
  expect(r.json).toMatchObject({ written: false, status: 'pending_approval', target: { id: INC, label: 'Incident #4711 (EDR)' } });
  expect(r.json.message).toMatch(/^Nothing has been written to the console/);
  expect(r.json.confirmUrl).toBe(`https://bdhelper.example.test/dashboard/actions/${r.json.actionId}`);
  expect(r.json.note.text).toBe('Benign:\n admin script\n\n.');
  expect(r.json.note.firstLine).toMatch(/^\[bdhelper MCP · proposed by Alice Example · approved by <approver> · action [0-9a-f]{8} · \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\]$/);
  expect(s.consoleCalls).toHaveLength(0);
  const stored = await s.store.actions.get(r.json.actionId);
  expect(stored).toMatchObject({ status: 'pending', proposer: { username: 'alice', uid: 'U-Alice-1' }, params: { incidentId: INC, incidentType: 2, text: 'Benign:\n admin script\n\n.' } });
  await s.store.close();
});

test('propose_incident_note: too long text and an unknown incident are refused, nothing stored', async () => {
  const s = setup();
  const long = await call(s.deps, 'propose_incident_note', { incident: '4711', text: 'x'.repeat(2001) });
  expect(long.json.error).toBe('invalid_argument');
  const missing = await call(s.deps, 'propose_incident_note', { incident: '9999', text: 'x' });
  expect(missing.json.error).toBe('not_found');
  const empty = await call(s.deps, 'propose_incident_note', { incident: '4711', text: '  \n\n ' });
  expect(empty.json.error).toBe('invalid_argument');
  // 2,000 characters counted in code points: 2,000 emoji (4,000 UTF-16 units) are accepted by the length rule
  const astral = await call(s.deps, 'propose_incident_note', { incident: '4711', text: '\u{1F600}'.repeat(2000) });
  expect(astral.isError).toBe(false);
  await s.svc.reject({ username: 'carol', name: 'c', email: '', groups: ['edr-admins'], uid: 'u-carol' }, astral.json.actionId as string);
  expect((await s.store.actions.list({ ownerUid: null, status: 'pending', limit: 5, offset: 0 })).total).toBe(0);
  await s.store.close();
});

test('propose_incident_note: hidden characters in text or reason are REFUSED (named by code point), never stripped into a note', async () => {
  const s = setup();
  const hidden = ['admin script\u202e.', 'ok\u{E0049}\u{E0067}\u{E006E}', 'a\uFE0Fb', 'a\u{E0100}b', 'soft\u00ADhyphen', 'x\u034Fy', '\u3164', 'a\uFFA0b', 'a\u115Fb', 'a\u206Ab', 'a\uFFF9b', 'bell\u0007', 'a\u200bb', 'a\u2028b'];
  for (const text of hidden) {
    const r = await call(s.deps, 'propose_incident_note', { incident: '4711', text });
    expect(r.json.error).toBe('invalid_argument');
    expect(r.json.message).toMatch(/text refused: it contains invisible, formatting or control characters \(U\+/);
    expect(r.json.message).not.toContain(text);
  }
  const reason = await call(s.deps, 'propose_incident_note', { incident: '4711', text: 'fine', reason: 'see\u{E0041}' });
  expect(reason.json.error).toBe('invalid_argument');
  expect(reason.json.message).toMatch(/^reason refused/);
  expect((await s.store.actions.list({ ownerUid: null, limit: 5, offset: 0 })).total).toBe(0);
  await s.store.close();
});

test('propose_incident_update status: one pending change (current → new), reason required, nothing sent', async () => {
  const s = setup();
  const r = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'False Positive', reason: 'benign admin script, owner confirmed' });
  expect(r.isError).toBe(false);
  expect(r.json).toMatchObject({ written: false, status: 'pending_approval', changes: [{ label: 'Status', from: 'Open', to: 'Closed: False positive' }] });
  expect(r.json.consoleNote).toMatchObject({ text: 'benign admin script, owner confirmed' });
  expect((r.json.consoleNote as { firstLine: string }).firstLine).toMatch(/^\[bdhelper MCP · proposed by Alice Example · approved by <approver> · action /);
  const stored = await s.store.actions.get(r.json.actionId as string);
  expect(stored).toMatchObject({ type: 'incident_status', params: { incidentId: INC, status: 'false_positive', currentCode: 1, reason: 'benign admin script, owner confirmed' } });
  expect(s.consoleCalls).toHaveLength(0);
  // The approval page shows and sends changeBulkIncidents with status 4 and the attributed note
  const v = await s.svc.get({ username: 'alice', name: 'Alice', email: '', groups: [], uid: 'U-Alice-1' }, r.json.actionId as string);
  expect(v.request!.data).toEqual({ incidentIds: [INC], fields: { status: 4 }, changeCorrelated: false, note: v.consoleText });
  expect(v.consoleText).toMatch(/^\[bdhelper MCP · proposed and approved by alice · action [0-9a-f]{8} · .* UTC\]\nbenign admin script, owner confirmed$/);
  await s.store.close();
});

test('propose_incident_update status: refused without a real reason, for the same status, and closed → open / investigating', async () => {
  const s = setup(true, { status: 3, assignedUser: { id: null, companyId: null } });
  expect((await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'closed' })).isError).toBe(true);
  expect((await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'false_positive', reason: 'short' })).json.error).toBe('invalid_argument');
  expect((await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'false_positive', reason: 'x'.repeat(501) })).json.error).toBe('invalid_argument');
  expect((await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'false_positive', reason: 'looks fine\u{E0041} to me' })).json.message).toMatch(/^reason refused/);
  const same = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'closed', reason: 'already done, confirming' });
  expect(same.json.message).toMatch(/already Closed: Confirmed incident/);
  for (const status of ['open', 'investigating']) {
    const r = await call(s.deps, 'propose_incident_update', { incident: '4711', status, reason: 'reopen for more analysis' });
    expect(r.json.error).toBe('invalid_argument');
    expect(r.json.message).toMatch(/does not let a closed incident go back/);
  }
  expect((await s.store.actions.list({ ownerUid: null, limit: 5, offset: 0 })).total).toBe(0);
  expect(s.consoleCalls).toHaveLength(0);
  await s.store.close();
});

test('propose_incident_update assignee: exact console name or id → user id, "unassigned" → "", placeholders and ambiguity refused', async () => {
  const s = setup();
  const byName = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: '  doe   jane ', reason: 'Jane takes the follow-up' });
  expect(byName.isError).toBe(false);
  expect(byName.json.changes).toEqual([{ label: 'Assignee', from: 'Unassigned', to: `DOE Jane (${USER_A})` }]);
  expect((await s.store.actions.get(byName.json.actionId as string))!.params).toMatchObject({ assigneeId: USER_A, assigneeName: 'DOE Jane', currentId: '' });
  const byId = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: USER_B, reason: 'Rick takes the follow-up' });
  expect((await s.store.actions.get(byId.json.actionId as string))!.params).toMatchObject({ assigneeId: USER_B, assigneeName: 'ROE Rick' });
  const ambiguous = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: 'ROE Rick', reason: 'Rick takes the follow-up' });
  expect(ambiguous.json.error).toBe('invalid_argument');
  expect((ambiguous.json.detail as { candidates: unknown[] }).candidates).toHaveLength(2);
  const missing = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: 'DOE', reason: 'someone takes the follow-up' });
  expect(missing.json.error).toBe('not_found');
  expect((missing.json.detail as { candidates: unknown[] }).candidates).toEqual([{ name: 'DOE Jane', id: USER_A }]);
  for (const assignee of ['000000000000000000000003', '000000000000000000000002']) {
    const r = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee, reason: 'assign to the service user' });
    expect(r.isError).toBe(true);
  }
  // The session's own console account is in the captured assign list with its real id: assignable
  const svcUser = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: 'SERVICE Account', reason: 'assign to the service user' });
  expect((await s.store.actions.get(svcUser.json.actionId as string))!.params).toMatchObject({ assigneeId: SERVICE_USER });
  // Already unassigned
  const same = await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: 'unassigned', reason: 'nobody is on it any more' });
  expect(same.json.message).toMatch(/already unassigned/);
  expect((await s.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(3);
  expect(s.consoleCalls).toHaveLength(0);
  await s.store.close();
});

test('propose_incident_update: unassign an assigned incident, and status + assignee = two separate proposals', async () => {
  const s = setup(true, { status: 2, assignedUser: { id: USER_A, companyId: 'dddddddddddddddddddddd01' } });
  const both = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'closed', assignee: 'Unassigned', reason: 'closed after the review' });
  expect(both.isError).toBe(false);
  const proposals = both.json.proposals as Array<{ type: string; actionId: string; changes: unknown }>;
  expect(proposals.map(p => p.type)).toEqual(['incident_status', 'incident_assignee']);
  expect(proposals[1].changes).toEqual([{ label: 'Assignee', from: 'DOE Jane', to: 'Unassigned' }]);
  expect(both.json.message).toMatch(/2 separate proposals/);
  const v = await s.svc.get({ username: 'carol', name: 'Carol', email: '', groups: ['edr-admins'], uid: 'u-carol' }, proposals[1].actionId);
  expect(v.request!.data).toMatchObject({ incidentIds: [INC], fields: { assignedUser: '' }, changeCorrelated: false });
  expect(v.consoleText).toMatch(/^\[bdhelper MCP · proposed by Alice Example · approved by carol · /);
  expect(s.consoleCalls).toHaveLength(0);
  await s.store.close();
});

test('propose_incident_update: a user not in the assign list is not assignable; an unknown current status is not moved to open; a 24-digit id must be that incident', async () => {
  const s = setup(true, { status: 9, assignedUser: { id: null, companyId: null } });
  expect((await call(s.deps, 'propose_incident_update', { incident: '4711', assignee: 'NOLIST Ned', reason: 'Ned takes the follow-up' })).json.error).toBe('not_found');
  const unknown = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'investigating', reason: 'looking into it now' });
  expect(unknown.json.error).toBe('invalid_argument');
  expect(unknown.json.message).toMatch(/unknown \(code 9\)/);
  // Closing works from an unknown status (the page shows "unknown (code 9)")
  const close = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'closed', reason: 'confirmed and remediated' });
  expect(close.json.changes).toEqual([{ label: 'Status', from: 'unknown (code 9)', to: 'Closed: Confirmed incident' }]);
  // A 24-digit reference the lookup resolves to another incident (as a number): refused
  s.deps.incidents!.port.findIncident = (async () => ({ _id: INC, number: 4711, type: 2, status: 1 })) as never;
  const digits = await call(s.deps, 'propose_incident_update', { incident: '000000000000000000004711', status: 'closed', reason: 'confirmed and remediated' });
  expect(digits.json.error).toBe('not_found');
  expect((await s.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(1);
  await s.store.close();
});

test('propose_incident_update: when the second change hits a limit, the first is reported as pending (partial), not lost', async () => {
  const s = setup(true, { status: 1, assignedUser: { id: null, companyId: null } });
  s.deps.actions = { ...s.deps.actions!, propose: async i => { if (i.type === 'incident_assignee') { const { ActionError } = await import('../../src/actions/service'); throw new ActionError(429, 'rate_limited', 'too many pending'); } return s.svc.propose(i); } };
  const r = await call(s.deps, 'propose_incident_update', { incident: '4711', status: 'closed', assignee: 'DOE Jane', reason: 'closed after the review' });
  expect(r.isError).toBe(false);
  expect(r.json).toMatchObject({ written: false, partial: { notProposed: 'incident_assignee', error: 'rate_limited' } });
  expect((r.json.partial as { message: string }).message).toMatch(/Only the status change is pending; do not propose it again/);
  expect((await s.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(1);
  await s.store.close();
});

test('one shared tool list for the server, the unknown-tool audit and the usage page: the write flag is honoured', () => {
  const names = (cfg: Parameters<typeof toolsForConfig>[1]) => toolsForConfig(TOOLS, cfg).map(t => t.name);
  for (const n of WRITE_TOOL_NAMES) {
    expect(names({ liveSearch: { enabled: false }, writeActions: { enabled: true } })).toContain(n);
    expect(names({ liveSearch: { enabled: false }, writeActions: { enabled: false } })).not.toContain(n);
  }
  expect(names({})).toEqual(toolsFor(TOOLS, false, false).map(t => t.name));
});
