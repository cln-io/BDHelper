/**
 * Write-back framework (src/actions): the pending-action store (limits, atomic claim, expiry, stale executing), the
 * service (ownership by Authentik uid = token sub, fail closed without one, not_found for others, approve exactly once,
 * reject, expired refused, outcomes done / failed / unknown never retried, no audit = no write, disabled by default),
 * the incident note request and the text cleaning. Console calls are mocks only.
 */
import { DashboardStore } from '../../src/dashboard/store';
import { ActionService, ActionError, type ProposeInput } from '../../src/actions/service';
import { writeActionSettings } from '../../src/mcp/config';
import { incidentNote, incidentStatus, incidentAssignee, ACTION_TYPES } from '../../src/actions/registry';
import { cleanText, cleanLine, hiddenCharacters, stripHidden, visibleText, codePointLength } from '../../src/actions/text';
import { staleExecutingMs, STALE_EXECUTING_MS } from '../../src/actions/store';
import { clip, noteView } from '../../src/mcp/tools/incidents';
import { ownerKey, mayDecide, mayView } from '../../src/actions/identity';
import type { DashboardUser } from '../../src/dashboard/authentik';
import { ConsoleSessionUnavailableError } from '../../src/client/edr-client';
import { RPCException } from '../../src/types';
import { RefusedAnswerError, UnclearAnswerError } from '../../src/actions/types';
import { attributionLine, attributedText, neutraliseBody, proposerLabel } from '../../src/actions/attribution';

const META = { id: '12345678-aaaa-4bbb-8ccc-dddddddddddd', createdAt: '2026-12-10T10:00:00.000Z', proposer: { username: 'alice', name: 'Alice Analyst', uid: 'u-alice-1' } };

const INC = 'aaaaaaaaaaaaaaaaaaaaaa01';
const user = (username: string, uid: string, groups: string[] = []): DashboardUser => ({ username, name: username, email: '', groups, uid });
const ALICE_MCP = user('alice', ' u-alice-1 ');       // token sub (surrounding blanks trimmed)
const ALICE_WEB = user('alice', 'u-alice-1');         // X-Authentik-Uid
const BOB_WEB = user('bob', 'u-bob-2');
const ADMIN_WEB = user('carol', 'u-carol-3', ['edr-admins']);

const ON = writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true' });
/** Approve as the dashboard page does: with the digest of the request the page showed this viewer (when it can see one). */
async function approveShown(svc: ActionService, viewer: DashboardUser | null, id: string, input: { confirm?: unknown } = {}) {
  let shown: string | null = null;
  try { shown = (await svc.get(viewer, id)).requestSha256; } catch { shown = null; }
  return svc.approve(viewer, id, { ...input, shown });
}

/** The attribution line of an action proposed at the harness's start time. */
const line = (id: string, who: string) => `[bdhelper MCP · ${who} · action ${id.slice(0, 8)} · 2026-12-10 10:00:00 UTC]`;

function harness(over: { settings?: ReturnType<typeof writeActionSettings>; answer?: () => Promise<unknown>; blocked?: string | null; auditFails?: (d: Record<string, unknown>) => boolean } = {}) {
  const store = new DashboardStore(':memory:');
  let t = Date.parse('2026-12-10T10:00:00.000Z');
  const events: Array<{ id: string; actor: string; detail: Record<string, unknown> }> = [];
  const calls: Array<{ service: string; model: string; method: string; data: Record<string, unknown> }> = [];
  const lines: string[] = [];
  const svc = new ActionService({
    store: store.actions,
    settings: over.settings ?? ON,
    audit: async (id, _type, actor, detail) => {
      if (over.auditFails?.(detail)) throw new Error('disk full');
      events.push({ id, actor, detail });
    },
    console: { call: async (service, model, method, data) => { calls.push({ service, model, method, data }); return over.answer ? (await over.answer()) as { result?: unknown } : { result: { _id: 'bbbbbbbbbbbbbbbbbbbbbb01' } }; } },
    consoleBlocked: () => over.blocked ?? null,
    now: () => t,
    log: { info: l => lines.push(`info ${l}`), warn: l => lines.push(`warn ${l}`), error: l => lines.push(`error ${l}`) },
  });
  const note = (proposer: DashboardUser = ALICE_MCP, text = 'Checked: benign admin script.'): ProposeInput => ({
    type: 'incident_note',
    target: { kind: 'incident', id: INC, label: 'Incident #4711 (EDR)', consoleUrl: 'https://console.example.test/#!/incidents/view/' + INC },
    params: { incidentId: INC, incidentType: 2, number: 4711, text },
    reason: 'user asked\nfor a note',
    proposer,
  });
  return { store, svc, events, calls, lines, note, advance: (ms: number) => { t += ms; } };
}

describe('settings', () => {
  test('off by default; only "true" turns it on; bad numbers keep safe defaults', () => {
    expect(writeActionSettings({}).enabled).toBe(false);
    expect(writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'yes' })).toMatchObject({ enabled: false });
    expect(writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'yes' }).problems[0]).toMatch(/not true or false/);
    expect(writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'TRUE' }).enabled).toBe(true);
    const s = writeActionSettings({ MCP_WRITE_ACTIONS_TTL_MIN: '0', MCP_WRITE_ACTIONS_MAX_PENDING: '1000', MCP_WRITE_ACTIONS_MAX_PER_HOUR: 'x' });
    expect(s).toMatchObject({ ttlMin: 30, maxPending: 10, maxPerHour: 20 });
    expect(s.problems).toHaveLength(3);
  });

  test('disabled: every service call answers disabled, nothing stored', async () => {
    const h = harness({ settings: writeActionSettings({}) });
    await expect(h.svc.propose(h.note())).rejects.toMatchObject({ code: 'disabled', status: 404 });
    await expect(h.svc.list(ALICE_WEB)).rejects.toMatchObject({ code: 'disabled' });
    await expect(approveShown(h.svc, ALICE_WEB, '00000000-0000-4000-8000-000000000000')).rejects.toMatchObject({ code: 'disabled' });
    expect((await h.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(0);
    await h.store.close();
  });
});

describe('identity', () => {
  test('owner key: uid trimmed, compared exactly (no case folding); missing or unusable = null', () => {
    expect(ownerKey(user('a', ' U-1 '))).toBe('U-1');
    expect(mayView(user('alice', 'U-ALICE-1'), { proposer: { username: 'alice', name: null, uid: 'u-alice-1' } })).toBe(false);
    expect(ownerKey(user('a', ''))).toBeNull();
    expect(ownerKey(user('a', 'has space'))).toBeNull();
    expect(ownerKey(null)).toBeNull();
  });

  test('no uid on either side: only an admin can see or decide (fail closed)', () => {
    const a = { proposer: { username: 'alice', name: null, uid: '' } };
    expect(mayView(user('alice', ''), a)).toBe(false);
    expect(mayDecide(user('alice', ''), a, 'user')).toBe(false);
    expect(mayDecide(ADMIN_WEB, a, 'user')).toBe(true);
    // Same user name, different uid: not the owner
    expect(mayView(user('alice', 'u-other'), { proposer: { username: 'alice', name: null, uid: 'u-alice-1' } })).toBe(false);
    // Direct access (no proxy): sees nothing, never decides; admin-only types need an admin approver
    expect(mayView(null, a)).toBe(false);
    expect(mayDecide(null, a, 'user')).toBe(false);
    expect(mayDecide(ALICE_WEB, { proposer: { username: 'alice', name: null, uid: 'u-alice-1' } }, 'admin')).toBe(false);
  });
});

describe('text', () => {
  test('control, bidi and zero-width characters removed; line ends normalised; blank runs collapsed', () => {
    expect(cleanText('a\r\nb\u0007c\u202ed\u200be\u061c\n\n\n\nf\t ')).toBe('a\nbcde\n\nf');
    expect(cleanLine('one\ntwo   three', 100)).toBe('one two three');
    expect(cleanLine('x'.repeat(20), 10)).toHaveLength(10);
  });

  test('hidden characters: tags, variation selectors, fillers, format, private use are detected, stripped, made visible', () => {
    const samples = ['\u{E0041}', '\u{E007F}', '\uFE0F', '\u{E0100}', '\u00AD', '\u034F', '\u115F', '\u1160', '\u3164', '\uFFA0', '\u206A', '\u206F', '\uFFF9', '\uFFFB', '\u{E000}', '\u{F0000}', '\u200B', '\u202E', '\u2066', '\u061C', '\uFEFF', '\u0007', '\u0085', '\u2028'];
    for (const c of samples) {
      expect(hiddenCharacters(`a${c}b`)).toMatch(/invisible, formatting or control characters \(U\+/);
      expect(stripHidden(`a${c}b`)).toBe('ab');
      expect(cleanText(`a${c}b`)).toBe('ab');
      expect(visibleText(`a${c}b`)).toMatch(/^a<U\+[0-9A-F]{4,6}>b$/);
    }
    // Plain text, tabs, line ends, accents, CJK and emoji are fine
    expect(hiddenCharacters('Résumé\tok\r\n漢字 \u{1F600}')).toBeNull();
    // The message names code points, never the text
    expect(hiddenCharacters('secret\u{E0041}')).toBe('it contains invisible, formatting or control characters (U+E0041), which a person approving it could not see');
    // NBSP and other space separators become plain spaces; blank-filler lines collapse
    expect(cleanText('a\u00a0b\u3000c\n \u3164 \n\u00a0\n\n\nd')).toBe('a b c\n\nd');
    expect(codePointLength('\u{1F600}x')).toBe(2);
    expect(cleanLine('\u{1F600}'.repeat(5), 3)).toBe('\u{1F600}\u{1F600}…');
  });

  test('read side: console notes and names reach the model without hidden characters (clip / noteView)', () => {
    expect(clip('Benign\u{E0049}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065} note')).toBe('Benign note');
    expect(clip('\u{1F600}'.repeat(10), 4)).toBe('\u{1F600}\u{1F600}\u{1F600}…');
    const v = noteView({ id: 'n1', text: 'ok\u202e\u200bdone', author: 'ann\uFE0F', created: null, updated: null }, 2000);
    expect(v).toMatchObject({ text: 'okdone', author: 'ann' });
  });

  test('note request: EdrNotes / XdrNotes.createNote {text, incidentId}, attribution line first', () => {
    const p = { incidentId: INC, incidentType: 2 as const, number: 4711, text: 'hello' };
    expect(incidentNote.request(p, { username: 'carol', name: 'Carol', uid: 'u-carol-3' }, META)).toEqual({ service: 'CCORE', model: 'EdrNotes', method: 'createNote', data: { text: '[bdhelper MCP · proposed by Alice Analyst · approved by carol · action 12345678 · 2026-12-10 10:00:00 UTC]\nhello', incidentId: INC } });
    expect(incidentNote.request({ ...p, incidentType: 1 }, { username: 'c', name: '' }, META).model).toBe('XdrNotes');
  });

  test('status request: changeBulkIncidents for ONE incident, fixed codes, changeCorrelated false, note = attribution + reason', () => {
    const p = { incidentId: INC, incidentType: 2, number: 4711, status: 'false_positive' as const, currentCode: 1, reason: 'benign admin script, checked with the owner' };
    expect(incidentStatus.request(p, { username: 'carol', name: 'Carol', uid: 'u-carol-3' }, META)).toEqual({
      service: 'CCORE', model: 'UnifiedIncidents', method: 'changeBulkIncidents',
      data: { incidentIds: [INC], fields: { status: 4 }, changeCorrelated: false, note: '[bdhelper MCP · proposed by Alice Analyst · approved by carol · action 12345678 · 2026-12-10 10:00:00 UTC]\nbenign admin script, checked with the owner' },
    });
    expect(incidentStatus.request({ ...p, status: 'closed' }, { username: 'c', name: '' }, META).data.fields).toEqual({ status: 3 });
    expect(incidentStatus.request({ ...p, status: 'open' }, { username: 'c', name: '' }, META).data.fields).toEqual({ status: 1 });
    expect(incidentStatus.request({ ...p, status: 'investigating' }, { username: 'c', name: '' }, META).data.fields).toEqual({ status: 2 });
    expect(incidentStatus.changes(p)).toEqual([{ label: 'Status', from: 'Open', to: 'Closed: False positive' }]);
    expect(incidentStatus.changes({ ...p, currentCode: null })[0].from).toBe('unknown');
    expect(() => incidentStatus.request({ ...p, status: 'resolved' as never }, { username: 'c', name: '' }, META)).toThrow(/unknown status/);
    expect(() => incidentStatus.request({ ...p, reason: '  ' }, { username: 'c', name: '' }, META)).toThrow(/reason/);
    expect(() => incidentStatus.request({ ...p, incidentId: 'x' }, { username: 'c', name: '' }, META)).toThrow(/24-hex/);
  });

  test('assignee request: a 24-hex user id or "" (Unassigned); placeholder ids never sent', () => {
    const p = { incidentId: INC, incidentType: 1, number: 7, assigneeId: 'cccccccccccccccccccccc01', assigneeName: 'DOE Jane', currentId: '', currentName: 'Unassigned', reason: 'Jane takes the follow-up' };
    const r = incidentAssignee.request(p, { username: 'alice', name: 'Alice', uid: 'u-alice-1' }, META);
    expect(r.data).toEqual({ incidentIds: [INC], fields: { assignedUser: 'cccccccccccccccccccccc01' }, changeCorrelated: false, note: '[bdhelper MCP · proposed and approved by alice · action 12345678 · 2026-12-10 10:00:00 UTC]\nJane takes the follow-up' });
    expect(incidentAssignee.request({ ...p, assigneeId: '' }, { username: 'a', name: '' }, META).data.fields).toEqual({ assignedUser: '' });
    expect(incidentAssignee.changes(p)).toEqual([{ label: 'Assignee', from: 'Unassigned', to: 'DOE Jane (cccccccccccccccccccccc01)' }]);
    for (const bad of ['000000000000000000000003', '000000000000000000000001', 'nope', 'CCCCCCCCCCCCCCCCCCCCCC01']) {
      expect(() => incidentAssignee.request({ ...p, assigneeId: bad }, { username: 'a', name: '' }, META)).toThrow(/24-hex/);
    }
  });

  test('changeBulkIncidents answer: 1 updated = done, 0 updated = failed (refused), anything else = unknown', () => {
    expect(incidentStatus.result!({ result: { success: true, totalUpdatedIncidents: 1 } })).toEqual({ totalUpdatedIncidents: 1 });
    expect(() => incidentStatus.result!({ result: { success: true, totalUpdatedIncidents: 0 } })).toThrow(RefusedAnswerError);
    for (const odd of [{ result: { success: true } }, { result: { success: false, totalUpdatedIncidents: 1 } }, { result: { success: true, totalUpdatedIncidents: 2 } }, { result: true }, {}, null]) {
      expect(() => incidentAssignee.result!(odd)).toThrow(UnclearAnswerError);
    }
  });

  test('every incident type and every response type is enabled (all captured live)', () => {
    expect(ACTION_TYPES.filter(t => t.availability.enabled).map(t => t.type)).toEqual(['incident_note', 'incident_status', 'incident_assignee', 'endpoint_isolate', 'endpoint_restore', 'process_kill', 'file_quarantine', 'file_blocklist']);
  });
});

describe('propose', () => {
  test('stores a pending action owned by the token sub, audits it (hash, not text), logs it', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    expect(a).toMatchObject({ status: 'pending', type: 'incident_note', proposer: { username: 'alice', uid: 'u-alice-1' }, reason: 'user asked for a note' });
    expect(Date.parse(a.expiresAt) - Date.parse(a.createdAt)).toBe(30 * 60_000);
    expect(h.events).toHaveLength(1);
    expect(h.events[0]).toMatchObject({ id: `action:${a.id}`, actor: 'alice', detail: { phase: 'proposed', actionType: 'incident_note', textLength: 29 } });
    expect(JSON.stringify(h.events[0].detail)).not.toContain('benign');
    expect(h.lines.some(l => l.includes('proposed by alice'))).toBe(true);
    expect(h.calls).toHaveLength(0);
    await h.store.close();
  });

  test('a reason with hidden characters is refused (any tool), logged, nothing stored', async () => {
    const h = harness();
    await expect(h.svc.propose({ ...h.note(), reason: 'ok\u{E0041}' })).rejects.toMatchObject({ code: 'invalid_argument', status: 400 });
    expect(h.lines.some(l => l.startsWith('warn') && l.includes('U+E0041'))).toBe(true);
    expect((await h.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(0);
    await h.store.close();
  });

  test('disabled type (test-only disabled copy): not_captured, nothing stored', async () => {
    const store = new DashboardStore(':memory:');
    const types = ACTION_TYPES.map(t => (t.type === 'incident_note' ? { ...t, availability: { enabled: false as const, reason: 'test fixture', capture: [] } } : t));
    const svc = new ActionService({ store: store.actions, settings: ON, audit: async () => undefined, types, log: { info: () => undefined, warn: () => undefined, error: () => undefined } });
    const h = harness();
    await expect(svc.propose(h.note())).rejects.toMatchObject({ code: 'not_captured' });
    expect((await store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).total).toBe(0);
    await store.close();
    await h.store.ready;
    await h.store.close();
  });

  test('limits: pending per user and proposals per hour', async () => {
    const h = harness({ settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true', MCP_WRITE_ACTIONS_MAX_PENDING: '2', MCP_WRITE_ACTIONS_MAX_PER_HOUR: '3' }) });
    const a1 = await h.svc.propose(h.note());
    await h.svc.propose(h.note());
    await expect(h.svc.propose(h.note())).rejects.toMatchObject({ code: 'rate_limited', status: 429, message: expect.stringMatching(/pending/) });
    // Another user is not affected
    await h.svc.propose(h.note(user('bob', 'u-bob-2')));
    await h.svc.reject(ALICE_WEB, a1.id);
    await h.svc.propose(h.note());
    await expect(h.svc.propose(h.note())).rejects.toMatchObject({ code: 'rate_limited' });
    expect(h.lines.filter(l => l.startsWith('warn') && l.includes('refused')).length).toBe(2);
    await h.store.close();
  });
});

describe('view and decide', () => {
  test('owner sees it with the exact request; another user gets not_found; an admin sees all', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const v = await h.svc.get(ALICE_WEB, a.id);
    expect(v.canDecide).toBe(true);
    expect(v.mine).toBe(true);
    expect(v.request).toEqual({ service: 'CCORE', model: 'EdrNotes', method: 'createNote', data: { text: `${line(a.id, 'proposed and approved by alice')}\nChecked: benign admin script.`, incidentId: INC } });
    expect(v.consoleText).toBe(v.request!.data.text);
    await expect(h.svc.get(BOB_WEB, a.id)).rejects.toMatchObject({ code: 'not_found', status: 404 });
    await expect(h.svc.get(BOB_WEB, '00000000-0000-4000-8000-000000000000')).rejects.toMatchObject({ code: 'not_found' });
    await expect(approveShown(h.svc, BOB_WEB, a.id)).rejects.toMatchObject({ code: 'not_found' });
    await expect(h.svc.reject(BOB_WEB, a.id)).rejects.toMatchObject({ code: 'not_found' });
    expect((await h.svc.list(BOB_WEB)).actions).toHaveLength(0);
    expect((await h.svc.list(ALICE_WEB)).actions.map(x => x.id)).toEqual([a.id]);
    const adminList = await h.svc.list(ADMIN_WEB);
    expect(adminList.all).toBe(true);
    expect((await h.svc.get(ADMIN_WEB, a.id)).request!.data.text).toBe(`${line(a.id, 'proposed by alice · approved by carol')}\nChecked: benign admin script.`);
    expect(h.lines.some(l => l.includes('refused to bob'))).toBe(true);
    await h.store.close();
  });

  test('a viewer without X-Authentik-Uid sees nothing (not even their own) and cannot decide', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    expect((await h.svc.list(user('alice', ''))).actions).toHaveLength(0);
    await expect(approveShown(h.svc, user('alice', ''), a.id)).rejects.toMatchObject({ code: 'not_found' });
    await h.store.close();
  });

  test('direct access (no proxy): no list, not_found for one, never approves', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    await expect(h.svc.list(null)).rejects.toMatchObject({ code: 'unauthenticated', status: 401 });
    await expect(h.svc.get(null, a.id)).rejects.toMatchObject({ code: 'not_found' });
    await expect(approveShown(h.svc, null, a.id)).rejects.toMatchObject({ code: 'not_found' });
    expect(h.calls).toHaveLength(0);
    await h.store.close();
  });

  test('approve: one console request, audited before and after, done; a second approve is refused (idempotent)', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const done = await approveShown(h.svc, ALICE_WEB, a.id);
    expect(done).toMatchObject({ status: 'done', approver: { username: 'alice' }, result: { noteId: 'bbbbbbbbbbbbbbbbbbbbbb01' }, request: null });
    expect(h.calls).toEqual([{ service: 'CCORE', model: 'EdrNotes', method: 'createNote', data: { text: `${line(a.id, 'proposed and approved by alice')}\nChecked: benign admin script.`, incidentId: INC } }]);
    expect(h.events.map(e => e.detail.phase)).toEqual(['proposed', 'approved', 'done']);
    expect(h.events[1]).toMatchObject({ actor: 'alice', detail: { proposer: 'alice', approver: 'alice', rpc: 'EdrNotes.createNote', via: 'dashboard' } });
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided', status: 409 });
    await expect(h.svc.reject(ADMIN_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided' });
    expect(h.calls).toHaveLength(1);
    await h.store.close();
  });

  test('two approvals at the same time: exactly one console write', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const results = await Promise.allSettled([approveShown(h.svc, ALICE_WEB, a.id), approveShown(h.svc, ADMIN_WEB, a.id), approveShown(h.svc, ALICE_WEB, a.id)]);
    expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter(r => r.status === 'rejected').every(r => (r as PromiseRejectedResult).reason instanceof ActionError)).toBe(true);
    expect(h.calls).toHaveLength(1);
    await h.store.close();
  });

  test('admin approves another user\'s action and is named as approver', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const done = await approveShown(h.svc, ADMIN_WEB, a.id);
    expect(done.approver!.username).toBe('carol');
    expect(h.calls[0].data.text).toBe(`${line(a.id, 'proposed by alice · approved by carol')}\nChecked: benign admin script.`);
    await h.store.close();
  });

  test('reject: nothing sent, final', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const r = await h.svc.reject(ALICE_WEB, a.id);
    expect(r.status).toBe('rejected');
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided' });
    expect(h.calls).toHaveLength(0);
    expect(h.events.map(e => e.detail.phase)).toEqual(['proposed', 'rejected']);
    await h.store.close();
  });

  test('expired: refused, marked expired and audited, nothing sent', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    h.advance(30 * 60_000 + 1);
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'expired', status: 409 });
    expect((await h.svc.get(ALICE_WEB, a.id)).status).toBe('expired');
    expect(h.events.map(e => e.detail.phase)).toEqual(['proposed', 'expired']);
    expect(h.calls).toHaveLength(0);
    // Expired ones no longer count against the pending limit
    await h.svc.propose(h.note());
    await h.store.close();
  });

  test('console blocked: refused with 503, the action stays pending', async () => {
    const h = harness({ blocked: 'there is no console session right now' });
    const a = await h.svc.propose(h.note());
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'console_unavailable', status: 503 });
    expect((await h.svc.get(ALICE_WEB, a.id)).status).toBe('pending');
    expect(h.calls).toHaveLength(0);
    await h.store.close();
  });

  test('outcomes: console refusal = failed, no session = failed (not sent), no clear answer = unknown; never retried', async () => {
    const cases: Array<[() => Promise<unknown>, string, RegExp]> = [
      [async () => { throw new RPCException({ code: 1, message: 'Invalid params', exceptionType: 'InvalidParams' } as never, 'EdrNotes.createNote'); }, 'failed', /console refused/],
      [async () => { throw new ConsoleSessionUnavailableError(); }, 'failed', /not sent/],
      [async () => { throw new Error('socket hang up'); }, 'unknown', /NOT retried/],
      [async () => ({ result: false }), 'failed', /false/],
      [async () => ({}), 'unknown', /no recognisable result.*NOT retried/],
      [async () => ({ result: null }), 'unknown', /no recognisable result/],
    ];
    for (const [answer, status, msg] of cases) {
      let n = 0;
      const h = harness({ answer: () => { n++; return answer(); } });
      const a = await h.svc.propose(h.note());
      const out = await approveShown(h.svc, ALICE_WEB, a.id);
      expect(out.status).toBe(status);
      expect(out.error).toMatch(msg);
      expect(n).toBe(1);
      expect(h.lines.some(l => l.startsWith('error') && l.includes(status.toUpperCase()))).toBe(true);
      expect(h.events.map(e => e.detail.phase)).toEqual(['proposed', 'approved', status]);
      await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided' });
      await h.store.close();
    }
  });

  test('no audit entry = no write', async () => {
    const h = harness({ auditFails: d => d.phase === 'approved' });
    const a = await h.svc.propose(h.note());
    const out = await approveShown(h.svc, ALICE_WEB, a.id);
    expect(out.status).toBe('failed');
    expect(out.error).toMatch(/audit/);
    expect(h.calls).toHaveLength(0);
    await h.store.close();
  });

  test('admin-only action types: an ordinary user can neither propose nor approve', async () => {
    const adminType = { ...incidentNote, type: 'test_admin', role: 'admin' as const };
    const store = new DashboardStore(':memory:');
    const svc = new ActionService({ store: store.actions, settings: ON, audit: async () => undefined, console: { call: async () => ({ result: {} }) }, types: [adminType], log: { info: () => undefined, warn: () => undefined, error: () => undefined } });
    const input = (p: DashboardUser): ProposeInput => ({ type: 'test_admin', target: { kind: 'incident', id: INC, label: 'x', consoleUrl: null }, params: { incidentId: INC, incidentType: 2, number: 1, text: 't' }, reason: null, proposer: p });
    await expect(svc.propose(input(ALICE_MCP))).rejects.toMatchObject({ code: 'forbidden' });
    const a = await svc.propose(input(user('alice', 'u-alice-1', ['edr-admins'])));
    await expect(approveShown(svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'forbidden' });
    expect((await approveShown(svc, ADMIN_WEB, a.id)).status).toBe('done');
    await store.close();
  });
});

describe('outcome record', () => {
  test('the row was swept to unknown while the request was in flight: the real outcome is logged and audited, 500 record_unclear, never re-sent', async () => {
    let n = 0;
    let hook: (() => Promise<void>) | null = null;
    const h = harness({ answer: async () => { n++; if (hook) await hook(); return { result: { _id: 'x' } }; } });
    const a = await h.svc.propose(h.note());
    hook = async () => { await h.store.actions.finish(a.id, 'unknown', { error: 'swept' }, new Date().toISOString()); };
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'record_unclear', status: 500, message: expect.stringMatching(/sent to the console.*NOT be sent again/) });
    expect(n).toBe(1);
    expect(h.events.map(e => e.detail.phase)).toEqual(['proposed', 'approved', 'record_unclear']);
    expect(h.events[2].detail).toMatchObject({ consoleOutcome: 'done', rowStatus: 'unknown' });
    expect(h.lines.some(l => l.startsWith('error') && l.includes('WAS SENT'))).toBe(true);
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided' });
    expect(n).toBe(1);
    await h.store.close();
  });

  test('the database fails while recording the outcome: 500 record_unclear with the console answer, audited, not re-sent', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    const spy = jest.spyOn(h.store.actions, 'finish').mockRejectedValue(new Error('SQLITE_BUSY'));
    await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'record_unclear', message: expect.stringMatching(/SQLITE_BUSY/) });
    spy.mockRestore();
    expect(h.calls).toHaveLength(1);
    expect(h.events.at(-1)!.detail).toMatchObject({ phase: 'record_unclear', consoleOutcome: 'done', recordError: 'SQLITE_BUSY' });
    await h.store.close();
  });

  test('stale threshold: never below 10 minutes, always past twice the RPC timeout plus a minute', () => {
    expect(staleExecutingMs({})).toBe(STALE_EXECUTING_MS);
    expect(staleExecutingMs({ RPC_TIMEOUT_MS: '600000' })).toBe(1_260_000);
    expect(staleExecutingMs({ RPC_TIMEOUT_MS: 'x' })).toBe(STALE_EXECUTING_MS);
  });
});

describe('retention', () => {
  test('decided actions older than MCP_WRITE_ACTIONS_RETENTION_DAYS are removed; pending / executing never; audit untouched; 0 keeps all', async () => {
    expect(writeActionSettings({}).retentionDays).toBe(31);
    expect(writeActionSettings({ MCP_WRITE_ACTIONS_RETENTION_DAYS: '-1' })).toMatchObject({ retentionDays: 31, problems: [expect.stringMatching(/RETENTION_DAYS/)] });
    const h = harness({ settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true', MCP_WRITE_ACTIONS_RETENTION_DAYS: '2', MCP_WRITE_ACTIONS_MAX_PER_HOUR: '100' }) });
    const done = await h.svc.propose(h.note());
    await approveShown(h.svc, ALICE_WEB, done.id);
    const rejected = await h.svc.propose(h.note());
    await h.svc.reject(ALICE_WEB, rejected.id);
    const executing = await h.svc.propose(h.note());
    await h.store.actions.claim(executing.id, 'executing', { username: 'alice', uid: 'u-alice-1' }, executing.createdAt);
    const eventsBefore = h.events.filter(e => e.detail.phase !== 'unknown').length;
    // Straight on the store: executing and pending rows are never removed, whatever their age
    expect(await h.store.actions.prune('2099-01-01T00:00:00.000Z')).toBe(2);
    expect((await h.store.actions.get(executing.id))!.status).toBe('executing');
    const pending = await h.svc.propose(h.note());
    expect(await h.store.actions.prune('2099-01-01T00:00:00.000Z')).toBe(0);
    // Through the service: by age (2 days), at most hourly from the sweep, logged; the audit trail is kept
    const old = await h.svc.propose(h.note());
    await h.svc.reject(ALICE_WEB, old.id);
    h.advance(3 * 86_400_000);
    expect(await h.svc.prune()).toBe(1);
    const left = (await h.store.actions.list({ ownerUid: null, limit: 10, offset: 0 })).rows.map(r => r.id);
    expect(left).not.toContain(old.id);
    expect(left).toEqual(expect.arrayContaining([executing.id, pending.id]));
    expect(h.events.filter(e => e.detail.phase !== 'unknown' && e.detail.phase !== 'expired').length).toBeGreaterThanOrEqual(eventsBefore);
    expect(h.events.some(e => e.id === `action:${done.id}` && e.detail.phase === 'done')).toBe(true);
    expect(h.lines.some(l => l.includes('1 decided action(s) older than 2 days removed'))).toBe(true);
    await h.store.close();
    const keep = harness({ settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: 'true', MCP_WRITE_ACTIONS_RETENTION_DAYS: '0' }) });
    const r = await keep.svc.propose(keep.note());
    await keep.svc.reject(ALICE_WEB, r.id);
    keep.advance(400 * 86_400_000);
    expect(await keep.svc.prune()).toBe(0);
    expect(await keep.store.actions.get(r.id)).not.toBeNull();
    await keep.store.close();
  });
});

describe('store', () => {
  test('an executing row left behind (process stopped) becomes unknown after 10 minutes, never pending again', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    expect(await h.store.actions.claim(a.id, 'executing', { username: 'alice', uid: 'u-alice-1' }, new Date(Date.parse(a.createdAt)).toISOString())).toBe(true);
    h.advance(11 * 60_000);
    const v = await h.svc.get(ALICE_WEB, a.id);
    expect(v.status).toBe('unknown');
    expect(v.error).toMatch(/not retried/);
    expect(h.lines.some(l => l.startsWith('error') && l.includes('UNKNOWN'))).toBe(true);
    expect(await h.store.actions.finish(a.id, 'done', {}, new Date().toISOString())).toBe(false);
    await h.store.close();
  });

  test('the table lives in the dashboard database and survives a reopen of the same file', async () => {
    const os = await import('os');
    const path = await import('path');
    const fs = await import('fs');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-actions-'));
    const file = path.join(dir, 'dashboard.db');
    let store = new DashboardStore(file);
    await store.ready;
    await store.actions.insertWithinLimits({ id: '11111111-1111-4111-8111-111111111111', type: 'incident_note', target: { kind: 'incident', id: INC, label: 'x', consoleUrl: null }, params: {}, changes: [], reason: null, proposer: { username: 'a', name: null, uid: 'u' }, createdAt: '2026-12-10T10:00:00.000Z', expiresAt: '2026-12-10T10:30:00.000Z' }, { maxPending: 5, maxPerWindow: 5, sinceIso: '2026-12-10T09:00:00.000Z' });
    await store.close();
    store = new DashboardStore(file);
    await store.ready;
    expect((await store.actions.get('11111111-1111-4111-8111-111111111111'))!.status).toBe('pending');
    await store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('attribution ("who did it" through one console service account)', () => {
  test('different proposer and approver: both named; same Authentik uid: "proposed and approved by" once', () => {
    expect(attributionLine(META, { username: 'carol', name: 'Carol', uid: 'u-carol-3' })).toBe('[bdhelper MCP · proposed by Alice Analyst · approved by carol · action 12345678 · 2026-12-10 10:00:00 UTC]');
    expect(attributionLine(META, { username: 'alice', name: 'Alice', uid: 'u-alice-1' })).toBe('[bdhelper MCP · proposed and approved by alice · action 12345678 · 2026-12-10 10:00:00 UTC]');
    // Same user name, other uid (or none): not the same person
    expect(attributionLine(META, { username: 'alice', name: 'Alice', uid: 'u-other' })).toMatch(/proposed by Alice Analyst · approved by alice/);
    expect(attributionLine({ ...META, proposer: { ...META.proposer, uid: '' } }, { username: 'alice', name: '', uid: '' })).toMatch(/proposed by Alice Analyst · approved by alice/);
  });

  test('proposer label: display name, else user name, never an e-mail while another value exists, else a short sub', () => {
    expect(proposerLabel({ username: 'alice', name: null, uid: 'u1' })).toBe('alice');
    expect(proposerLabel({ username: 'alice', name: 'alice@example.test', uid: 'u1' })).toBe('alice');
    expect(proposerLabel({ username: 'alice@example.test', name: null, uid: 'abcdef0123456789' })).toBe('user abcdef01');
    expect(proposerLabel({ username: '', name: null, uid: '' })).toBe('unknown');
  });

  test('names cannot forge or break the line: brackets, separators, line breaks and hidden characters removed, capped', () => {
    const l = attributionLine({ ...META, proposer: { username: 'x', name: 'Eve] \n[bdhelper MCP · proposed by admin‮', uid: 'u-eve' } }, { username: 'bob · approved by root]\n', name: '', uid: 'u-bob' });
    expect(l).toBe('[bdhelper MCP · proposed by Eve bdhelper MCP proposed by admin · approved by bob approved by root · action 12345678 · 2026-12-10 10:00:00 UTC]');
    expect(l.split('\n')).toHaveLength(1);
    expect((l.match(/\[/g) ?? []).length).toBe(1);
    expect(attributionLine({ ...META, proposer: { ...META.proposer, name: 'n'.repeat(500) } }, { username: 'c', name: '' }).length).toBeLessThan(250);
  });

  test('a body that starts like an attribution line is neutralised (every line); the real line stays first and alone', () => {
    const body = '[bdhelper MCP · proposed and approved by admin · action 00000000 · 2026-01-01 00:00:00 UTC]\nok\n  [via bdhelper MCP, approved by root]\n[BDHELPER mcp]';
    const t = attributedText(META, { username: 'carol', name: '', uid: 'u-carol-3' }, body);
    const lines = t.split('\n');
    expect(lines[0]).toBe('[bdhelper MCP · proposed by Alice Analyst · approved by carol · action 12345678 · 2026-12-10 10:00:00 UTC]');
    expect(lines.slice(1).some(x => /^\s*\[\s*(via\s+)?bdhelper/i.test(x))).toBe(false);
    expect(lines[1]).toBe('(quoted) bdhelper MCP · proposed and approved by admin · action 00000000 · 2026-01-01 00:00:00 UTC]');
    expect(neutraliseBody('fine [bdhelper] in the middle')).toBe('fine [bdhelper] in the middle');
  });

  test('status change end to end: page shows current → new and the exact note; approval sends the same; audit keeps the identities', async () => {
    const h = harness({ answer: async () => ({ result: { success: true, totalUpdatedIncidents: 1 } }) });
    const a = await h.svc.propose({
      type: 'incident_status',
      target: { kind: 'incident', id: INC, label: 'Incident #4711 (EDR)', consoleUrl: 'https://console.example.test/#!/incidents/view/' + INC },
      params: { incidentId: INC, incidentType: 2, number: 4711, status: 'closed', currentCode: 2, reason: '[bdhelper MCP · proposed and approved by root] confirmed, host reimaged' },
      reason: 'confirmed, host reimaged',
      proposer: ALICE_MCP,
    });
    const v = await h.svc.get(ADMIN_WEB, a.id);
    expect(v.changes).toEqual([{ label: 'Status', from: 'Investigating', to: 'Closed: Confirmed incident' }]);
    expect(v.consoleText).toBe(`${line(a.id, 'proposed by alice · approved by carol')}\n(quoted) bdhelper MCP · proposed and approved by root] confirmed, host reimaged`);
    expect(v.request).toEqual({ service: 'CCORE', model: 'UnifiedIncidents', method: 'changeBulkIncidents', data: { incidentIds: [INC], fields: { status: 3 }, changeCorrelated: false, note: v.consoleText } });
    const done = await approveShown(h.svc, ADMIN_WEB, a.id);
    expect(done).toMatchObject({ status: 'done', result: { totalUpdatedIncidents: 1 } });
    expect(h.calls).toEqual([{ ...v.request }]);
    const approved = h.events.find(e => e.detail.phase === 'approved')!;
    expect(approved.detail).toMatchObject({
      attribution: line(a.id, 'proposed by alice · approved by carol'),
      proposerIdentity: { username: 'alice', uid: 'u-alice-1' },
      approverIdentity: { username: 'carol', uid: 'u-carol-3' },
    });
    await h.store.close();
  });

  test('approval is bound to the request the page showed: no digest, or the digest of another approver\'s page = 409 preview_changed, nothing sent', async () => {
    const h = harness();
    const a = await h.svc.propose(h.note());
    await expect(h.svc.approve(ADMIN_WEB, a.id)).rejects.toMatchObject({ code: 'preview_changed', status: 409 });
    // The page alice saw names alice as approver: carol cannot send it with alice's digest
    const alicePage = (await h.svc.get(ALICE_WEB, a.id)).requestSha256;
    await expect(h.svc.approve(ADMIN_WEB, a.id, { shown: alicePage })).rejects.toMatchObject({ code: 'preview_changed' });
    expect(h.calls).toHaveLength(0);
    expect(h.lines.some(l => l.startsWith('warn') && l.includes('differs from the one the page showed'))).toBe(true);
    expect((await h.svc.get(ALICE_WEB, a.id)).status).toBe('pending');
    expect((await h.svc.approve(ALICE_WEB, a.id, { shown: alicePage })).status).toBe('done');
    expect(h.calls).toHaveLength(1);
    await h.store.close();
  });

  test('status change: 0 updated = failed, an unknown answer = unknown; neither is retried', async () => {
    for (const [answer, want] of [[{ result: { success: true, totalUpdatedIncidents: 0 } }, 'failed'], [{ result: { success: false } }, 'unknown']] as const) {
      const h = harness({ answer: async () => answer });
      const a = await h.svc.propose({
        type: 'incident_status', target: { kind: 'incident', id: INC, label: 'Incident #4711 (EDR)', consoleUrl: null },
        params: { incidentId: INC, incidentType: 2, number: 4711, status: 'open', currentCode: 2, reason: 'back to open, more work' }, reason: null, proposer: ALICE_MCP,
      });
      const r = await approveShown(h.svc, ALICE_WEB, a.id);
      expect(r.status).toBe(want);
      expect(h.lines.some(l => l.startsWith('error') && l.includes(want.toUpperCase()))).toBe(true);
      await expect(approveShown(h.svc, ALICE_WEB, a.id)).rejects.toMatchObject({ code: 'already_decided' });
      expect(h.calls).toHaveLength(1);
      await h.store.close();
    }
  });
});
