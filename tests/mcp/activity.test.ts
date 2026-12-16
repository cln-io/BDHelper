/**
 * list_activity (and get_host's consoleActivity block) over the real activity service and an in-memory activity
 * database: host scoping (exact, FQDN through the inventory, a host gone from the inventory), session records folded
 * into their session row, user / event / kind filters, the time window, paging, freshness, dashboard links with URL
 * state, no transcript or raw details, errors. Example values only.
 */
import { startJwks, baseEnv, makeApp, mint, post, rpcBody, toolJson, LEGACY_VERSION, type Keys } from './helpers';
import { ActivityStore } from '../../src/dashboard/activity-store';
import { DashboardStore } from '../../src/dashboard/store';
import { sessionPatch, toActivityRow, wallTime, type SessionPatch } from '../../src/dashboard/activity';
import { createActivityService } from '../../src/services/activity';
import type { ActivityLaneStatus } from '../../src/dashboard/activity-sync';
import type { McpDeps } from '../../src/mcp/deps';
import type { ActivityRawRecord } from '../../src/types/index';
import { activityWindow, hostActivitySummary, parseWhen } from '../../src/mcp/tools/activity';
import type { ToolContext } from '../../src/mcp/registry';
import { DAY, USERS, ZONE, rec, sid } from '../dashboard/activity-fixtures';

const HOUR = 3_600_000;
const ORIGIN = 'https://bdhelper.example.test';

let keys: Keys;
let token: string;
let store: ActivityStore;
let dash: DashboardStore;
let activity: ReturnType<typeof createActivityService>;
let lane: ActivityLaneStatus;
const spies: jest.SpyInstance[] = [];
const NOW = Date.now();

beforeAll(async () => {
  keys = await startJwks();
  token = await mint(keys.rsa);
});
afterAll(() => { keys.server.close(); });

function hostTarget(name: string) { return [{ id: 'e'.repeat(24), model: 2, name, type: 260 }]; }

function session(n: number, host: string, startMs: number, endMs: number | null, u = USERS[1]): ActivityRawRecord[] {
  const base = { endpointName: host, userName: 'shell-user', started: wallTime(startMs, ZONE), streamId: sid(n) };
  const out = [rec(startMs, { model: 96, action: 96, targets: hostTarget(host), details: base }, u)];
  if (endMs !== null) out.push(rec(endMs, { model: 96, action: 97, targets: hostTarget(host), details: { ...base, ended: wallTime(endMs, ZONE), downloadedFiles: [{ path: 'C:\\Temp\\a.log', name: 'a.log' }], uploadedFiles: [] } }, u));
  return out;
}

beforeEach(async () => {
  for (const m of ['log', 'warn', 'error'] as const) spies.push(jest.spyOn(console, m).mockImplementation(() => undefined));
  store = new ActivityStore(':memory:');
  dash = new DashboardStore(':memory:');
  await Promise.all([store.ready, dash.ready]);
  const raw: ActivityRawRecord[] = [
    rec(NOW - 2 * HOUR, { model: 0, action: 1, details: { newDevice: true } }, USERS[0]), // alice.admin logs in to the console
    rec(NOW - 3 * HOUR, { model: 2, action: 4, targets: hostTarget('WS-0042') }, USERS[1]), // bob.ops changes something on WS-0042
    rec(NOW - 1 * HOUR, { model: 2, action: 4, targets: hostTarget('WS-00421') }, USERS[1]), // another host (prefix): not WS-0042
    rec(NOW - 4 * HOUR, { model: 2, action: 4, targets: hostTarget('ws-0042.corp.example.test') }, USERS[0]), // by FQDN
    rec(NOW - 10 * DAY, { model: 2, action: 4, targets: hostTarget('WS-0042') }, USERS[1]), // outside the default 7 days
    rec(NOW - 6 * HOUR, { model: 3, action: 5, targets: [{ id: 'p'.repeat(24), model: 3, name: 'WS-0042', type: 0 }] }, USERS[1]), // a policy named like the host: not the host
    ...session(1, 'WS-0042', NOW - 5 * HOUR, NOW - 5 * HOUR + 30 * 60_000),
    ...session(2, 'WS-0042', NOW - 30 * 60_000, null, USERS[0]), // still open
  ];
  const rows = raw.map(r => toActivityRow(r, ZONE)!);
  await store.upsertRecords(rows, new Date(NOW).toISOString());
  await store.upsertSessions(rows.map(r => sessionPatch(r, ZONE)).filter((p): p is SessionPatch => !!p));
  lane = {
    enabled: true, intervalSec: 300, active: true, running: false, waitingForSession: false, lastStartedAt: null, lastFinishedAt: null,
    lastOkAt: new Date(NOW - 60_000).toISOString(), lastError: null, lastMs: 10, nextRunAt: null, consecutiveFailures: 0,
    backfillDays: 30, retentionDays: 0, completeThrough: new Date(NOW - 60_000).toISOString(), backfilling: false,
    records: rows.length, newest: null, oldest: wallTime(NOW - 10 * DAY, ZONE), sessionLogs: null,
  };
  activity = createActivityService({ store: dash, activity: store, lane: async () => lane, sessionLogs: false, zone: ZONE });
});
afterEach(async () => {
  while (spies.length) spies.pop()!.mockRestore();
  await store.close();
});

async function call(deps: Omit<McpDeps, 'config'>, args: Record<string, unknown> = {}, name = 'list_activity') {
  const { app } = makeApp(baseEnv(keys), deps);
  const res = await post(app, { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name, arguments: args } }, token, { 'MCP-Protocol-Version': LEGACY_VERSION });
  expect(res.status).toBe(200);
  const msg = rpcBody(res);
  return { isError: msg.result?.isError === true, json: toolJson(msg), text: String(msg.result?.content?.[0]?.text ?? '') };
}

/** A one-host inventory: WS-0042 with its FQDN. */
function inventory(): McpDeps['inventory'] {
  const host = { name: 'WS-0042', fqdn: 'ws-0042.corp.example.test', ip: '10.0.0.42', endpointId: 'ep-0042', protectedEntityId: 'pe-0042', groupPath: 'Computers' };
  const lookup = async (ref: string) => ref.toLowerCase().startsWith('ws-0042')
    ? { byId: [], exact: [host], ip: [], prefix: [] }
    : { byId: [], exact: [], ip: [], prefix: [] };
  return { store: { lookup } as any };
}

describe('list_activity', () => {
  test('a host: its actions and remote-shell sessions (records folded into the session), exact match, default 7 days, freshness, links', async () => {
    const r = await call({ activity }, { host: 'WS-0042' });
    expect(r.isError).toBe(false);
    const kinds = r.json.items.map((i: any) => i.kind);
    expect(kinds).toEqual(['remote_shell_session', 'event', 'remote_shell_session']);
    expect(r.json.counts).toEqual({ events: 1, sessions: 2 });
    expect(r.json.total).toBe(3);
    const [open, ev, closed] = r.json.items;
    expect(open).toMatchObject({ host: 'WS-0042', user: 'alice.admin', shellUser: 'shell-user', event: 'Remote shell session (still open)', sessionLog: 'open', source: 'console_activity' });
    expect(closed).toMatchObject({ user: 'bob.ops', userIp: '10.0.0.2', filesDownloaded: 1, durationMin: 30, sessionLog: 'pending' });
    expect(closed.dashboardUrl).toBe(`${ORIGIN}/dashboard/console-activity/sessions/${sid(1)}`);
    expect(ev).toMatchObject({ kind: 'event', user: 'bob.ops', host: 'WS-0042', target: 'WS-0042' });
    expect(ev.dashboardUrl).toMatch(new RegExp(`^${ORIGIN}/dashboard/console-activity/[0-9a-f]{24}$`));
    expect(Date.parse(ev.time)).toBeGreaterThan(NOW - 3 * HOUR - 2000);
    // Never the raw details, the transcript or the console user object
    expect(r.text).not.toMatch(/"details"|"consoleUser"|transcript"|email/);
    expect(r.json.freshness).toMatchObject({ lastReadAt: lane.lastOkAt, completeThrough: lane.completeThrough, backfilling: false, retentionDays: 0, backfillDays: 30 });
    expect(r.json.window).toMatchObject({ basis: 'default: last 7 days', consoleZone: ZONE });
    expect(r.json.coverage).toMatch(/not recorded here/);
    expect(r.json.dashboardUrl).toMatch(new RegExp(`^${ORIGIN}/dashboard/console-activity\\?from=\\d{4}-\\d{2}-\\d{2}&to=\\d{4}-\\d{2}-\\d{2}&target=WS-0042$`));
    expect(r.json.sessionsDashboardUrl).toContain('/dashboard/console-activity/sessions?');
    expect(r.json.sessionsDashboardUrl).toContain('endpoint=WS-0042');
    // No inventory on this server: the name is matched as given, no note about it
    expect(r.json.filters.host).toMatchObject({ name: 'WS-0042', inInventory: false });
    expect(r.json.notes).toBeUndefined();
  });

  test('through the inventory the FQDN matches too; a host gone from the inventory is matched as given with a note', async () => {
    const r = await call({ activity, inventory: inventory() }, { hostname: 'ws-0042', kind: 'events' });
    expect(r.json.filters.host.matched).toEqual(expect.arrayContaining(['ws-0042', 'ws-0042.corp.example.test', '10.0.0.42']));
    // kind events: the session start / end records are listed as records too
    expect(r.json.counts).toEqual({ events: 5, sessions: null });
    expect(r.json.items.map((i: any) => i.user)).toContain('alice.admin');
    expect(r.json.items.every((i: any) => i.kind === 'event')).toBe(true);
    const gone = await call({ activity, inventory: inventory() }, { host: 'LAB-9999' });
    expect(gone.isError).toBe(false);
    expect(gone.json.total).toBe(0);
    expect(gone.json.notes.join(' ')).toMatch(/not in the host inventory now/);
  });

  test('user, event and kind filters', async () => {
    const alice = await call({ activity }, { user: 'ALICE' });
    expect(alice.json.items.map((i: any) => i.user)).toEqual(['alice.admin', 'alice.admin', 'alice.admin']);
    const logins = await call({ activity }, { event: 'login' });
    expect(logins.json.items).toHaveLength(1);
    expect(logins.json.items[0]).toMatchObject({ user: 'alice.admin', newDevice: true, event: expect.any(String) });
    expect(logins.json.counts.sessions).toBeNull();
    expect(logins.json.dashboardUrl).toContain('action=1%2C48%2C42');
    const newDevice = await call({ activity }, { event: 'new_device' });
    expect(newDevice.json.total).toBe(1);
    const shells = await call({ activity }, { event: 'remote_shell' });
    expect(shells.json.items.map((i: any) => i.kind)).toEqual(['remote_shell_session', 'remote_shell_session']);
    expect((await call({ activity }, { kind: 'sessions', user: 'bob' })).json.items.map((i: any) => i.streamId)).toEqual([sid(1)]);
    const bad = await call({ activity }, { event: 'login', kind: 'sessions' });
    expect(bad.isError).toBe(true);
    expect(bad.json.error).toBe('invalid_argument');
  });

  test('time window: last_days, last_hours, since / until days; malformed since refused', async () => {
    expect((await call({ activity }, { host: 'WS-0042', last_days: 30 })).json.counts.events).toBe(2);
    expect((await call({ activity }, { host: 'WS-0042', last_hours: 1 })).json.items.map((i: any) => i.kind)).toEqual(['remote_shell_session']);
    const day = wallTime(NOW - 10 * DAY, ZONE).slice(0, 10);
    const old = await call({ activity }, { host: 'WS-0042', since: day, until: day });
    expect(old.json.total).toBe(1);
    expect(old.json.window.basis).toBe('since, until');
    const bad = await call({ activity }, { since: 'yesterday' });
    expect(bad.json.error).toBe('invalid_argument');
    expect((await call({ activity }, { since: '2026-12-02', until: '2026-12-01' })).json.error).toBe('invalid_argument');
    expect((await call({ activity }, { since: '2026-02-30T12:00Z' })).json.error).toBe('invalid_argument');
    // A session that started before the window and ended in it is listed (its end record is folded into it)
    const startMs = NOW - 5 * HOUR, endMs = startMs + 30 * 60_000;
    const across = await call({ activity }, { host: 'WS-0042', since: new Date(endMs - 60_000).toISOString(), until: new Date(endMs + 60_000).toISOString() });
    expect(across.json.items.map((i: any) => i.streamId)).toEqual([sid(1)]);
  });

  test('paging: limit, next offset, page; the depth cap', async () => {
    const p1 = await call({ activity }, { host: 'WS-0042', limit: 1 });
    expect(p1.json).toMatchObject({ returned: 1, total: 3, truncated: true, offset: 0, next: expect.stringContaining('offset 1') });
    const p2 = await call({ activity }, { host: 'WS-0042', limit: 1, offset: 1 });
    expect(p2.json.items[0].kind).toBe('event');
    const p3 = await call({ activity }, { host: 'WS-0042', limit: 1, page: 3 });
    expect(p3.json).toMatchObject({ returned: 1, truncated: false, page: 3 });
    expect(p3.json.items[0].streamId).toBe(sid(1));
    expect((await call({ activity }, { limit: 50, page: 21 })).json.error).toBe('invalid_argument');
    // next pins the resolved window (a relative window would move between the calls)
    expect(p1.json.next).toBe(`list_activity with the same filters, since "${p1.json.window.since}", until "${p1.json.window.until}" and offset 1`);
    const pinned = await call({ activity }, { host: 'WS-0042', limit: 1, offset: 1, since: p1.json.window.since, until: p1.json.window.until });
    expect(pinned.json.items).toEqual(p2.json.items);
    // The last reachable page is shorter instead of refused
    const last = await call({ activity }, { limit: 30, offset: 990 });
    expect(last.isError).toBe(false);
    expect(last.json.limit).toBe(10);
  });

  test('freshness notes: backfill running, rows newer than completeThrough', async () => {
    lane = { ...lane, backfilling: true, completeThrough: new Date(NOW - 2 * DAY).toISOString() };
    const r = await call({ activity }, {});
    expect(r.json.freshness.backfilling).toBe(true);
    expect(r.json.notes.join(' ')).toMatch(/backfill/);
    expect(r.json.notes.join(' ')).toMatch(/may not be read yet/);
  });

  test('the answer stays inside the budget with long summaries and target lists', async () => {
    const many = Array.from({ length: 60 }, (_, i) => rec(NOW - (i + 1) * 60_000, {
      model: 2, action: 4, targets: Array.from({ length: 40 }, (_, k) => ({ id: 'e'.repeat(24), model: 2, name: `LAB-${String(k).padStart(4, '0')}-${'x'.repeat(200)}`, type: 260 })),
      details: { endpointName: 'y'.repeat(500), note: 'z'.repeat(2000) },
    }, USERS[1]));
    await store.upsertRecords(many.map(r => toActivityRow(r, ZONE)!), new Date(NOW).toISOString());
    const r = await call({ activity }, { kind: 'events', limit: 50 });
    expect(Buffer.byteLength(r.text, 'utf8')).toBeLessThanOrEqual(25_000);
    expect(r.json.returned).toBeGreaterThan(0);
    for (const i of r.json.items) expect(String(i.host ?? '').length).toBeLessThanOrEqual(160);
  });

  test('unavailable without the activity lane; logged like every tool error', async () => {
    const r = await call({}, {});
    expect(r.isError).toBe(true);
    expect(r.json.error).toBe('unavailable');
    expect((console.warn as jest.Mock).mock.calls.flat().join(' ')).toMatch(/list_activity failed \(unavailable\)/);
  });
});

describe('helpers', () => {
  test('parseWhen: console day edges, offset-less times in the console zone, explicit offsets as given', () => {
    expect(new Date(parseWhen('2026-07-01', 'start', ZONE, 'since')).toISOString()).toBe('2026-06-30T22:00:00.000Z');
    expect(new Date(parseWhen('2026-07-01', 'end', ZONE, 'until')).toISOString()).toBe('2026-07-01T21:59:59.999Z');
    expect(new Date(parseWhen('2026-01-15T08:30', 'start', ZONE, 'since')).toISOString()).toBe('2026-01-15T07:30:00.000Z');
    expect(new Date(parseWhen('2026-01-15T08:30:00Z', 'start', ZONE, 'since')).toISOString()).toBe('2026-01-15T08:30:00.000Z');
    expect(() => parseWhen('2026-02-30', 'start', ZONE, 'since')).toThrow(/since/);
    expect(activityWindow({}, 1_000_000_000_000, ZONE)).toEqual({ fromMs: 1_000_000_000_000 - 7 * DAY, toMs: 1_000_000_000_000, basis: 'default: last 7 days' });
  });

  test('get_host consoleActivity: counts of the last 7 days and the newest session; null without the lane', async () => {
    const ctx = { user: { username: 'alice', groups: ['edr-analysts'] }, deps: { activity }, dashboardUrl: () => null } as unknown as ToolContext;
    const ref = { name: 'WS-0042', fqdn: null, ip: null, endpointId: null, protectedEntityId: 'pe-0042', source: 'inventory' as const, dashboardUrl: null, consoleUrl: null };
    const s = await hostActivitySummary(ctx, ref);
    expect(s).toMatchObject({ last7Days: { events: 1, remoteShellSessions: 2 }, newestSession: { user: 'alice.admin', open: true }, next: 'list_activity { host: "WS-0042" }' });
    expect(JSON.stringify(s)).not.toContain('shellUser');
    expect(Buffer.byteLength(JSON.stringify(s))).toBeLessThan(400);
    expect(await hostActivitySummary({ ...ctx, deps: {} } as unknown as ToolContext, ref)).toBeNull();
  });
});
