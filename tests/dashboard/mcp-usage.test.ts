/**
 * MCP usage page: the store's reads and argument-preview retention, the report (buildMcpUsage: per tool, per user,
 * timeline, percentiles, never-used, unregistered names), the API's admin / own scopes and the page route.
 */
import express from 'express';
import request from 'supertest';
import { DashboardStore, type McpToolCallRow } from '../../src/dashboard/store';
import { buildMcpUsage, percentile, UNKNOWN_TOOLS, readMcpUsageRetentionDays, type RegisteredTool } from '../../src/dashboard/mcp-usage';
import { createMcpUsageRouter } from '../../src/dashboard/mcp-usage-routes';
import { PAGE_ROUTE } from '../../src/dashboard/index';

const NOW = Date.parse('2026-12-10T12:00:00.000Z');
const TOOLS: RegisteredTool[] = [
  { name: 'list_incidents', title: 'List incidents', role: 'user' },
  { name: 'get_host', title: 'Get host', role: 'user' },
  { name: 'get_status', title: 'Status', role: 'user' },
];

function row(over: Partial<McpToolCallRow>): McpToolCallRow {
  return { at: '2026-12-10T10:00:00.000Z', actor: 'alice', tool: 'list_incidents', outcome: 'ok', code: null, ms: 100, argsPreview: null, issues: null, ...over };
}

describe('buildMcpUsage', () => {
  const rows = [
    row({ ms: 100 }),
    row({ ms: 300, actor: 'bob' }),
    row({ ms: 2000, outcome: 'error', code: 'timeout', argsPreview: '{"q":"x"}', at: '2026-12-10T11:00:00.000Z' }),
    row({ tool: 'get_host', ms: 50, outcome: 'error', code: 'invalid_arguments', actor: 'bob', argsPreview: '{"host":1}', issues: ['host: expected string'] }),
    row({ tool: 'made_up', ms: 5, outcome: 'error', code: 'unknown_tool', actor: 'bob' }),
  ];
  const base = { rows, tools: TOOLS, days: 1, now: NOW, truncated: false, retentionDays: 31, liveSearchEnabled: false };

  test('admin: per tool and per user counts, failure rates, codes, percentiles, never used, unregistered names', () => {
    const r = buildMcpUsage({ ...base, isAdmin: true, viewer: 'alice' }) as any;
    expect(r.scope).toBe('all');
    expect(r.totals).toMatchObject({ calls: 5, errors: 3, users: 2, registeredTools: 3, usedTools: 2 });
    const li = r.tools.find((t: any) => t.tool === 'list_incidents');
    expect(li).toMatchObject({ calls: 3, ok: 2, errors: 1, failureRate: 0.333, p50Ms: 300, p95Ms: 2000, users: 2, registered: true, topCodes: [{ code: 'timeout', count: 1 }] });
    expect(r.tools.find((t: any) => t.tool === 'made_up')).toMatchObject({ registered: false, calls: 1 });
    expect(r.neverUsed).toEqual(['get_status']);
    expect(r.users.map((u: any) => [u.user, u.calls])).toEqual([['bob', 3], ['alice', 2]]);
    expect(r.recentFailures).toHaveLength(3);
    expect(r.recentFailures.find((f: any) => f.code === 'invalid_arguments')).toMatchObject({ user: 'bob', args: '{"host":1}', issues: ['host: expected string'] });
    expect(r.slowest[0]).toMatchObject({ ms: 2000, tool: 'list_incidents' });
    expect(r.bucket).toBe('hour');
    expect(r.timeline).toHaveLength(25);
    expect(r.timeline.find((b: any) => b.t === '2026-12-10T10:00:00.000Z')).toEqual({ t: '2026-12-10T10:00:00.000Z', calls: 4, errors: 2 });
  });

  test('non-admin: counts for everyone, no users, only their own calls in the lists', () => {
    const r = buildMcpUsage({ ...base, isAdmin: false, viewer: 'alice' }) as any;
    expect(r.scope).toBe('own');
    expect(r.users).toBeNull();
    expect(r.totals.calls).toBe(5);
    expect(r.recentFailures.map((f: any) => f.user)).toEqual(['alice']);
    expect(r.slowest.every((c: any) => c.user === 'alice')).toBe(true);
    expect(JSON.stringify(r)).not.toContain('bob');
    // made-up tool names of other users' chats: one combined row
    expect(JSON.stringify(r)).not.toContain('made_up');
    expect(r.tools.find((t: any) => t.tool === UNKNOWN_TOOLS)).toMatchObject({ registered: false, calls: 1 });
  });

  test('daily buckets for 7 days; percentile', () => {
    const r = buildMcpUsage({ ...base, days: 7, isAdmin: true, viewer: null }) as any;
    expect(r.bucket).toBe('day');
    expect(r.timeline).toHaveLength(8);
    expect(percentile([], 50)).toBeNull();
    expect(percentile([1, 2, 3, 4], 50)).toBe(2);
    expect(percentile([1, 2, 3, 4], 95)).toBe(4);
  });

  test('MCP_USAGE_RETENTION_DAYS', () => {
    expect(readMcpUsageRetentionDays({})).toEqual({ days: 31, problem: null });
    expect(readMcpUsageRetentionDays({ MCP_USAGE_RETENTION_DAYS: '0' })).toEqual({ days: 0, problem: null });
    expect(readMcpUsageRetentionDays({ MCP_USAGE_RETENTION_DAYS: 'x' }).problem).toContain('MCP_USAGE_RETENTION_DAYS');
  });
});

describe('DashboardStore MCP tool calls', () => {
  let store: DashboardStore;
  beforeEach(() => { store = new DashboardStore(':memory:'); });
  afterEach(() => store.close());

  test('listMcpToolCalls reads the window; pruneMcpArgPreviews strips old previews and keeps the events', async () => {
    await store.addEvent('mcp:1', 'mcp_tool_call', 'alice', { tool: 'get_host', outcome: 'error', code: 'not_found', ms: 12, args_preview: '{"host":"h"}', issues: ['a: b'] });
    await store.addEvent('mcp:2', 'mcp_tool_call', 'alice', { tool: 'get_host', outcome: 'ok', ms: 7 });
    await store.addEvent('other', 'created', 'alice', { tool: 'not an mcp call' });
    const since = new Date(Date.now() - 60_000).toISOString();
    const rows = await store.listMcpToolCalls(since, 100);
    expect(rows).toHaveLength(2);
    expect(rows.find(r => r.code === 'not_found')).toMatchObject({ tool: 'get_host', actor: 'alice', outcome: 'error', ms: 12, argsPreview: '{"host":"h"}', issues: ['a: b'] });
    await (store as any).run("UPDATE file_request_events SET at = '2026-01-01T00:00:00.000Z' WHERE request_id = 'mcp:1'");
    expect(await store.pruneMcpArgPreviews('2026-06-01T00:00:00.000Z')).toBe(1);
    expect(await store.pruneMcpArgPreviews('2026-06-01T00:00:00.000Z')).toBe(0);
    // A later sweep reads only what expired since the previous cutoff: the new failed call, not mcp:1 again
    await store.addEvent('mcp:3', 'mcp_tool_call', 'alice', { tool: 'get_host', outcome: 'error', code: 'timeout', ms: 9, args_preview: '{}' });
    expect(await store.pruneMcpArgPreviews('2099-01-01T00:00:00.000Z', '2026-06-01T00:00:00.000Z')).toBe(1);
    const old = await store.listMcpToolCalls('2025-01-01T00:00:00.000Z', 100);
    expect(old.find(r => r.code === 'not_found')).toMatchObject({ argsPreview: null, issues: null, ms: 12 });
  });
});

describe('GET /dashboard/api/mcp/usage', () => {
  const rows = [row({ actor: 'alice', outcome: 'error', code: 'timeout', argsPreview: '{}' }), row({ actor: 'bob', outcome: 'error', code: 'timeout', argsPreview: '{}' })];
  const store = { listMcpToolCalls: jest.fn(async () => rows) };
  const app = express();
  app.use('/dashboard/api/mcp/usage', createMcpUsageRouter({ store, tools: () => TOOLS, retentionDays: 31, liveSearchEnabled: false, now: () => NOW }));
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { delete process.env.DASHBOARD_ADMIN_GROUP; });
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  const errSpy = jest.spyOn(console, 'error').mockImplementation(() => undefined);

  test('admin sees every user; a user sees only their own calls', async () => {
    const a = await request(app).get('/dashboard/api/mcp/usage?days=31').set('X-Authentik-Username', 'carol').set('X-Authentik-Groups', 'edr-admins');
    expect(a.status).toBe(200);
    expect(a.headers['cache-control']).toBe('no-store');
    expect(a.body.scope).toBe('all');
    expect(a.body.days).toBe(31);
    expect(a.body.recentFailures).toHaveLength(2);
    const u = await request(app).get('/dashboard/api/mcp/usage').set('X-Authentik-Username', 'alice').set('X-Authentik-Groups', 'edr-analysts');
    expect(u.body.scope).toBe('own');
    expect(u.body.days).toBe(7);
    expect(u.body.users).toBeNull();
    expect(u.body.recentFailures.map((f: any) => f.user)).toEqual(['alice']);
  });

  test('bad days: 400; a store failure: 500 and an [mcp-usage] line', async () => {
    expect((await request(app).get('/dashboard/api/mcp/usage?days=5')).status).toBe(400);
    store.listMcpToolCalls.mockRejectedValueOnce(new Error('db locked'));
    const r = await request(app).get('/dashboard/api/mcp/usage');
    expect(r.status).toBe(500);
    expect(errSpy.mock.calls.flat().join('\n')).toContain('[mcp-usage] usage report for anonymous (direct access) failed: db locked');
  });

  test('page route', () => {
    expect(PAGE_ROUTE.test('/dashboard/status/mcp/usage')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/status/mcp/usage/')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/status/mcp/other')).toBe(false);
  });
});
