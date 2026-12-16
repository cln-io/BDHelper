/**
 * MCP usage report (GET /dashboard/api/mcp/usage, the Status page's MCP usage card, mcp-usage.js): which tools the
 * model calls, how often they fail and why, how slow they are, and which it never calls, from the mcp_tool_call
 * audit events (src/mcp/registry.ts, src/mcp/index.ts). Meant to show where a tool description confuses the model.
 *
 * Built from the store's rows in one pass; the registered tool list comes from the running server's TOOLS
 * (toolsFor), so a new tool shows up here (as never used) without a change in this file.
 *
 * Visibility: admins (DASHBOARD_ADMIN_GROUP) see everything: per-user counts and every failed call with its
 * argument preview. Other users see the counts per tool and over time for all calls (no user names) and only their
 * OWN calls in the slow-call and failed-call lists; tool names the server does not have (made up by a model) are
 * one combined row for them.
 */
import type { McpToolCallRow } from './store.js';

export const USAGE_DAY_CHOICES = [1, 7, 31] as const;
export const USAGE_MAX_ROWS = 100_000;
const RECENT_FAILURES = 50;
const SLOWEST = 15;
const TOP_CODES = 3;
/** The combined row of unregistered tool names a non-admin sees. */
export const UNKNOWN_TOOLS = '(tool names this server does not have)';

export interface RegisteredTool {
  name: string;
  title: string;
  role: 'user' | 'admin';
}

export interface McpUsageInput {
  rows: McpToolCallRow[];
  tools: RegisteredTool[];
  days: number;
  now: number;
  /** The viewer: admin = everything; else counts for all, call lists for `viewer` only. */
  isAdmin: boolean;
  viewer: string | null;
  /** True when the store returned USAGE_MAX_ROWS rows (older calls of the window not counted). */
  truncated: boolean;
  retentionDays: number;
  liveSearchEnabled: boolean;
}

interface Acc {
  calls: number; ok: number; errors: number; refused: number;
  ms: number[]; users: Set<string>; codes: Map<string, number>; lastAt: string | null;
}

function acc(): Acc {
  return { calls: 0, ok: 0, errors: 0, refused: 0, ms: [], users: new Set(), codes: new Map(), lastAt: null };
}

/** Nearest-rank percentile of sorted values (null for none). */
export function percentile(sorted: number[], p: number): number | null {
  if (!sorted.length) return null;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[i];
}

function ratio(n: number, d: number): number {
  return d ? Math.round((n / d) * 1000) / 1000 : 0;
}

function add(a: Acc, r: McpToolCallRow): void {
  a.calls++;
  if (r.outcome === 'ok') a.ok++;
  else if (r.outcome === 'refused') a.refused++;
  else a.errors++;
  if (r.ms !== null) a.ms.push(r.ms);
  if (r.actor) a.users.add(r.actor);
  if (r.outcome !== 'ok') {
    const c = r.code ?? r.outcome;
    a.codes.set(c, (a.codes.get(c) ?? 0) + 1);
  }
  if (!a.lastAt || r.at > a.lastAt) a.lastAt = r.at;
}

export interface UsageStats {
  calls: number; ok: number; errors: number; refused: number; failureRate: number;
  p50Ms: number | null; p95Ms: number | null; maxMs: number | null; users: number; lastAt: string | null;
  topCodes: Array<{ code: string; count: number }>;
}

function stats(a: Acc): UsageStats {
  const ms = [...a.ms].sort((x, y) => x - y);
  return {
    calls: a.calls, ok: a.ok, errors: a.errors, refused: a.refused,
    failureRate: ratio(a.errors + a.refused, a.calls),
    p50Ms: percentile(ms, 50), p95Ms: percentile(ms, 95), maxMs: ms.length ? ms[ms.length - 1] : null,
    users: a.users.size, lastAt: a.lastAt,
    topCodes: [...a.codes.entries()].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])).slice(0, TOP_CODES).map(([code, count]) => ({ code, count })),
  };
}

/** Bucket start (ISO) of a timestamp: hours for a window of up to 2 days, else UTC days. */
function bucketOf(iso: string, hourly: boolean): string {
  return hourly ? `${iso.slice(0, 13)}:00:00.000Z` : `${iso.slice(0, 10)}T00:00:00.000Z`;
}

export function buildMcpUsage(input: McpUsageInput): Record<string, unknown> {
  const { rows, tools, days, now, isAdmin, viewer } = input;
  const since = new Date(now - days * 86_400_000).toISOString();
  const hourly = days <= 2;
  const total = acc();
  const perTool = new Map<string, Acc>();
  const perUser = new Map<string, { a: Acc; tools: Set<string> }>();
  const buckets = new Map<string, { calls: number; errors: number }>();
  const own = (r: McpToolCallRow): boolean => isAdmin || (viewer !== null && r.actor === viewer);

  for (const r of rows) {
    add(total, r);
    let t = perTool.get(r.tool);
    if (!t) perTool.set(r.tool, (t = acc()));
    add(t, r);
    if (isAdmin) {
      const key = r.actor ?? '(unknown)';
      let u = perUser.get(key);
      if (!u) perUser.set(key, (u = { a: acc(), tools: new Set() }));
      add(u.a, r);
      u.tools.add(r.tool);
    }
    const b = bucketOf(r.at, hourly);
    const bv = buckets.get(b) ?? { calls: 0, errors: 0 };
    bv.calls++;
    if (r.outcome !== 'ok') bv.errors++;
    buckets.set(b, bv);
  }

  // Every bucket of the window, empty ones included (a gap must look like a gap)
  const step = hourly ? 3_600_000 : 86_400_000;
  const first = Date.parse(bucketOf(since, hourly));
  const timeline: Array<{ t: string; calls: number; errors: number }> = [];
  for (let t = first; t <= now; t += step) {
    const k = new Date(t).toISOString();
    timeline.push({ t: k, ...(buckets.get(k) ?? { calls: 0, errors: 0 }) });
  }

  const registered = new Map(tools.map(t => [t.name, t]));
  const unregisteredRow = (): Array<Record<string, unknown> & { tool: string } & UsageStats> => {
    const a = acc();
    for (const r of rows) if (!registered.has(r.tool)) add(a, r);
    return a.calls ? [{ tool: UNKNOWN_TOOLS, title: null, role: null, registered: false, ...stats(a) }] : [];
  };
  const toolRows = [
    ...tools.map(t => ({ tool: t.name, title: t.title, role: t.role, registered: true, ...stats(perTool.get(t.name) ?? acc()) })),
    // Names the model called that this server does not register (made up, or a tool that is off here): named for
    // admins, one combined row for everyone else (a made-up name was written by someone else's chat)
    ...(isAdmin
      ? [...perTool.entries()].filter(([name]) => !registered.has(name)).map(([name, a]) => ({ tool: name, title: null, role: null, registered: false, ...stats(a) }))
      : unregisteredRow()),
  ].sort((x, y) => y.calls - x.calls || x.tool.localeCompare(y.tool));

  const callView = (r: McpToolCallRow): Record<string, unknown> => ({
    at: r.at, tool: r.tool, outcome: r.outcome, code: r.code, ms: r.ms, user: r.actor,
  });
  const visible = rows.filter(own);
  const slowest = visible.filter(r => r.ms !== null).sort((x, y) => (y.ms as number) - (x.ms as number)).slice(0, SLOWEST).map(callView);
  const recentFailures = visible.filter(r => r.outcome !== 'ok').slice(0, RECENT_FAILURES)
    .map(r => ({ ...callView(r), args: r.argsPreview, issues: r.issues }));

  return {
    generatedAt: new Date(now).toISOString(),
    since,
    days,
    bucket: hourly ? 'hour' : 'day',
    scope: isAdmin ? 'all' : 'own',
    truncated: input.truncated,
    retentionDays: input.retentionDays,
    liveSearchEnabled: input.liveSearchEnabled,
    totals: { ...stats(total), registeredTools: tools.length, usedTools: tools.filter(t => perTool.has(t.name)).length },
    tools: toolRows,
    neverUsed: tools.filter(t => !perTool.has(t.name)).map(t => t.name),
    timeline,
    users: isAdmin
      ? [...perUser.entries()].map(([user, u]) => ({ user, tools: u.tools.size, ...stats(u.a) }))
        .sort((x, y) => y.calls - x.calls || x.user.localeCompare(y.user))
      : null,
    slowest,
    recentFailures,
  };
}

export const DEFAULT_USAGE_RETENTION_DAYS = 31;

/**
 * MCP_USAGE_RETENTION_DAYS: days the argument previews of failed MCP calls are kept (default 31, as
 * STORAGE_RETENTION_DAYS; 0 = no age limit). The audit events themselves are not deleted.
 */
export function readMcpUsageRetentionDays(env: NodeJS.ProcessEnv = process.env): { days: number; problem: string | null } {
  const raw = (env.MCP_USAGE_RETENTION_DAYS ?? '').trim();
  if (!raw) return { days: DEFAULT_USAGE_RETENTION_DAYS, problem: null };
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 3650) {
    return { days: DEFAULT_USAGE_RETENTION_DAYS, problem: `MCP_USAGE_RETENTION_DAYS="${raw.slice(0, 20)}" is not a whole number of days (0-3650): using ${DEFAULT_USAGE_RETENTION_DAYS}` };
  }
  return { days: n, problem: null };
}
