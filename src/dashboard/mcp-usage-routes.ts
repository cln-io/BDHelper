/**
 * GET /dashboard/api/mcp/usage?days=1|7|31: the MCP usage report (src/dashboard/mcp-usage.ts) for the Status page's
 * MCP usage card (/dashboard/status/mcp/usage, mcp-usage.js). Read-only, from the audit table; no console request.
 * Same gates as the rest of the dashboard API (same-origin check, Authentik identity, DASHBOARD_USER_GROUP); per-user
 * counts and other users' calls only for DASHBOARD_ADMIN_GROUP (scope all), everyone else scope own.
 */
import express from 'express';
import type { Request, Response } from 'express';
import { authentikMiddleware, currentUser, isAdmin, requireUserGroup } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import type { DashboardStore } from './store.js';
import { buildMcpUsage, USAGE_DAY_CHOICES, USAGE_MAX_ROWS, type RegisteredTool } from './mcp-usage.js';
import { redactForLog } from '../server/log-safe.js';

export interface McpUsageRouterOptions {
  store: Pick<DashboardStore, 'listMcpToolCalls'>;
  /** The tools the MCP endpoint registers right now (TOOLS through toolsFor). */
  tools: () => RegisteredTool[];
  retentionDays: number;
  liveSearchEnabled: boolean;
  now?: () => number;
}

export function createMcpUsageRouter(opts: McpUsageRouterOptions): express.Router {
  const now = opts.now ?? Date.now;
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());

  /**
   * @swagger
   * /dashboard/api/mcp/usage:
   *   get:
   *     summary: MCP tool usage (calls per tool, per user and over time, failures, latency, never-used tools)
   *     description: "Dashboard user group. Built from the mcp_tool_call audit events of the window (days = 1, 7 or 31; default 7): totals; per registered tool (every tool the MCP endpoint registers, never-used ones included; names the model called that are not registered are listed with registered false) the calls, ok / errors / refused, failure rate, the top 3 error codes, p50 / p95 / max latency in ms, distinct users and the last call; a timeline (hourly buckets for 1 day, else UTC days) of calls and failures; the slowest calls and the 50 most recent failed calls with their truncated, redacted argument preview (args) and, for arguments the schema refused before the tool ran (code invalid_arguments), the schema issues. scope all (DASHBOARD_ADMIN_GROUP): users holds per-user counts and the call lists cover everyone; scope own (anyone else): users is null and the call lists hold the caller's own calls only (the counts still cover all calls). Argument previews are removed after MCP_USAGE_RETENTION_DAYS (default 31). At most 100,000 calls are read per window (truncated true beyond)."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: days, schema: { type: integer, enum: [1, 7, 31], default: 7 } }
   *     responses:
   *       200:
   *         description: The usage report
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 generatedAt: { type: string, format: date-time }
   *                 since: { type: string, format: date-time }
   *                 days: { type: integer }
   *                 bucket: { type: string, enum: [hour, day] }
   *                 scope: { type: string, enum: [all, own] }
   *                 truncated: { type: boolean }
   *                 retentionDays: { type: integer }
   *                 liveSearchEnabled: { type: boolean }
   *                 totals: { type: object }
   *                 tools: { type: array, items: { type: object } }
   *                 neverUsed: { type: array, items: { type: string } }
   *                 timeline: { type: array, items: { type: object, properties: { t: { type: string }, calls: { type: integer }, errors: { type: integer } } } }
   *                 users: { type: array, nullable: true, items: { type: object } }
   *                 slowest: { type: array, items: { type: object } }
   *                 recentFailures: { type: array, items: { type: object } }
   *       400: { description: "days is not 1, 7 or 31 (code invalid_days)" }
   *       500: { description: "The report could not be built (one [mcp-usage] line in the service log)" }
   */
  r.get('/', (req: Request, res: Response) => {
    const user = currentUser(res);
    const who = user ? user.username : 'anonymous (direct access)';
    const rawDays = typeof req.query.days === 'string' && req.query.days ? req.query.days : '7';
    const days = Number(rawDays);
    if (!(USAGE_DAY_CHOICES as readonly number[]).includes(days)) {
      console.warn(`[mcp-usage] refused for ${who}: days must be ${USAGE_DAY_CHOICES.join(', ')}`);
      res.status(400).json({ error: `days must be one of ${USAGE_DAY_CHOICES.join(', ')}`, code: 'invalid_days' });
      return;
    }
    const t = now();
    const since = new Date(t - days * 86_400_000).toISOString();
    opts.store.listMcpToolCalls(since, USAGE_MAX_ROWS).then(rows => {
      res.json(buildMcpUsage({
        rows, tools: opts.tools(), days, now: t, isAdmin: isAdmin(user), viewer: user ? user.username : null,
        truncated: rows.length >= USAGE_MAX_ROWS, retentionDays: opts.retentionDays, liveSearchEnabled: opts.liveSearchEnabled,
      }));
    }).catch(e => {
      console.error(`[mcp-usage] usage report for ${who} failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
      res.status(500).json({ error: 'The MCP usage report could not be built (see the [mcp-usage] line of the service log)' });
    });
  });
  return r;
}
