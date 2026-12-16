/** get_status: the Status page's service summary that any user may see. Local state only, no console call. */
import { z } from 'zod';
import { collectHealthFacts, computeHealth, type SessionProbeResult } from '../../dashboard/status.js';
import { buildInfo } from '../../server/build-info.js';
import { defineTool, ToolError } from '../registry.js';
import { compact } from './util.js';

const pick = (o: unknown, keys: string[]): Record<string, unknown> | null => {
  if (!o || typeof o !== 'object') return null;
  const src = o as Record<string, unknown>;
  return Object.fromEntries(keys.filter(k => src[k] !== undefined).map(k => [k, src[k]]));
};

export const getStatus = defineTool({
  name: 'get_status',
  title: 'Service status',
  description: 'Health of this service itself (not of endpoints): console session, background refreshes, version. '
    + 'Call it when another tool answers console_unavailable.',
  input: z.object({}),
  readOnly: true,
  role: 'user',
  handler: async ctx => {
    const sources = ctx.deps.status;
    if (!sources) throw new ToolError('unavailable', 'status sources are not wired on this server');
    const c = sources.console;
    // The client's own state instead of the cached getUserInfo probe: this tool never makes a console request
    const localProbe = async (): Promise<SessionProbeResult> => {
      let held = false;
      try { held = !!c?.isAuthenticated?.(); } catch { held = false; }
      return { session: held ? 'ok' : 'none', checkedAt: new Date().toISOString() };
    };
    const [facts, quarantine, activity, rules] = await Promise.all([
      collectHealthFacts(sources, localProbe),
      sources.quarantine ? sources.quarantine().catch(() => null) : Promise.resolve(null),
      sources.activity ? sources.activity().catch(() => null) : Promise.resolve(null),
      sources.rules ? sources.rules().catch(() => null) : Promise.resolve(null),
    ]);
    const health = computeHealth(facts);
    const b = buildInfo();
    const con = facts.console ?? null;
    const inv = facts.inventory as Record<string, unknown> | null;
    return {
      health: { level: health.level, reasons: health.reasons },
      service: { version: b.version, gitSha: b.gitShort, buildDate: b.buildDate, imageTag: b.imageTag, uptimeSec: Math.round(process.uptime()) },
      console: con ? {
        configured: con.configured,
        host: con.baseUrl,
        sessionHeld: con.session === 'ok',
        loginBlocked: con.loginBlocked ? con.loginBlocked.reason : null,
        bootLogin: con.bootLogin ? pick(con.bootLogin, ['ok', 'pending', 'error', 'at', 'backgroundStarted']) : null,
        lastLoginAt: con.lastAuthAt,
      } : null,
      remoteShell: pick(facts.remoteShell, ['checked', 'ok', 'enforced', 'error', 'reason', 'checkedAt']),
      queue: facts.queue,
      storage: facts.storage ? pick(facts.storage, ['usedBytes', 'quotaBytes', 'percent', 'retentionDays', 'jobsWithContent', 'oldestContentAt']) : null,
      lanes: {
        inventory: inv ? {
          ...pick(inv, ['enabled', 'source', 'stale', 'idle', 'lastSyncAt', 'sourceProblem']),
          hosts: pick(inv.counts, ['total', 'online', 'offline', 'unknown']),
        } : null,
        quarantine: compact(quarantine, 1) ?? null,
        activity: compact(activity, 1) ?? null,
        rules: compact(rules, 2) ?? null,
      },
    };
  },
});
