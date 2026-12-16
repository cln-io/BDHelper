/**
 * list_activity (and get_host's consoleActivity block): what the GravityZone console's own users did, from the
 * activity database the background activity lane keeps (activity.db: Logs.readRecords records and the remote-shell
 * sessions built from them), through the shared activity service (src/services/activity.ts, mcpActor(user): the
 * same role check as the Console activity page). No console call, never a login, never a transcript or the raw
 * record details: only the fields the page's list rows show.
 *
 * Coverage: console users (console logins, changes, actions on hosts, remote-shell sessions). Operating-system
 * logons on the endpoints are not in this data; get_host shows the user logged in now (lastUser / users).
 */
import { z } from 'zod';
import { mcpActor } from '../../services/actor.js';
import { CHANGE_ACTIONS, CHANGE_MODELS, FAILED_LOGIN_ACTIONS, LOGIN_ACTIONS, type ActivityTimeline, type ActivityTimelineQuery } from '../../services/activity.js';
import { parseConsoleTime } from '../../inventory/presence.js';
import { wallTime } from '../../dashboard/activity.js';
import { mcpError, safe } from '../log.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { hostLabels, resolveHostRef, type HostRef } from './hostref.js';
import { RESULT_BUDGET_BYTES, listResult } from './util.js';

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
/** completeThrough this far behind the window end gets a note (the lane's interval is 5 minutes by default). */
const LAG_NOTE_MS = 15 * 60_000;
/** The furthest row a call can reach (offset + limit): each kind is read up to this many rows before the merge. */
export const ACTIVITY_MAX_DEPTH = 1000;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
/** Date-time with an offset or Z: taken as given; without one: the console's zone (as the stored times). */
const DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(Z|[+-]\d{2}:?\d{2})?$/i;

export const ACTIVITY_EVENTS = ['login', 'failed_login', 'new_device', 'change', 'remote_shell'] as const;
export type ActivityEvent = typeof ACTIVITY_EVENTS[number];

type ActivityPort = NonNullable<ToolContext['deps']['activity']>;

export function activityOf(ctx: ToolContext): ActivityPort {
  const a = ctx.deps.activity;
  if (!a) throw new ToolError('unavailable', 'console activity is not available on this server (ACTIVITY_SYNC_INTERVAL_SEC=0)', false);
  return a;
}

/** since / until → epoch ms: a day is the console day (since = its start, until = its end), a time without offset the console's zone. */
export function parseWhen(raw: string, edge: 'start' | 'end', zone: string | null, arg: string): number {
  const v = raw.trim();
  // A real calendar day in every form (Date.parse would turn 2026-02-30 into March 2)
  const date = v.slice(0, 10);
  const realDay = DAY_RE.test(date) && new Date(Date.parse(`${date}T00:00:00Z`)).toISOString().slice(0, 10) === date;
  if (!realDay) throw new ToolError('invalid_argument', `${arg}: a day (YYYY-MM-DD) or a date-time (YYYY-MM-DDTHH:MM, optional Z / offset) expected`, false);
  if (DAY_RE.test(v)) {
    const ms = parseConsoleTime(`${v}T${edge === 'start' ? '00:00:00' : '23:59:59'}`, zone);
    if (ms !== null) return edge === 'start' ? ms : ms + 999;
  } else {
    const m = DATETIME_RE.exec(v);
    if (m) {
      const iso = v.replace(' ', 'T');
      const ms = m[1] ? Date.parse(iso) : parseConsoleTime(iso, zone);
      if (ms !== null && Number.isFinite(ms)) return ms;
    }
  }
  throw new ToolError('invalid_argument', `${arg}: a day (YYYY-MM-DD) or a date-time (YYYY-MM-DDTHH:MM, optional Z / offset) expected`, false);
}

export interface ActivityWindow { fromMs: number; toMs: number; basis: string }

export function activityWindow(args: { last_hours?: number; last_days?: number; since?: string; until?: string }, now: number, zone: string | null): ActivityWindow {
  const toMs = args.until ? parseWhen(args.until, 'end', zone, 'until') : now;
  let fromMs: number;
  let basis: string;
  if (args.since) { fromMs = parseWhen(args.since, 'start', zone, 'since'); basis = 'since'; }
  else if (args.last_hours) { fromMs = toMs - args.last_hours * HOUR_MS; basis = `last_hours ${args.last_hours}`; }
  else if (args.last_days) { fromMs = toMs - args.last_days * DAY_MS; basis = `last_days ${args.last_days}`; }
  else { fromMs = toMs - 7 * DAY_MS; basis = 'default: last 7 days'; }
  if (args.until) basis += ', until';
  if (fromMs > toMs) throw new ToolError('invalid_argument', 'since is after until', false);
  return { fromMs, toMs, basis };
}

const iso = (ms: number | null | undefined): string | null => (typeof ms === 'number' && Number.isFinite(ms) ? new Date(ms).toISOString() : null);
const cut = (v: unknown, n: number): string | null => (typeof v === 'string' && v ? (v.length > n ? `${v.slice(0, n - 1)}…` : v) : null);

/** The lane state in the words the model needs: how current the stored activity is. */
export function freshness(lane: Record<string, unknown>): Record<string, unknown> {
  return {
    lastReadAt: lane.updatedAt ?? null,
    completeThrough: lane.completeThrough ?? null,
    backfilling: lane.backfilling === true,
    running: lane.running === true,
    waitingForConsoleSession: lane.waitingForSession === true,
    lastError: cut(lane.lastError, 300),
    backfillDays: lane.backfillDays ?? null,
    retentionDays: lane.retentionDays ?? null,
    oldestStored: lane.oldest ?? null,
    ...(lane.enabled === false ? { enabled: false } : {}),
  };
}

type Row = Record<string, unknown> & { _ms: number };

function eventRow(ctx: ToolContext, r: Record<string, any>, host: HostRef | null): Row {
  const u = (r.user ?? {}) as Record<string, unknown>;
  return {
    _ms: Number(r.createdMs),
    kind: 'event',
    time: iso(r.createdMs),
    consoleTime: r.created,
    event: r.actionLabel,
    area: r.modelLabel,
    user: cut(u.name, 160),
    userIp: cut(u.ip, 64),
    role: cut(u.role, 120),
    host: host ? host.name : cut(r.endpointName, 160),
    target: cut(r.targetName, 160),
    summary: cut(r.summary, 200) ?? undefined,
    ...(r.newDevice ? { newDevice: true } : {}),
    source: 'console_activity',
    id: r.id,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/console-activity/${encodeURIComponent(String(r.id))}`),
  };
}

function sessionRow(ctx: ToolContext, s: Record<string, any>): Row {
  const ms = s.startedMs ?? s.endedMs ?? 0;
  return {
    _ms: Number(ms),
    kind: 'remote_shell_session',
    time: iso(s.startedMs ?? s.endedMs),
    consoleTime: s.started ?? s.ended ?? null,
    ended: iso(s.endedMs),
    durationMin: typeof s.durationMs === 'number' ? Math.round(s.durationMs / 6000) / 10 : null,
    event: s.endedMs === null || s.endedMs === undefined ? 'Remote shell session (still open)' : 'Remote shell session',
    user: cut(s.user, 160),
    userIp: cut(s.userIp, 64),
    shellUser: cut(s.shellUser, 160),
    host: cut(s.endpointName, 160),
    filesDownloaded: s.downloadedCount ?? 0,
    filesUploaded: s.uploadedCount ?? 0,
    sessionLog: s.transcript?.state ?? null,
    source: 'console_activity',
    streamId: s.streamId,
    dashboardUrl: ctx.dashboardUrl(`/dashboard/console-activity/sessions/${encodeURIComponent(String(s.streamId))}`),
  };
}

/** The Console activity page with the same filters in its URL (console days; the page's own state format). */
function pageUrl(ctx: ToolContext, view: 'events' | 'sessions', w: ActivityWindow, zone: string | null, host: HostRef | null, user: string | null, filter: Partial<ActivityTimelineQuery>): string | null {
  // Console day of the instant (the page filters on console days)
  const day = (ms: number) => wallTime(ms, zone).slice(0, 10);
  const sp = new URLSearchParams();
  sp.set('from', day(w.fromMs));
  sp.set('to', day(w.toMs));
  if (user) sp.set('user', user);
  if (view === 'sessions') {
    if (host) sp.set('endpoint', host.name);
  } else {
    if (host) sp.set('target', host.name);
    if (filter.models?.length) sp.set('model', filter.models.join(','));
    if (filter.actions?.length) sp.set('action', filter.actions.join(','));
    if (filter.flag) sp.set('flag', filter.flag);
  }
  return ctx.dashboardUrl(`/dashboard/console-activity${view === 'sessions' ? '/sessions' : ''}?${sp.toString()}`);
}

function eventFilter(event: ActivityEvent | undefined): Pick<ActivityTimelineQuery, 'models' | 'actions' | 'flag'> {
  switch (event) {
    case 'login': return { actions: LOGIN_ACTIONS };
    case 'failed_login': return { actions: FAILED_LOGIN_ACTIONS };
    case 'new_device': return { flag: 'new_device' };
    case 'change': return { models: CHANGE_MODELS, actions: CHANGE_ACTIONS };
    default: return {};
  }
}

/** The host to filter on: resolved in the inventory; a name the inventory no longer has is used as given (old activity outlives hosts). */
async function hostFilter(ctx: ToolContext, raw: string): Promise<{ ref: HostRef; resolved: boolean }> {
  try {
    const ref = await resolveHostRef(ctx, raw);
    return { ref, resolved: ref.source === 'inventory' };
  } catch (e) {
    if (e instanceof ToolError && e.code === 'host_not_found') {
      const name = raw.trim();
      return { ref: { name, fqdn: null, ip: null, endpointId: null, protectedEntityId: null, source: 'as_given', dashboardUrl: null, consoleUrl: null }, resolved: false };
    }
    throw e;
  }
}

const COVERAGE = 'Console activity only: what GravityZone console users did (console logins, changes, actions on hosts, remote-shell sessions). '
  + 'Logons to the operating system of an endpoint are not recorded here; get_host shows the user logged in now (lastUser, users).';

export const listActivity = defineTool({
  name: 'list_activity',
  title: 'List console activity (who did what, on which host)',
  description: 'Console users\' stored activity, newest first: logins, changes, actions on a host, remote-shell sessions (who, when, from which IP). '
    + 'Not OS logons. Args: host, user, event, kind, last_hours / last_days / since / until (default 7 days), page.',
  input: z.object({
    host: z.string().max(512).optional().describe('Host name, FQDN, IP or endpoint id: actions on it and remote-shell sessions to it.'),
    hostname: z.string().max(512).optional().describe('Alias of host.'),
    user: z.string().max(256).optional().describe('Console user: part of the name or e-mail.'),
    event: z.enum(ACTIVITY_EVENTS).optional().describe('login, failed_login, new_device (login from a new device), change (account / policy / auth settings), remote_shell.'),
    kind: z.enum(['all', 'events', 'sessions']).optional().describe('events (console records), sessions (remote-shell sessions), all (default; session records folded into their session).'),
    last_hours: z.number().int().min(1).max(8760).optional().describe('Window: the last N hours.'),
    last_days: z.number().int().min(1).max(3650).optional().describe('Window: the last N days (default 7).'),
    since: z.string().max(40).optional().describe('Window start: YYYY-MM-DD (console day) or date-time; wins over last_*.'),
    until: z.string().max(40).optional().describe('Window end: YYYY-MM-DD (end of that console day) or date-time; default now.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    offset: z.number().int().min(0).max(ACTIVITY_MAX_DEPTH - 1).optional().describe('First row (wins over page; from next).'),
    limit: z.number().int().optional().describe('Rows per page, 1-50 (default 25).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 25 },
  handler: async (ctx, args) => {
    const svc = activityOf(ctx);
    const asked = args.limit as number;
    const offset = args.offset ?? ((args.page ?? 1) - 1) * asked;
    if (offset >= ACTIVITY_MAX_DEPTH) {
      throw new ToolError('invalid_argument', `rows past ${ACTIVITY_MAX_DEPTH} are not paged: narrow the window (since / until) or the filters`, false);
    }
    // The last reachable page is shorter: its rows are still returned
    const limit = Math.min(asked, ACTIVITY_MAX_DEPTH - offset);
    if (args.host && args.hostname && args.host.trim().toLowerCase() !== args.hostname.trim().toLowerCase()) {
      throw new ToolError('invalid_argument', 'give host or hostname, not two different hosts', false);
    }
    const hostArg = (args.host ?? args.hostname)?.trim() || null;
    const user = args.user?.trim() || null;
    const kind = args.kind ?? (args.event === 'remote_shell' ? 'sessions' : args.event ? 'events' : 'all');
    if (args.event === 'remote_shell' && kind === 'events') throw new ToolError('invalid_argument', 'event remote_shell lists sessions: use kind sessions or all', false);
    if (args.event && args.event !== 'remote_shell' && kind === 'sessions') throw new ToolError('invalid_argument', `event ${args.event} is a console record: use kind events or all`, false);
    const host = hostArg ? await hostFilter(ctx, hostArg) : null;
    const filter = eventFilter(args.event);
    const wantEvents = kind !== 'sessions' && args.event !== 'remote_shell';
    const wantSessions = kind !== 'events' && (!args.event || args.event === 'remote_shell');

    const w = activityWindow(args, Date.now(), svc.zone);
    const t = await svc.timeline(mcpActor(ctx.user), {
      fromMs: w.fromMs, toMs: w.toMs, hosts: host ? hostLabels(host.ref) : null, user, ...filter,
      events: wantEvents, sessions: wantSessions, take: offset + limit,
    });

    const rows: Row[] = [
      ...(t.events?.rows ?? []).map(r => eventRow(ctx, r, host?.ref ?? null)),
      ...(t.sessions?.rows ?? []).map(s => sessionRow(ctx, s)),
    ].sort((a, b) => b._ms - a._ms);
    const total = (t.events?.total ?? 0) + (t.sessions?.total ?? 0);
    const all = rows.slice(offset, offset + limit).map(({ _ms, ...r }) => r);
    const fresh = freshness(t.lane);
    const notes: string[] = [];
    if (fresh.backfilling) notes.push('the first read of the console history (backfill) is still running: older rows may be missing');
    // The lane reads every few minutes: only a lag well past that is worth a note
    if (fresh.completeThrough && Date.parse(String(fresh.completeThrough)) < Math.min(w.toMs, Date.now()) - LAG_NOTE_MS) notes.push(`rows after ${fresh.completeThrough} may not be read yet (the background read is behind)`);
    if (fresh.oldestStored && w.fromMs < Date.parse(String(fresh.oldestStored))) notes.push(`nothing is stored before ${fresh.oldestStored}`);
    if (host && !host.resolved && host.ref.source === 'as_given' && ctx.deps.inventory) notes.push(`"${cut(host.ref.name, 160)}" is not in the host inventory now: matched as given`);
    // The continuation pins the resolved window: a relative window (last_*) would move between the calls
    const since = iso(w.fromMs), until = iso(w.toMs);
    const envelope = (items: Array<Record<string, unknown>>, cutByBudget: boolean): Record<string, unknown> => {
      const end = offset + items.length;
      const more = total > end;
      return listResult(items, total, limit, {
        offset,
        page: Math.floor(offset / limit) + 1,
        truncated: more,
        ...(more ? {
          next: end < ACTIVITY_MAX_DEPTH
            ? `list_activity with the same filters, since "${since}", until "${until}" and offset ${end}${cutByBudget ? ` (limit ${Math.max(1, items.length)})` : ''}`
            : 'narrow the window (since / until) or the filters',
        } : {}),
        ...(cutByBudget ? { budgetCut: true } : {}),
        counts: { events: t.events?.total ?? null, sessions: t.sessions?.total ?? null },
        window: { since, until, basis: w.basis, consoleZone: t.zone },
        filters: {
          host: host ? { name: cut(host.ref.name, 160), matched: hostLabels(host.ref).map(l => cut(l, 160)), inInventory: host.resolved } : null,
          user: cut(user, 160), event: args.event ?? null, kind,
        },
        freshness: fresh,
        ...(notes.length ? { notes } : {}),
        coverage: COVERAGE,
        ...(host?.ref.dashboardUrl ? { hostDashboardUrl: host.ref.dashboardUrl } : {}),
        ...(host?.ref.consoleUrl ? { hostConsoleUrl: host.ref.consoleUrl } : {}),
        dashboardUrl: pageUrl(ctx, wantEvents ? 'events' : 'sessions', w, t.zone, host?.ref ?? null, user, filter),
        ...(wantEvents && wantSessions ? { sessionsDashboardUrl: pageUrl(ctx, 'sessions', w, t.zone, host?.ref ?? null, user, filter) } : {}),
      });
    };
    // Rows are small (fields capped); the whole answer still stays inside the budget by dropping rows from the end
    let n = all.length;
    let out = envelope(all, false);
    while (n > 1 && Buffer.byteLength(JSON.stringify(out), 'utf8') > RESULT_BUDGET_BYTES) {
      n = Math.max(1, Math.min(n - 1, Math.floor(n * 0.75)));
      out = envelope(all.slice(0, n), true);
    }
    return out;
  },
});

/**
 * get_host's consoleActivity block: last 7 days on this host (counts and the newest remote-shell session), with the
 * call that lists it. Two indexed reads of activity.db, about 300 bytes; null without the activity lane, never fatal.
 */
export async function hostActivitySummary(ctx: ToolContext, ref: HostRef): Promise<Record<string, unknown> | null> {
  const svc = ctx.deps.activity;
  if (!svc) return null;
  const next = `list_activity { host: "${ref.name}" }`;
  try {
    const now = Date.now();
    const t = await svc.timeline(mcpActor(ctx.user), { fromMs: now - 7 * DAY_MS, toMs: now, hosts: hostLabels(ref), events: true, sessions: true, take: 1 });
    const s = t.sessions?.rows[0];
    return {
      last7Days: { events: t.events?.total ?? 0, remoteShellSessions: t.sessions?.total ?? 0 },
      // The console user only: the account on the endpoint (shellUser) is in list_activity's session rows
      newestSession: s ? { time: iso(s.startedMs ?? s.endedMs), user: cut(s.user, 160), open: s.endedMs === null } : null,
      lastReadAt: t.lane.updatedAt ?? null,
      next,
    };
  } catch (e) {
    mcpError(`get_host: the console activity summary could not be read: ${safe(e instanceof Error ? e.message : e, 300)}`);
    return { reason: 'activity read failed', next };
  }
}
