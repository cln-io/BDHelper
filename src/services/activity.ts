/**
 * Console activity (the console's own audit log as stored by the activity lane): records, facets, overview,
 * remote-shell sessions, and the session logs (transcript view and ZIP download: rate limited per user and
 * audited as activity_session_log). Used by /dashboard/api/activity (src/dashboard/activity-routes.ts) and
 * the MCP tools. Inputs are query-shaped (strings as in the URL; numbers are accepted too). docs/services.md.
 */
import { ACTIVITY_EVENT_PREFIX, type DashboardStore } from '../dashboard/store.js';
import {
  ACTIVITY_SORTS, SESSION_SORTS, type ActivityQuery, type ActivitySort, type ActivityStore, type SessionLogState, type SessionRow, type SessionSort, type StoredRecord,
} from '../dashboard/activity-store.js';
import { DAY_MS, consoleZone, stripAnsi, summarizeDetails, wallTime, type ActivityConsole } from '../dashboard/activity.js';
import { LOG_ACTIONS, LOG_MODELS, activityActionLabel, activityModelLabel } from '../dashboard/activity-labels.js';
import { fetchSessionLog, type ActivityLaneStatus } from '../dashboard/activity-sync.js';
import { STREAM_ID_RE } from '../client/edr-client.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { RateLimiter } from '../diagnostics/security.js';
import { rateKey, requireUserRole, ServiceError, who, withVia, type Actor } from './actor.js';

export interface ActivityServiceDeps {
  store: DashboardStore;
  activity: ActivityStore;
  /** One console try for a download whose log is not stored yet (shared session). */
  console?: Pick<ActivityConsole, 'remoteShellAuditExists' | 'openRemoteShellAuditLog'>;
  lane: () => Promise<ActivityLaneStatus>;
  /** ACTIVITY_SESSION_LOGS: the lane prefetches session logs. */
  sessionLogs: boolean;
  /** Session log downloads per user (default 30 per 10 minutes). */
  downloadRateLimit?: { max: number; windowMs: number };
  /** Transcript views per user (default 120 per 10 minutes). */
  transcriptRateLimit?: { max: number; windowMs: number };
  zone?: string | null;
  now?: () => number;
}

/** The MCP list_activity read (typed, not query-shaped): an epoch-ms window and exact host labels. */
export interface ActivityTimelineQuery {
  fromMs: number;
  toMs: number;
  /** Lower-cased host labels (name, short name, FQDN, IP): exact match on a target / endpoint name. */
  hosts?: string[] | null;
  /** Console user: contains, case-insensitive (name or e-mail for records, name for sessions). */
  user?: string | null;
  models?: number[] | null;
  actions?: number[] | null;
  flag?: 'new_device' | null;
  events: boolean;
  sessions: boolean;
  /** Rows of each kind, newest first. */
  take: number;
}

export interface ActivityTimeline {
  events: { total: number; rows: Array<Record<string, any>> } | null;
  sessions: { total: number; rows: Array<Record<string, any>> } | null;
  lane: Record<string, unknown>;
  /** Zone of the console's offset-less times. */
  zone: string | null;
}

/** Query-shaped input: the URL query of the dashboard route. */
export type ActivityInput = Record<string, unknown>;

export const ACTIVITY_RECORD_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const CONSOLE_TRY_MS = 60_000;

/** Console action / model codes of the overview cards and their links. */
export const LOGIN_ACTIONS = [1, 48, 42];
export const FAILED_LOGIN_ACTIONS = [2, 190];
export const CHANGE_MODELS = [1, 3, 41];
export const CHANGE_ACTIONS = [4, 5, 6];

function aerr(status: number, message: string, code: string, details: Record<string, unknown> = {}, retryAfterSec?: number): ServiceError {
  return new ServiceError(code, status, message, { details, retryAfterSec });
}

function redact(s: string): string { return new Redactor(environmentSecrets()).redactString(s).slice(0, 600); }

function text(input: ActivityInput, key: string, max: number): string | null {
  let v = input[key];
  if (v === undefined) return null;
  if (typeof v === 'number' && Number.isFinite(v)) v = String(v);
  if (typeof v !== 'string') throw aerr(400, `${key}: one value expected`, 'invalid_param', { param: key });
  const t = v.trim();
  if (t.length > max) throw aerr(400, `${key}: at most ${max} characters`, 'invalid_param', { param: key });
  return t || null;
}

function isDay(v: string): boolean {
  if (!DAY_RE.test(v)) return false;
  const t = Date.parse(`${v}T00:00:00Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === v;
}

function day(input: ActivityInput, key: string): string | null {
  const v = text(input, key, 10);
  if (v !== null && !isDay(v)) throw aerr(400, `${key}: a day YYYY-MM-DD expected`, 'invalid_param', { param: key });
  return v;
}

function codes(input: ActivityInput, key: string): number[] | null {
  const v = text(input, key, 200);
  if (v === null) return null;
  const parts = v.split(',').map(x => x.trim()).filter(Boolean);
  if (!parts.length || parts.length > 20 || parts.some(p => !/^\d{1,4}$/.test(p))) throw aerr(400, `${key}: comma-separated numeric codes expected`, 'invalid_param', { param: key });
  return [...new Set(parts.map(Number))];
}

function int(input: ActivityInput, key: string, def: number, min: number, max: number): number {
  const v = text(input, key, 8);
  if (v === null) return def;
  if (!/^\d+$/.test(v)) throw aerr(400, `${key}: a number expected`, 'invalid_param', { param: key });
  return Math.min(Math.max(parseInt(v, 10), min), max);
}

function pick<T extends string>(input: ActivityInput, key: string, allowed: readonly T[], def: T): T {
  const v = text(input, key, 32);
  if (v === null) return def;
  if (!(allowed as readonly string[]).includes(v)) throw aerr(400, `${key}: one of ${allowed.join(', ')}`, 'invalid_param', { param: key });
  return v as T;
}

/** One record as the API answers it (full: with the raw details and the console user). */
export function recordItem(r: StoredRecord, full = false): Record<string, unknown> {
  const targets = (r.targets as Array<Record<string, unknown>>).map(t => ({
    name: typeof t.name === 'string' ? t.name : null, model: typeof t.model === 'number' ? t.model : null,
    modelLabel: typeof t.model === 'number' ? activityModelLabel(t.model) : null, type: typeof t.type === 'number' ? t.type : null,
  }));
  return {
    id: r.id, created: r.created,
    user: { name: r.userName, email: r.userEmail, ip: r.userIp, role: r.roleName },
    recordSource: r.recordSource, model: r.model, modelLabel: activityModelLabel(r.model), action: r.action, actionLabel: activityActionLabel(r.action),
    targets, targetName: r.targetName, summary: summarizeDetails(r.model, r.action, r.details), streamId: r.streamId,
    ...(full ? { details: r.details, consoleUser: r.user } : {}),
  };
}

export type TranscriptState = SessionLogState | 'open';

/** The session log's state as the page shows it (open = the session has not ended). */
export function transcriptState(s: SessionRow): TranscriptState {
  if (s.log) return s.log.state;
  return s.endedMs === null ? 'open' : 'pending';
}

export function sessionItem(s: SessionRow, full = false): Record<string, unknown> {
  const state = transcriptState(s);
  return {
    streamId: s.streamId, user: s.userName, userIp: s.userIp, shellUser: s.shellUser, endpointName: s.endpointName,
    started: s.started, ended: s.ended, durationMs: s.durationMs, uploadedCount: s.uploadedCount, downloadedCount: s.downloadedCount,
    startRecordId: s.startRecordId, endRecordId: s.endRecordId,
    transcript: {
      state, attempts: s.log?.attempts ?? 0, lastCheckedAt: s.log?.lastCheckedAt ?? null,
      nextTryAt: s.log?.state === 'pending' && s.log.nextTryMs ? new Date(s.log.nextTryMs).toISOString() : null,
      fetchedAt: s.log?.fetchedAt ?? null, zipBytes: s.log?.zipBytes ?? null, textBytes: s.log?.textBytes ?? null, sha256: s.log?.sha256 ?? null,
      lastError: s.log?.state === 'failed' ? s.log.lastError : null,
    },
    ...(full ? { uploaded: s.uploaded, downloaded: s.downloaded } : {}),
  };
}

function safeName(v: string | null, fallback: string): string {
  const t = (v ?? '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+/, '').slice(0, 60);
  return t || fallback;
}

/** <endpoint>_<yyyymmdd-hhmmss>_session.<ext> (ASCII only). */
export function sessionFileName(s: SessionRow, ext: 'zip' | 'txt'): string {
  const when = (s.started ?? s.ended ?? '').replace(/[^0-9]/g, '').slice(0, 14);
  const stamp = when.length === 14 ? `${when.slice(0, 8)}-${when.slice(8)}` : 'unknown';
  return `${safeName(s.endpointName, 'endpoint')}_${stamp}_session.${ext}`;
}

function notStored(s: SessionRow): ServiceError {
  const st = transcriptState(s);
  if (st === 'open') return aerr(409, 'The session has not ended yet: its log is fetched once it has', 'session_open', { state: st });
  if (st === 'unavailable') return aerr(409, 'The console has no session log for this session', 'unavailable', { state: st });
  if (st === 'failed') return aerr(409, `The session log could not be fetched${s.log?.lastError ? ` (${s.log.lastError})` : ''}`, 'failed', { state: st });
  return aerr(409, 'The console does not offer this session log yet: it is retried in the background', 'not_ready', {
    state: st, nextTryAt: s.log?.nextTryMs ? new Date(s.log.nextTryMs).toISOString() : null,
  });
}

export function createActivityService(deps: ActivityServiceDeps) {
  const { store, activity } = deps;
  const zone = deps.zone !== undefined ? deps.zone : consoleZone();
  const now = deps.now ?? Date.now;
  const limiter = new RateLimiter(deps.downloadRateLimit?.max ?? 30, deps.downloadRateLimit?.windowMs ?? 10 * 60_000);
  const viewLimiter = new RateLimiter(deps.transcriptRateLimit?.max ?? 120, deps.transcriptRateLimit?.windowMs ?? 10 * 60_000);
  const consoleTries = new Map<string, number>();

  function limited(actor: Actor, lim: RateLimiter, what: string): void {
    const wait = lim.check(rateKey(actor));
    if (wait > 0) {
      const sec = Math.ceil(wait / 1000);
      throw aerr(429, `Too many ${what}: try again in ${sec} s`, 'rate_limited', {}, sec);
    }
  }

  function period(input: ActivityInput): { from: string; to: string } {
    let from = day(input, 'from'), to = day(input, 'to');
    const today = wallTime(now(), zone).slice(0, 10);
    if (!to) to = today;
    if (!from) from = new Date(Date.parse(`${to}T00:00:00Z`) - 29 * DAY_MS).toISOString().slice(0, 10);
    if (from > to) [from, to] = [to, from];
    return { from, to };
  }

  function query(input: ActivityInput): ActivityQuery {
    const p = period(input);
    const flag = text(input, 'flag', 16);
    if (flag !== null && flag !== 'new_device') throw aerr(400, 'flag: new_device', 'invalid_param', { param: 'flag' });
    return {
      ...p, q: text(input, 'q', 200), user: text(input, 'user', 256), ip: text(input, 'ip', 64), target: text(input, 'target', 256),
      models: codes(input, 'model'), actions: codes(input, 'action'), flag: flag as 'new_device' | null,
    };
  }

  async function lane(): Promise<Record<string, unknown>> {
    const l = await deps.lane().catch(e => {
      console.error(`[activity] lane status could not be read: ${redact(e instanceof Error ? e.message : String(e))}`);
      return null;
    });
    if (!l) return { enabled: false, updatedAt: null, completeThrough: null, backfilling: false, running: false, waitingForSession: false, lastError: 'lane status unavailable' };
    return {
      enabled: l.enabled, updatedAt: l.lastOkAt, completeThrough: l.completeThrough, backfilling: l.backfilling, running: l.running,
      waitingForSession: l.waitingForSession, lastError: l.lastError, retentionDays: l.retentionDays, backfillDays: l.backfillDays,
      oldest: l.oldest, history: l.history ?? null,
    };
  }

  async function labelledFacets(q: ActivityQuery): Promise<Record<string, unknown>> {
    const f = await activity.facets(q);
    return {
      models: f.models.map(x => ({ ...x, label: activityModelLabel(x.code) })),
      actions: f.actions.map(x => ({ ...x, label: activityActionLabel(x.code) })),
      users: f.users,
    };
  }

  async function sessionOr404(streamId: unknown): Promise<SessionRow> {
    const id = String(streamId || '');
    if (!STREAM_ID_RE.test(id)) throw aerr(400, 'Invalid session id', 'invalid_id');
    const s = await activity.getSession(id);
    if (!s) throw aerr(404, 'No such remote-shell session in the stored activity', 'not_found');
    return s;
  }

  async function recordOr404(recordId: unknown): Promise<StoredRecord> {
    const id = String(recordId || '');
    if (!ACTIVITY_RECORD_ID_RE.test(id)) throw aerr(400, 'Invalid record id', 'invalid_id');
    const rec = await activity.getRecord(id);
    if (!rec) throw aerr(404, 'No such record in the stored activity', 'not_found');
    return rec;
  }

  /** R, user: records of the period with filters, sort and paging, plus facets and the lane state. */
  async function listRecords(actor: Actor, input: ActivityInput) {
    requireUserRole(actor);
    const q = query(input);
    const sort = pick<ActivitySort>(input, 'sort', ACTIVITY_SORTS, 'created');
    const dir = pick(input, 'dir', ['asc', 'desc'] as const, sort === 'created' ? 'desc' : 'asc');
    const page = int(input, 'page', 1, 1, 100_000), perPage = int(input, 'per_page', 50, 1, 100);
    const { rows, total } = await activity.listRecords(q, sort, dir, perPage, (page - 1) * perPage);
    return {
      meta: { total, page, per_page: perPage, total_pages: Math.max(Math.ceil(total / perPage), 1) },
      filters: { ...q, models: q.models ?? null, actions: q.actions ?? null, sort, dir, page, per_page: perPage },
      facets: await labelledFacets(q),
      lane: await lane(),
      data: rows.map(x => recordItem(x)),
    };
  }

  /** R, user: facet counts of the filters, plus every known model / action label. */
  async function facets(actor: Actor, input: ActivityInput) {
    requireUserRole(actor);
    const q = query(input);
    const labels = {
      models: Object.keys(LOG_MODELS).map(Number).map(code => ({ code, label: activityModelLabel(code) })),
      actions: Object.keys(LOG_ACTIONS).map(Number).map(code => ({ code, label: activityActionLabel(code) })),
    };
    return { filters: q, ...(await labelledFacets(q)), labels };
  }

  /** R, user: the overview cards of a period (per day, top users, logins, failed logins, new devices, sessions, changes). */
  async function overview(actor: Actor, input: ActivityInput) {
    requireUserRole(actor);
    const p = period(input);
    const o = await activity.overview(p.from, p.to, { logins: LOGIN_ACTIONS, failed: FAILED_LOGIN_ACTIONS, changeModels: CHANGE_MODELS, changeActions: CHANGE_ACTIONS });
    // Every day of the period, zeros included (the bar chart)
    const counts = new Map(o.perDay.map(d => [d.day, d.count]));
    const perDay: Array<{ day: string; count: number }> = [];
    for (let t = Date.parse(`${p.from}T00:00:00Z`), end = Date.parse(`${p.to}T00:00:00Z`); t <= end && perDay.length < 400; t += DAY_MS) {
      const d = new Date(t).toISOString().slice(0, 10);
      perDay.push({ day: d, count: counts.get(d) ?? 0 });
    }
    return {
      period: p, total: o.total, perDay,
      topUsers: o.topUsers,
      logins: { count: o.logins, link: { action: LOGIN_ACTIONS.join(',') } },
      failedLogins: { count: o.failedLogins, users: o.failedUsers, link: { action: FAILED_LOGIN_ACTIONS.join(',') } },
      newDevice: { count: o.newDevice, users: o.newDeviceUsers, link: { flag: 'new_device' } },
      remoteShell: { ...o.sessions, link: { view: 'sessions' } },
      changes: {
        count: o.changes.reduce((a, c) => a + c.count, 0),
        byArea: o.changes.map(c => ({ model: c.model, label: activityModelLabel(c.model), count: c.count, link: { model: String(c.model), action: CHANGE_ACTIONS.join(',') } })),
        link: { model: CHANGE_MODELS.join(','), action: CHANGE_ACTIONS.join(',') },
      },
      lane: await lane(),
    };
  }

  /** R, user: remote-shell sessions of the period. */
  async function listSessions(actor: Actor, input: ActivityInput) {
    requireUserRole(actor);
    const p = period(input);
    const sort = pick<SessionSort>(input, 'sort', SESSION_SORTS, 'started');
    const dir = pick(input, 'dir', ['asc', 'desc'] as const, sort === 'started' || sort === 'duration' || sort === 'files' ? 'desc' : 'asc');
    const state = text(input, 'state', 16);
    if (state !== null && !['stored', 'pending', 'unavailable', 'failed', 'open'].includes(state)) throw aerr(400, 'state: stored, pending, unavailable, failed or open', 'invalid_param', { param: 'state' });
    const page = int(input, 'page', 1, 1, 100_000), perPage = int(input, 'per_page', 50, 1, 100);
    const { rows, total } = await activity.listSessions({
      ...p, user: text(input, 'user', 256), endpoint: text(input, 'endpoint', 256), state: state as SessionLogState | 'open' | null,
      sort, dir, limit: perPage, offset: (page - 1) * perPage,
    });
    return {
      meta: { total, page, per_page: perPage, total_pages: Math.max(Math.ceil(total / perPage), 1) },
      filters: { ...p, user: text(input, 'user', 256), endpoint: text(input, 'endpoint', 256), state, sort, dir, page, per_page: perPage },
      prefetch: deps.sessionLogs,
      lane: await lane(),
      data: rows.map(s => sessionItem(s)),
    };
  }

  /** R, user: one session with its start / end records. */
  async function getSession(actor: Actor, streamId: unknown) {
    requireUserRole(actor);
    const s = await sessionOr404(streamId);
    const recs = await Promise.all([s.startRecordId, s.endRecordId].filter((x): x is string => !!x).map(id => activity.getRecord(id)));
    return { session: sessionItem(s, true), prefetch: deps.sessionLogs, records: recs.filter((x): x is StoredRecord => !!x).map(x => recordItem(x)) };
  }

  /** R, user: one record with its raw details and its session, if any. */
  async function getRecord(actor: Actor, recordId: unknown) {
    requireUserRole(actor);
    const rec = await recordOr404(recordId);
    const s = rec.streamId ? await activity.getSession(rec.streamId) : null;
    return { item: recordItem(rec, true), session: s ? sessionItem(s, true) : null, prefetch: deps.sessionLogs };
  }

  /**
   * R (audited), user, rate limited per user (transcript views): the stored session transcript as plain text
   * (ANSI stripped). Audit: activity_session_log (format text; never the transcript itself).
   */
  async function viewTranscript(actor: Actor, streamId: unknown): Promise<{ text: string; fileName: string; session: SessionRow }> {
    requireUserRole(actor);
    const s = await sessionOr404(streamId);
    limited(actor, viewLimiter, 'transcript views');
    const blob = await activity.sessionLogBlob(s.streamId);
    if (!blob) throw notStored(s);
    const by = who(actor);
    const shown = stripAnsi(blob.transcript);
    // Audited like a download: who viewed which session (never the transcript itself)
    await store.addEvent(ACTIVITY_EVENT_PREFIX + s.streamId, 'activity_session_log', by, withVia(actor, {
      streamId: s.streamId, hostname: s.endpointName, sessionUser: s.userName, started: s.started, format: 'text', bytes: Buffer.byteLength(shown), sha256: blob.sha256,
    }));
    console.log(`[activity] session transcript ${s.streamId} viewed by ${by}: ${Buffer.byteLength(shown)} bytes of text`);
    return { text: shown, fileName: sessionFileName(s, 'txt'), session: s };
  }

  async function sessionLogZip(actor: Actor, s: SessionRow): Promise<{ zip: Buffer; fileName: string; sha256: string | null; source: 'stored' | 'console' }> {
    const by = who(actor);
    limited(actor, limiter, 'downloads');
    let blob = await activity.sessionLogBlob(s.streamId);
    let source: 'stored' | 'console' = 'stored';
    if (!blob) {
      const st = transcriptState(s);
      if (st === 'open') throw notStored(s);
      const last = consoleTries.get(s.streamId) ?? 0;
      if (deps.console && now() - last >= CONSOLE_TRY_MS) {
        consoleTries.set(s.streamId, now());
        if (consoleTries.size > 1000) for (const [k, t] of consoleTries) if (now() - t >= CONSOLE_TRY_MS) consoleTries.delete(k);
        const out = await fetchSessionLog(deps.console, activity, { streamId: s.streamId, attempts: s.log?.attempts ?? 0, errors: s.log?.errors ?? 0, endedMs: s.endedMs ?? s.startedMs }, now());
        if (out.error) console.error(`[activity] session log ${s.streamId}: one try from the console for a download failed: ${out.error}`);
        blob = await activity.sessionLogBlob(s.streamId);
        source = 'console';
      }
      if (!blob) {
        const fresh = (await activity.getSession(s.streamId)) ?? s;
        throw notStored(fresh);
      }
    }
    await store.addEvent(ACTIVITY_EVENT_PREFIX + s.streamId, 'activity_session_log', by, withVia(actor, {
      streamId: s.streamId, hostname: s.endpointName, sessionUser: s.userName, started: s.started, format: 'zip', bytes: blob.zip.length, sha256: blob.sha256, source,
    }));
    console.log(`[activity] session log ${s.streamId} downloaded by ${by}: ${blob.zip.length} bytes${blob.sha256 ? `, sha256 ${blob.sha256}` : ''}${source === 'console' ? ' (fetched from the console for this download)' : ''}`);
    return { zip: blob.zip, fileName: sessionFileName(s, 'zip'), sha256: blob.sha256, source };
  }

  /**
   * W (audited), user, rate limited per user (downloads): the session log ZIP of a session (one console try
   * per minute when it is not stored yet). The caller sends the bytes. Audit: activity_session_log (format zip).
   */
  async function prepareSessionLog(actor: Actor, streamId: unknown) {
    requireUserRole(actor);
    return sessionLogZip(actor, await sessionOr404(streamId));
  }

  /** As prepareSessionLog, for the session of a record (404 no_session when it has none). */
  async function prepareRecordSessionLog(actor: Actor, recordId: unknown) {
    requireUserRole(actor);
    const rec = await recordOr404(recordId);
    const s = rec.streamId ? await activity.getSession(rec.streamId) : null;
    if (!s) throw aerr(404, 'This record has no remote-shell session', 'no_session');
    return sessionLogZip(actor, s);
  }

  /**
   * R, user: the MCP list_activity read: records and / or remote-shell sessions of an epoch-ms window, optionally on
   * one host (exact labels) or of one console user (contains, as the page's user filter), newest first; `take` rows
   * of each (the caller merges and pages). Same fields as the page's list rows (no transcript, no raw details), plus
   * the lane state. Reads activity.db only: no console call.
   */
  async function timeline(actor: Actor, q: ActivityTimelineQuery): Promise<ActivityTimeline> {
    requireUserRole(actor);
    const take = Math.min(Math.max(Math.trunc(q.take), 1), 2000);
    const user = q.user ? q.user.trim().slice(0, 256) || null : null;
    const hosts = q.hosts?.length ? [...new Set(q.hosts.map(h => h.toLowerCase()))].slice(0, 10) : null;
    const events = q.events ? await activity.listRecords({
      fromMs: q.fromMs, toMs: q.toMs, user, hosts, models: q.models ?? null, actions: q.actions ?? null, flag: q.flag ?? null, noStream: q.sessions,
    }, 'created', 'desc', take, 0, true) : null;
    const sessions = q.sessions ? await activity.listSessions({
      fromMs: q.fromMs, toMs: q.toMs, user, endpoints: hosts, sort: 'started', dir: 'desc', limit: take, offset: 0,
    }) : null;
    return {
      events: events ? {
        total: events.total,
        rows: events.rows.map(r => ({
          ...recordItem(r), createdMs: r.createdMs, newDevice: r.details?.newDevice === true,
          endpointName: typeof r.details?.endpointName === 'string' ? r.details.endpointName : null,
        })),
      } : null,
      sessions: sessions ? { total: sessions.total, rows: sessions.rows.map(x => ({ ...sessionItem(x), startedMs: x.startedMs, endedMs: x.endedMs })) } : null,
      lane: await lane(),
      zone,
    };
  }

  return { listRecords, facets, overview, listSessions, getSession, getRecord, viewTranscript, prepareSessionLog, prepareRecordSessionLog, timeline, zone };
}

export type ActivityService = ReturnType<typeof createActivityService>;
