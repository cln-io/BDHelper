/**
 * Status page backend: server / console / queue health plus per-request progress.
 * Everything here is best effort and never throws to the route: a missing source or a
 * failing probe shows up as null / an `error` string in the payload.
 */
import { buildInfo } from '../server/build-info.js';
import { redactForLog } from '../server/log-safe.js';
import type { DashboardStore, FileRequest, FileRequestEvent, RequestStatus } from './store.js';
import type { FileQueuePort, QueueJobSnapshot, TransferProgress } from './queue-port.js';
import type { StorageStats } from '../queue/storage.js';

export type SessionState = 'none' | 'pending2fa' | 'ok';

/** What the status page needs from JobQueue (getStats + getWorkerState). */
export interface QueueStatusSource {
  getStats(): Promise<{
    pendingJobs: number; processingJobs: number; completedJobs: number; storedInConsoleJobs: number;
    failedJobs: number; expiredJobs: number; cancelledJobs: number;
  }>;
  getWorkerState(): {
    running: boolean; lastCycleAt: Date | null; nextCycleAt: Date | null;
    intervalMs?: number | null; cycleInProgress?: boolean; paused?: string | null;
  };
}

export interface ConsoleStatusSource {
  baseUrl?: string | null;
  /** EDRClient.isConfigured: false = credentials missing (the Status page says so). */
  isConfigured?: () => boolean;
  /** Automatic logins blocked after a credentials rejection (lockout protection). */
  loginBlock?: () => { since: Date; reason: string } | null;
  /** Result of the boot login (scheduled work starts only after one valid session). */
  bootLogin?: () => { at: string; ok: boolean; error: string | null; trigger: string; pending?: boolean; backgroundStarted: boolean; via?: 'login' | 'resumed'; deviceRemembered?: boolean; deviceStored?: boolean } | null;
  /** Operator action: clear the block, log in once, start scheduled work on success. */
  resetLogin?: () => Promise<{ ok: boolean; error: string | null }>;
  /** EDRClient.probeSession (getUserInfo round trip). */
  probeSession?: () => Promise<SessionState | string>;
  /** Skip the round trip when the client holds no session at all. */
  isAuthenticated?: () => boolean;
  lastAuthAt?: () => Date | null;
}

export interface StatusSources {
  version?: string;
  startedAt?: Date;
  console?: ConsoleStatusSource;
  queue?: QueueStatusSource;
  /** Retrieved-content storage (JobQueue.getStorageStats). */
  storage?: () => Promise<StorageStats>;
  /** Hostname index summary (src/inventory getStatus); shown as the Inventory card. */
  inventory?: () => Promise<unknown>;
  /** Quarantine lane (src/dashboard/quarantine-sync.ts quarantineLaneStatus, read from the dashboard database). */
  quarantine?: () => Promise<unknown>;
  /** Console activity lane (src/dashboard/activity-sync.ts activityLaneStatus, read from activity.db). */
  activity?: () => Promise<unknown>;
  /** Rules lane (src/dashboard/rules-sync.ts rulesLaneStatus, read from rules.db). */
  rules?: () => Promise<unknown>;
  /** Remote-shell readiness (RemoteShellGate.get() + enforced flag); the dashboard refuses new requests while not ok. */
  remoteShell?: () => Record<string, unknown> | null;
  /** Session probe cache (default 15 s). */
  sessionCacheMs?: number;
  now?: () => number;
}

// ---------------------------------------------------------------- progress

/** Stage index: 0 queued, 1 waiting for host, 2 retrieving, 3 finished (ready, or where a failure stopped). */
export const STAGES: ReadonlyArray<{ status: RequestStatus; label: string; percent: number }> = [
  { status: 'queued', label: 'Queued', percent: 10 },
  { status: 'waiting_for_host', label: 'Waiting for host', percent: 25 },
  { status: 'retrieving', label: 'Retrieving', percent: 40 },
  { status: 'ready', label: 'Ready', percent: 100 },
];
const STAGE_OF: Record<string, number> = { queued: 0, waiting_for_host: 1, retrieving: 2, ready: 3 };
const RETRIEVE_FROM = 40;
const RETRIEVE_TO = 95;

export interface ProgressView {
  stage: number;
  percent: number;
  label: string;
  /** brand = in progress, success = ready, danger = failed/cancelled/expired */
  tone: 'brand' | 'success' | 'danger' | 'muted';
  animated: boolean;
}

/**
 * Stage-based percent: queued 10, waiting 25, retrieving 40→95 scaled by received/total
 * when the transfer size is known, ready 100. Failed/cancelled/expired keep the stage they
 * stopped at (`lastStage`) and get the danger tone.
 */
export function progressFor(status: string, progress?: TransferProgress | null, lastStage?: number | null): ProgressView {
  if (status in STAGE_OF) {
    const stage = STAGE_OF[status];
    let percent = STAGES[stage].percent;
    if (status === 'retrieving' && progress && progress.totalBytes && progress.totalBytes > 0) {
      const ratio = Math.min(Math.max(progress.receivedBytes / progress.totalBytes, 0), 1);
      percent = Math.round(RETRIEVE_FROM + (RETRIEVE_TO - RETRIEVE_FROM) * ratio);
    }
    return {
      stage, percent, label: STAGES[stage].label,
      tone: status === 'ready' ? 'success' : 'brand',
      animated: status === 'retrieving',
    };
  }
  if (status === 'evicted') {
    // Finished successfully; only the stored content is gone
    return { stage: 3, percent: 100, label: 'Evicted', tone: 'muted', animated: false };
  }
  const stage = lastStage !== null && lastStage !== undefined && lastStage >= 0 && lastStage <= 3 ? lastStage : 0;
  const label = status.charAt(0).toUpperCase() + status.slice(1).replace(/_/g, ' ');
  return { stage, percent: STAGES[stage].percent, label, tone: 'danger', animated: false };
}

/** Stage a terminal request stopped at, from the event that moved it into its status. */
export function lastStageFromEvents(req: Pick<FileRequest, 'status' | 'attempts'>, events: FileRequestEvent[]): number {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    const d = e.detail || {};
    const into = e.type === 'cancelled' ? 'cancelled' : e.type === 'status_changed' ? d.to : undefined;
    if (into === req.status && typeof d.from === 'string' && d.from in STAGE_OF) return STAGE_OF[d.from];
  }
  return req.attempts > 0 ? 2 : 0;
}

/** Failure from the orchestrator's existence precheck ("Path does not exist on endpoint: …"). */
export function isPathMissing(error: string | null | undefined): boolean {
  return typeof error === 'string' && /^Path does not exist/i.test(error);
}

// ---------------------------------------------------------------- sources

/** The running build's version (release version, or package.json's with `-dev` locally): see build-info.ts. */
export function packageVersion(): string {
  return buildInfo().version;
}

export function hostOnly(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).host || null;
  } catch {
    return null;
  }
}

export interface SessionProbeResult {
  session: SessionState;
  checkedAt: string;
  error?: string;
}

/** Cached, never-throwing session probe (one console round trip per TTL at most). */
export function createSessionProbe(src: ConsoleStatusSource | undefined, ttlMs: number = 15_000, now: () => number = Date.now) {
  let cache: { at: number; value: SessionProbeResult } | null = null;
  let inflight: Promise<SessionProbeResult> | null = null;
  // The Status page and navbar show the probe error; the console gets it once per change, not per poll.
  let lastLogged: string | null = null;
  const run = async (): Promise<SessionProbeResult> => {
    const checkedAt = new Date(now()).toISOString();
    if (!src?.probeSession) return { session: 'none', checkedAt, error: 'no console client' };
    if (src.isAuthenticated && !src.isAuthenticated()) return { session: 'none', checkedAt };
    try {
      const s = await src.probeSession();
      if (lastLogged !== null) console.log(`[status] console session check works again (was: ${lastLogged})`);
      lastLogged = null;
      return { session: s === 'ok' || s === 'pending2fa' ? s : 'none', checkedAt };
    } catch (e) {
      const error = e instanceof Error ? e.message : String(e);
      const safe = redactForLog(error);
      if (safe !== lastLogged) console.warn(`[status] console session check failed (shown on the Status page as Console unreachable): ${safe}`);
      lastLogged = safe;
      return { session: 'none', checkedAt, error };
    }
  };
  return async (): Promise<SessionProbeResult> => {
    if (cache && now() - cache.at < ttlMs) return cache.value;
    if (!inflight) {
      inflight = run().then(value => {
        cache = { at: now(), value };
        return value;
      }).finally(() => { inflight = null; });
    }
    return inflight;
  };
}

// ---------------------------------------------------------------- payload

export interface StatusDeps {
  store: DashboardStore;
  port: FileQueuePort;
  sources: StatusSources;
  probe: () => Promise<SessionProbeResult>;
  /** null = all requests (admin), else only this requester's */
  owner: string | null;
}

const MAX_ACTIVE = 100;

function iso(d: Date | null | undefined): string | null {
  return d ? d.toISOString() : null;
}

async function safe<T>(p: Promise<T>): Promise<T | null> {
  try {
    return await p;
  } catch {
    return null;
  }
}

function workerOf(sources: StatusSources): ReturnType<QueueStatusSource['getWorkerState']> | null {
  try {
    return sources.queue ? sources.queue.getWorkerState() : null;
  } catch {
    return null;
  }
}

/** The `console` block of the status payload (cached session probe only). */
function consoleView(sources: StatusSources, session: SessionProbeResult): ConsoleFacts {
  const c = sources.console;
  let lastAuthAt: string | null = null;
  try {
    lastAuthAt = iso(c?.lastAuthAt?.() ?? null);
  } catch {
    lastAuthAt = null;
  }
  let loginBlocked: ConsoleFacts['loginBlocked'] = null;
  let bootLogin: ConsoleFacts['bootLogin'] = null;
  try {
    const b = c?.loginBlock ? c.loginBlock() : null;
    loginBlocked = b ? { since: b.since.toISOString(), reason: b.reason } : null;
  } catch {
    loginBlocked = null;
  }
  try {
    bootLogin = c?.bootLogin ? c.bootLogin() : null;
  } catch {
    bootLogin = null;
  }
  let configured = true;
  try {
    configured = c?.isConfigured ? c.isConfigured() : true;
  } catch {
    configured = true;
  }
  return {
    baseUrl: hostOnly(c?.baseUrl),
    configured,
    loginBlocked,
    bootLogin,
    session: session.session,
    sessionCheckedAt: session.checkedAt,
    ...(session.error ? { error: session.error } : {}),
    lastAuthAt,
  };
}

function remoteShellView(sources: StatusSources): Record<string, unknown> | null {
  try {
    return sources.remoteShell ? sources.remoteShell() : null;
  } catch {
    return null;
  }
}

type QueueStats = Awaited<ReturnType<QueueStatusSource['getStats']>>;

function queueView(stats: QueueStats | null, worker: ReturnType<QueueStatusSource['getWorkerState']> | null, waitingForHost: number | null): QueueFacts {
  return {
    pending: stats?.pendingJobs ?? null,
    processing: stats?.processingJobs ?? null,
    waitingForHost,
    completed: stats?.completedJobs ?? null,
    storedInConsole: stats?.storedInConsoleJobs ?? null,
    failed: stats?.failedJobs ?? null,
    expired: stats?.expiredJobs ?? null,
    cancelled: stats?.cancelledJobs ?? null,
    workerRunning: worker ? worker.running : null,
    workerPaused: worker?.paused ?? null,
    cycleInProgress: worker?.cycleInProgress ?? null,
    intervalMs: worker?.intervalMs ?? null,
    lastCycleAt: iso(worker?.lastCycleAt),
    nextCycleAt: iso(worker?.nextCycleAt),
  };
}

export async function buildStatus(deps: StatusDeps): Promise<Record<string, unknown>> {
  const { store, port, sources, owner } = deps;
  const now = sources.now ?? Date.now;
  const uptimeSec = Math.round(process.uptime());
  const startedAt = sources.startedAt ?? new Date(now() - uptimeSec * 1000);

  const [session, stats, activeAll, recentRows, storage, quarantine, activity, rules] = await Promise.all([
    deps.probe(),
    sources.queue ? safe(sources.queue.getStats()) : Promise.resolve(null),
    store.listActive(),
    store.listRecentTerminal(10, owner),
    sources.storage ? safe(sources.storage()) : Promise.resolve(null),
    sources.quarantine ? sources.quarantine().catch(e => {
      console.error(`[quarantine] lane status for the Status page could not be read: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
      return null;
    }) : Promise.resolve(null),
    sources.activity ? sources.activity().catch(e => {
      console.error(`[activity] lane status for the Status page could not be read: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
      return null;
    }) : Promise.resolve(null),
    sources.rules ? sources.rules().catch(e => {
      console.error(`[rules] lane status for the Status page could not be read: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
      return null;
    }) : Promise.resolve(null),
  ]);
  const worker = workerOf(sources);

  const mine = activeAll.filter(r => owner === null || r.requestedByUsername === owner).slice(0, MAX_ACTIVE);
  const active = await Promise.all(mine.map(async r => {
    const snap: QueueJobSnapshot | null = r.queueJobId ? await safe(port.get(r.queueJobId)) : null;
    const progress = snap?.progress ?? null;
    const view = progressFor(r.status, progress);
    return {
      id: r.id,
      hostname: r.hostname,
      filePath: r.filePath,
      requester: r.requestedByName || r.requestedByUsername,
      requesterUsername: r.requestedByUsername,
      status: r.status,
      stage: view.stage,
      stageLabel: view.label,
      percent: view.percent,
      animated: view.animated,
      tone: view.tone,
      attempts: snap?.attempts ?? r.attempts,
      maxAttempts: snap?.maxAttempts ?? null,
      nextAttemptAt: snap?.nextAttempt ?? r.nextAttemptAt,
      lastError: snap?.error ?? r.lastError,
      isHostOnline: snap?.isHostOnline ?? (r.status === 'waiting_for_host' ? false : r.deviceOnlineAtSubmit),
      createdAt: r.createdAt,
      ...(progress ? { progress } : {}),
    };
  }));

  const recent = await Promise.all(recentRows.map(async r => {
    const finishedAt = r.completedAt ?? r.updatedAt;
    const lastStage = r.status === 'ready' || r.status === 'evicted' ? 3 : lastStageFromEvents(r, await safe(store.listEvents(r.id)) ?? []);
    const view = progressFor(r.status, null, lastStage);
    const ms = new Date(finishedAt).getTime() - new Date(r.createdAt).getTime();
    return {
      id: r.id,
      hostname: r.hostname,
      filePath: r.filePath,
      requester: r.requestedByName || r.requestedByUsername,
      status: r.status,
      stage: view.stage,
      percent: view.percent,
      tone: view.tone,
      createdAt: r.createdAt,
      finishedAt,
      durationSec: Number.isFinite(ms) ? Math.max(Math.round(ms / 1000), 0) : null,
      fileSize: r.fileSize,
      lastError: r.lastError,
      ...(r.status === 'evicted' ? { evictReason: r.evictReason, contentEvictedAt: r.contentEvictedAt } : {}),
      ...(isPathMissing(r.lastError) ? { reason: 'File not found', pathExists: false } : {}),
    };
  }));

  return {
    generatedAt: new Date(now()).toISOString(),
    scope: owner === null ? 'all' : 'mine',
    server: {
      uptimeSec,
      version: sources.version ?? packageVersion(),
      gitSha: buildInfo().gitShort,
      buildDate: buildInfo().buildDate,
      imageTag: buildInfo().imageTag,
      nodeVersion: process.version,
      startedAt: startedAt.toISOString(),
    },
    console: consoleView(sources, session),
    remoteShell: remoteShellView(sources),
    queue: queueView(stats, worker, activeAll.filter(r => r.status === 'waiting_for_host').length),
    storage,
    quarantine,
    activity,
    ...(sources.rules ? { rules } : {}),
    active,
    recent,
  };
}

// ---------------------------------------------------------------- health

export interface ConsoleFacts {
  baseUrl: string | null;
  configured: boolean;
  loginBlocked: { since: string; reason: string } | null;
  bootLogin: { at: string; ok: boolean; error: string | null; trigger: string; pending?: boolean; backgroundStarted?: boolean; via?: 'login' | 'resumed'; deviceRemembered?: boolean; deviceStored?: boolean } | null;
  session: SessionState;
  sessionCheckedAt: string;
  error?: string;
  lastAuthAt: string | null;
}

export interface QueueFacts {
  pending: number | null;
  processing: number | null;
  waitingForHost: number | null;
  completed: number | null;
  storedInConsole: number | null;
  failed: number | null;
  expired: number | null;
  cancelled: number | null;
  workerRunning: boolean | null;
  workerPaused: string | null;
  cycleInProgress: boolean | null;
  intervalMs: number | null;
  lastCycleAt: string | null;
  nextCycleAt: string | null;
}

/** What computeHealth reads: the matching blocks of GET /dashboard/api/status. */
export interface HealthFacts {
  console?: Partial<ConsoleFacts> | null;
  remoteShell?: Record<string, unknown> | null;
  queue?: Partial<QueueFacts> | null;
  storage?: { percent?: number | null } | null;
  inventory?: unknown;
}

export type HealthLevel = 'ok' | 'warning' | 'critical';

export interface HealthSummary {
  level: HealthLevel;
  /** Critical reasons first, then warnings; one short line each. */
  reasons: string[];
  /** Same order as `reasons`. */
  items: Array<{ level: Exclude<HealthLevel, 'ok'>; reason: string }>;
}

/** No tick (nextCycleAt) for this long past due, or no new cycle for this long: the worker is stalled. */
export const WORKER_TICK_GRACE_MS = 2 * 60_000;
export const WORKER_CYCLE_STALL_MS = 30 * 60_000;
export const STORAGE_WARN_PERCENT = 80;
export const STORAGE_CRITICAL_PERCENT = 95;

function short(text: unknown, n = 120): string {
  const s = String(text ?? '').replace(/\s+/g, ' ').trim();
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function ms(isoText: string | null | undefined): number | null {
  if (!isoText) return null;
  const t = new Date(isoText).getTime();
  return Number.isFinite(t) ? t : null;
}

/**
 * Health summary from the status facts already collected (no probe of its own).
 *
 * critical: console not configured · login blocked · boot login failed (not while pending) ·
 *           session probe error (console unreachable) · remote shell unavailable while enforced ·
 *           queue worker not running with pending jobs (not while the boot login is pending) · storage ≥ 95 %
 * warning:  console session stuck at 2FA · remote shell not checked yet · remote shell unavailable but not enforced · inventory stale ·
 *           presence history not recorded (presence.db not open, or its move out of inventory.db failed) ·
 *           storage ≥ 80 % · worker stalled (tick overdue, or no new cycle for 30 min)
 */
export function computeHealth(f: HealthFacts, now: number = Date.now()): HealthSummary {
  const items: HealthSummary['items'] = [];
  const crit = (reason: string): void => { items.push({ level: 'critical', reason }); };
  const warn = (reason: string): void => { items.push({ level: 'warning', reason }); };

  const c = f.console ?? null;
  const unconfigured = c?.configured === false;
  const bootPending = !!c?.bootLogin?.pending;
  if (unconfigured) crit('Console not configured (credentials missing)');
  else {
    if (c?.loginBlocked) crit(`Console login blocked: ${short(c.loginBlocked.reason, 100)}`);
    if (c?.bootLogin && !c.bootLogin.pending && c.bootLogin.ok === false) crit(`Boot login failed${c.bootLogin.error ? `: ${short(c.bootLogin.error, 100)}` : ''}`);
    if (c?.error) crit(`Console unreachable: ${short(c.error, 100)}`);
    // 'none' without an error is the normal idle state (the client logs in on demand); a session stuck at 2FA is not
    else if (c?.session === 'pending2fa' && !bootPending) warn('Console session waiting for 2FA');
  }

  const rs = f.remoteShell ?? null;
  if (rs && !unconfigured) {
    if (rs.checked === false) warn('Remote shell not checked yet');
    else if (rs.ok === false) {
      const why = typeof rs.error === 'string' && rs.error ? `: ${short(rs.error, 100)}` : '';
      if (rs.enforced !== false) crit(`Remote shell unavailable, new file requests refused${why}`);
      else warn(`Remote shell unavailable (not enforced)${why}`);
    }
  }

  const q = f.queue ?? null;
  if (q) {
    const pending = (q.pending ?? 0) + (q.processing ?? 0);
    if (q.workerRunning === false && pending > 0 && !bootPending && !unconfigured) {
      crit(`Queue worker not running with ${pending} job(s) waiting`);
    }
    if (q.workerRunning === true && !q.workerPaused) {
      const next = ms(q.nextCycleAt);
      const last = ms(q.lastCycleAt);
      const grace = Math.max(WORKER_TICK_GRACE_MS, 3 * (q.intervalMs ?? 0));
      if (next !== null && now - next > grace) warn(`Queue worker stalled: no tick since ${new Date(next).toISOString()}`);
      else if (last !== null && now - last > Math.max(WORKER_CYCLE_STALL_MS, 10 * (q.intervalMs ?? 0))) {
        warn(`Queue worker stalled: ${q.cycleInProgress ? 'one cycle running' : 'no cycle'} since ${new Date(last).toISOString()}`);
      }
    }
  }

  const pct = f.storage?.percent;
  if (typeof pct === 'number' && Number.isFinite(pct)) {
    if (pct >= STORAGE_CRITICAL_PERCENT) crit(`Storage ${Math.round(pct)} % full`);
    else if (pct >= STORAGE_WARN_PERCENT) warn(`Storage ${Math.round(pct)} % full`);
  }

  const inv = f.inventory && typeof f.inventory === 'object'
    ? f.inventory as { enabled?: unknown; stale?: unknown; idle?: unknown; presenceHistory?: { available?: unknown; migration?: unknown } | null } : null;
  if (inv && inv.enabled !== false && inv.idle !== true && inv.stale === true && !unconfigured) warn('Hostname index stale');
  const ph = inv?.presenceHistory;
  if (ph && (ph.available === false || ph.migration === 'failed')) warn('Presence history not recorded');

  items.sort((a, b) => (a.level === b.level ? 0 : a.level === 'critical' ? -1 : 1));
  const level: HealthLevel = items.some(i => i.level === 'critical') ? 'critical' : items.length ? 'warning' : 'ok';
  return { level, reasons: items.map(i => i.reason), items };
}

/**
 * The facts computeHealth needs, without the per-request blocks: the cached session probe,
 * queue stats / worker state, storage, inventory status and the remote-shell gate (all local).
 */
export async function collectHealthFacts(sources: StatusSources, probe: () => Promise<SessionProbeResult>): Promise<HealthFacts> {
  const [session, stats, storage, inventory] = await Promise.all([
    probe(),
    sources.queue ? safe(sources.queue.getStats()) : Promise.resolve(null),
    sources.storage ? safe(sources.storage()) : Promise.resolve(null),
    sources.inventory ? safe(sources.inventory()) : Promise.resolve(null),
  ]);
  return {
    console: consoleView(sources, session),
    remoteShell: remoteShellView(sources),
    queue: queueView(stats, workerOf(sources), null),
    storage,
    inventory,
  };
}
