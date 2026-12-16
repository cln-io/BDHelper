/**
 * Console activity lane: keeps the console's user-activity log (Logs.readRecords) and the remote-shell session logs
 * in activity.db (ACTIVITY_DB_PATH, activity-store.ts). Same conventions as the quarantine lane
 * (quarantine-sync.ts) and the hostname index lanes: a 15 s scheduler tick in the main process started after the
 * first valid console session, a claim on the lane row, a persisted schedule and cursor (restart-safe), and a
 * backoff after failures (30 s doubling up to the interval).
 *
 * It never logs in: its console calls are made with noLogin. Without a session it waits (no failure counted, one log
 * line when it starts and when it ends waiting) for the next shared login (the service account locks after a few
 * failed logins).
 *
 * Ingest: the first run backfills ACTIVITY_BACKFILL_DAYS (default 30) in one-day windows, oldest first; later runs
 * read from the cursor (everything created before it is stored) minus a 15 min overlap up to now + 1 day (a console
 * clock or zone ahead of ours), deduplicated on _id. At most MAX_PAGES console pages per run: a backlog continues on
 * the next tick (15 s), so a backfill is spread over a few minutes. A window the console refuses as too large
 * (LogsQueryResultExceedsLimitException) is halved (activity.ts readActivityRange).
 *
 * Session logs (ACTIVITY_SESSION_LOGS, default true): for every ended remote-shell session, RemoteShellAudit.fileExists;
 * true → downloadLog, checked (activity.ts verifyTranscriptZip) and stored (ZIP + transcript); false → tried again
 * with backoff (5 min doubling up to 6 h) until GIVE_UP_MS after the session ended, then "unavailable". At most
 * SESSION_LOGS_PER_RUN sessions per run. Rows older than ACTIVITY_RETENTION_DAYS are dropped after each run.
 *
 * Logs carry counts and states only: never user names, IPs, endpoints or transcript text.
 */
import crypto from 'crypto';
import { redactForLog } from '../server/log-safe.js';
import {
  DAY_MS, SESSION_ZIP_MAX_BYTES, consoleTimeMs, consoleZone, readActivityBackfillDays, readActivityFullHistory, readActivityHistoryEmptyDays,
  readActivityHistoryFloor, readActivityRange, readActivityRetentionDays, readActivitySessionLogs, readActivitySyncInterval, sessionPatch, toActivityRow,
  verifyTranscriptZip, wallTime, newSizer, nextSizer, readWindow, type ActivityConsole, type ActivityRow, type WindowSizer,
} from './activity.js';
import { HISTORY_GAP_MS, HISTORY_PAGES_PER_RUN, historyLowerBound, historyStep, newHistory, type HistoryConfig, type HistoryState } from './activity-history.js';
import type { ActivityLaneState, ActivityStore } from './activity-store.js';

const TICK_MS = 15_000;
const HEARTBEAT_MS = 30_000;
const BACKOFF_MIN_MS = 30_000;
const CLAIM_STALE_MS = 5 * 60_000;
const TICK_STALE_MS = 3 * TICK_MS;
/** Wait between session checks while there is no console session. */
const WAIT_MS = 60_000;
export const WINDOW_MS = DAY_MS;
export const OVERLAP_MS = 15 * 60_000;
/** Largest backfill window (sparse periods: one call can cover this much). */
export const FORWARD_MAX_SPAN_MS = 30 * DAY_MS;
/** How far past now the live window reaches (a console clock / zone ahead of ours still falls inside). */
const AHEAD_MS = DAY_MS;
export const MAX_PAGES = 20;
export const SESSION_LOGS_PER_RUN = 10;
/** A session log the console does not have this long after the session ended is given up ("unavailable"). */
export const GIVE_UP_MS = 48 * 3_600_000;
/** A session without an end record counts as ended this long after it started. */
export const OPEN_GIVE_UP_MS = DAY_MS;
/** Sessions that ended longer ago than the regular backfill (found by the full-history read): one session-log try, no retries. */
export const HISTORIC_SESSION_MS = 30 * DAY_MS;
const LOG_RETRY_MIN_MS = 5 * 60_000;
const LOG_RETRY_MAX_MS = 6 * 3_600_000;
/** Transport / RPC errors on one session before it is marked failed. */
const LOG_MAX_ERRORS = 5;
/** Broken ZIPs on one session before it is marked failed. */
const LOG_MAX_BAD_ZIPS = 3;

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function noSession(e: unknown): boolean {
  return !!e && typeof e === 'object' && (e as { name?: string }).name === 'ConsoleSessionUnavailableError';
}

/** Read an upstream stream into memory, at most `max` bytes. */
export function readCapped(stream: NodeJS.ReadableStream & { destroy?: (e?: Error) => void }, max: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    stream.on('data', (c: Buffer) => {
      size += c.length;
      if (size > max) {
        stream.destroy?.();
        reject(new Error(`session log larger than ${max} bytes`));
        return;
      }
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

export type SessionLogOutcome = 'stored' | 'not_ready' | 'unavailable' | 'failed' | 'error';

/**
 * One check of one session log: fileExists → downloadLog → verify → store, and the state that follows. Shared by the
 * lane and the download route (a single try, never a wait). Never throws for console answers; a missing session
 * (noLogin) is rethrown so the lane can wait.
 */
export async function fetchSessionLog(
  c: Pick<ActivityConsole, 'remoteShellAuditExists' | 'openRemoteShellAuditLog'>, store: ActivityStore,
  s: { streamId: string; attempts: number; errors: number; endedMs: number | null }, now: number,
): Promise<{ outcome: SessionLogOutcome; error?: string }> {
  const atIso = new Date(now).toISOString();
  const backoff = Math.min(LOG_RETRY_MIN_MS * 2 ** Math.max(s.attempts, 0), LOG_RETRY_MAX_MS);
  try {
    const exists = await c.remoteShellAuditExists(s.streamId);
    if (!exists) {
      const endedAgo = s.endedMs === null ? Infinity : now - s.endedMs;
      if (endedAgo > GIVE_UP_MS) {
        await store.markSessionLog(s.streamId, { state: 'unavailable', attemptsDelta: 1, errorsDelta: 0, nextTryMs: null, error: null, atIso });
        return { outcome: 'unavailable' };
      }
      await store.markSessionLog(s.streamId, { state: 'pending', attemptsDelta: 1, errorsDelta: 0, nextTryMs: now + backoff, error: null, atIso });
      return { outcome: 'not_ready' };
    }
    const res = await c.openRemoteShellAuditLog(s.streamId);
    let zip: Buffer;
    try {
      zip = await readCapped(res, SESSION_ZIP_MAX_BYTES);
    } catch (e) {
      throw Object.assign(new Error(errMsg(e)), { badZip: true });
    }
    let v: ReturnType<typeof verifyTranscriptZip>;
    try {
      v = verifyTranscriptZip(zip);
    } catch (e) {
      throw Object.assign(new Error(errMsg(e)), { badZip: true });
    }
    await store.saveSessionLog(s.streamId, { zip, transcript: v.text, zipBytes: v.zipBytes, textBytes: v.textBytes, sha256: v.sha256, entryName: v.entryName, atIso });
    return { outcome: 'stored' };
  } catch (e) {
    if (noSession(e)) throw e;
    const bad = !!(e as { badZip?: boolean }).badZip;
    const error = `${bad ? 'session log rejected: ' : ''}${redactForLog(errMsg(e)).slice(0, 300)}`;
    const errors = s.errors + 1;
    // A session that ended long ago (found by the full-history read) gets one try: its log is most likely gone
    const old = s.endedMs === null || now - s.endedMs > HISTORIC_SESSION_MS;
    const final = old || (bad ? errors >= LOG_MAX_BAD_ZIPS : errors >= LOG_MAX_ERRORS);
    await store.markSessionLog(s.streamId, {
      state: final ? 'failed' : 'pending', attemptsDelta: 0, errorsDelta: 1, nextTryMs: final ? null : now + Math.min(LOG_RETRY_MIN_MS * 2 ** (errors - 1), LOG_RETRY_MAX_MS), error, atIso,
    });
    return { outcome: final ? 'failed' : 'error', error };
  }
}

// ---------------------------------------------------------------- status

export interface ActivityLaneStatus {
  enabled: boolean;
  intervalSec: number;
  active: boolean;
  running: boolean;
  waitingForSession: boolean;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  lastMs: number | null;
  nextRunAt: string | null;
  consecutiveFailures: number;
  backfillDays: number;
  retentionDays: number;
  /** Everything created before this is stored (ISO); null = the backfill has not completed a window yet. */
  completeThrough: string | null;
  backfilling: boolean;
  records: number | null;
  newest: string | null;
  oldest: string | null;
  sessionLogs: { enabled: boolean; sessions: number; stored: number; pending: number; unavailable: number; failed: number } | null;
  /** Windows the console refused as too large (halved) and one-second windows skipped, last good run / total; the page size in use. */
  windows?: { lastHalved: number | null; halvedTotal: number; lastSkipped: number | null; skippedTotal: number; pageSize: number | null; backfillWindowHours?: number | null } | null;
  /** The last error says the console refused access (missing permission of the console account). */
  accessRefused?: boolean;
  /** The one-time full-history read (ACTIVITY_FULL_HISTORY). */
  history?: ActivityHistoryStatus;
}

export interface ActivityHistoryStatus {
  enabled: boolean;
  /** waiting: before the regular backfill is done; off: ACTIVITY_FULL_HISTORY=false. */
  state: 'off' | 'waiting' | 'running' | 'complete';
  /** The walk has read everything from this console day on (to the present). */
  reachedDay: string | null;
  /** Older records added by the walk so far. */
  added: number;
  pages: number;
  startedAt: string | null;
  finishedAt: string | null;
  reason: HistoryState['reason'];
  /** The console's oldest record (console day), when the probe found it. */
  consoleStartDay: string | null;
  floor: string | null;
  /** The walk stops here (the floor, the retention horizon or the console's start; console day). */
  lowerBoundDay: string | null;
  /** Current window size of the walk (hours) and the largest window the console answered (rows). */
  windowHours: number | null;
  maxWindowRows: number | null;
}

/** Status of the full-history read from the stored state. */
export function historyStatus(lane: ActivityLaneState, cfg: { enabled: boolean; floor: string | null; floorMs: number | null; retentionDays: number }, zone: string | null, now: number): ActivityHistoryStatus {
  const h = lane.history;
  const day = (ms: number | null): string | null => (ms === null || !Number.isFinite(ms) ? null : wallTime(ms, zone).slice(0, 10));
  const lb = historyLowerBound(h ?? { startMs: null }, cfg, now);
  const state: ActivityHistoryStatus['state'] = h && h.state === 'complete' ? 'complete' : !cfg.enabled || h?.state === 'off' ? 'off' : !h ? 'waiting' : 'running';
  return {
    enabled: cfg.enabled, state, reachedDay: h ? day(h.beforeMs) : null, added: h?.added ?? 0, pages: h?.pages ?? 0,
    startedAt: h?.startedAt ?? null, finishedAt: h?.finishedAt ?? null, reason: h?.reason ?? null,
    consoleStartDay: h ? day(h.startMs) : null, floor: cfg.floor, lowerBoundDay: day(lb.ms),
    windowHours: h ? Math.round((h.sizer?.spanMs ?? h.spanMs) / 36_000) / 100 : null, maxWindowRows: h?.sizer ? h.sizer.maxOkRows : null,
  };
}

/** The full-history settings of the environment (status readers use them; the lane takes overrides). */
export function historyEnv(zone: string | null): { enabled: boolean; floor: string | null; floorMs: number | null; retentionDays: number; emptyDays: number } {
  const floor = readActivityHistoryFloor();
  return { enabled: readActivityFullHistory(), floor, floorMs: floor ? consoleTimeMs(`${floor}T00:00:00`, zone) : null, retentionDays: readActivityRetentionDays(), emptyDays: readActivityHistoryEmptyDays() };
}

export function offActivityStatus(intervalSec: number, error: string | null = null): ActivityLaneStatus {
  return {
    enabled: false, intervalSec, active: false, running: false, waitingForSession: false, lastStartedAt: null, lastFinishedAt: null, lastOkAt: null,
    lastError: error, lastMs: null, nextRunAt: null, consecutiveFailures: 0, backfillDays: readActivityBackfillDays(), retentionDays: readActivityRetentionDays(),
    completeThrough: null, backfilling: false, records: null, newest: null, oldest: null, sessionLogs: null,
  };
}

/** When the lane runs next: never before the backoff / wait floor; at once with a backlog or before the first run. */
export function activityNextDue(lane: ActivityLaneState, intervalMs: number, now: number): number {
  const floor = lane.nextRunAt ? Date.parse(lane.nextRunAt) : NaN;
  const notBefore = Number.isFinite(floor) ? floor : -Infinity;
  let due: number;
  if (lane.cursorMs === null || lane.backlog || !lane.lastOkAt) due = now;
  else {
    const ok = Date.parse(lane.lastOkAt);
    // While the full-history read runs, the lane comes back every minute (a few pages each time)
    const gap = lane.history?.state === 'running' ? Math.min(intervalMs, HISTORY_GAP_MS) : intervalMs;
    due = Number.isFinite(ok) ? ok + gap : now;
  }
  return Math.max(due, notBefore);
}

export async function activityLaneStatus(store: ActivityStore, intervalSec: number, sessionLogs: boolean, now: number = Date.now()): Promise<ActivityLaneStatus> {
  const [lane, c] = await Promise.all([store.getLane(), store.counts()]);
  const enabled = intervalSec > 0;
  const claimed = lane.claimOwner !== null && lane.claimedAt !== null && now - Date.parse(lane.claimedAt) < CLAIM_STALE_MS;
  return {
    enabled, intervalSec,
    active: enabled && lane.tickedAt !== null && now - Date.parse(lane.tickedAt) < TICK_STALE_MS,
    running: claimed, waitingForSession: lane.waitingSince !== null,
    lastStartedAt: lane.lastStartedAt, lastFinishedAt: lane.lastFinishedAt, lastOkAt: lane.lastOkAt, lastError: lane.lastError, lastMs: lane.lastMs,
    nextRunAt: enabled ? new Date(activityNextDue(lane, intervalSec * 1000, now)).toISOString() : null,
    consecutiveFailures: lane.consecutiveFailures, backfillDays: readActivityBackfillDays(), retentionDays: readActivityRetentionDays(),
    completeThrough: lane.cursorMs === null ? null : new Date(lane.cursorMs).toISOString(),
    backfilling: lane.cursorMs === null || (lane.backlog && now - lane.cursorMs > WINDOW_MS),
    records: c.records, newest: c.newest, oldest: c.oldest,
    sessionLogs: { enabled: sessionLogs, sessions: c.sessions, stored: c.logsStored, pending: c.logsPending, unavailable: c.logsUnavailable, failed: c.logsFailed },
    windows: {
      lastHalved: lane.lastSplits, halvedTotal: lane.splitsTotal, lastSkipped: lane.lastSkipped, skippedTotal: lane.skippedTotal, pageSize: lane.pageSize,
      backfillWindowHours: lane.forwardSizer ? Math.round(lane.forwardSizer.spanMs / 36_000) / 100 : null,
    },
    accessRefused: isAccessRefused(lane.lastError),
    history: historyStatus(lane, historyEnv(consoleZone()), consoleZone(), now),
  };
}

/** The console refused the lane's account access to the user activity (missing permission), from the stored last error. */
export function isAccessRefused(error: string | null | undefined): boolean {
  return typeof error === 'string' && /permission|not (?:allowed|authori[sz]ed|permitted)|access (?:is )?denied|forbidden|insufficient (?:rights|privileges)|\b403\b|AccessDenied|NotAllowed/i.test(error);
}

// ---------------------------------------------------------------- lane

/** A window span for log lines: "36 h", "45 min", "12 s". */
export function fmtSpan(ms: number): string {
  if (ms >= 3_600_000) return `${Math.round(ms / 360_000) / 10} h`;
  if (ms >= 60_000) return `${Math.round(ms / 60_000)} min`;
  return `${Math.round(ms / 1000)} s`;
}

function describeReason(r: HistoryState['reason'], emptyDays: number): string {
  switch (r) {
    case 'start': return "reached the console's oldest record";
    case 'nothing_older': return 'the console has nothing older';
    case 'empty_span': return `${emptyDays} days without any record`;
    case 'floor': return 'reached ACTIVITY_HISTORY_FLOOR';
    case 'retention': return 'reached the retention horizon (ACTIVITY_RETENTION_DAYS)';
    default: return 'done';
  }
}

export interface ActivityRunResult {
  ran: boolean;
  ok?: boolean;
  waiting?: boolean;
  alreadyRunning?: boolean;
  inserted?: number;
  pages?: number;
  backlog?: boolean;
  logs?: Record<SessionLogOutcome, number>;
  error?: string;
}

export interface ActivitySyncOptions {
  intervalSec?: number;
  backfillDays?: number;
  retentionDays?: number;
  sessionLogs?: boolean;
  maxPages?: number;
  pageSize?: number;
  sessionLogsPerRun?: number;
  /** Full-history read (defaults from ACTIVITY_FULL_HISTORY, ACTIVITY_HISTORY_FLOOR, ACTIVITY_HISTORY_EMPTY_DAYS). */
  fullHistory?: boolean;
  historyFloor?: string | null;
  historyEmptyDays?: number;
  historyPages?: number;
  zone?: string | null;
  owner?: string;
  now?: () => number;
  log?: (msg: string) => void;
  error?: (msg: string) => void;
}

export class ActivitySync {
  readonly intervalSec: number;
  readonly owner: string;
  readonly sessionLogs: boolean;
  private readonly backfillDays: number;
  private readonly retentionDays: number;
  private readonly maxPages: number;
  private readonly pageSize: number;
  private readonly logsPerRun: number;
  private readonly history: Omit<HistoryConfig, 'zone' | 'pageSize'> & { floor: string | null };
  private readonly zone: string | null;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;
  private readonly error: (msg: string) => void;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private loop: Promise<void> | null = null;
  private running: Promise<ActivityRunResult> | null = null;
  private stopped = true;
  private closed = false;

  constructor(private readonly store: ActivityStore, private readonly client: ActivityConsole, o: ActivitySyncOptions = {}) {
    this.intervalSec = o.intervalSec ?? readActivitySyncInterval();
    this.backfillDays = o.backfillDays ?? readActivityBackfillDays();
    const ret = o.retentionDays ?? readActivityRetentionDays();
    this.retentionDays = Number.isFinite(ret) && ret > 0 ? Math.floor(ret) : 0; // 0 (or anything not positive) = keep forever
    this.sessionLogs = o.sessionLogs ?? readActivitySessionLogs();
    this.maxPages = o.maxPages ?? MAX_PAGES;
    this.pageSize = o.pageSize ?? 100;
    this.logsPerRun = o.sessionLogsPerRun ?? SESSION_LOGS_PER_RUN;
    this.zone = o.zone !== undefined ? o.zone : consoleZone();
    const env = historyEnv(this.zone);
    const floor = o.historyFloor !== undefined ? o.historyFloor : env.floor;
    this.history = {
      enabled: o.fullHistory ?? env.enabled, floor, floorMs: floor ? consoleTimeMs(`${floor}T00:00:00`, this.zone) : null,
      retentionDays: this.retentionDays, emptyDays: o.historyEmptyDays ?? env.emptyDays, pages: o.historyPages ?? HISTORY_PAGES_PER_RUN,
    };
    this.owner = o.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = o.now ?? Date.now;
    this.log = o.log ?? ((m: string) => console.log(m));
    this.error = o.error ?? ((m: string) => console.error(m));
  }

  get enabled(): boolean { return this.intervalSec > 0; }

  private iso(ms: number = this.now()): string { return new Date(ms).toISOString(); }

  runOnce(): Promise<ActivityRunResult> {
    if (this.running) return Promise.resolve({ ran: false, alreadyRunning: true });
    if (this.closed) return Promise.resolve({ ran: false });
    const p = this.read().finally(() => { this.running = null; });
    this.running = p;
    return p;
  }

  /** No console session: wait for the shared login (one log line when the wait starts). */
  private async waitForSession(prev: ActivityLaneState | null, owner: string | null): Promise<ActivityRunResult> {
    const at = this.now();
    if (!prev?.waitingSince) this.log('[activity] no console session: the activity lane waits for the next login of the service (it never logs in itself)');
    await this.store.patchLane(owner, { waitingSince: prev?.waitingSince ?? this.iso(at), nextRunAt: this.iso(at + WAIT_MS) }, owner !== null)
      .catch(e => this.error(`[activity] could not record the wait for a console session: ${redactForLog(errMsg(e))}`));
    return { ran: false, waiting: true };
  }

  private async read(): Promise<ActivityRunResult> {
    const prevLane = await this.store.getLane();
    if (!this.client.hasSession()) return this.waitForSession(prevLane, null);
    const startedMs = this.now();
    const won = await this.store.claimLane(this.owner, this.iso(startedMs), this.iso(startedMs - CLAIM_STALE_MS));
    if (!won) return { ran: false, alreadyRunning: true };
    const beat = setInterval(() => {
      this.store.heartbeatLane(this.owner, this.iso()).catch(e => this.error(`[activity] lane heartbeat failed: ${redactForLog(errMsg(e))}`));
    }, HEARTBEAT_MS);
    beat.unref?.();
    if (prevLane.waitingSince) this.log('[activity] console session available again: the activity lane goes on');
    let inserted = 0, pages = 0;
    try {
      const backfillFrom = prevLane.backfillFromMs ?? startedMs - this.backfillDays * DAY_MS;
      let cursor: number = prevLane.cursorMs ?? backfillFrom;
      if (prevLane.cursorMs === null) {
        this.log(`[activity] first run: reading the console's user activity of the last ${this.backfillDays} day(s) in ${Math.round(WINDOW_MS / 3_600_000)} h windows (at most ${this.maxPages} pages per run)`);
        await this.store.patchLane(this.owner, { backfillFromMs: backfillFrom });
      }
      let backlog = false;
      let splits = 0;
      let resume = prevLane.resume;
      let first = true;
      let skipped = 0;
      // Windows oldest first until the cursor reaches now or the page budget is spent. The first window of every run
      // starts OVERLAP_MS before the cursor (records that show up late), unless it goes on with a stopped window.
      let fsizer: WindowSizer = prevLane.forwardSizer ?? newSizer(WINDOW_MS);
      for (;;) {
        const budget = this.maxPages - pages;
        if (budget <= 0) { backlog = true; break; }
        const live: boolean = startedMs - cursor <= WINDOW_MS;
        if (!live) {
          // Backfill windows: one at a time, sized from the console's totals, the size kept across runs (no blind
          // re-halving of every dense day in every run)
          const resumed = first && resume && resume.from >= cursor - OVERLAP_MS && resume.to <= startedMs ? resume : null;
          const fromW = resumed ? resumed.from : first ? Math.max(cursor - OVERLAP_MS, backfillFrom) : cursor;
          const toW = resumed ? resumed.to : Math.min(cursor + fsizer.spanMs, startedMs);
          first = false;
          const w = await readWindow(this.client, fromW, toW, resumed ? resumed.page : 1, budget, { zone: this.zone, pageSize: this.pageSize });
          pages += w.calls;
          inserted += await this.ingest(w.rows);
          if (w.refused) {
            splits++;
            resume = null;
            if (toW - fromW <= 1000) {
              skipped++;
              this.error(`[activity] the console refuses even the 1 s window ${new Date(fromW).toISOString()} as too large (LogsQueryResultExceedsLimitException): its records are skipped`);
              cursor = toW;
              await this.store.patchLane(this.owner, { cursorMs: cursor, resume: null, forwardSizer: fsizer });
              continue;
            }
            fsizer = nextSizer(fsizer, null, 1000, FORWARD_MAX_SPAN_MS);
            await this.store.patchLane(this.owner, { resume: null, forwardSizer: fsizer });
            continue;
          }
          if (!w.done) {
            resume = { from: fromW, to: toW, page: w.nextPage };
            backlog = true;
            await this.store.patchLane(this.owner, { resume, forwardSizer: fsizer });
            break;
          }
          const n = w.total ?? ((resumed ? resumed.page - 1 : 0) * this.pageSize + w.rows.length);
          fsizer = nextSizer(fsizer, n, 1000, FORWARD_MAX_SPAN_MS);
          resume = null;
          cursor = toW;
          await this.store.patchLane(this.owner, { cursorMs: cursor, resume: null, forwardSizer: fsizer });
          continue;
        }
        const from = first && !resume ? Math.max(cursor - OVERLAP_MS, backfillFrom) : cursor;
        const to: number = startedMs + AHEAD_MS;
        const r = await readActivityRange(this.client, from, to, { zone: this.zone, maxPages: budget, pageSize: this.pageSize, resume: first ? resume : null });
        first = false;
        pages += r.pages;
        splits += r.splits;
        skipped += r.skipped.length;
        for (const w of r.skipped) {
          this.error(`[activity] the console refuses even the 1 s window ${new Date(w.from).toISOString()} as too large (LogsQueryResultExceedsLimitException): its records are skipped`);
        }
        inserted += await this.ingest(r.rows);
        if (!r.done) {
          // Budget spent inside a window: the next run goes on with it at the page it stopped (resume)
          cursor = Math.max(cursor, Math.min(r.completeThroughMs, startedMs));
          resume = r.resume;
          backlog = true;
          await this.store.patchLane(this.owner, { cursorMs: cursor, resume });
          break;
        }
        resume = null;
        cursor = startedMs;
        await this.store.patchLane(this.owner, { cursorMs: cursor, resume: null });
        break;
      }
      // The full-history read: only after a forward run that caught up (new records always first)
      const hist = !backlog && this.history.enabled ? await this.historyRun(prevLane, cursor, startedMs) : null;
      if (hist) { pages += hist.pages; splits += hist.splits; skipped += hist.skipped; inserted += hist.inserted; }
      if (skipped) this.error(`[activity] ${skipped} one-second window(s) skipped this run: the console refused them as too large`);
      // 0 = keep forever: never call the purge (purgeBefore refuses a cutoff that is not a day in the past anyway)
      const purged = this.retentionDays > 0 ? await this.store.purgeBefore(startedMs - this.retentionDays * DAY_MS, startedMs) : { records: 0, sessions: 0, logs: 0 };
      const logs = this.sessionLogs ? await this.sessionLogStep() : null;
      const at = this.now();
      await this.store.patchLane(this.owner, {
        lastFinishedAt: this.iso(at), lastOkAt: this.iso(at), lastError: null, lastMs: at - startedMs, nextRunAt: null, consecutiveFailures: 0,
        backlog, lastIngested: inserted, lastPages: pages, waitingSince: null,
        lastSplits: splits, splitsTotal: prevLane.splitsTotal + splits, lastSkipped: skipped, skippedTotal: prevLane.skippedTotal + skipped, pageSize: this.pageSize,
      }, true);
      const logPart = logs ? Object.entries(logs).filter(([, v]) => v > 0).map(([k, v]) => `${v} ${k}`).join(', ') : '';
      if (inserted > 0 || logPart || purged.records > 0 || prevLane.consecutiveFailures > 0 || splits > 0) {
        this.log(`[activity] read ${pages - splits} page(s): ${inserted} new record(s)${splits ? `, ${splits} call(s) refused as too large (window(s) halved)` : ''}${backlog ? ', more to read on the next tick' : ''}`
          + `${purged.records ? `, ${purged.records} record(s) past ${this.retentionDays} days dropped` : ''}${logPart ? `; session logs: ${logPart}` : ''}`
          + `${prevLane.consecutiveFailures > 0 ? ` (after ${prevLane.consecutiveFailures} failed run(s))` : ''}`);
      }
      return { ran: true, ok: true, inserted, pages, backlog, ...(logs ? { logs } : {}) };
    } catch (e) {
      if (noSession(e)) {
        clearInterval(beat);
        return this.waitForSession(prevLane, this.owner);
      }
      const error = redactForLog(errMsg(e)).slice(0, 600);
      const failures = prevLane.consecutiveFailures + 1;
      const backoff = Math.min(BACKOFF_MIN_MS * 2 ** (failures - 1), Math.max(this.intervalSec * 1000, BACKOFF_MIN_MS));
      const at = this.now();
      await this.store.patchLane(this.owner, {
        lastFinishedAt: this.iso(at), lastError: error, lastMs: at - startedMs, nextRunAt: this.iso(at + backoff), consecutiveFailures: failures,
        lastIngested: inserted, lastPages: pages,
      }, true).catch(re => this.error(`[activity] could not record the failed run in the lane state: ${redactForLog(errMsg(re))}`));
      this.error(`[activity] reading the console's user activity failed (${failures} in a row, next try in ${Math.round(backoff / 1000)} s; ${inserted} new record(s) were stored before): ${error}`);
      return { ran: true, ok: false, error, inserted, pages };
    } finally {
      clearInterval(beat);
    }
  }

  /** This run's share of the full-history read (progress saved in activity_lane.history; logs counts and days only). */
  private async historyRun(prevLane: ActivityLaneState, cursor: number, startedMs: number): Promise<{ pages: number; splits: number; skipped: number; inserted: number }> {
    let h = prevLane.history;
    if (!h || h.state === 'off') {
      h = newHistory(prevLane.backfillFromMs ?? cursor, this.history, startedMs);
      const lb = historyLowerBound(h, this.history, startedMs);
      this.log(`[activity] full history: reading the console's older user activity backwards from ${wallTime(h.beforeMs, this.zone).slice(0, 10)}`
        + `${Number.isFinite(lb.ms) ? ` down to ${wallTime(lb.ms, this.zone).slice(0, 10)} (${lb.reason})` : ''}, ${this.history.pages} page(s) per run`);
    }
    if (h.state !== 'running') return { pages: 0, splits: 0, skipped: 0, inserted: 0 };
    const hadStart = h.startMs !== null;
    const r = await historyStep(this.client, h, { ...this.history, zone: this.zone, pageSize: this.pageSize }, startedMs);
    for (const w of r.skipped) {
      this.error(`[activity] the console refuses even the 1 s window ${new Date(w.from).toISOString()} as too large (LogsQueryResultExceedsLimitException): its records are skipped`);
    }
    const inserted = await this.ingest(r.rows);
    const next: HistoryState = { ...r.history, added: r.history.added + inserted };
    await this.store.patchLane(this.owner, { history: next });
    if (!hadStart && next.startMs !== null) this.log(`[activity] full history: the console's oldest record is from ${wallTime(next.startMs, this.zone).slice(0, 10)}`);
    if (r.completed) {
      const c = await this.store.counts();
      this.log(`[activity] full history read complete: ${c.records} record(s) from ${c.oldest ? c.oldest.slice(0, 10) : '-'} (${next.added} older record(s) added; stopped: ${describeReason(next.reason, this.history.emptyDays)})`);
    } else if (r.pages > 0) {
      this.log(`[activity] full history: ${r.pages} call(s) (${r.pages - r.refused} page(s) read, ${r.refused} refused as too large), ${inserted} older record(s), read back to ${wallTime(next.beforeMs, this.zone).slice(0, 10)} (window ${fmtSpan(next.spanMs)})`);
    }
    return { pages: r.pages, splits: r.splits, skipped: r.skipped.length, inserted };
  }

  private async ingest(raw: Parameters<typeof toActivityRow>[0][]): Promise<number> {
    const rows: ActivityRow[] = [];
    let skipped = 0;
    for (const r of raw) {
      const row = toActivityRow(r, this.zone);
      if (row) rows.push(row); else skipped++;
    }
    if (skipped) this.error(`[activity] ${skipped} console record(s) without a usable id or created time were skipped`);
    const inserted = await this.store.upsertRecords(rows, this.iso());
    const patches = rows.map(r => sessionPatch(r, this.zone)).filter((p): p is NonNullable<typeof p> => p !== null);
    await this.store.upsertSessions(patches);
    return inserted;
  }

  private async sessionLogStep(): Promise<Record<SessionLogOutcome, number>> {
    const out: Record<SessionLogOutcome, number> = { stored: 0, not_ready: 0, unavailable: 0, failed: 0, error: 0 };
    const now = this.now();
    await this.store.addPendingSessionLogs(now, OPEN_GIVE_UP_MS);
    const due = await this.store.dueSessionLogs(now, this.logsPerRun);
    let lastError: string | null = null;
    for (const s of due) {
      const r = await fetchSessionLog(this.client, this.store, s, this.now());
      out[r.outcome]++;
      if (r.error) lastError = r.error;
    }
    if (lastError) this.error(`[activity] ${out.error + out.failed} session log check(s) failed (${out.failed} given up); last error: ${lastError}`);
    return out;
  }

  async tick(): Promise<void> {
    if (this.closed) return;
    await this.store.tickLane(this.iso());
    const lane = await this.store.getLane();
    if (activityNextDue(lane, this.intervalSec * 1000, this.now()) > this.now()) return;
    await this.runOnce();
  }

  start(): void {
    if (!this.enabled || !this.stopped || this.closed) return;
    this.stopped = false;
    const loop = async (): Promise<void> => {
      if (this.stopped) return;
      try {
        await this.tick();
      } catch (e) {
        this.error(`[activity] lane tick failed: ${redactForLog(errMsg(e))}`);
      }
      if (this.stopped) return;
      this.timer = setTimeout(() => { this.loop = loop(); }, TICK_MS);
      this.timer.unref?.();
    };
    this.loop = loop();
    this.log(`[activity] background read of the console's user activity started (every ${this.intervalSec} s, backfill ${this.backfillDays} day(s), kept ${this.retentionDays > 0 ? `${this.retentionDays} days` : 'forever'}, full history ${this.history.enabled ? 'on' : 'off'}, session logs ${this.sessionLogs ? 'on' : 'off'})`);
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    await Promise.allSettled([this.loop, this.running]);
    this.loop = null;
  }
}
