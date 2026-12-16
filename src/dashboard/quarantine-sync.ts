/**
 * Quarantine lane: keeps the Quarantine tab's default window (the last 30 days) read from the console in the
 * quarantine database (QUARANTINE_DB_PATH, src/dashboard/quarantine-store.ts), complete, one row per record, so the
 * tab opens on the whole list at once instead of waiting for the console.
 *
 * Same conventions as the activity lane (src/dashboard/activity-sync.ts): a 15 s scheduler tick in the main
 * process, started by the server only after a valid console session at boot; it never logs in (its console calls
 * are made with noLogin; without a session it waits for the shared login, no failure counted); a claim on the lane
 * row so two processes never read at once; progress and schedule persisted (a restart resumes, it does not start
 * over); a backoff after failures (30 s doubling up to the interval) that also holds back re-read requests.
 *
 * Incremental read, at most QUARANTINE_MAX_PAGES (default 20) console pages of 100 per run:
 *  - first pass: the whole window newest first, continued on every tick until it is read (a cursor on the oldest
 *    quarantine time read so far: quarantinedDate[max] of the next query, so records arriving meanwhile do not
 *    shift the pages still to read). Until it completes the tab says that the list is partial.
 *  - regular runs (every QUARANTINE_SYNC_INTERVAL_SEC, default 300 s, or at once when a page asks): the newest
 *    records down to 2 h before the newest one stored, then the days holding records whose status can still change
 *    on its own (a retrieval, delete, restore or save pending), each read whole: rows of such a day the console no
 *    longer lists are dropped.
 *  - full re-pass every QUARANTINE_FULL_PASS_SEC (default 6 h): the whole window again (as the first pass, spread
 *    over ticks; the stored list is served meanwhile); rows it did not see are dropped (deleted / restored in the
 *    console).
 * Rows are deduplicated on the record id; rows quarantined before the window are dropped after each run. Safety
 * bound QUARANTINE_MAX_RECORDS (default 50,000): a pass stops there and only the newest are kept (logged as an error,
 * and the tab and the Status card say so).
 *
 * The lane and the web side meet ONLY in the database (QuarantineSnapshotStore): the lane writes rows and its state;
 * GET /dashboard/api/quarantine and the Status page read them and ask for a re-read by stamping requested_at.
 * Log lines carry counts and window days only, never record contents.
 *
 * QUARANTINE_SYNC_INTERVAL_SEC (default 300; 0 = off: the tab reads the console on demand as before).
 */
import crypto from 'crypto';
import { redactForLog } from '../server/log-safe.js';
import {
  LANE_CLAIM_STALE_MS, laneBusy, quarantineFullPassSec, quarantineMaxPages, quarantineMaxRecords, resolveWindow,
  type DateWindow, type QuarantineLaneState, type QuarantineSnapshotMeta, type QuarantineSnapshotStore, type SweepKind,
} from './quarantine.js';
import type { QuarantineFilter, QuarantineListResult } from '../types/index.js';

export const DEFAULT_QUARANTINE_SYNC_INTERVAL_SEC = 300;
/** Below this the console would be read more often than the tab's own forced refresh allows. */
const MIN_INTERVAL_SEC = 30;
const MAX_INTERVAL_SEC = 86_400;
const TICK_MS = 15_000;
const BACKOFF_MIN_MS = 30_000;
const HEARTBEAT_MS = 30_000;
/** Wait between session checks while there is no console session. */
const WAIT_MS = 60_000;
/** No tick for this long: the lane is not running (not started yet, or stopped). */
const TICK_STALE_MS = 3 * TICK_MS;
const PAGE_SIZE = 100;
/** A regular run reads back to this long before the newest record stored (records reported late). */
export const HEAD_OVERLAP_MS = 2 * 3_600_000;
/** Days with records whose status can still change, re-read per regular run at most. */
export const STATUS_DAYS_PER_RUN = 10;

/** What the lane needs from the console (EDRClient with noLogin in production, a fake in tests and the harness). */
export interface QuarantineLaneConsole {
  /** A console session exists (the lane never logs in itself). Absent: assumed (fakes). */
  hasSession?(): boolean;
  listQuarantine(f: QuarantineFilter): Promise<QuarantineListResult>;
}

/** QUARANTINE_SYNC_INTERVAL_SEC: 0 (or below) = off; otherwise at least 30 s, at most a day. */
export function readQuarantineSyncInterval(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.QUARANTINE_SYNC_INTERVAL_SEC ?? '').trim();
  if (raw === '') return DEFAULT_QUARANTINE_SYNC_INTERVAL_SEC;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_QUARANTINE_SYNC_INTERVAL_SEC;
  if (n <= 0) return 0;
  return Math.min(Math.max(Math.floor(n), MIN_INTERVAL_SEC), MAX_INTERVAL_SEC);
}

/**
 * When the lane should run next (pure; the lane and the Status page both use it): never before the backoff / wait
 * floor; at once while a pass is unfinished (the first pass, a full re-pass, a backlog of new records), before the
 * first pass completed, or with a pending re-read request; otherwise one interval after the last regular run.
 */
export function quarantineNextDue(lane: QuarantineLaneState, _meta: QuarantineSnapshotMeta | null, intervalMs: number, now: number): number {
  const floor = lane.nextRunAt ? Date.parse(lane.nextRunAt) : NaN;
  const notBefore = Number.isFinite(floor) ? floor : -Infinity;
  const requested = lane.requestedAt !== null && (!lane.lastStartedAt || Date.parse(lane.requestedAt) > Date.parse(lane.lastStartedAt));
  let due: number;
  if (lane.sweepKind || !lane.firstCompleteAt || requested) due = now;
  else {
    const last = Date.parse(lane.lastRegularAt ?? lane.lastOkAt ?? '');
    due = Number.isFinite(last) ? last + intervalMs : now;
  }
  return Math.max(due, notBefore);
}

export interface QuarantineLaneStatus {
  enabled: boolean;
  intervalSec: number;
  /** The lane's scheduler ticked recently (false: not started yet, e.g. before the first console session). */
  active: boolean;
  running: boolean;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  lastMs: number | null;
  nextRunAt: string | null;
  consecutiveFailures: number;
  /** Records stored. */
  records: number | null;
  /** The lane's last good run. */
  fetchedAt: string | null;
  window: { from: string; to: string } | null;
  /** The safety bound QUARANTINE_MAX_RECORDS was hit (only the newest records are kept). */
  truncated: boolean | null;
  consoleTotal: number | null;
  // ---- incremental read (added fields)
  /** The first pass over the window completed (before that the stored list is partial). */
  complete?: boolean;
  firstPassCompleteAt?: string | null;
  /** The pass in progress: first, full (re-pass) or head (newest records); null when idle. */
  sweeping?: SweepKind | null;
  /** About how many records the window holds (the console's total, during the first pass: stored + still to read). */
  expected?: number | null;
  lastFullPassAt?: string | null;
  fullPassSec?: number;
  maxRecords?: number;
  pagesPerRun?: number;
  waitingForSession?: boolean;
  lastNew?: number | null;
  lastPages?: number | null;
}

export interface QuarantineStatusOptions {
  maxRecords?: number;
  fullPassSec?: number;
  maxPages?: number;
}

/** Status of a lane that does not run (QUARANTINE_SYNC_INTERVAL_SEC=0, or its database could not be opened). */
export function offLaneStatus(intervalSec: number, o: QuarantineStatusOptions = {}): QuarantineLaneStatus {
  return {
    enabled: false, intervalSec, active: false, running: false, lastStartedAt: null, lastFinishedAt: null, lastOkAt: null,
    lastError: null, lastMs: null, nextRunAt: null, consecutiveFailures: 0, records: null, fetchedAt: null, window: null,
    truncated: null, consoleTotal: null, complete: false, firstPassCompleteAt: null, sweeping: null, expected: null, lastFullPassAt: null,
    fullPassSec: o.fullPassSec ?? quarantineFullPassSec(), maxRecords: o.maxRecords ?? quarantineMaxRecords(), pagesPerRun: o.maxPages ?? quarantineMaxPages(),
    waitingForSession: false, lastNew: null, lastPages: null,
  };
}

/** About how many records the window holds: during the first pass stored + still to read, else the last pass's total. */
function expectedOf(lane: QuarantineLaneState, stored: number): number | null {
  if (!lane.firstCompleteAt) {
    if (lane.sweepKind === 'first' && typeof lane.sweepRemaining === 'number') return stored + lane.sweepRemaining;
    return lane.sweepTotal ?? null;
  }
  return lane.consoleTotal ?? null;
}

/** Status of the lane from the database alone (the web side may not run the lane itself). */
export async function quarantineLaneStatus(store: QuarantineSnapshotStore, intervalSec: number, now: number = Date.now(), o: QuarantineStatusOptions = {}): Promise<QuarantineLaneStatus> {
  const [lane, meta, stored] = await Promise.all([store.getQuarantineLane(), store.quarantineSnapshotMeta(), store.countQuarantine()]);
  const enabled = intervalSec > 0;
  const active = enabled && lane.tickedAt !== null && now - Date.parse(lane.tickedAt) < TICK_STALE_MS;
  return {
    enabled,
    intervalSec,
    active,
    running: laneBusy({ ...lane, requestedAt: null }, now),
    lastStartedAt: lane.lastStartedAt,
    lastFinishedAt: lane.lastFinishedAt,
    lastOkAt: lane.lastOkAt,
    lastError: lane.lastError,
    lastMs: lane.lastMs,
    nextRunAt: enabled ? new Date(quarantineNextDue(lane, meta, intervalSec * 1000, now)).toISOString() : null,
    consecutiveFailures: lane.consecutiveFailures,
    records: meta ? stored : null,
    fetchedAt: meta?.fetchedAt ?? null,
    window: meta && meta.window.from ? meta.window : null,
    truncated: meta ? meta.truncated : null,
    consoleTotal: meta?.consoleTotal ?? null,
    complete: lane.firstCompleteAt !== null && lane.firstCompleteAt !== undefined,
    firstPassCompleteAt: lane.firstCompleteAt ?? null,
    sweeping: lane.sweepKind ?? null,
    expected: expectedOf(lane, stored) === null ? null : Math.max(expectedOf(lane, stored) as number, stored),
    lastFullPassAt: lane.lastFullAt ?? null,
    fullPassSec: o.fullPassSec ?? quarantineFullPassSec(),
    maxRecords: o.maxRecords ?? quarantineMaxRecords(),
    pagesPerRun: o.maxPages ?? quarantineMaxPages(),
    waitingForSession: lane.waitingSince !== null && lane.waitingSince !== undefined,
    lastNew: lane.lastNew ?? null,
    lastPages: lane.lastPages ?? null,
  };
}

export interface QuarantineRunResult {
  ran: boolean;
  ok?: boolean;
  /** Records stored after the run. */
  records?: number;
  inserted?: number;
  updated?: number;
  removed?: number;
  pages?: number;
  /** A pass is unfinished: it goes on at the next tick. */
  backlog?: boolean;
  /** The pass that completed in this run, if any. */
  completed?: SweepKind | null;
  waiting?: boolean;
  error?: string;
  /** Held by another process (or this one). */
  alreadyRunning?: boolean;
}

export interface QuarantineSyncOptions {
  /** Seconds between regular runs (default QUARANTINE_SYNC_INTERVAL_SEC, else 300; 0 = off). */
  intervalSec?: number;
  /** Console pages per run (default QUARANTINE_MAX_PAGES, else 20). */
  maxPages?: number;
  /** Safety bound of the stored list (default QUARANTINE_MAX_RECORDS, else 50,000). */
  maxRecords?: number;
  /** Seconds between full re-passes (default QUARANTINE_FULL_PASS_SEC, else 6 h; 0 = never). */
  fullPassSec?: number;
  owner?: string;
  now?: () => number;
  log?: (msg: string) => void;
  error?: (msg: string) => void;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function noSession(e: unknown): boolean {
  return !!e && typeof e === 'object' && (e as { name?: string }).name === 'ConsoleSessionUnavailableError';
}

/** Console time ("YYYY-MM-DDTHH:mm:ss", no offset) minus ms, in the same form. */
function consoleTimeMinus(t: string, ms: number): string | null {
  const v = Date.parse(`${t.slice(0, 19)}Z`);
  return Number.isFinite(v) ? new Date(v - ms).toISOString().slice(0, 19) : null;
}

const fmt = (n: number): string => n.toLocaleString('en-US');

interface Sweep {
  kind: SweepKind;
  startedMs: number;
  from: string;
  to: string;
  floor: string;
  /** quarantinedDate[max] of the sweep's first query. */
  top: string;
  cursor: string;
  page: number;
  total: number | null;
  remaining: number | null;
}

interface RunCounts { pages: number; inserted: number; updated: number; removed: number }

export class QuarantineSync {
  readonly intervalSec: number;
  readonly owner: string;
  private readonly maxPages: number;
  private readonly maxRecords: number;
  private readonly fullPassSec: number;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;
  private readonly error: (msg: string) => void;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private loop: Promise<void> | null = null;
  private running: Promise<QuarantineRunResult> | null = null;
  private stopped = true;
  private closed = false;

  constructor(private readonly store: QuarantineSnapshotStore, private readonly client: QuarantineLaneConsole, opts: QuarantineSyncOptions = {}) {
    this.intervalSec = opts.intervalSec ?? readQuarantineSyncInterval();
    this.maxPages = opts.maxPages ?? quarantineMaxPages();
    this.maxRecords = opts.maxRecords ?? quarantineMaxRecords();
    this.fullPassSec = opts.fullPassSec ?? quarantineFullPassSec();
    this.owner = opts.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? ((m: string) => console.log(m));
    this.error = opts.error ?? ((m: string) => console.error(m));
  }

  get enabled(): boolean { return this.intervalSec > 0; }

  private get intervalMs(): number { return this.intervalSec * 1000; }

  private iso(ms: number = this.now()): string { return new Date(ms).toISOString(); }

  /** One run (claimed; never throws: the outcome goes to the lane row). */
  runOnce(): Promise<QuarantineRunResult> {
    if (this.running) return Promise.resolve({ ran: false, alreadyRunning: true });
    if (this.closed) return Promise.resolve({ ran: false });
    const p = this.read().finally(() => { this.running = null; });
    this.running = p;
    return p;
  }

  /** No console session: wait for the shared login (one log line when the wait starts). */
  private async waitForSession(prev: QuarantineLaneState | null, owner: string | null): Promise<QuarantineRunResult> {
    const at = this.now();
    if (!prev?.waitingSince) this.log('[quarantine] no console session: the quarantine lane waits for the next login of the service (it never logs in itself)');
    await this.store.patchQuarantineLane(owner, { waitingSince: prev?.waitingSince ?? this.iso(at), nextRunAt: this.iso(at + WAIT_MS) }, owner !== null)
      .catch(e => this.error(`[quarantine] could not record the wait for a console session: ${redactForLog(errMsg(e))}`));
    return { ran: false, waiting: true };
  }

  private newSweep(kind: SweepKind, w: DateWindow, startedMs: number, floor?: string): Sweep {
    const top = `${w.to}T23:59:59`;
    return { kind, startedMs, from: w.from, to: w.to, floor: floor ?? `${w.from}T00:00:00`, top, cursor: top, page: 1, total: null, remaining: null };
  }

  private sweepOf(l: QuarantineLaneState): Sweep | null {
    if (!l.sweepKind || !l.sweepFrom || !l.sweepTo || !l.sweepCursor || !l.sweepFloor) return null;
    return {
      kind: l.sweepKind, startedMs: l.sweepStartedMs ?? this.now(), from: l.sweepFrom, to: l.sweepTo, floor: l.sweepFloor, top: `${l.sweepTo}T23:59:59`,
      cursor: l.sweepCursor, page: Math.max(1, l.sweepPage ?? 1), total: l.sweepTotal ?? null, remaining: l.sweepRemaining ?? null,
    };
  }

  private sweepPatch(s: Sweep | null): Partial<QuarantineLaneState> {
    if (!s) return { sweepKind: null, sweepStartedMs: null, sweepFrom: null, sweepTo: null, sweepFloor: null, sweepCursor: null, sweepPage: null, sweepTotal: null, sweepRemaining: null };
    return {
      sweepKind: s.kind, sweepStartedMs: s.startedMs, sweepFrom: s.from, sweepTo: s.to, sweepFloor: s.floor, sweepCursor: s.cursor, sweepPage: s.page,
      sweepTotal: s.total, sweepRemaining: s.remaining,
    };
  }

  /** One console page of the sweep; advances its cursor. done: the sweep reached its floor (or the console's end). */
  private async sweepPage(s: Sweep, c: RunCounts): Promise<{ done: boolean; capped: boolean }> {
    const sentMs = this.now();
    const res = await this.client.listQuarantine({
      page: s.page, limit: PAGE_SIZE, quarantinedDateMin: s.floor, quarantinedDateMax: s.cursor, sort: 'quarantinedDate', dir: 'DESC',
    });
    c.pages++;
    const data = (Array.isArray(res.data) ? res.data : []).filter(r => r && typeof r._id === 'string');
    const total = typeof res.total === 'number' ? res.total : null;
    if (s.total === null && s.cursor === s.top && s.page === 1) s.total = total;
    const up = await this.store.upsertQuarantineRecords(data, sentMs);
    c.inserted += up.inserted;
    c.updated += up.updated;
    s.remaining = total === null ? null : Math.max(0, total - (s.page - 1) * PAGE_SIZE - data.length);
    const done = data.length < PAGE_SIZE || (total !== null && s.page * PAGE_SIZE >= total);
    if (done) return { done: true, capped: false };
    if (s.kind !== 'head' && await this.store.countQuarantineSeenSince(s.startedMs) >= this.maxRecords) return { done: true, capped: true };
    // Keyset: the next query ends at the oldest time read (inclusive: that second's other records are read again and
    // deduplicated); only while a whole page shares one second does it page within the same end
    let oldest = s.cursor;
    for (const r of data) {
      const d = String(r.quarantinedDate ?? '').slice(0, 19);
      if (d && d < oldest) oldest = d;
    }
    if (oldest < s.cursor) { s.cursor = oldest; s.page = 1; } else s.page++;
    return { done: false, capped: false };
  }

  /** Re-read whole days holding records whose status can still change; drop what such a day no longer lists. */
  private async statusRefresh(c: RunCounts): Promise<number> {
    const days = await this.store.changeableQuarantineDays('9999-12-31', STATUS_DAYS_PER_RUN);
    let refreshed = 0;
    for (const d of days) {
      if (c.pages >= this.maxPages) break;
      const startMs = this.now();
      let complete = false;
      for (let page = 1; c.pages < this.maxPages; page++) {
        const sentMs = this.now();
        const res = await this.client.listQuarantine({
          page, limit: PAGE_SIZE, quarantinedDateMin: `${d}T00:00:00`, quarantinedDateMax: `${d}T23:59:59`, sort: 'quarantinedDate', dir: 'DESC',
        });
        c.pages++;
        const data = (Array.isArray(res.data) ? res.data : []).filter(r => r && typeof r._id === 'string');
        const up = await this.store.upsertQuarantineRecords(data, sentMs);
        c.inserted += up.inserted;
        c.updated += up.updated;
        const total = typeof res.total === 'number' ? res.total : null;
        if (data.length < PAGE_SIZE || (total !== null && page * PAGE_SIZE >= total)) { complete = true; break; }
      }
      if (!complete) break; // budget spent inside the day: nothing dropped, the next run tries again
      c.removed += await this.store.deleteUnseenQuarantine(startMs, d);
      refreshed++;
    }
    return refreshed;
  }

  private async read(): Promise<QuarantineRunResult> {
    const prev = await this.store.getQuarantineLane();
    if (this.client.hasSession && !this.client.hasSession()) return this.waitForSession(prev, null);
    const startedMs = this.now();
    const won = await this.store.claimQuarantineLane(this.owner, this.iso(startedMs), this.iso(startedMs - LANE_CLAIM_STALE_MS));
    if (!won) return { ran: false, alreadyRunning: true };
    const beat = setInterval(() => {
      this.store.heartbeatQuarantineLane(this.owner, this.iso()).catch(e => this.error(`[quarantine] lane heartbeat failed: ${redactForLog(errMsg(e))}`));
    }, HEARTBEAT_MS);
    beat.unref?.();
    if (prev.waitingSince) this.log('[quarantine] console session available again: the quarantine lane goes on');
    const c: RunCounts = { pages: 0, inserted: 0, updated: 0, removed: 0 };
    let capHit = prev.capHit === true;
    try {
      const w = resolveWindow(null, null, startedMs);
      let sweep = this.sweepOf(prev);
      if (!sweep) {
        const fullDue = this.fullPassSec > 0 && (!prev.lastFullAt || startedMs - Date.parse(prev.lastFullAt) >= this.fullPassSec * 1000);
        if (!prev.firstCompleteAt) {
          sweep = this.newSweep('first', w, startedMs);
          this.log(`[quarantine] first pass: reading the console's quarantine of ${w.from} to ${w.to} newest first (at most ${this.maxPages} pages of ${PAGE_SIZE} per run, every ${TICK_MS / 1000} s until complete; safety bound ${fmt(this.maxRecords)} records)`);
        } else if (fullDue) {
          sweep = this.newSweep('full', w, startedMs);
        } else {
          const { newest } = await this.store.quarantineSpan();
          const back = newest ? consoleTimeMinus(newest, HEAD_OVERLAP_MS) : null;
          const floor = back && back > `${w.from}T00:00:00` ? back : `${w.from}T00:00:00`;
          sweep = this.newSweep('head', w, startedMs, floor);
        }
        await this.store.patchQuarantineLane(this.owner, { ...this.sweepPatch(sweep), ...(sweep.kind !== 'first' ? { lastRegularAt: this.iso(startedMs) } : {}) });
      }
      let completed: SweepKind | null = null;
      let capped = false;
      const kind = sweep.kind;
      while (c.pages < this.maxPages) {
        const step = await this.sweepPage(sweep, c);
        if (step.done) { completed = sweep.kind; capped = step.capped; break; }
        await this.store.patchQuarantineLane(this.owner, this.sweepPatch(sweep));
      }
      const at0 = this.now();
      let completion: Partial<QuarantineLaneState> = {};
      if (completed === 'first' || completed === 'full') {
        // A complete pass: what it did not see is no longer in the console's quarantine (or beyond the safety bound)
        c.removed += await this.store.deleteUnseenQuarantine(sweep.startedMs);
        completion = {
          firstCompleteAt: prev.firstCompleteAt ?? this.iso(at0), lastFullAt: this.iso(at0), windowFrom: sweep.from, windowTo: sweep.to,
          consoleTotal: sweep.total, lastRegularAt: this.iso(sweep.startedMs),
        };
        if (capped) {
          this.error(`[quarantine] safety bound reached: the console's quarantine of ${sweep.from} to ${sweep.to} holds more than QUARANTINE_MAX_RECORDS=${this.maxRecords} records${sweep.total !== null ? ` (console total ${sweep.total})` : ''}; only the newest ${fmt(this.maxRecords)} are kept and the Quarantine tab says so`);
        }
        capHit = capped;
      }
      const sweepLeft = completed ? null : sweep;
      let statusDays = 0;
      if (completed === 'head') statusDays = await this.statusRefresh(c);
      c.removed += await this.store.deleteQuarantineBefore(w.from);
      const trimmed = await this.store.trimQuarantine(this.maxRecords);
      if (trimmed > 0) {
        c.removed += trimmed;
        if (!capHit) this.error(`[quarantine] safety bound reached: more than QUARANTINE_MAX_RECORDS=${this.maxRecords} records in the window; the oldest ${trimmed} were dropped and the Quarantine tab says so`);
        capHit = true;
      }
      const stored = await this.store.countQuarantine();
      const at = this.now();
      await this.store.patchQuarantineLane(this.owner, {
        ...this.sweepPatch(sweepLeft), ...completion, capHit,
        lastFinishedAt: this.iso(at), lastOkAt: this.iso(at), lastError: null, lastMs: at - startedMs, nextRunAt: null, consecutiveFailures: 0,
        lastNew: c.inserted, lastUpdated: c.updated, lastRemoved: c.removed, lastPages: c.pages, waitingSince: null,
      }, true);
      this.report(kind, sweepLeft, completed, c, stored, prev, statusDays, sweep);
      return { ran: true, ok: true, records: stored, inserted: c.inserted, updated: c.updated, removed: c.removed, pages: c.pages, backlog: sweepLeft !== null, completed };
    } catch (e) {
      if (noSession(e)) {
        clearInterval(beat);
        return this.waitForSession(prev, this.owner);
      }
      const error = redactForLog(errMsg(e)).slice(0, 600);
      const failures = (prev.consecutiveFailures ?? 0) + 1;
      const backoff = Math.min(BACKOFF_MIN_MS * 2 ** (failures - 1), Math.max(this.intervalMs, BACKOFF_MIN_MS));
      const at = this.now();
      await this.store.releaseQuarantineLane(this.owner, {
        lastFinishedAt: this.iso(at), lastError: error, lastMs: at - startedMs, nextRunAt: this.iso(at + backoff), consecutiveFailures: failures,
        lastNew: c.inserted, lastPages: c.pages,
      }).catch(re => this.error(`[quarantine] could not record the failed background read in the lane state: ${redactForLog(errMsg(re))}`));
      this.error(`[quarantine] background read of the console's quarantine failed (${failures} in a row, next try in ${Math.round(backoff / 1000)} s; the tab keeps showing the stored list, ${c.inserted} new record(s) were stored before): ${error}`);
      return { ran: true, ok: false, error, inserted: c.inserted, pages: c.pages };
    } finally {
      clearInterval(beat);
    }
  }

  /** One log line per run that changed something (counts and window days only). */
  private report(kind: SweepKind, left: Sweep | null, completed: SweepKind | null, c: RunCounts, stored: number, prev: QuarantineLaneState, statusDays: number, s: Sweep): void {
    const after = prev.consecutiveFailures > 0 ? ` (after ${prev.consecutiveFailures} failed read(s))` : '';
    const about = (x: Sweep) => (x.remaining !== null ? stored + x.remaining : x.total);
    if (left && left.kind === 'first') {
      const a = about(left);
      this.log(`[quarantine] background read: ${fmt(c.inserted)} new, ${fmt(stored)} of ${a !== null ? `~${fmt(Math.max(a, stored))}` : 'an unknown number'} stored, more on the next tick${after}`);
      return;
    }
    if (left && left.kind === 'full') {
      this.log(`[quarantine] full re-read: ${fmt(c.pages)} page(s), ${fmt(c.inserted)} new, ${fmt(c.updated)} changed; ${fmt(stored)} record(s) stored, more on the next tick${after}`);
      return;
    }
    if (completed === 'first' || completed === 'full') {
      this.log(`[quarantine] background read ${completed === 'first' ? 'complete' : 'full re-read complete'}: ${fmt(stored)} record(s) quarantined ${s.from} to ${s.to}`
        + `${c.removed ? `, ${fmt(c.removed)} no longer in the console dropped` : ''}${completed === 'full' && c.inserted ? `, ${fmt(c.inserted)} new` : ''}${after}`);
      return;
    }
    if (left) {
      this.log(`[quarantine] background read: ${fmt(c.inserted)} new, ${fmt(stored)} record(s) stored, more new records on the next tick${after}`);
      return;
    }
    if (kind === 'head' && (c.inserted || c.updated || c.removed || after)) {
      this.log(`[quarantine] background read: ${fmt(c.inserted)} new, ${fmt(c.updated)} changed, ${fmt(c.removed)} dropped (${c.pages} page(s)${statusDays ? `, ${statusDays} day(s) with pending records re-read` : ''}); ${fmt(stored)} record(s) stored${after}`);
    }
  }

  /** Run the lane when it is due (schedule, a page's re-read request, a pass to go on with, backoff: all from the store). */
  async tick(): Promise<void> {
    if (this.closed) return;
    await this.store.tickQuarantineLane(this.iso());
    const [lane, meta] = await Promise.all([this.store.getQuarantineLane(), this.store.quarantineSnapshotMeta()]);
    if (quarantineNextDue(lane, meta, this.intervalMs, this.now()) > this.now()) return;
    await this.runOnce();
  }

  /** Start the scheduler (the server calls this after the first valid console session). */
  start(): void {
    if (!this.enabled || !this.stopped || this.closed) return;
    this.stopped = false;
    const loop = async (): Promise<void> => {
      if (this.stopped) return;
      try {
        await this.tick();
      } catch (e) {
        this.error(`[quarantine] lane tick failed: ${redactForLog(errMsg(e))}`);
      }
      if (this.stopped) return;
      this.timer = setTimeout(() => { this.loop = loop(); }, TICK_MS);
      this.timer.unref?.();
    };
    this.loop = loop();
    this.log(`[quarantine] background read of the console's quarantine started (last 30 days: newest records every ${this.intervalSec} s, `
      + `${this.fullPassSec > 0 ? `full re-read every ${Math.round(this.fullPassSec / 60)} min` : 'no full re-read'}, at most ${this.maxPages} pages per run, safety bound ${fmt(this.maxRecords)} records)`);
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
