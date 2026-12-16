/**
 * Console activity, full history: a one-time read of the console's whole user-activity log, backwards in time from
 * where the regular backfill started (ACTIVITY_FULL_HISTORY, default true). A background extra of the activity lane
 * (activity-sync.ts): it runs only after a forward run that ended without a backlog (new records always first), with
 * its own small page budget, and keeps its progress in activity.db (activity_lane.history) so restarts resume.
 *
 * Where the history starts: a probe asks the console for the single oldest record (created ASC, limit 1) inside a
 * bounded window [lower bound, start of the walk). A window the console refuses as too large is halved towards its
 * older end; an empty window moves the search up. When the probe finds the oldest record, the walk reads exactly down
 * to it. When it cannot (refused down to a day, or MAX_PROBE_TRIES used up), the walk stops after
 * ACTIVITY_HISTORY_EMPTY_DAYS (730) of consecutive empty windows instead; windows widen while they come back empty or
 * under-full (doubling up to 90 days) and shrink when the console halved them.
 *
 * Never older than ACTIVITY_HISTORY_FLOOR (a console day), nor than the retention horizon when
 * ACTIVITY_RETENTION_DAYS > 0 (what would be pruned right away is not fetched).
 */
import { LOGS_LIMIT_EXCEPTION, isLogsLimitExceeded } from '../client/edr-client.js';
import { DAY_MS, consoleFilterTime, consoleTimeMs, newSizer, nextSizer, readWindow, type ActivityConsole, type ResumePoint, type WindowSizer } from './activity.js';
import type { ActivityRawRecord } from '../types/index.js';

export const HISTORY_PAGES_PER_RUN = 10;
/** While the full-history read runs, the lane runs again this soon (instead of the interval). */
export const HISTORY_GAP_MS = 60_000;
export const HISTORY_MAX_SPAN_MS = 90 * DAY_MS;
/** Probe calls in all (each counts as a page of the run that makes it). */
export const MAX_PROBE_TRIES = 64;
/** Probe calls per run (within the run's history page budget). */
export const PROBES_PER_RUN = 4;
/** The probe never looks further back than this (with no floor and no retention). */
export const PROBE_HORIZON_MS = 20 * 365 * DAY_MS;

export type HistoryReason = 'start' | 'empty_span' | 'floor' | 'retention' | 'nothing_older';

/** lo / hi: the window asked next; base: where the search began (nothing below it is looked at); stack: refused upper ends. */
export interface HistoryProbe { lo: number; hi: number; stack: number[]; tries: number; base: number }

/** activity_lane.history (JSON). */
export interface HistoryState {
  state: 'running' | 'complete' | 'off';
  /** Everything from here up to the forward cursor is read (ms); the walk goes on below it. */
  beforeMs: number;
  spanMs: number;
  /** The adaptive window size (activity.ts nextSizer); absent in states written before it. */
  sizer?: WindowSizer;
  /** Consecutive empty span right below the records found so far. */
  emptyMs: number;
  resume: ResumePoint | null;
  added: number;
  pages: number;
  startedAt: string;
  finishedAt: string | null;
  reason: HistoryReason | null;
  /** The console's oldest record, when the probe found it (ms). */
  startMs: number | null;
  /** The probe still running (null: done or given up). */
  probe: HistoryProbe | null;
  probeGaveUp: boolean;
}

export interface HistoryConfig {
  enabled: boolean;
  /** ACTIVITY_HISTORY_FLOOR as ms (console midnight), null = none. */
  floorMs: number | null;
  retentionDays: number;
  emptyDays: number;
  pages: number;
  pageSize: number;
  zone: string | null;
}

/** The oldest instant the walk may read now: the floor, the retention horizon, the console's first record. */
export function historyLowerBound(h: Pick<HistoryState, 'startMs'>, cfg: Pick<HistoryConfig, 'floorMs' | 'retentionDays'>, now: number): { ms: number; reason: HistoryReason | null } {
  const cands: Array<{ ms: number; reason: HistoryReason }> = [];
  if (cfg.floorMs !== null) cands.push({ ms: cfg.floorMs, reason: 'floor' });
  if (cfg.retentionDays > 0) cands.push({ ms: now - cfg.retentionDays * DAY_MS, reason: 'retention' });
  if (h.startMs !== null) cands.push({ ms: Math.floor(h.startMs / 1000) * 1000, reason: 'start' });
  if (!cands.length) return { ms: -Infinity, reason: null };
  return cands.reduce((a, b) => (b.ms > a.ms ? b : a));
}

export function newHistory(beforeMs: number, cfg: Pick<HistoryConfig, 'floorMs' | 'retentionDays'>, now: number): HistoryState {
  const lb = historyLowerBound({ startMs: null }, cfg, now);
  const lo = Number.isFinite(lb.ms) ? lb.ms : now - PROBE_HORIZON_MS;
  return {
    state: 'running', beforeMs, spanMs: DAY_MS, sizer: newSizer(DAY_MS), emptyMs: 0, resume: null, added: 0, pages: 0, startedAt: new Date(now).toISOString(), finishedAt: null,
    reason: null, startMs: null, probe: lo < beforeMs ? { lo, hi: beforeMs, stack: [], tries: 0, base: lo } : null, probeGaveUp: false,
  };
}

/** The walk's window size (state written before the sizer existed: from spanMs). */
export function sizerOf(h: Pick<HistoryState, 'spanMs' | 'sizer'>): WindowSizer {
  return h.sizer ?? newSizer(h.spanMs);
}

export interface HistoryStepResult {
  history: HistoryState;
  rows: ActivityRawRecord[];
  pages: number;
  /** Console calls the console refused as too large (= splits, the lane's "halved" counter). */
  splits: number;
  refused: number;
  skipped: Array<{ from: number; to: number }>;
  /** This step completed the read. */
  completed: boolean;
}

function complete(h: HistoryState, reason: HistoryReason, now: number): void {
  h.state = 'complete';
  h.reason = reason;
  h.finishedAt = new Date(now).toISOString();
  h.resume = null;
  h.probe = null;
}

/**
 * One run's share of the full-history read: probe (if still looking for the start), then windows backwards from
 * beforeMs until the page budget is spent or the history is exhausted. The caller stores the rows (dedupe on _id).
 */
export async function historyStep(c: Pick<ActivityConsole, 'listActivity'>, h0: HistoryState, cfg: HistoryConfig, now: number): Promise<HistoryStepResult> {
  const h: HistoryState = { ...h0, probe: h0.probe ? { ...h0.probe, stack: [...h0.probe.stack] } : null };
  const rows: ActivityRawRecord[] = [];
  const skipped: Array<{ from: number; to: number }> = [];
  let pages = 0, refused = 0;
  const done = (completed: boolean): HistoryStepResult => ({ history: { ...h, pages: h0.pages + pages }, rows, pages, splits: refused, refused, skipped, completed });
  if (h.state !== 'running') return { history: h, rows, pages, splits: 0, refused: 0, skipped, completed: false };

  // 1. Where does the console's history start? (at most a few probes per run, MAX_PROBE_TRIES in all)
  while (h.probe && pages < Math.min(PROBES_PER_RUN, cfg.pages)) {
    const p = h.probe;
    if (p.hi - p.lo < DAY_MS) {
      // Refused down to less than a day. When the search had moved up (nothing in [base, lo)), the start lies in
      // [lo, hi): reading down to lo includes it. Otherwise the console refuses even tiny windows here: give up.
      if (p.lo > p.base) h.startMs = p.lo; else h.probeGaveUp = true;
      h.probe = null;
      break;
    }
    if (p.tries >= MAX_PROBE_TRIES) { h.probe = null; h.probeGaveUp = true; break; }
    p.tries++;
    pages++;
    try {
      const res = await c.listActivity({ createdMin: consoleFilterTime(p.lo, cfg.zone), createdMax: consoleFilterTime(p.hi - 1000, cfg.zone), page: 1, limit: 1, dir: 'ASC' },
        { expectExceptions: [LOGS_LIMIT_EXCEPTION] });
      const first = res.data[0];
      const t = first ? consoleTimeMs(first.created, cfg.zone) : null;
      if (first && t !== null) { h.startMs = t; h.probe = null; break; }
      if (first) { h.probe = null; h.probeGaveUp = true; break; } // a record without a usable time: stop guessing
      // Nothing in [lo, hi): the start lies above hi
      const up = p.stack.pop();
      if (up === undefined) {
        // Nothing at all below the walk's start (above the lower bound)
        complete(h, 'nothing_older', now);
        return done(true);
      }
      h.probe = { lo: p.hi, hi: up, stack: p.stack, tries: p.tries, base: p.base };
    } catch (e) {
      if (!isLogsLimitExceeded(e)) throw e;
      // Too many records in [lo, hi): look at its older half first
      p.stack.push(p.hi);
      p.hi = p.lo + Math.floor((p.hi - p.lo) / 2000) * 1000;
    }
  }

  // 2. Walk backwards, one window at a time, sized from the console's own totals (kept across runs in h.sizer)
  let sizer = sizerOf(h);
  while (pages < cfg.pages) {
    const lb = historyLowerBound(h, cfg, now);
    if (!h.resume && h.beforeMs <= lb.ms) {
      complete(h, lb.reason ?? 'start', now);
      return done(true);
    }
    const to = h.resume ? h.resume.to : h.beforeMs;
    const from = h.resume ? h.resume.from : Math.max(to - sizer.spanMs, lb.ms);
    const r = await readWindow(c, from, to, h.resume ? h.resume.page : 1, cfg.pages - pages, { zone: cfg.zone, pageSize: cfg.pageSize });
    pages += r.calls;
    rows.push(...r.rows);
    if (r.refused) {
      refused++;
      if (to - from <= 1000) {
        // Even one second is too large for the console: its records cannot be read this way (counted, logged)
        skipped.push({ from, to });
        h.resume = null;
        h.beforeMs = from;
        continue;
      }
      h.resume = null; // a resumed window that is refused now is asked again smaller
      sizer = nextSizer(sizer, null, 1000, HISTORY_MAX_SPAN_MS);
      h.spanMs = sizer.spanMs;
      h.sizer = sizer;
      continue;
    }
    if (!r.done) { h.resume = { from, to, page: r.nextPage }; break; }
    const windowRows = r.total ?? ((h.resume ? h.resume.page - 1 : 0) * cfg.pageSize + r.rows.length);
    h.resume = null;
    h.beforeMs = from;
    sizer = nextSizer(sizer, windowRows, 1000, HISTORY_MAX_SPAN_MS);
    h.spanMs = sizer.spanMs;
    h.sizer = sizer;
    h.emptyMs = windowRows === 0 ? h.emptyMs + (to - from) : 0;
    if (h.startMs === null && h.emptyMs >= cfg.emptyDays * DAY_MS) {
      complete(h, 'empty_span', now);
      return done(true);
    }
  }
  return done(false);
}
