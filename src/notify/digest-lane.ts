/**
 * Daily SOC digest lane. It rides on the shared scheduler (InventorySync.attachExtraLane: kicked once per 15 s tick
 * after the index lanes, started after the first valid console session) and meets the web side only in digest.db
 * (DigestStore): the Status card reads the stored state, its "Preview" / "Send now" button writes a request row that
 * the next tick picks up. Its console reads never log in.
 *
 * Each kick (single-flight):
 *  1. record the tick; fail preview / send requests left running by a stopped process; turn `sending` days whose
 *     lease expired into `interrupted` (never resent: the relay may have the mail).
 *  2. one pending preview / send-now request, if any.
 *  3. the daily digest (DIGEST_ENABLED): due from DIGEST_TIME (DIGEST_TIMEZONE wall clock, DST-correct) until
 *     DIGEST_CATCH_UP_HOURS later. A day missed entirely (service down) is recorded as skipped. The day is claimed
 *     with one atomic upsert before anything is read or sent (one process wins; see DigestStore.claimDay), the row
 *     becomes `sending` right before the relay gets the mail, then `sent`. A failed console read or send is retried
 *     every DIGEST_RETRY_MIN up to DIGEST_MAX_ATTEMPTS inside the window; after the last failed read a short
 *     "digest unavailable" mail goes out (DIGEST_ON_FAILURE=notice, the default) or nothing (skip). A digest is never
 *     built from a failed or missing read, so it never shows zero incidents because the console could not be read.
 * Every failure is a console line (warn per attempt, error when the day is lost) and an error-log record.
 * Logs never carry addresses: recipients are counted.
 */
import crypto from 'crypto';
import type { Mailer, SendResult } from './mailer.js';
import type { DigestConfig } from './digest-config.js';
import { FINAL_DAY_STATES, type DigestDay, type DigestRequest, type DigestStore } from './digest-store.js';
import { collectDigest, DigestUnavailableError, renderDigest, renderUnavailable, type DigestSources } from './digest-build.js';
import { addDays, formatClock, formatZoned, weekdayOf, zonedParts, zonedTimeToUtc } from './digest-time.js';
import { redactForLog } from '../server/log-safe.js';
import { errorLog } from '../errorlog/recorder.js';

/** A claimed or sending day is held this long; after that another process may take a claimed day back. */
export const DIGEST_LEASE_MS = 15 * 60_000;
/** A preview / send request still running after this long was left behind by a stopped process. */
const REQUEST_STALE_MS = 15 * 60_000;
/** A request still pending after this long is failed (no lane ran it): it is never run hours later by surprise. */
const REQUEST_PENDING_MAX_MS = 10 * 60_000;
/** The watchdog kicks the lane itself when the shared scheduler has not for this long (no console login at boot, index off). */
export const DIGEST_WATCHDOG_MS = 60_000;
/** The lane counts as running when it ticked this recently (ticks every 15 s; an index sweep can delay one). */
export const DIGEST_ACTIVE_MS = 5 * 60_000;
const HOUR = 3_600_000;

export interface DigestConsole {
  /** A console session is held right now (no login is ever started from the lane). */
  hasSession(): boolean;
  /** Why there is no session (login blocked, boot login failed, ...), for the log and the notice mail. */
  unavailableReason(): string;
}

export interface DigestLaneOptions {
  store: DigestStore;
  mailer: Pick<Mailer, 'send' | 'configured'>;
  config: DigestConfig;
  /** The console reads and link builders (null = not wired on this server: requests fail with a reason). */
  sources: () => DigestSources | null;
  console: DigestConsole;
  now?: () => number;
  owner?: string;
}

const msg = (e: unknown): string => redactForLog(e instanceof Error ? e.message : String(e)).slice(0, 400);

function logError(line: string, record: { kind: string; message: string; context?: Record<string, unknown> }): void {
  errorLog.quiet(() => console.error(line));
  errorLog.record({ source: 'digest', severity: 'error', kind: record.kind, message: record.message, context: record.context ?? {} });
}

type ScheduleConfig = Pick<DigestConfig, 'time' | 'catchUpHours' | 'skipWeekends' | 'timeZone'>;
export interface DaySchedule { day: string; weekday: number; dueAt: number; windowEnd: number; weekend: boolean }

/** One calendar day's schedule (DIGEST_TIMEZONE): when it is due and until when a late send is allowed. */
export function scheduleOf(day: string, cfg: ScheduleConfig): DaySchedule {
  const dueAt = zonedTimeToUtc(day, cfg.time.hour, cfg.time.minute, cfg.timeZone);
  const weekday = weekdayOf(day);
  return { day, weekday, dueAt, windowEnd: dueAt + cfg.catchUpHours * HOUR, weekend: cfg.skipWeekends && (weekday === 0 || weekday === 6) };
}

/** Today's schedule in the digest zone. */
export function daySchedule(nowMs: number, cfg: ScheduleConfig): DaySchedule {
  return scheduleOf(zonedParts(nowMs, cfg.timeZone).day, cfg);
}

/** The next time a daily digest is due after `nowMs` (skipping weekends when asked), ISO. Walks calendar days (DST-safe). */
export function nextDigestAt(nowMs: number, cfg: ScheduleConfig): string {
  const today = zonedParts(nowMs, cfg.timeZone).day;
  for (let i = 0; i <= 8; i++) {
    const s = scheduleOf(addDays(today, i), cfg);
    if (s.dueAt > nowMs && !s.weekend) return new Date(s.dueAt).toISOString();
  }
  return new Date(nowMs + 24 * HOUR).toISOString();
}

/**
 * A failed send that certainly did not deliver (safe to retry): the relay answered with an error code, or the
 * failure came before the message was handed over (connection, greeting, TLS, auth, envelope). Anything else (a
 * socket dropped or timed out while the message was in transit) may have been accepted: never retried.
 */
export function definitelyNotDelivered(r: Pick<SendResult, 'code' | 'originalCode' | 'command' | 'responseCode' | 'error'>): boolean {
  if (typeof r.responseCode === 'number') return true;
  if (r.command && /^(CONN|EHLO|HELO|LHLO|STARTTLS|AUTH\b|MAIL FROM|RCPT TO)/.test(r.command)) return true;
  if (r.code && ['EDNS', 'EAUTH', 'ENOAUTH', 'ETLS', 'EENVELOPE', 'ECONFIG'].includes(r.code)) return true;
  if (r.originalCode && ['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH'].includes(r.originalCode)) return true;
  return !r.code && !r.command && r.error === 'SMTP_SERVER is not set';
}

/** Recipients the relay accepted (its RCPT TO answers), else all of them when it did not say. */
function acceptedCount(r: SendResult, total: number): { accepted: number; rejected: number } {
  const rejected = Array.isArray(r.rejected) ? r.rejected.length : 0;
  const accepted = Array.isArray(r.accepted) ? r.accepted.length : total - rejected;
  return { accepted, rejected };
}

export class DigestLane {
  readonly owner: string;
  private readonly now: () => number;
  private running: Promise<void> | null = null;
  private lastPrune = 0;
  private stopped = false;
  private lastKickAt = 0;
  private watchdog: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly o: DigestLaneOptions) {
    this.owner = o.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = o.now ?? Date.now;
  }

  private iso(ms: number = this.now()): string {
    return new Date(ms).toISOString();
  }

  /** The scheduler's tick: run once in the background unless a run is in flight. Never throws. */
  kick(): void {
    this.lastKickAt = Date.now();
    if (this.running || this.stopped) return;
    this.running = this.runOnce()
      .catch(e => logError(`[digest] lane run failed: ${msg(e)}`, { kind: 'lane', message: `digest lane run failed: ${msg(e)}` }))
      .finally(() => { this.running = null; });
  }

  /**
   * Backstop for the shared scheduler: while it does not tick this lane (no console login at boot, so it never
   * started; or the hostname index is off) the lane kicks itself every DIGEST_WATCHDOG_MS, so the day is still
   * recorded, the "unavailable" notice still goes out and requests do not wait forever. Never reads the console
   * without a session.
   */
  startWatchdog(intervalMs: number = DIGEST_WATCHDOG_MS): void {
    if (this.watchdog || this.stopped) return;
    this.watchdog = setInterval(() => {
      if (Date.now() - this.lastKickAt >= intervalMs) this.kick();
    }, intervalMs);
    this.watchdog.unref?.();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.watchdog) clearInterval(this.watchdog);
    this.watchdog = null;
    await this.running?.catch(() => undefined);
  }

  /** One pass (tests call it directly). */
  async runOnce(): Promise<void> {
    const { store } = this.o;
    const now = this.now();
    await store.touch(this.iso(now));
    const stale = await store.failStaleRequests(this.iso(now - REQUEST_STALE_MS), this.iso(now));
    if (stale) console.warn(`[digest] ${stale} preview / send request(s) were left running by a stopped process: marked failed`);
    const expired = await store.expirePendingRequests(this.iso(now - REQUEST_PENDING_MAX_MS), this.iso(now));
    if (expired) console.warn(`[digest] ${expired} preview / send request(s) waited more than ${REQUEST_PENDING_MAX_MS / 60_000} min without a lane run: marked failed (not run late)`);
    for (const day of await store.interruptStaleSends(this.iso(now))) {
      logError(`[digest] the digest for ${day} was being sent when the process stopped: it is NOT sent again (the relay may already have it)`,
        { kind: 'interrupted', message: `digest for ${day} interrupted during the send: not resent`, context: { day } });
    }
    const req = await store.claimRequest(this.owner, this.iso(now));
    if (req) await this.handleRequest(req);
    await this.daily();
    if (now - this.lastPrune > 6 * HOUR) {
      this.lastPrune = now;
      await store.prune().catch(e => console.warn(`[digest] pruning old digest rows failed: ${msg(e)}`));
    }
  }

  // ---------------------------------------------------------------- preview / send now

  private async handleRequest(req: DigestRequest): Promise<void> {
    const { store, config, mailer } = this.o;
    const what = req.mode === 'send' ? 'send-now' : 'preview';
    const fail = async (error: string): Promise<void> => {
      console.warn(`[digest] ${what} requested by ${req.requestedBy} failed: ${error}`);
      await store.finishRequest(req.id, this.owner, this.iso(), { state: 'failed', error });
    };
    if (req.mode === 'send') {
      if (!config.recipients.length) return fail('DIGEST_RECIPIENTS has no valid address');
      if (!mailer.configured) return fail('SMTP_SERVER is not set: no relay to send through');
    }
    const sources = this.o.sources();
    if (!sources) return fail('the incident reads are not wired on this server');
    if (!this.o.console.hasSession()) return fail(`no console session: ${this.o.console.unavailableReason()}`);
    const now = this.now();
    let rendered: ReturnType<typeof renderDigest>;
    try {
      const data = await collectDigest(sources, now);
      rendered = renderDigest(data, { day: zonedParts(now, config.timeZone).day, kind: req.mode === 'send' ? 'manual' : 'preview', timeZone: config.timeZone });
    } catch (e) {
      return fail(e instanceof DigestUnavailableError ? e.message : `digest could not be built: ${msg(e)}`);
    }
    if (req.mode === 'preview') {
      if (await store.finishRequest(req.id, this.owner, this.iso(), { state: 'done', subject: rendered.subject, text: rendered.text, html: rendered.html })) {
        console.log(`[digest] preview built for ${req.requestedBy} (${rendered.text.length} characters of text)`);
      } else console.warn(`[digest] preview for ${req.requestedBy}: the request was taken over (marked stale) before it finished; result dropped`);
      return;
    }
    if (!(await store.markRequestSending(req.id, this.owner))) {
      console.warn(`[digest] send-now for ${req.requestedBy}: the request was taken over (marked stale) before sending: not sent`);
      return;
    }
    const r = await mailer.send({ ...rendered, to: config.recipients.join(', ') });
    if (!r.ok) return fail(`the relay refused or could not be reached: ${r.error ?? 'unknown error'}${definitelyNotDelivered(r) ? '' : ' (it may still have been delivered)'}`);
    const n = acceptedCount(r, config.recipients.length);
    await store.finishRequest(req.id, this.owner, this.iso(), { state: 'done', subject: rendered.subject, text: rendered.text, html: rendered.html, recipients: n.accepted });
    const line = `[digest] digest sent now by ${req.requestedBy} to ${n.accepted} recipient(s)${n.rejected ? `, ${n.rejected} refused by the relay` : ''}${r.messageId ? ` (${r.messageId})` : ''}`;
    if (n.rejected) console.warn(line); else console.log(line);
  }

  // ---------------------------------------------------------------- daily

  private async daily(): Promise<void> {
    const { store, config } = this.o;
    if (!config.enabled) return;
    const now = this.now();
    const today = daySchedule(now, config);
    // A window that crosses midnight (late DIGEST_TIME): yesterday's digest may still be due after 00:00
    const yesterday = scheduleOf(addDays(today.day, -1), config);
    if (now >= yesterday.dueAt && now <= yesterday.windowEnd) {
      const row = await store.getDay(yesterday.day);
      if (!(row && FINAL_DAY_STATES.has(row.state))) { await this.dailyFor(yesterday, now, row); return; }
    } else if (now > yesterday.windowEnd && now - yesterday.windowEnd < 24 * HOUR) {
      // Its window ended: a started day that did not finish is given up (a day never started stays as it is)
      const row = await store.getDay(yesterday.day);
      if (row && (row.state === 'failed' || row.state === 'claimed')) await this.giveUpLate(yesterday, row, now);
    }
    if (now < today.dueAt) return;
    const row = await store.getDay(today.day);
    if (row && FINAL_DAY_STATES.has(row.state)) return;
    await this.dailyFor(today, now, row);
  }

  private async giveUpLate(s: DaySchedule, row: DigestDay, now: number): Promise<void> {
    if (await this.o.store.giveUp(s.day, `catch-up window passed after ${row.attempts} attempt(s): ${row.reason ?? 'unknown error'}`, this.iso(now))) {
      logError(`[digest] ${s.day}: giving up after ${row.attempts} attempt(s), the catch-up window has passed: ${row.reason ?? 'unknown error'}`,
        { kind: 'gave_up', message: 'daily digest not sent: catch-up window passed', context: { day: s.day, attempts: row.attempts } });
    }
  }

  private async dailyFor(s: DaySchedule, now: number, row: DigestDay | null): Promise<void> {
    const { store, config, mailer } = this.o;
    const at = formatClock(config.time);
    if (s.weekend) {
      if (await store.skipDay(s.day, 'weekend (DIGEST_SKIP_WEEKENDS=true)', this.iso(now))) console.log(`[digest] ${s.day}: weekend, no digest (DIGEST_SKIP_WEEKENDS=true)`);
      return;
    }
    if (!config.recipients.length || !mailer.configured) {
      const why = !config.recipients.length ? 'DIGEST_RECIPIENTS has no valid address' : 'SMTP_SERVER is not set';
      if (await store.skipDay(s.day, why, this.iso(now))) {
        logError(`[digest] ${s.day}: no digest sent: ${why}`, { kind: 'not_configured', message: `daily digest not sent: ${why}`, context: { day: s.day } });
      }
      return;
    }
    if (now > s.windowEnd) {
      if (!row) {
        if (await store.skipDay(s.day, `missed: the service was not running between ${at} and ${config.catchUpHours} h later (DIGEST_CATCH_UP_HOURS)`, this.iso(now))) {
          logError(`[digest] ${s.day}: the digest was due at ${at} ${config.timeZone} and the ${config.catchUpHours} h catch-up window has passed: skipped for today`,
            { kind: 'missed', message: 'daily digest missed: catch-up window passed', context: { day: s.day } });
        }
      } else await this.giveUpLate(s, row, now);
      return;
    }
    if (!(await store.claimDay(s.day, this.owner, this.iso(now), this.iso(now + DIGEST_LEASE_MS), config.maxAttempts))) return;
    const claimed = await store.getDay(s.day);
    const attempt = claimed?.attempts ?? 1;
    const nextTry = now + config.retryMinutes * 60_000;
    const isLast = attempt >= config.maxAttempts || nextTry > s.windowEnd;
    await this.runDay(s.day, attempt, isLast, nextTry, s.windowEnd);
  }

  private async runDay(day: string, attempt: number, isLast: boolean, nextTry: number, windowEnd: number): Promise<void> {
    const { store, config, mailer } = this.o;
    const sources = this.o.sources();
    let unavailable: string | null = null;
    let rendered: ReturnType<typeof renderDigest> | null = null;
    if (!sources) unavailable = 'the incident reads are not wired on this server';
    else if (!this.o.console.hasSession()) unavailable = `no console session: ${this.o.console.unavailableReason()}`;
    else {
      try {
        rendered = renderDigest(await collectDigest(sources, this.now()), { day, kind: 'daily', timeZone: config.timeZone });
      } catch (e) {
        unavailable = e instanceof DigestUnavailableError ? e.message : `digest could not be built: ${msg(e)}`;
      }
    }
    const of = `attempt ${attempt}/${config.maxAttempts}`;
    if (!rendered) {
      const reason = unavailable ?? 'unknown error';
      if (!isLast) {
        console.warn(`[digest] ${day}: digest not built (${of}): ${reason}; next try at ${formatZoned(nextTry, config.timeZone)} ${config.timeZone}`);
        await store.finishDay(day, this.owner, this.iso(), { state: 'failed', reason, nextTryAt: this.iso(nextTry) });
        return;
      }
      if (config.onFailure === 'skip') {
        await store.finishDay(day, this.owner, this.iso(), { state: 'gave_up', reason: `${reason} (DIGEST_ON_FAILURE=skip: no mail)` });
        logError(`[digest] ${day}: no digest today (${of}, DIGEST_ON_FAILURE=skip): ${reason}`, { kind: 'unavailable', message: `daily digest unavailable, nothing sent: ${reason}`, context: { day, attempts: attempt } });
        return;
      }
      const notice = renderUnavailable(reason, { day, attempts: attempt, dashboardUrl: sources ? (sources.baseUrl ? `${sources.baseUrl}/dashboard/status/digest` : null) : null });
      await this.send(day, notice, `"digest unavailable" notice (${of}: ${reason})`, 'notice_sent', true, nextTry, windowEnd);
      logError(`[digest] ${day}: digest unavailable (${of}): ${reason}`, { kind: 'unavailable', message: `daily digest unavailable: ${reason}`, context: { day, attempts: attempt } });
      return;
    }
    await this.send(day, rendered, 'daily digest', 'sent', isLast, nextTry, windowEnd, of);
  }

  /** claimed → sending → sent / notice_sent, or failed (retry) / gave_up. */
  private async send(day: string, m: ReturnType<typeof renderDigest>, what: string, okState: 'sent' | 'notice_sent', isLast: boolean, nextTry: number, windowEnd: number, of = ''): Promise<void> {
    const { store, config, mailer } = this.o;
    const now = this.now();
    if (now > windowEnd) {
      // A slow build ran past the window: a mail now would be the late digest the window rules out
      await store.finishDay(day, this.owner, this.iso(now), { state: 'gave_up', reason: `built after the catch-up window ended (${what}): not sent` });
      logError(`[digest] ${day}: ${what} was ready only after the catch-up window ended: not sent`, { kind: 'gave_up', message: 'daily digest built after the catch-up window: not sent', context: { day } });
      return;
    }
    if (!(await store.markSending(day, this.owner, this.iso(now), this.iso(now + DIGEST_LEASE_MS)))) {
      console.warn(`[digest] ${day}: the claim on the day was lost before sending (another process took it over): not sending`);
      return;
    }
    const r = await mailer.send({ ...m, to: config.recipients.join(', ') });
    if (r.ok) {
      const n = acceptedCount(r, config.recipients.length);
      await store.finishDay(day, this.owner, this.iso(), { state: okState, recipients: n.accepted, subject: m.subject, reason: n.rejected ? `${n.rejected} recipient(s) refused by the relay` : null });
      const line = `[digest] ${day}: ${what} sent to ${n.accepted} recipient(s)${n.rejected ? `, ${n.rejected} refused by the relay (not retried)` : ''}${r.messageId ? ` (${r.messageId})` : ''}`;
      if (n.rejected) console.warn(line); else console.log(line);
      return;
    }
    const error = `the relay refused or could not be reached: ${r.error ?? 'unknown error'}`;
    if (!definitelyNotDelivered(r)) {
      // The relay may have the message (connection lost while it was in transit): never sent again (at most once)
      await store.finishDay(day, this.owner, this.iso(), { state: 'interrupted', reason: `${error} (the relay may already have it: not sent again)` });
      logError(`[digest] ${day}: ${what}: the connection failed while the mail was in transit (${error}); it may have been delivered, so it is NOT sent again`,
        { kind: 'send_ambiguous', message: `daily digest send outcome unknown: ${error}`, context: { day } });
      return;
    }
    if (!isLast && okState === 'sent') {
      console.warn(`[digest] ${day}: ${what} not sent${of ? ` (${of})` : ''}: ${error}; next try at ${formatZoned(nextTry, config.timeZone)} ${config.timeZone}`);
      await store.finishDay(day, this.owner, this.iso(), { state: 'failed', reason: error, nextTryAt: this.iso(nextTry) });
      return;
    }
    await store.finishDay(day, this.owner, this.iso(), { state: 'gave_up', reason: error });
    logError(`[digest] ${day}: ${what} not sent, giving up for today: ${error}`, { kind: 'send_failed', message: `daily digest mail not sent: ${error}`, context: { day } });
  }
}

export interface DigestStatus {
  enabled: boolean;
  time: string;
  timeZone: string;
  recipients: number;
  skipWeekends: boolean;
  includeOrganizationIncidents: boolean;
  includeOrganizationSource: string;
  catchUpHours: number;
  maxAttempts: number;
  retryMinutes: number;
  onFailure: string;
  mailConfigured: boolean;
  warnings: string[];
  lane: { active: boolean; lastTick: string | null };
  nextAt: string | null;
  today: DigestDay | null;
  recentDays: DigestDay[];
  latestRequest: Omit<DigestRequest, 'html'> & { hasHtml: boolean } | null;
}

/** The Status card's view: configuration plus the stored state (digest.db only, never a console call). */
export async function digestStatus(store: DigestStore, config: DigestConfig, mailConfigured: boolean, now: number = Date.now()): Promise<DigestStatus> {
  const [lastTick, recent, latest] = await Promise.all([store.lastTick(), store.recentDays(7), store.latestRequest()]);
  const s = daySchedule(now, config);
  const tickMs = lastTick ? Date.parse(lastTick) : NaN;
  const warnings = [...config.warnings];
  if (config.enabled && !mailConfigured) warnings.push('DIGEST_ENABLED=true but SMTP_SERVER is not set: no digest is sent');
  const { html, ...latestRest } = latest ?? ({} as DigestRequest);
  return {
    enabled: config.enabled, time: formatClock(config.time), timeZone: config.timeZone, recipients: config.recipients.length,
    skipWeekends: config.skipWeekends, includeOrganizationIncidents: config.includeOrganizationIncidents, includeOrganizationSource: config.includeOrganizationSource,
    catchUpHours: config.catchUpHours, maxAttempts: config.maxAttempts, retryMinutes: config.retryMinutes, onFailure: config.onFailure,
    mailConfigured, warnings,
    lane: { active: Number.isFinite(tickMs) && now - tickMs < DIGEST_ACTIVE_MS, lastTick },
    nextAt: config.enabled ? nextDigestAt(now, config) : null,
    today: recent.find(d => d.day === s.day) ?? null,
    recentDays: recent,
    latestRequest: latest ? { ...(latestRest as Omit<DigestRequest, 'html'>), hasHtml: !!html } : null,
  };
}
