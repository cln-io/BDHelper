/**
 * Rules lane: keeps the Rules page's data in rules.db (RULES_DB_PATH, rules-store.ts). Two parts on one scheduler,
 * each with its own schedule, state and backoff (the Status card shows both):
 *
 *  1. Rule list (every RULES_SYNC_INTERVAL_SEC, default 900 s): the custom detection rules, from RULES_SOURCE
 *     - console (default): DetectionRules.readRecords, read with noLogin (no session: waits for the shared login);
 *     - public-api: getCustomRulesList on the Incidents API (no console session needed). Without a key, or with a key
 *       that lacks the Incidents API (HTTP 403 / JSON-RPC -32001), the part is "not configured" / "not enabled": one
 *       [rules] console line when that state starts, the Status card and the page say what to enable, no error-log
 *       entries, retried every interval.
 *     A complete read replaces the stored list (rules the console no longer lists are dropped); a partial one stores nothing.
 *  2. Incident links (same interval; a backlog goes on every minute): a bounded scan of recent EDR incidents. Each run
 *     reads at most RULES_INCIDENT_MAX_PAGES (default 5) pages of 100 of UnifiedIncidents.readRecords (all statuses,
 *     type EDR, newest first) down to RULES_INCIDENT_WINDOW_DAYS (default 30) by last update, then reads the alerts
 *     (EdrEvents.readRecordsByIncidentIds, at most 5 pages of 100 per incident) of at most RULES_ALERT_READS_PER_RUN
 *     (default 50) incidents whose lastUpdated changed since their last read, and links them to rules through
 *     userDetectionRuleId (rules.ts alertRuleLink). Never logs in. Limits: XDR (organisation) incidents are not
 *     scanned; a window holding more incidents than the page cap reaches only the newest (the card says "partial");
 *     the alert fields have not been seen filled on a live console yet.
 *     The primary link (RULES_INCIDENT_RULE_FILTER, on by default): the console's per-rule incident filter (the
 *     Incidents grid's "Detection Rule ID" parameter, captured live: {property:
 *     'searchFields.values.userDetectionRulesIds', value: [<rule _id>]}). Each run reads it for at most
 *     FILTER_RULES_PER_RUN rules (oldest read first, each at most once per interval), every status and incident type,
 *     and logs once what it sends. Its failure is logged once per distinct message and never stops the alert linking.
 *
 * Same conventions as the quarantine lane: a 15 s tick, a claim on the lane row, state in the database only, started by
 * the server after its first valid console session. Log lines carry counts only, never rule contents.
 */
import crypto from 'crypto';
import { redactForLog } from '../server/log-safe.js';
import { publicApiHint, publicApiPermissionMissing, PublicApiError, type GzPage } from '../inventory/public-api-client.js';
import {
  alertNameLink, alertRuleLink, consoleMs, readRulesAlertReads, readRulesIncidentRuleFilter, readRulesIncidentMaxPages, readRulesIncidentWindowDays, readRulesSource, readRulesSyncInterval,
  ruleFromConsole, ruleFromPublicApi, type AlertRuleLink, type RuleRecord, type RulesSource,
} from './rules.js';
import { RulesLaneLostError, type RuleIncidentMeta, type RuleLinkInput, type RulesLaneState, type RulesPartState, type RulesStore } from './rules-store.js';

const TICK_MS = 15_000;
const HEARTBEAT_MS = 30_000;
const CLAIM_STALE_MS = 5 * 60_000;
const TICK_STALE_MS = 3 * TICK_MS;
const BACKOFF_MIN_MS = 30_000;
const WAIT_MS = 60_000;
const BACKLOG_MS = 60_000;
const RULE_PAGE = 100;
const RULE_MAX_PAGES = 20;
const INCIDENT_PAGE = 100;
const ALERT_PAGE = 100;
const ALERT_MAX_PAGES = 5;
const DAY_MS = 86_400_000;
const FILTER_RULES_PER_RUN = 20;
const FILTER_MAX_PAGES = 3;

export interface RulesPage { data: unknown[]; total: number | null }

/** The console calls of the lane (EDRClient with noLogin in production, fakes in tests and the harness). */
export interface RulesLaneConsole {
  /** A console session exists (the lane never logs in). Absent: assumed (fakes). */
  hasSession?(): boolean;
  /** DetectionRules.readRecords → {data, total} (total null when the console sent none). An answer without a data array must throw. */
  readDetectionRules(page: number, limit: number): Promise<RulesPage>;
  /** UnifiedIncidents.readRecords of EDR incidents, all statuses. */
  readIncidents(page: number, limit: number): Promise<RulesPage>;
  /** EdrEvents.readRecordsByIncidentIds. */
  readIncidentAlerts(incidentId: string, page: number, limit: number): Promise<RulesPage>;
  /** UnifiedIncidents.readRecords with an extra filter (every status and type). RULES_INCIDENT_RULE_FILTER only. */
  readIncidentsWhere?(extra: { property: string; value: string[] }, page: number, limit: number): Promise<RulesPage>;
}

/** The Public API side (RULES_SOURCE=public-api): a client, or why there is none. */
export type RulesPublicApi =
  | { configured: true; getCustomRulesList(page: number, perPage: number): Promise<GzPage<Record<string, unknown>>> }
  | { configured: false; message: string };

export interface RulesSyncOptions {
  intervalSec?: number;
  source?: RulesSource;
  windowDays?: number;
  maxPages?: number;
  alertReads?: number;
  /** RULES_INCIDENT_RULE_FILTER (null = off). */
  ruleFilter?: string | null;
  publicApi?: () => RulesPublicApi;
  owner?: string;
  now?: () => number;
  log?: (msg: string) => void;
  warn?: (msg: string) => void;
  error?: (msg: string) => void;
}

export interface RulesLaneSettings {
  intervalSec: number;
  source: RulesSource;
  windowDays: number;
  maxPages: number;
  alertReads: number;
  /** RULES_INCIDENT_RULE_FILTER (null / absent = off). */
  ruleFilter?: string | null;
}

export interface RulesPartStatus {
  state: RulesPartState;
  message: string | null;
  okAt: string | null;
  at: string | null;
  error: string | null;
  failures: number;
  nextAt: string | null;
  ms: number | null;
}

export interface RulesLaneStatus {
  enabled: boolean;
  intervalSec: number;
  source: RulesSource;
  active: boolean;
  running: boolean;
  lastStartedAt: string | null;
  nextRunAt: string | null;
  windowDays: number;
  maxPages: number;
  alertReads: number;
  rules: RulesPartStatus & { stored: number | null; consoleTotal: number | null };
  links: RulesPartStatus & {
    incidents: number; scanned: number; pending: number; links: number; linkedIncidents: number;
    complete: boolean; oldest: string | null; pages: number | null; alertReadsLast: number | null; ruleFilter: string | null;
  };
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function noSession(e: unknown): boolean {
  return !!e && typeof e === 'object' && (e as { name?: string }).name === 'ConsoleSessionUnavailableError';
}

const iso = (ms: number): string => new Date(ms).toISOString();
const ms = (t: string | null): number => (t ? Date.parse(t) : NaN);

/** When a part runs next (pure): a pending page request or an explicit next time, else one interval after its last run. */
function partDue(lastAt: string | null, nextAt: string | null, requested: boolean, intervalMs: number, now: number): number {
  const floor = ms(nextAt);
  if (requested) return Number.isFinite(floor) && floor > now ? Math.min(floor, now + BACKOFF_MIN_MS) : now;
  if (Number.isFinite(floor)) return floor;
  const last = ms(lastAt);
  return Number.isFinite(last) ? last + intervalMs : now;
}

function requestedOf(lane: RulesLaneState): boolean {
  return lane.requestedAt !== null && (!lane.lastStartedAt || Date.parse(lane.requestedAt) > Date.parse(lane.lastStartedAt));
}

export function rulesNextDue(lane: RulesLaneState, intervalMs: number, now: number): { rules: number; links: number; next: number } {
  const req = requestedOf(lane);
  const rules = partDue(lane.rulesAt, lane.rulesNextAt, req, intervalMs, now);
  const links = partDue(lane.linksAt, lane.linksNextAt, req, intervalMs, now);
  return { rules, links, next: Math.min(rules, links) };
}

/** Status of the lane from the database alone (the web side may not run the lane itself). */
export async function rulesLaneStatus(store: RulesStore, o: RulesLaneSettings, now = Date.now()): Promise<RulesLaneStatus> {
  const windowStart = now - o.windowDays * DAY_MS;
  const [lane, stored, sc] = await Promise.all([store.getLane(), store.countRules(), store.scanCounts(windowStart)]);
  const enabled = o.intervalSec > 0;
  const active = enabled && lane.tickedAt !== null && now - Date.parse(lane.tickedAt) < TICK_STALE_MS;
  const due = enabled ? rulesNextDue(lane, o.intervalSec * 1000, now) : null;
  const linksOff = o.alertReads === 0 && !o.ruleFilter;
  const running = lane.claimOwner !== null && lane.claimedAt !== null && now - Date.parse(lane.claimedAt) < CLAIM_STALE_MS;
  return {
    enabled, intervalSec: o.intervalSec, source: o.source, active, running, lastStartedAt: lane.lastStartedAt,
    nextRunAt: due ? iso(due.next) : null, windowDays: o.windowDays, maxPages: o.maxPages, alertReads: o.alertReads,
    rules: {
      state: enabled ? lane.rulesState : 'off', message: lane.rulesMessage, okAt: lane.rulesOkAt, at: lane.rulesAt, error: lane.rulesError,
      failures: lane.rulesFailures, nextAt: due ? iso(due.rules) : null, ms: lane.rulesMs, stored: lane.rulesOkAt ? stored : (stored || null), consoleTotal: lane.rulesTotal,
    },
    links: {
      state: enabled ? (linksOff ? 'off' : lane.linksState) : 'off', message: linksOff ? 'Linking off (RULES_ALERT_READS_PER_RUN=0, RULES_INCIDENT_RULE_FILTER=off)' : lane.linksMessage,
      ruleFilter: o.ruleFilter ?? null,
      okAt: lane.linksOkAt, at: lane.linksAt, error: lane.linksError, failures: lane.linksFailures, nextAt: due ? iso(due.links) : null, ms: lane.linksMs,
      ...sc, complete: lane.linksComplete, oldest: lane.linksOldest, pages: lane.linksPages, alertReadsLast: lane.linksAlertReads,
    },
  };
}

/** Status of a lane that does not run (RULES_SYNC_INTERVAL_SEC=0, or its database could not be opened). */
export function offRulesStatus(o: RulesLaneSettings, error: string | null = null): RulesLaneStatus {
  const part: RulesPartStatus = { state: 'off', message: error, okAt: null, at: null, error, failures: 0, nextAt: null, ms: null };
  return {
    enabled: false, intervalSec: o.intervalSec, source: o.source, active: false, running: false, lastStartedAt: null, nextRunAt: null,
    windowDays: o.windowDays, maxPages: o.maxPages, alertReads: o.alertReads,
    rules: { ...part, stored: null, consoleTotal: null },
    links: { ...part, incidents: 0, scanned: 0, pending: 0, links: 0, linkedIncidents: 0, complete: false, oldest: null, pages: null, alertReadsLast: null, ruleFilter: o.ruleFilter ?? null },
  };
}

/** UnifiedIncidents record → what the scan stores (null without an id or an update time). */
export function incidentMeta(r: unknown): RuleIncidentMeta | null {
  if (!r || typeof r !== 'object') return null;
  const o = r as Record<string, any>;
  if (typeof o._id !== 'string' || !o._id) return null;
  const lastUpdated = typeof o.lastUpdated === 'string' ? o.lastUpdated : typeof o.created === 'string' ? o.created : null;
  const updatedMs = consoleMs(lastUpdated);
  if (!Number.isFinite(updatedMs)) return null;
  const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const ep = o.specifics && typeof o.specifics === 'object' ? o.specifics.endpoint : null;
  return {
    id: o._id, number: num(o.number), type: num(o.type), status: num(o.status), priority: num(o.priority), score: num(o.score),
    host: ep && typeof ep.name === 'string' ? ep.name : null, endpointId: ep && typeof ep.id === 'string' ? ep.id : null,
    created: typeof o.created === 'string' ? o.created : null, lastUpdated, updatedMs,
  };
}

/** Links of one incident from its alerts (per rule: count, first / last alert, the newest alert's name and criteria). */
export function aggregateLinks(links: AlertRuleLink[]): RuleLinkInput[] {
  const by = new Map<string, RuleLinkInput>();
  for (const l of links) {
    const at = l.at;
    const atMs = consoleMs(at);
    const cur = by.get(l.ruleId);
    if (!cur) {
      by.set(l.ruleId, { method: l.method, ruleId: l.ruleId, alerts: 1, firstAt: at, lastAt: at, lastMs: Number.isFinite(atMs) ? atMs : null, ruleName: l.ruleName, criteria: l.criteria, criteriaState: l.criteriaState });
      continue;
    }
    cur.alerts++;
    if (l.method === 'alert_rule_id') cur.method = 'alert_rule_id';
    if (at && (!cur.firstAt || consoleMs(at) < consoleMs(cur.firstAt))) cur.firstAt = at;
    const newer = Number.isFinite(atMs) && (cur.lastMs === null || atMs > cur.lastMs);
    if (newer) { cur.lastAt = at; cur.lastMs = atMs; }
    if (l.ruleName && (newer || !cur.ruleName)) cur.ruleName = l.ruleName;
    if (l.criteriaState === 'ok' && (newer || cur.criteriaState !== 'ok')) { cur.criteria = l.criteria; cur.criteriaState = 'ok'; }
    else if (cur.criteriaState === 'none' && l.criteriaState === 'unavailable') cur.criteriaState = 'unavailable';
  }
  return [...by.values()];
}

const NOT_ENABLED_HINT = 'In GravityZone Control Center open My Account → API keys, edit the key and enable the Incidents API (or set RULES_SOURCE=console to read the rules through the console session).';

export class RulesSync {
  readonly intervalSec: number;
  readonly source: RulesSource;
  readonly windowDays: number;
  readonly maxPages: number;
  readonly alertReads: number;
  readonly owner: string;
  readonly ruleFilter: string | null;
  private filterAnnounced = false;
  private leaseLost = false;
  private tickFailures = 0;
  private tickLoggedAt = 0;
  private filterLastError: string | null = null;
  private readonly publicApi: () => RulesPublicApi;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;
  private readonly warn: (msg: string) => void;
  private readonly error: (msg: string) => void;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private loop: Promise<void> | null = null;
  private running: Promise<void> | null = null;
  private stopped = true;
  private closed = false;
  private criteriaWarned = false;

  constructor(private readonly store: RulesStore, private readonly client: RulesLaneConsole, opts: RulesSyncOptions = {}) {
    this.intervalSec = opts.intervalSec ?? readRulesSyncInterval();
    this.source = opts.source ?? readRulesSource();
    this.windowDays = opts.windowDays ?? readRulesIncidentWindowDays();
    this.maxPages = opts.maxPages ?? readRulesIncidentMaxPages();
    this.alertReads = opts.alertReads ?? readRulesAlertReads();
    if (opts.ruleFilter !== undefined) this.ruleFilter = opts.ruleFilter;
    else {
      const f = readRulesIncidentRuleFilter();
      if (f.invalid) console.error('[rules] RULES_INCIDENT_RULE_FILTER ignored: letters, digits, "." and "_" only (up to 100); incident links come from the alerts only');
      this.ruleFilter = f.property;
    }
    this.publicApi = opts.publicApi ?? (() => ({ configured: false, message: 'no Public API client' }));
    this.owner = opts.owner ?? `${process.pid}-${crypto.randomUUID()}`;
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? ((m: string) => console.log(m));
    this.warn = opts.warn ?? ((m: string) => console.warn(m));
    this.error = opts.error ?? ((m: string) => console.error(m));
  }

  get enabled(): boolean { return this.intervalSec > 0; }
  private get intervalMs(): number { return this.intervalSec * 1000; }
  private hasSession(): boolean { return this.client.hasSession ? this.client.hasSession() : true; }
  private backoff(failures: number): number { return Math.min(BACKOFF_MIN_MS * 2 ** Math.max(failures - 1, 0), Math.max(this.intervalMs, BACKOFF_MIN_MS)); }

  /** One run of whatever part is due (forced: both). Never throws: outcomes go to the lane row. */
  runOnce(force = false): Promise<void> {
    if (this.running || this.closed) return this.running ?? Promise.resolve();
    const p = this.run(force).catch(e => this.error(`[rules] lane run failed: ${redactForLog(errMsg(e))}`)).finally(() => { this.running = null; });
    this.running = p;
    return p;
  }

  private async run(force: boolean): Promise<void> {
    const startedMs = this.now();
    const lane = await this.store.getLane();
    const due = rulesNextDue(lane, this.intervalMs, startedMs);
    const doRules = force || due.rules <= startedMs;
    const doLinks = (this.alertReads > 0 || !!this.ruleFilter) && (force || due.links <= startedMs);
    if (!doRules && !doLinks) return;
    const won = await this.store.claimLane(this.owner, iso(startedMs), iso(startedMs - CLAIM_STALE_MS));
    if (!won) return;
    this.leaseLost = false;
    const beat = setInterval(() => {
      this.store.heartbeatLane(this.owner, iso(this.now())).then(held => { if (!held) this.leaseLost = true; },
        e => this.error(`[rules] lane heartbeat failed: ${redactForLog(errMsg(e))}`));
    }, HEARTBEAT_MS);
    beat.unref?.();
    try {
      // Another worker may have run a part between our due check and the claim (its last-run time moved): skip that part.
      // (The claim itself moves last_started_at, so the due rule cannot simply be evaluated again.)
      const fresh = await this.store.getLane();
      const rulesDue = doRules && (force || fresh.rulesAt === lane.rulesAt);
      const linksDue = doLinks && (force || fresh.linksAt === lane.linksAt);
      if (rulesDue) await this.store.patchLane(this.owner, await this.ruleList(fresh));
      if (linksDue) await this.store.patchLane(this.owner, await this.linkScan(fresh));
    } catch (e) {
      if (!(e instanceof RulesLaneLostError)) throw e;
      // Expected when a stalled run lost its claim: nothing of it was written after that
      this.log('[rules] this run lost its claim on the lane to another worker: it stopped without writing more');
      return;
    } finally {
      clearInterval(beat);
      await this.store.patchLane(this.owner, { lastFinishedAt: iso(this.now()) }, true)
        .catch(e => this.error(`[rules] could not release the lane: ${redactForLog(errMsg(e))}`));
    }
  }

  /** A state that is not a failure (no key, key without the Incidents API, no session): one log line when it starts. */
  private quietState(prev: RulesPartState, state: RulesPartState, message: string, part: 'rule list' | 'incident links'): void {
    if (prev !== state) this.log(`[rules] ${part}: ${message}`);
  }

  // ---------------------------------------------------------------- part 1: the rule list

  private async ruleList(lane: RulesLaneState): Promise<Partial<RulesLaneState>> {
    const t0 = this.now();
    const base: Partial<RulesLaneState> = { rulesSource: this.source, rulesAt: iso(t0) };
    const lost = () => { if (this.leaseLost) throw new RulesLaneLostError(); };
    if (this.source === 'console' && !this.hasSession()) {
      const message = 'Waiting for a console session (the lane never logs in itself)';
      this.quietState(lane.rulesState, 'waiting_session', message, 'rule list');
      return { ...base, rulesAt: lane.rulesAt, rulesState: 'waiting_session', rulesMessage: message, rulesNextAt: iso(t0 + WAIT_MS) };
    }
    let api: RulesPublicApi | null = null;
    if (this.source === 'public-api') {
      api = this.publicApi();
      if (!api.configured) {
        const message = `RULES_SOURCE=public-api but the Public API is not configured (${api.message}): set BITDEFENDER_API_KEY / BITDEFENDER_API_URL with the Incidents API enabled on the key, or RULES_SOURCE=console`;
        this.quietState(lane.rulesState, 'not_configured', message, 'rule list');
        return { ...base, rulesState: 'not_configured', rulesMessage: message, rulesError: null, rulesFailures: 0, rulesNextAt: null };
      }
    }
    try {
      const rules: RuleRecord[] = [];
      let total: number | null = null;
      let complete = false;
      for (let page = 1; page <= RULE_MAX_PAGES; page++) {
        lost();
        let items: unknown[];
        if (api && api.configured) {
          const res = await api.getCustomRulesList(page, RULE_PAGE);
          // A malformed answer must never pass for an empty list (it would drop every stored rule)
          if (!res || !Array.isArray(res.items)) throw new Error('getCustomRulesList answered without an items array');
          items = res.items;
          total = typeof res?.total === 'number' ? res.total : total;
          for (const it of items) { const r = ruleFromPublicApi(it); if (r) rules.push(r); }
          const pages = typeof res?.pagesCount === 'number' ? res.pagesCount : null;
          if (items.length < RULE_PAGE || (pages !== null && page >= pages)) { complete = true; break; }
        } else {
          const res = await this.client.readDetectionRules(page, RULE_PAGE);
          if (!res || !Array.isArray(res.data)) throw new Error('DetectionRules.readRecords answered without a data array');
          items = res.data;
          total = typeof res.total === 'number' ? res.total : total;
          for (const it of items) { const r = ruleFromConsole(it); if (r) rules.push(r); }
          if (items.length < RULE_PAGE || (total !== null && page * RULE_PAGE >= total)) { complete = true; break; }
        }
      }
      const at = this.now();
      if (!complete) {
        const message = `More than ${RULE_MAX_PAGES * RULE_PAGE} rules: the list was not replaced (only complete reads are stored)`;
        this.error(`[rules] rule list: ${message}`);
        return { ...base, rulesState: 'failing', rulesMessage: message, rulesError: message, rulesFailures: lane.rulesFailures + 1, rulesNextAt: iso(at + this.intervalMs), rulesTotal: total, rulesMs: at - t0 };
      }
      const r = await this.store.replaceRules(rules, at, this.owner);
      if (lane.rulesState !== 'ok' || r.inserted || r.updated || r.removed) {
        this.log(`[rules] rule list (${this.source}): ${rules.length} rule(s) stored (${r.inserted} new, ${r.updated} changed, ${r.removed} no longer listed dropped)${lane.rulesFailures ? ` after ${lane.rulesFailures} failed read(s)` : ''}`);
      }
      return { ...base, rulesState: 'ok', rulesMessage: null, rulesOkAt: iso(at), rulesError: null, rulesFailures: 0, rulesNextAt: null, rulesTotal: total ?? rules.length, rulesMs: at - t0 };
    } catch (e) {
      if (e instanceof RulesLaneLostError) throw e;
      const at = this.now();
      if (noSession(e)) {
        const message = 'Waiting for a console session (the lane never logs in itself)';
        this.quietState(lane.rulesState, 'waiting_session', message, 'rule list');
        return { ...base, rulesAt: lane.rulesAt, rulesState: 'waiting_session', rulesMessage: message, rulesNextAt: iso(at + WAIT_MS) };
      }
      if (this.source === 'public-api' && publicApiPermissionMissing(e)) {
        const detail = redactForLog(errMsg(e)).slice(0, 300);
        const message = `The Public API key is not allowed the Incidents API (${detail}). ${NOT_ENABLED_HINT}`;
        this.quietState(lane.rulesState, 'not_enabled', message, 'rule list');
        return { ...base, rulesState: 'not_enabled', rulesMessage: message, rulesError: null, rulesFailures: 0, rulesNextAt: null, rulesMs: at - t0 };
      }
      const failures = lane.rulesFailures + 1;
      const wait = this.backoff(failures);
      const hint = e instanceof PublicApiError ? ` (${publicApiHint(e)})` : '';
      const error = `${redactForLog(errMsg(e)).slice(0, 500)}${hint}`.slice(0, 800);
      this.error(`[rules] rule list read (${this.source}) failed (${failures} in a row, next try in ${Math.round(wait / 1000)} s; the page keeps the stored list): ${error}`);
      return { ...base, rulesState: 'failing', rulesMessage: null, rulesError: error, rulesFailures: failures, rulesNextAt: iso(at + wait), rulesMs: at - t0 };
    }
  }

  // ---------------------------------------------------------------- part 2: incident links

  private async linkScan(lane: RulesLaneState): Promise<Partial<RulesLaneState>> {
    const t0 = this.now();
    const base: Partial<RulesLaneState> = { linksAt: iso(t0), linksWindowDays: this.windowDays };
    if (!this.hasSession()) {
      const message = 'Waiting for a console session (the lane never logs in itself)';
      this.quietState(lane.linksState, 'waiting_session', message, 'incident links');
      return { ...base, linksAt: lane.linksAt, linksState: 'waiting_session', linksMessage: message, linksNextAt: iso(t0 + WAIT_MS) };
    }
    const windowStart = t0 - this.windowDays * DAY_MS;
    let pages = 0, reads = 0, linked = 0;
    let byName: Map<string, string[]> | null = null;
    try {
      // 1. The newest incidents down to the window's start (bounded)
      let complete = false;
      let oldest: string | null = null;
      for (let page = 1; page <= this.maxPages; page++) {
        const res = await this.client.readIncidents(page, INCIDENT_PAGE);
        pages++;
        const data = Array.isArray(res?.data) ? res.data : [];
        const metas = data.map(incidentMeta).filter((m): m is RuleIncidentMeta => m !== null);
        const inWindow = metas.filter(m => m.updatedMs >= windowStart);
        for (const m of metas) if (!oldest || m.updatedMs < consoleMs(oldest)) oldest = m.lastUpdated;
        if (this.leaseLost) throw new RulesLaneLostError();
        await this.store.upsertIncidents(inWindow, this.owner);
        const total = typeof res?.total === 'number' ? res.total : null;
        if (data.length < INCIDENT_PAGE || (total !== null && page * INCIDENT_PAGE >= total) || (metas.length > 0 && inWindow.length === 0)) { complete = true; break; }
      }
      // 2. Alerts of the incidents not read for their current lastUpdated (newest first, bounded)
      const pending = await this.store.pendingIncidents(windowStart, this.alertReads);
      for (const inc of pending) {
        const found: AlertRuleLink[] = [];
        if (!byName) byName = await this.store.ruleNameMap();
        let read = 0, total = 0, partial = false;
        for (let page = 1; ; page++) {
          const res = await this.client.readIncidentAlerts(inc.id, page, ALERT_PAGE);
          const data = Array.isArray(res?.data) ? res.data : [];
          total = typeof res?.total === 'number' ? res.total : read + data.length + (data.length >= ALERT_PAGE ? 1 : 0);
          read += data.length;
          for (const a of data) {
            const l = alertRuleLink(a) ?? alertNameLink(a, byName);
            if (!l) continue;
            if (l.criteriaState === 'unavailable' && !this.criteriaWarned) {
              this.criteriaWarned = true;
              this.warn('[rules] the matched criteria of an alert (userDetectionRules) did not decode as base64 JSON: shown as unavailable on the Rules page (logged once per process)');
            }
            found.push(l);
          }
          if (data.length < ALERT_PAGE || read >= total) break;
          if (page >= ALERT_MAX_PAGES) { partial = true; break; }
        }
        const links = aggregateLinks(found);
        linked += links.length ? 1 : 0;
        if (this.leaseLost) throw new RulesLaneLostError();
        await this.store.saveIncidentLinks(inc.id, inc.lastUpdated ?? '', links, read, total, partial, this.now(), this.owner);
        reads++;
      }
      const filtered = await this.filterScan(windowStart);
      const pruned = await this.store.pruneIncidents(windowStart, this.owner);
      const left = await this.store.countPending(windowStart);
      const at = this.now();
      if (reads || pruned || lane.linksState !== 'ok') {
        this.log(`[rules] incident links: ${pages} incident page(s), alerts of ${reads} incident(s) read, ${linked} with custom-rule alerts${filtered === null ? '' : `, per-rule incident filter read for ${filtered} rule(s)`}${pruned ? `, ${pruned} incident(s) left the ${this.windowDays}-day window` : ''}${left && this.alertReads > 0 ? `; ${left} still to read (next run in ${BACKLOG_MS / 1000} s)` : ''}${complete ? '' : `; the window holds more than ${this.maxPages} page(s) of incidents: only the newest are scanned`}`);
      }
      return {
        ...base, linksState: 'ok', linksMessage: null, linksOkAt: iso(at), linksError: null, linksFailures: 0,
        // A backlog of alert reads continues in a minute (with alert reads off nothing would ever clear it)
        linksNextAt: left > 0 && this.alertReads > 0 ? iso(at + BACKLOG_MS) : null, linksMs: at - t0, linksPages: pages, linksAlertReads: reads, linksComplete: complete, linksOldest: oldest,
      };
    } catch (e) {
      if (e instanceof RulesLaneLostError) throw e;
      const at = this.now();
      if (noSession(e)) {
        const message = 'Waiting for a console session (the lane never logs in itself)';
        this.quietState(lane.linksState, 'waiting_session', message, 'incident links');
        return { ...base, linksState: 'waiting_session', linksMessage: message, linksNextAt: iso(at + WAIT_MS), linksPages: pages, linksAlertReads: reads };
      }
      const failures = lane.linksFailures + 1;
      const wait = this.backoff(failures);
      const error = redactForLog(errMsg(e)).slice(0, 600);
      this.error(`[rules] incident link scan failed (${failures} in a row, next try in ${Math.round(wait / 1000)} s; ${reads} incident(s) read before, kept): ${error}`);
      return { ...base, linksState: 'failing', linksError: error, linksFailures: failures, linksNextAt: iso(at + wait), linksMs: at - t0, linksPages: pages, linksAlertReads: reads };
    }
  }

  /**
   * The console's per-rule incident filter (RULES_INCIDENT_RULE_FILTER): null when off. Errors are logged once per
   * distinct message and end this part only (the alert links of the run are kept).
   */
  private async filterScan(windowStart: number): Promise<number | null> {
    const prop = this.ruleFilter;
    const read = this.client.readIncidentsWhere?.bind(this.client);
    if (!prop || !read) return null;
    const ids = await this.store.rulesForFilter(FILTER_RULES_PER_RUN, this.now() - this.intervalMs);
    let done = 0;
    for (const ruleId of ids) {
      if (!this.filterAnnounced) {
        this.filterAnnounced = true;
        this.log(`[rules] per-rule incident filter on (RULES_INCIDENT_RULE_FILTER): UnifiedIncidents.readRecords with filter {"property":${JSON.stringify(prop)},"value":["<rule id>"]}, every status and type, e.g. value ${JSON.stringify([ruleId])}`);
      }
      try {
        const found: string[] = [];
        let complete = false;
        for (let page = 1; page <= FILTER_MAX_PAGES; page++) {
          if (this.leaseLost) throw new RulesLaneLostError();
          const res = await read({ property: prop, value: [ruleId] }, page, INCIDENT_PAGE);
          if (!res || !Array.isArray(res.data)) throw new Error('the per-rule incident read answered without a data array');
          const data = res.data;
          const metas = data.map(incidentMeta).filter((m): m is RuleIncidentMeta => m !== null && m.updatedMs >= windowStart);
          await this.store.upsertIncidents(metas, this.owner);
          found.push(...metas.map(m => m.id));
          const total = typeof res.total === 'number' ? res.total : null;
          if (data.length < INCIDENT_PAGE || (total !== null && page * INCIDENT_PAGE >= total)) { complete = true; break; }
        }
        // Stopped at the page cap: keep the earlier links it did not reach (only a complete read replaces them)
        await this.store.saveFilterLinks(ruleId, found, this.now(), complete, this.owner);
        done++;
        this.filterLastError = null;
      } catch (e) {
        if (noSession(e) || e instanceof RulesLaneLostError) throw e;
        const msg = redactForLog(errMsg(e)).slice(0, 400);
        if (msg !== this.filterLastError) {
          this.filterLastError = msg;
          this.error(`[rules] per-rule incident filter (RULES_INCIDENT_RULE_FILTER=${prop}) failed, links from the alerts only this run: ${msg}`);
        }
        break;
      }
    }
    return done;
  }

  // ---------------------------------------------------------------- scheduler

  async tick(): Promise<void> {
    if (this.closed) return;
    await this.store.tickLane(iso(this.now()));
    const lane = await this.store.getLane();
    const due = rulesNextDue(lane, this.intervalMs, this.now());
    if (due.next > this.now()) return;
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
        if (this.tickFailures) {
          this.log(`[rules] lane ticks work again after ${this.tickFailures} failure(s)`);
          this.tickFailures = 0;
        }
      } catch (e) {
        // A broken database fails every tick: the first failure, then a reminder at most every 10 minutes
        this.tickFailures++;
        const now = this.now();
        if (this.tickFailures === 1 || now - this.tickLoggedAt >= 600_000) {
          this.tickLoggedAt = now;
          this.error(`[rules] lane tick failed (${this.tickFailures} in a row; repeated at most every 10 min): ${redactForLog(errMsg(e))}`);
        }
      }
      if (this.stopped) return;
      this.timer = setTimeout(() => { this.loop = loop(); }, TICK_MS);
      this.timer.unref?.();
    };
    this.loop = loop();
    this.log(`[rules] background read of the custom detection rules started (source ${this.source}, every ${this.intervalSec} s; incident links: `
      + `${this.alertReads > 0 ? `last ${this.windowDays} days, at most ${this.maxPages} incident pages and the alerts of ${this.alertReads} incidents per run` : 'off'})`);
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
