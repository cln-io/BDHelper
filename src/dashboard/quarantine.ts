/**
 * Quarantine tab: a thin front end for the console's quarantine (Computers and virtual machines).
 *
 * Everything console-side is the existing, HAR-derived client flow (src/client/edr-client.ts, also
 * behind /api/quarantine): QuarantineEndpoints.readRecords → validateRetrieveAction →
 * retrieveQuarantineFile (the console builds a password-protected archive; the record goes
 * actionStatus 0 → 5 → 7 + archiveSpecifics) → QuarantineFiles.validateRetrievedFile → GET
 * /storage/quarantine/<fileId>. This module adds what the dashboard needs on top: a short list cache
 * (the console only filters by date, so search / host / threat / status filters, sorting and paging run
 * here over the date window), a cheap single-record lookup, and the item shape the UI renders.
 */
import crypto from 'crypto';
import zlib from 'zlib';
import type { Readable } from 'stream';
import { ZipCryptoKeys, crc32 } from '../queue/password-zip.js';
import { redactForLog } from '../server/log-safe.js';
import type { QuarantineFilter, QuarantineListResult, QuarantineRawRecord } from '../types/index.js';

/** What the tab needs from EDRClient (in-process; app.ts binds the real client, the harness a fake). */
export interface QuarantineConsole {
  /** The server's shared session handling (ensureAuthenticated): no login of its own. */
  ensureSession(): Promise<void>;
  listQuarantine(filters: QuarantineFilter): Promise<QuarantineListResult>;
  validateQuarantineRetrieval(endpointId: string): Promise<unknown>;
  retrieveQuarantineFile(records: QuarantineRawRecord[], archiveName: string, archivePassword: string): Promise<{ success: boolean }>;
  validateRetrievedFile(fileId: string): Promise<unknown>;
  openQuarantineArchive(fileId: string): Promise<Readable & { statusCode?: number; headers: Record<string, string | string[] | undefined> }>;
}

/** Console constants (bootstrap.js in the HAR captures: Constants.Quarantine.actionStatusOptions). */
export const ACTION_STATUS: Record<number, string> = {
  0: 'Quarantined',
  1: 'Delete pending',
  2: 'Restore pending',
  3: 'Delete failed',
  4: 'Restore failed',
  5: 'Retrieve pending',
  6: 'Retrieving',
  7: 'Retrieved',
  8: 'Retrieve failed',
  16: 'Save pending',
  17: 'Save failed',
};

/** Status groups of the filter (the console's actionStatus values, grouped). */
export const STATUS_GROUPS: Record<string, number[]> = {
  quarantined: [0],
  retrieving: [5, 6],
  retrieved: [7],
  failed: [3, 4, 8, 17],
  pending: [1, 2, 16],
};

/** Constants.Quarantine module (bootstrap.js): the scan module that quarantined the file. */
export const MODULE_LABEL: Record<number, string> = {
  1: 'On-demand scan',
  2: 'On-access scan',
  3: 'All',
  4: 'Advanced Threat Control',
  5: 'Process (all)',
  6: 'Ransomware remediation',
  7: 'LSASS protection',
  8: 'Network attack defense',
  9: 'Anti-exploit',
  10: 'Sensitive registry protection',
};

/** Archives this dashboard asked for start with this name: only for those is the password known. */
export const ARCHIVE_PREFIX = 'bdh-';

export type RetrievalState = 'none' | 'in_progress' | 'ready' | 'foreign' | 'failed' | 'blocked';

export interface QuarantineItem {
  id: string;
  endpointId: string;
  endpointName: string | null;
  endpointIp: string | null;
  protectedEntityId: string | null;
  company: string | null;
  filePath: string;
  fileName: string;
  size: number | null;
  threats: Array<{ name: string; type: number | null }>;
  threatName: string | null;
  actionStatus: number;
  statusGroup: string;
  statusLabel: string;
  module: number | null;
  moduleLabel: string | null;
  /** Console time, no offset ("YYYY-MM-DDTHH:mm:ss"), as the console sends it. */
  quarantinedDate: string;
  canSubmitToSandbox: boolean;
  retrieval: {
    /**
     * none: never retrieved (Retrieve); in_progress: actionStatus 5/6 (the endpoint has to upload it);
     * ready: an archive this dashboard requested is on the console (Download); foreign: an archive made in the
     * console or by another API caller, password unknown (Retrieve again); failed: actionStatus 8 (Retrieve
     * again); blocked: a delete / restore / save is pending or failed on the record.
     */
    state: RetrievalState;
    archiveName: string | null;
    /** Console time, no offset (about 24 h after the archive was built). */
    expiresAt: string | null;
  };
}

export function fileNameOf(filePath: string): string {
  const parts = String(filePath || '').split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || '';
}

function statusGroupOf(s: number): string {
  for (const [g, list] of Object.entries(STATUS_GROUPS)) if (list.includes(s)) return g;
  return 'other';
}

function retrievalOf(r: QuarantineRawRecord): QuarantineItem['retrieval'] {
  const a = r.archiveSpecifics;
  const archiveName = a?.archiveName ?? null;
  const expiresAt = a?.expiresAt ?? null;
  const s = r.actionStatus;
  if (s === 5 || s === 6) return { state: 'in_progress', archiveName, expiresAt };
  if (s === 7 && a?.fileId) {
    return { state: archiveName && archiveName.startsWith(ARCHIVE_PREFIX) ? 'ready' : 'foreign', archiveName, expiresAt };
  }
  if (s === 8) return { state: 'failed', archiveName, expiresAt };
  if (s === 1 || s === 2 || s === 16) return { state: 'blocked', archiveName, expiresAt };
  return { state: 'none', archiveName, expiresAt };
}

/** Console record → the row the tab renders (no archive URL or storage id leaves the server). */
export function toItem(r: QuarantineRawRecord): QuarantineItem {
  const src = r.source || ({} as QuarantineRawRecord['source']);
  const threats = (Array.isArray(r.threats) ? r.threats : r.threats ? [r.threats] : [])
    .filter(t => t && typeof t.name === 'string')
    .map(t => ({ name: t.name, type: typeof t.type === 'number' ? t.type : null }));
  const filePath = typeof src.filePath === 'string' ? src.filePath : '';
  const s = typeof r.actionStatus === 'number' ? r.actionStatus : -1;
  return {
    id: String(r._id),
    endpointId: String(src.endpointId ?? ''),
    endpointName: src.protectedEntity?.name ?? src.protectedEntity?.eps?.name ?? null,
    endpointIp: src.protectedEntity?.ip ?? null,
    protectedEntityId: src.protectedEntity?.eps?.id ?? null,
    company: src.company?.name ?? null,
    filePath,
    fileName: fileNameOf(filePath),
    size: typeof r.size === 'number' ? r.size : null,
    threats,
    threatName: threats[0]?.name ?? null,
    actionStatus: s,
    statusGroup: statusGroupOf(s),
    statusLabel: ACTION_STATUS[s] ?? `Status ${s}`,
    module: typeof r.module === 'number' ? r.module : null,
    moduleLabel: typeof r.module === 'number' ? MODULE_LABEL[r.module] ?? `Module ${r.module}` : null,
    quarantinedDate: String(r.quarantinedDate ?? ''),
    canSubmitToSandbox: r.canSubmitToSandbox === true,
    retrieval: retrievalOf(r),
  };
}

// ---------------------------------------------------------------- date window

export const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
export const DEFAULT_WINDOW_DAYS = 30;
export const MAX_WINDOW_DAYS = 365;
const DAY = 86_400_000;

export function isDay(s: unknown): s is string {
  if (typeof s !== 'string' || !DATE_RE.test(s)) return false;
  const t = Date.parse(`${s}T00:00:00Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === s;
}

function day(t: number): string {
  return new Date(t).toISOString().slice(0, 10);
}

export interface DateWindow { from: string; to: string }

/**
 * from/to (YYYY-MM-DD, console days). Default: the last 30 days up to tomorrow (UTC), as the console UI
 * and the client do (a console clock ahead of UTC still falls inside). Swapped when reversed, capped at 365 days.
 */
export function resolveWindow(from: unknown, to: unknown, now: number = Date.now()): DateWindow {
  let t = isDay(to) ? to : day(now + DAY);
  let f = isDay(from) ? from : day(Date.parse(`${t}T00:00:00Z`) - DEFAULT_WINDOW_DAYS * DAY);
  if (f > t) [f, t] = [t, f];
  const span = (Date.parse(`${t}T00:00:00Z`) - Date.parse(`${f}T00:00:00Z`)) / DAY;
  if (span > MAX_WINDOW_DAYS) f = day(Date.parse(`${t}T00:00:00Z`) - MAX_WINDOW_DAYS * DAY);
  return { from: f, to: t };
}

function consoleRange(w: DateWindow): { min: string; max: string } {
  return { min: `${w.from}T00:00:00`, max: `${w.to}T23:59:59` };
}

// ---------------------------------------------------------------- list, filter, sort, page

export const SORT_KEYS = ['date', 'host', 'file', 'path', 'threat', 'size', 'status'] as const;
export type SortKey = typeof SORT_KEYS[number];

export interface ListQuery {
  window: DateWindow;
  q?: string;
  host?: string;
  threat?: string;
  status?: string;
  sort: SortKey;
  dir: 'asc' | 'desc';
  page: number;
  perPage: number;
}

export interface WindowSnapshot {
  records: QuarantineRawRecord[];
  /** The console's `total` for the window (readRecords answers it; HAR: total 826). */
  consoleTotal: number | null;
  /** More records in the window than QUARANTINE_MAX_PAGES x 100 were fetched. */
  truncated: boolean;
  fetchedAt: string;
  /** When the read began (ms): a change we made after this is newer than the snapshot. */
  startedAt: number;
  /** snapshot: answered from the background copy of the default window (any age); console: read for this request. */
  source?: 'snapshot' | 'console';
  /** A re-read of the background copy is running: a newer answer follows shortly. */
  refreshing?: boolean;
}

/** The stored list without its records (a cheap read). */
export interface QuarantineSnapshotMeta {
  /** The window of the stored list (the last complete pass; the first pass's while it runs). */
  window: DateWindow;
  /** The lane's last good run. */
  fetchedAt: string;
  startedAt: number;
  /** Records stored. */
  records: number;
  consoleTotal: number | null;
  /** The safety bound (QUARANTINE_MAX_RECORDS) was hit: only the newest records are kept. */
  truncated: boolean;
  /** The first pass over the window completed (before that the stored list is partial). */
  complete?: boolean;
}

/** What the lane is reading: the first pass, a full re-pass, or the newest records (head). */
export type SweepKind = 'first' | 'full' | 'head';

/** The quarantine lane's state row (quarantine database): its claim, last runs, backoff, re-read requests and read progress. */
export interface QuarantineLaneState {
  /** Process holding the lane while a run goes on (null: idle). */
  claimOwner: string | null;
  claimedAt: string | null;
  /** Last scheduler tick of a running lane (any process): shows whether the lane runs at all. */
  tickedAt: string | null;
  lastStartedAt: string | null;
  lastFinishedAt: string | null;
  lastOkAt: string | null;
  lastError: string | null;
  lastMs: number | null;
  /** Backoff after failed runs (or the wait for a console session): no run before this. null after a good run. */
  nextRunAt: string | null;
  consecutiveFailures: number;
  /** A page served a stale copy or asked for a refresh (pending while later than lastStartedAt). */
  requestedAt: string | null;
  // ---- incremental read (added fields; the ones above keep their meaning)
  /** The sweep in progress (continued on the next tick), null when none. */
  sweepKind?: SweepKind | null;
  /** When the sweep began (ms): rows not seen since then are gone from the console once a first / full pass completes. */
  sweepStartedMs?: number | null;
  /** The sweep's window (console days). */
  sweepFrom?: string | null;
  sweepTo?: string | null;
  /** quarantinedDate[min] of the sweep's queries (console time). */
  sweepFloor?: string | null;
  /** quarantinedDate[max] of the next query (console time, inclusive): everything newer is read. */
  sweepCursor?: string | null;
  /** Page of the next query (> 1 only while more than a page of records share the cursor's second). */
  sweepPage?: number | null;
  /** The console's total for the sweep's whole window (its first query). */
  sweepTotal?: number | null;
  /** Records the console still has below the cursor (its total for the last query minus the page read). */
  sweepRemaining?: number | null;
  /** When the first pass over the window completed (null: the stored list is still partial). */
  firstCompleteAt?: string | null;
  /** When the last first / full pass completed. */
  lastFullAt?: string | null;
  /** When the last regular run (newest records + status refresh) began. */
  lastRegularAt?: string | null;
  /** The window of the stored list (the last completed pass). */
  windowFrom?: string | null;
  windowTo?: string | null;
  /** The console's total for the window at the last completed pass. */
  consoleTotal?: number | null;
  /** The safety bound (QUARANTINE_MAX_RECORDS) was hit. */
  capHit?: boolean;
  lastNew?: number | null;
  lastUpdated?: number | null;
  lastRemoved?: number | null;
  lastPages?: number | null;
  /** No console session since then: the lane waits for the shared login (it never logs in itself). */
  waitingSince?: string | null;
}

/**
 * Where the stored list and the lane state live (QuarantineStore: its own SQLite file, QUARANTINE_DB_PATH). The lane
 * and the web side only meet here, so the lane can move to a process of its own.
 */
export interface QuarantineSnapshotStore {
  quarantineSnapshotMeta(): Promise<QuarantineSnapshotMeta | null>;
  getQuarantineLane(): Promise<QuarantineLaneState>;
  /** Ask for a re-read (no-op while one is pending). */
  requestQuarantineRefresh(atIso: string): Promise<void>;
  claimQuarantineLane(owner: string, atIso: string, staleBeforeIso: string): Promise<boolean>;
  heartbeatQuarantineLane(owner: string, atIso: string): Promise<boolean>;
  releaseQuarantineLane(owner: string, patch: Partial<Omit<QuarantineLaneState, 'claimOwner' | 'claimedAt' | 'tickedAt' | 'requestedAt'>>): Promise<void>;
  patchQuarantineLane(owner: string | null, patch: Partial<QuarantineLaneState>, release?: boolean): Promise<void>;
  tickQuarantineLane(atIso: string): Promise<void>;
  upsertQuarantineRecords(records: QuarantineRawRecord[], readMs: number): Promise<{ inserted: number; updated: number }>;
  applyFreshQuarantineRecord(r: QuarantineRawRecord, atMs: number): Promise<boolean>;
  deleteUnseenQuarantine(sinceMs: number, day?: string): Promise<number>;
  deleteQuarantineBefore(fromDay: string): Promise<number>;
  trimQuarantine(max: number): Promise<number>;
  countQuarantine(w?: DateWindow): Promise<number>;
  countQuarantineSeenSince(sinceMs: number): Promise<number>;
  quarantineSpan(): Promise<{ newest: string | null; oldest: string | null }>;
  changeableQuarantineDays(beforeDay: string, limit: number): Promise<string[]>;
  listQuarantineRecords(q: ListQuery): Promise<{ rows: QuarantineRawRecord[]; total: number }>;
  quarantineFacets(w: DateWindow, max?: number): Promise<{ hosts: string[]; threats: string[] }>;
}

/** Snapshot mode (on while the quarantine lane is enabled): the default window is served from the stored list. */
export interface SnapshotModeOptions {
  store: QuarantineSnapshotStore;
  /** A list whose last good run is older than this is served as is and a re-read is requested from the lane. */
  staleAfterMs: number;
}

/** A claim not re-stamped for this long is free again (a process that died mid-run). */
export const LANE_CLAIM_STALE_MS = 5 * 60_000;
/** A re-read requested this recently counts as on its way (the lane picks requests up on its 15 s tick). */
const REQUEST_PENDING_MS = 30_000;

/** Is a run going on (a live claim), or a re-read requested moments ago and not started yet? */
export function laneBusy(l: QuarantineLaneState, now: number): boolean {
  const claimed = l.claimOwner !== null && l.claimedAt !== null && now - Date.parse(l.claimedAt) < LANE_CLAIM_STALE_MS;
  if (claimed) return true;
  if (!l.requestedAt) return false;
  const req = Date.parse(l.requestedAt);
  const pending = !l.lastStartedAt || req > Date.parse(l.lastStartedAt);
  return pending && now - req < REQUEST_PENDING_MS;
}

/** What GET /dashboard/api/quarantine says about the list it answered from. */
export interface ListWindowInfo {
  from: string;
  to: string;
  /** Records in the window held by the list answered from (stored, or read for this request). */
  records: number;
  consoleTotal: number | null;
  /** Only part of the window: the safety bound QUARANTINE_MAX_RECORDS (stored list) or the page cap of an on-demand read. */
  truncated: boolean;
  fetchedAt: string;
  source: 'snapshot' | 'console';
  refreshing: boolean;
  /** The list holds the whole window (false while the lane's first pass is still reading it). */
  complete: boolean;
  /** The first pass is still reading: more records follow (ask again shortly). */
  loading: boolean;
  /** About how many records the window holds (the console's total; null when it reports none). */
  expected: number | null;
  /** Records the lane stored so far (the whole default window). */
  stored: number | null;
}

export interface ListAnswer {
  rows: QuarantineItem[];
  total: number;
  facets: { hosts: string[]; threats: string[] };
  window: ListWindowInfo;
}
function sortValue(it: QuarantineItem, key: SortKey): string | number {
  switch (key) {
    case 'date': return it.quarantinedDate;
    case 'host': return (it.endpointName || '').toLowerCase();
    case 'file': return it.fileName.toLowerCase();
    case 'path': return it.filePath.toLowerCase();
    case 'threat': return (it.threatName || '').toLowerCase();
    case 'size': return it.size ?? -1;
    case 'status': return it.statusLabel;
  }
}

/** Filter, sort and page the items of one window (pure). */
export function queryItems(items: QuarantineItem[], q: ListQuery): { rows: QuarantineItem[]; total: number } {
  const text = (q.q || '').toLowerCase();
  const host = (q.host || '').toLowerCase();
  const threat = (q.threat || '').toLowerCase();
  const group = q.status && STATUS_GROUPS[q.status] ? q.status : '';
  const hit = items.filter(it => {
    if (host && (it.endpointName || '').toLowerCase() !== host) return false;
    if (threat && !it.threats.some(t => t.name.toLowerCase() === threat)) return false;
    if (group && it.statusGroup !== group) return false;
    if (text) {
      const hay = [it.fileName, it.filePath, it.endpointName, it.endpointIp, ...it.threats.map(t => t.name)].join('\n').toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  });
  const sign = q.dir === 'asc' ? 1 : -1;
  hit.sort((a, b) => {
    const x = sortValue(a, q.sort), y = sortValue(b, q.sort);
    if (x < y) return -sign;
    if (x > y) return sign;
    // ties: newest first, then id (a stable order across pages)
    if (a.quarantinedDate !== b.quarantinedDate) return a.quarantinedDate < b.quarantinedDate ? 1 : -1;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  const start = (q.page - 1) * q.perPage;
  return { rows: hit.slice(start, start + q.perPage), total: hit.length };
}

/** Distinct hosts and threats of a window (most frequent first, at most `max` each), for the filter suggestions. */
export function facets(items: QuarantineItem[], max = 200): { hosts: string[]; threats: string[] } {
  const count = (vals: string[]) => {
    const m = new Map<string, number>();
    for (const v of vals) if (v) m.set(v, (m.get(v) ?? 0) + 1);
    return [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, max).map(([k]) => k);
  };
  return {
    hosts: count(items.map(i => i.endpointName || '')),
    threats: count(items.flatMap(i => i.threats.map(t => t.name))),
  };
}

// ---------------------------------------------------------------- the service

export interface QuarantineServiceOptions {
  /** List cache per date window (default QUARANTINE_CACHE_MS, else 60 s). */
  cacheMs?: number;
  /** Fresh single-record lookups are shared for this long (default 15 s, the page's poll interval): one read per item, not per tab. */
  itemCacheMs?: number;
  /** readRecords pages (100 records each) an on-demand window read takes at most (default QUARANTINE_MAX_PAGES, else 20). */
  maxPages?: number;
  /** A forced list refresh (?refresh=1) per window at most this often (default 20 s). */
  minRefreshMs?: number;
  now?: () => number;
}

function envInt(name: string, def: number, min: number, env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env[name]);
  return Number.isFinite(n) && n >= min && env[name] !== '' && env[name] !== undefined ? Math.floor(n) : def;
}

/**
 * QUARANTINE_MAX_PAGES (default 20 pages of 100): the lane's console page budget per run (a longer read goes on at
 * the next 15 s tick), and the page cap of an on-demand read of a window outside the stored list.
 */
export function quarantineMaxPages(env: NodeJS.ProcessEnv = process.env): number {
  return envInt('QUARANTINE_MAX_PAGES', 20, 1, env);
}

export const DEFAULT_QUARANTINE_MAX_RECORDS = 50_000;

/** QUARANTINE_MAX_RECORDS (default 50,000, at least 100): safety bound of the stored list (the newest are kept beyond it). */
export function quarantineMaxRecords(env: NodeJS.ProcessEnv = process.env): number {
  return envInt('QUARANTINE_MAX_RECORDS', DEFAULT_QUARANTINE_MAX_RECORDS, 100, env);
}

export const DEFAULT_QUARANTINE_FULL_PASS_SEC = 6 * 3600;

/**
 * QUARANTINE_FULL_PASS_SEC (default 21600 = 6 h; at least 600): how often the lane reads the whole window again (to
 * drop records deleted or restored in the console). 0 = never after the first pass.
 */
export function quarantineFullPassSec(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.QUARANTINE_FULL_PASS_SEC ?? '').trim();
  if (raw === '') return DEFAULT_QUARANTINE_FULL_PASS_SEC;
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_QUARANTINE_FULL_PASS_SEC;
  if (n <= 0) return 0;
  return Math.max(Math.floor(n), 600);
}

/**
 * Every record of a date window: sequential readRecords pages of 100, newest first, at most `maxPages`
 * (truncated beyond). The shared session handling first (no login of its own). For windows read on demand.
 */
export async function readQuarantineWindow(client: Pick<QuarantineConsole, 'ensureSession' | 'listQuarantine'>, w: DateWindow, maxPages: number, now: () => number = Date.now): Promise<WindowSnapshot> {
  const startedAt = now();
  await client.ensureSession();
  const range = consoleRange(w);
  const records: QuarantineRawRecord[] = [];
  let consoleTotal: number | null = null;
  let truncated = false;
  const limit = 100;
  for (let page = 1; ; page++) {
    const res = await client.listQuarantine({ page, limit, quarantinedDateMin: range.min, quarantinedDateMax: range.max, sort: 'quarantinedDate', dir: 'DESC' });
    if (typeof res.total === 'number') consoleTotal = res.total;
    records.push(...res.data.filter(r => r && typeof r._id === 'string'));
    const done = res.data.length < limit || (consoleTotal !== null && records.length >= consoleTotal);
    if (done) break;
    if (page >= maxPages) { truncated = true; break; }
  }
  return { records, consoleTotal, truncated, fetchedAt: new Date(now()).toISOString(), startedAt };
}

interface CacheEntry { at: number; promise: Promise<WindowSnapshot>; value?: WindowSnapshot }

/** Hard caps of the in-memory maps (oldest entries go first, fresh or not). */
const MAX_WINDOWS = 16;
const MAX_ITEMS = 500;

function capMap<V>(m: Map<string, V>, max: number): void {
  while (m.size > max) {
    const oldest = m.keys().next();
    if (oldest.done) break;
    m.delete(oldest.value);
  }
}

/** The day of a console time ("2026-11-17T10:00:00" → "2026-11-17"; "" when none). */
function dayOf(s: string | null | undefined): string {
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(s ?? '');
  return m ? m[1] : '';
}

/**
 * The Quarantine tab's list. With the lane on (snapshot mode), the default window and every window inside it are
 * answered from the stored list in SQL (filters, sort, page, facets in the quarantine database), at once and
 * however old; the answer says when the lane's first pass is still reading the window. Other windows are read
 * from the console on demand (sequential readRecords pages, newest first) and kept for a short time; concurrent
 * callers share one read. Fresh single-record reads (the polled item, a retrieval) win over the stored row and
 * the cached copy of that record, so the list shows the newer status.
 */
export class QuarantineService {
  private readonly cache = new Map<string, CacheEntry>();
  private readonly items = new Map<string, { at: number; promise: Promise<QuarantineRawRecord | null> }>();
  private readonly overrides = new Map<string, { at: number; record: QuarantineRawRecord }>();
  private readonly cacheMs: number;
  private readonly itemCacheMs: number;
  private readonly maxPages: number;
  private readonly minRefreshMs: number;
  private readonly now: () => number;

  constructor(private readonly client: QuarantineConsole, opts: QuarantineServiceOptions = {}) {
    this.cacheMs = opts.cacheMs ?? envInt('QUARANTINE_CACHE_MS', 60_000, 0);
    this.itemCacheMs = opts.itemCacheMs ?? 15_000; // = the page's poll interval: tabs following one record share a read
    this.maxPages = opts.maxPages ?? quarantineMaxPages();
    this.minRefreshMs = opts.minRefreshMs ?? 20_000;
    this.now = opts.now ?? Date.now;
  }

  get pageLimit(): number { return this.maxPages; }

  // ------------------------------------------------ the stored list of the default window (snapshot mode)

  private snapStore: QuarantineSnapshotStore | null = null;
  private staleAfterMs = 0;

  /**
   * Serve the default window (and every window inside it) from the list the background lane keeps in the
   * quarantine database (QUARANTINE_DB_PATH). Everything goes through `store`: the lane may run in this process or another one.
   */
  useSnapshot(opts: SnapshotModeOptions | null): void {
    this.snapStore = opts ? opts.store : null;
    this.staleAfterMs = opts ? opts.staleAfterMs : 0;
  }

  get snapshotMode(): boolean { return this.snapStore !== null; }

  /**
   * One page of window `q.window`. From the stored list when the lane keeps one (or has begun its first pass) and the
   * window lies inside the default window; otherwise from the console (on demand, cached). `refresh` asks the lane
   * for a re-read (stored list) or re-reads the window (on demand, at most every minRefreshMs).
   */
  async list(q: ListQuery, refresh = false): Promise<ListAnswer> {
    const fromStore = await this.listFromStore(q, refresh);
    if (fromStore) return fromStore;
    const snap = await this.window(q.window, refresh);
    const items = snap.records.map(toItem);
    const { rows, total } = queryItems(items, q);
    return {
      rows, total, facets: facets(items),
      window: {
        from: q.window.from, to: q.window.to, records: items.length, consoleTotal: snap.consoleTotal, truncated: snap.truncated, fetchedAt: snap.fetchedAt,
        source: 'console', refreshing: false, complete: !snap.truncated, loading: false, expected: snap.consoleTotal, stored: null,
      },
    };
  }

  private async listFromStore(q: ListQuery, refresh: boolean): Promise<ListAnswer | null> {
    const store = this.snapStore;
    if (!store) return null;
    const w = q.window;
    const def = resolveWindow(null, null, this.now());
    if (!(w.from >= def.from && w.to <= def.to)) return null;
    let lane: QuarantineLaneState;
    let stored: number;
    try {
      [lane, stored] = await Promise.all([store.getQuarantineLane(), store.countQuarantine()]);
    } catch (e) {
      // The list database is unusable: answer from the console as without the lane
      console.error(`[quarantine] stored list unreadable, reading the console for this request: ${redactForLog(e)}`);
      return null;
    }
    // Nothing stored and no pass begun (the lane has not run yet, e.g. before the first console session): on demand
    if (stored === 0 && !lane.firstCompleteAt && !lane.sweepKind) return null;
    const now = this.now();
    try {
      const okAt = lane.lastOkAt ? Date.parse(lane.lastOkAt) : NaN;
      const stale = !(now - okAt < this.staleAfterMs);
      if (refresh || stale) await store.requestQuarantineRefresh(new Date(now).toISOString());
      if (refresh || stale) lane = await store.getQuarantineLane();
    } catch (e) {
      console.error(`[quarantine] could not ask the background lane for a re-read: ${redactForLog(e)}`);
    }
    try {
      const [page, f, inWindow, span] = await Promise.all([
        store.listQuarantineRecords(q), store.quarantineFacets(w), store.countQuarantine(w), lane.capHit ? store.quarantineSpan() : Promise.resolve(null),
      ]);
      const complete = lane.firstCompleteAt !== null && lane.firstCompleteAt !== undefined;
      // During the first pass everything newer than the cursor is stored: a window after the cursor's day is whole
      const cursorDay = dayOf(lane.sweepKind === 'first' ? lane.sweepCursor : null);
      const loading = !complete && !(cursorDay !== '' && w.from > cursorDay);
      const whole = w.from === def.from && w.to === def.to;
      const expected = !complete
        ? (lane.sweepKind === 'first' && typeof lane.sweepRemaining === 'number' ? stored + lane.sweepRemaining : lane.sweepTotal ?? null)
        : lane.consoleTotal ?? null;
      const oldestDay = dayOf(span?.oldest ?? null);
      const truncated = lane.capHit === true && (oldestDay === '' || w.from <= oldestDay);
      const rows = page.rows.map(r => toItem(this.withOverride(r)));
      return {
        rows, total: page.total, facets: f,
        window: {
          from: w.from, to: w.to, records: inWindow,
          consoleTotal: whole && complete ? lane.consoleTotal ?? null : null,
          truncated,
          fetchedAt: lane.lastOkAt ?? lane.lastStartedAt ?? new Date(now).toISOString(),
          source: 'snapshot',
          refreshing: laneBusy(lane, now) || loading,
          complete: complete || !loading,
          loading,
          expected: whole ? (expected !== null ? Math.max(expected, stored) : null) : null,
          stored,
        },
      };
    } catch (e) {
      console.error(`[quarantine] stored list unreadable, reading the console for this request: ${redactForLog(e)}`);
      return null;
    }
  }

  /** Fresh copies that could not be written to the stored list (shown from memory for cacheMs instead). */
  private readonly unsaved = new Set<string>();

  /** A row of the stored list, unless a fresh copy of it could not be written to the store (then the copy in memory). */
  private withOverride(r: QuarantineRawRecord): QuarantineRawRecord {
    if (!this.unsaved.has(r._id)) return r;
    const o = this.overrides.get(r._id);
    return o && this.now() - o.at < this.cacheMs ? o.record : r;
  }

  /** Every record of the window, read from the console (cached; `refresh` re-reads unless the cached copy is younger than minRefreshMs). */
  async window(w: DateWindow, refresh = false): Promise<WindowSnapshot> {
    const key = `${w.from}|${w.to}`;
    const hit = this.cache.get(key);
    const age = hit ? this.now() - hit.at : Infinity;
    if (hit && (age < (refresh ? this.minRefreshMs : this.cacheMs))) return this.applyOverrides(await hit.promise);
    const promise = this.read(w);
    const entry: CacheEntry = { at: this.now(), promise };
    this.cache.delete(key); // re-inserted last: capMap drops the least recently read windows first
    this.cache.set(key, entry);
    promise.then(v => { entry.value = v; }, () => { if (this.cache.get(key) === entry) this.cache.delete(key); }); // a failure is not cached
    capMap(this.cache, MAX_WINDOWS);
    return this.applyOverrides(await promise);
  }

  private read(w: DateWindow): Promise<WindowSnapshot> {
    return readQuarantineWindow(this.client, w, this.maxPages, this.now);
  }

  private applyOverrides(s: WindowSnapshot): WindowSnapshot {
    if (this.overrides.size === 0) return s;
    // A change made while the read was running is newer than what the read returned
    const records = s.records.map(r => {
      const o = this.overrides.get(r._id);
      return o && o.at >= s.startedAt ? o.record : r;
    });
    return { ...s, records };
  }

  /** Keep a fresh copy: in memory (on-demand windows) and in the stored list (it wins over the row read before it). */
  private async remember(r: QuarantineRawRecord): Promise<void> {
    const at = this.now();
    this.overrides.delete(r._id);
    this.overrides.set(r._id, { at, record: r });
    capMap(this.overrides, MAX_ITEMS);
    if (!this.snapStore) return;
    try {
      await this.snapStore.applyFreshQuarantineRecord(r, at);
      this.unsaved.delete(r._id);
    } catch (e) {
      this.unsaved.add(r._id);
      if (this.unsaved.size > MAX_ITEMS) this.unsaved.delete(this.unsaved.values().next().value as string);
      console.error(`[quarantine] could not keep a fresh record in the quarantine database (the list shows it from memory for ${Math.round(this.cacheMs / 1000)} s): ${redactForLog(e)}`);
    }
  }

  /** The record from a cached window, without a console call (null when no fresh window has it). */
  cached(id: string): QuarantineRawRecord | null {
    const o = this.overrides.get(id);
    if (o && this.now() - o.at < this.cacheMs) return o.record;
    for (const e of this.cache.values()) {
      if (!e.value || this.now() - e.at >= this.cacheMs) continue; // settled, fresh snapshots only
      const r = e.value.records.find(x => x._id === id);
      if (r) return r;
    }
    return null;
  }

  /**
   * A fresh copy of one record. There is no id filter in readRecords (HAR), so it reads a window: around
   * `dayHint` (the record's quarantine day, ±1 day: usually one call) when given, else the default 30 days.
   * Shared for itemCacheMs, so polling tabs cost one read per item.
   */
  async lookup(id: string, dayHint?: string | null, fallback?: DateWindow): Promise<QuarantineRawRecord | null> {
    const hit = this.items.get(id);
    if (hit && this.now() - hit.at < this.itemCacheMs) return hit.promise;
    const promise = this.readOne(id, dayHint ?? null, fallback);
    const entry = { at: this.now(), promise };
    this.items.delete(id);
    this.items.set(id, entry);
    promise.catch(() => { if (this.items.get(id) === entry) this.items.delete(id); });
    capMap(this.items, MAX_ITEMS);
    return promise;
  }

  /** Forget the shared single-record read (after a retrieval the next poll must ask the console). */
  forget(id: string): void {
    this.items.delete(id);
  }

  private async readOne(id: string, dayHint: string | null, fallback?: DateWindow): Promise<QuarantineRawRecord | null> {
    let w: DateWindow;
    if (isDay(dayHint)) {
      const t = Date.parse(`${dayHint}T00:00:00Z`);
      w = { from: day(t - DAY), to: day(t + DAY) };
    } else {
      w = fallback ?? resolveWindow(null, null, this.now());
    }
    const snap = await this.read(w);
    const r = snap.records.find(x => x._id === id) ?? null;
    if (r) await this.remember(r);
    return r;
  }

  /** Mark a record as just changed by us (retrieval sent): the list shows it until the console says otherwise. */
  async noteChanged(r: QuarantineRawRecord): Promise<void> {
    await this.remember(r);
    this.forget(r._id);
  }
}

// ---------------------------------------------------------------- archive checks

export interface ZipCheck {
  /** Every entry is proven to be encrypted with the password. */
  ok: boolean;
  /** Why not (logged when the archive is wrapped). */
  reason: string;
  entries: number;
}

const LOCAL_SIG = 0x04034b50;
const CENTRAL_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;
const DESCRIPTOR_SIG = 0x08074b50;
/** Uncompressed bytes a check inflates at most (larger archives are wrapped instead). */
const MAX_CHECK_BYTES = 1024 * 1024 * 1024;

/** The WinZip AES extra field (0x9901): key strength 1/2/3 = AES-128/192/256. */
function aesStrength(extra: Buffer): number | null {
  for (let p = 0; p + 4 <= extra.length;) {
    const id = extra.readUInt16LE(p), len = extra.readUInt16LE(p + 2);
    if (p + 4 + len > extra.length) return null;
    if (id === 0x9901 && len >= 7 && extra.toString('latin1', p + 6, p + 8) === 'AE') {
      const s = extra[p + 8];
      return s >= 1 && s <= 3 ? s : null;
    }
    p += 4 + len;
  }
  return null;
}

/**
 * Proves that `zip` only holds entries encrypted with `password`, so it can be served as the console built
 * it. Strict on purpose: the end record must close the file exactly (single disk, no Zip64), the central
 * directory must end at the end record, every local header must match its directory entry (flags, method,
 * name), entries must not overlap or leave unaccounted bytes, and each entry must OPEN with the password:
 * ZipCrypto entries are decrypted, inflated and their CRC-32 checked; WinZip AES entries must match the
 * password verifier and the HMAC-SHA1 authentication code over their ciphertext. Anything else (an entry
 * without encryption, a directory entry, another method, a different password, a malformed or ambiguous
 * archive) is not ok: the caller wraps the bytes in its own password ZIP then.
 */
export function verifyPasswordZip(zip: Buffer, password: string): ZipCheck {
  const fail = (reason: string): ZipCheck => ({ ok: false, reason, entries: 0 });
  if (!password) return fail('no password to check against');
  if (zip.length < 22 || zip.readUInt32LE(0) !== LOCAL_SIG) return fail('not a ZIP');
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    if (zip.readUInt32LE(i) === EOCD_SIG && i + 22 + zip.readUInt16LE(i + 20) === zip.length) { eocd = i; break; }
  }
  if (eocd < 0) return fail('no end-of-directory record closing the file');
  const disk = zip.readUInt16LE(eocd + 4), cdDisk = zip.readUInt16LE(eocd + 6);
  const onDisk = zip.readUInt16LE(eocd + 8), entries = zip.readUInt16LE(eocd + 10);
  const cdSize = zip.readUInt32LE(eocd + 12), cdOffset = zip.readUInt32LE(eocd + 16);
  if (disk !== 0 || cdDisk !== 0 || onDisk !== entries) return fail('multi-disk archive');
  if (entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) return fail('Zip64 archive');
  if (entries === 0) return fail('no entries');
  if (cdOffset + cdSize !== eocd) return fail('central directory does not end at the end record');

  const pwd = Buffer.from(password, 'utf8');
  const ranges: Array<[number, number]> = [];
  let p = cdOffset;
  let inflated = 0;
  for (let n = 0; n < entries; n++) {
    if (p + 46 > eocd || zip.readUInt32LE(p) !== CENTRAL_SIG) return fail(`directory entry ${n + 1} is malformed`);
    const flags = zip.readUInt16LE(p + 8), method = zip.readUInt16LE(p + 10), modTime = zip.readUInt16LE(p + 12);
    const crc = zip.readUInt32LE(p + 16), csize = zip.readUInt32LE(p + 20), usize = zip.readUInt32LE(p + 24);
    const nameLen = zip.readUInt16LE(p + 28), extraLen = zip.readUInt16LE(p + 30), commentLen = zip.readUInt16LE(p + 32);
    const local = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLen);
    const extra = zip.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
    p += 46 + nameLen + extraLen + commentLen;
    if (p > eocd) return fail(`directory entry ${n + 1} runs past the directory`);
    if (csize === 0xffffffff || usize === 0xffffffff || local === 0xffffffff) return fail('Zip64 entry');
    if ((flags & 0x0001) === 0) return fail(`entry ${n + 1} is not encrypted`);
    if (flags & 0x0040) return fail(`entry ${n + 1} uses PKWARE strong encryption (not verifiable)`);
    if (local + 30 > cdOffset || zip.readUInt32LE(local) !== LOCAL_SIG) return fail(`entry ${n + 1}: no local header at its offset`);
    const lFlags = zip.readUInt16LE(local + 6), lMethod = zip.readUInt16LE(local + 8);
    const lNameLen = zip.readUInt16LE(local + 26), lExtraLen = zip.readUInt16LE(local + 28);
    if (lFlags !== flags || lMethod !== method) return fail(`entry ${n + 1}: local header differs from the directory`);
    if (!zip.subarray(local + 30, local + 30 + lNameLen).equals(name)) return fail(`entry ${n + 1}: local name differs from the directory`);
    const start = local + 30 + lNameLen + lExtraLen;
    let end = start + csize;
    if (end > cdOffset) return fail(`entry ${n + 1} runs into the directory`);
    if (flags & 0x0008) { // data descriptor after the data: [signature] crc csize usize
      const sig = end + 16 <= cdOffset && zip.readUInt32LE(end) === DESCRIPTOR_SIG ? 4 : 0;
      if (end + sig + 12 > cdOffset || zip.readUInt32LE(end + sig) !== crc || zip.readUInt32LE(end + sig + 4) !== csize) return fail(`entry ${n + 1}: data descriptor does not match`);
      end += sig + 12;
    }
    ranges.push([local, end]);
    const data = zip.subarray(start, start + csize);

    if (method === 99) {
      const strength = aesStrength(extra);
      if (strength === null) return fail(`entry ${n + 1}: AES entry without a valid AES extra field`);
      const keyLen = 8 + strength * 8, saltLen = 4 + strength * 4;
      if (data.length < saltLen + 2 + 10) return fail(`entry ${n + 1}: AES data too short`);
      const salt = data.subarray(0, saltLen);
      const keys = crypto.pbkdf2Sync(pwd, salt, 1000, 2 * keyLen + 2, 'sha1');
      if (!keys.subarray(2 * keyLen).equals(data.subarray(saltLen, saltLen + 2))) return fail(`entry ${n + 1} does not open with the password`);
      const cipher = data.subarray(saltLen + 2, data.length - 10);
      const mac = crypto.createHmac('sha1', keys.subarray(keyLen, 2 * keyLen)).update(cipher).digest().subarray(0, 10);
      if (!crypto.timingSafeEqual(mac, data.subarray(data.length - 10))) return fail(`entry ${n + 1}: AES authentication code does not match`);
      continue;
    }
    if (method !== 0 && method !== 8) return fail(`entry ${n + 1}: compression method ${method} not verifiable`);
    if (data.length < 12) return fail(`entry ${n + 1}: encrypted data too short`);
    inflated += usize;
    if (inflated > MAX_CHECK_BYTES) return fail('too large to verify');
    const plain = new ZipCryptoKeys(pwd).decrypt(Buffer.from(data));
    const check = flags & 0x0008 ? (modTime >>> 8) & 0xff : crc >>> 24;
    if (plain[11] !== check) return fail(`entry ${n + 1} does not open with the password`);
    let content: Buffer;
    try {
      content = method === 8 ? zlib.inflateRawSync(plain.subarray(12), { maxOutputLength: Math.max(usize, 1) }) : plain.subarray(12);
    } catch {
      return fail(`entry ${n + 1} does not inflate after decryption (wrong password?)`);
    }
    if (content.length !== usize || crc32(content) !== crc) return fail(`entry ${n + 1}: CRC-32 does not match after decryption`);
  }
  if (p !== eocd) return fail('bytes between the directory entries and the end record');
  ranges.sort((a, b) => a[0] - b[0]);
  let at = 0;
  for (const [s, e] of ranges) {
    if (s !== at) return fail(s < at ? 'entries overlap' : 'unaccounted bytes between entries');
    at = e;
  }
  if (at !== cdOffset) return fail('unaccounted bytes before the directory');
  return { ok: true, reason: 'ok', entries };
}

/** ASCII download name: "<host>_<file>.quarantine.zip" (letters, digits, . _ - only; at most 120 characters). */
export function archiveDownloadName(item: Pick<QuarantineItem, 'endpointName' | 'fileName' | 'id'>): string {
  const clean = (s: string) => s.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+/, '').replace(/_+/g, '_');
  const base = [clean(item.endpointName || ''), clean(item.fileName || '')].filter(Boolean).join('_') || `quarantine-${item.id}`;
  return `${base.slice(0, 96)}.quarantine.zip`;
}

/** Name of the archive the console builds for us (no ".zip": the console appends it). */
export function newArchiveName(now: number = Date.now(), rand: () => string = () => Math.random().toString(36).slice(2, 6)): string {
  const ts = new Date(now).toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
  return `${ARCHIVE_PREFIX}${ts}-${rand().replace(/[^a-z0-9]/gi, '').slice(0, 4) || 'x'}`;
}
