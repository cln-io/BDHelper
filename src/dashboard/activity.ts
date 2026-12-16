/**
 * Console activity (page /dashboard/console-activity, navbar Console activity): what the GravityZone console's own users do, as the
 * console's Accounts > User Activity page shows it. There is no official API for it: this reads the console's web
 * calls (HAR audit_logs_download): Logs.readRecords on CloudEndpoints/model, and for remote-shell sessions
 * RemoteShellAudit.fileExists + POST Download/model/RemoteShellAudit/downloadLog (a ZIP with the transcript).
 *
 * This module holds the pure parts: configuration, console time handling (created has no offset: wall time in the
 * presence last-sync zone, default UTC, like the hostname index reads lastSync), the row shape stored in
 * activity.db, the windowed reader (the console refuses result sets that are too large:
 * LogsQueryResultExceedsLimitException, so reads go by time window and a refused window is halved) and the
 * session-log ZIP checks. The lane is activity-sync.ts, the database activity-store.ts, the API activity-routes.ts.
 */
import zlib from 'zlib';
import crypto from 'crypto';
import type { Readable } from 'stream';
import type { ActivityFilter, ActivityListResult, ActivityRawRecord } from '../types/index.js';
import { LOGS_LIMIT_EXCEPTION, isLogsLimitExceeded } from '../client/edr-client.js';
import { lastSyncZone, parseConsoleTime, readPresenceConfig, zoneOffsetMs } from '../inventory/presence.js';
import { INCIDENT_STATUS, activityActionLabel, activityModelLabel } from './activity-labels.js';
import { databasePath } from '../server/data-dir.js';

export const DAY_MS = 86_400_000;

// ---------------------------------------------------------------- configuration

function intEnv(raw: string | undefined, def: number, min: number, max: number, zeroOff = false): number {
  const s = (raw ?? '').trim();
  if (s === '') return def;
  const n = Number(s);
  if (!Number.isFinite(n)) return def;
  if (zeroOff && n <= 0) return 0;
  return Math.min(Math.max(Math.floor(n), min), max);
}

/** ACTIVITY_SYNC_INTERVAL_SEC: default 300; 0 (or below) = the feature is off; otherwise 30 s to a day. */
export function readActivitySyncInterval(env: NodeJS.ProcessEnv = process.env): number {
  return intEnv(env.ACTIVITY_SYNC_INTERVAL_SEC, 300, 30, 86_400, true);
}

/** ACTIVITY_BACKFILL_DAYS: how far back the first run reads (default 30, 1 to 365). */
export function readActivityBackfillDays(env: NodeJS.ProcessEnv = process.env): number {
  return intEnv(env.ACTIVITY_BACKFILL_DAYS, 30, 1, 365);
}

/**
 * ACTIVITY_RETENTION_DAYS: rows (and session logs) kept this long; default 0 = kept forever (the full-history read
 * keeps what it fetched). Builds up to 8ab36a6 defaulted to 365: a deployment that never set it now keeps everything
 * (nothing it holds is lost: those rows are all younger than a year). A positive value still prunes (1 to 3650).
 */
export function readActivityRetentionDays(env: NodeJS.ProcessEnv = process.env): number {
  return intEnv(env.ACTIVITY_RETENTION_DAYS, 0, 1, 3650, true);
}

/** ACTIVITY_FULL_HISTORY: after the regular backfill, read the console's whole history once, backwards (default true). */
export function readActivityFullHistory(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.ACTIVITY_FULL_HISTORY ?? '').trim().toLowerCase() !== 'false';
}

/** ACTIVITY_HISTORY_EMPTY_DAYS: without a known start, the full-history read stops after this many days of nothing (default 730, 30 to 3650). */
export function readActivityHistoryEmptyDays(env: NodeJS.ProcessEnv = process.env): number {
  return intEnv(env.ACTIVITY_HISTORY_EMPTY_DAYS, 730, 30, 3650);
}

/** ACTIVITY_HISTORY_FLOOR: a console day (YYYY-MM-DD) the full-history read never goes below; null = none (an invalid value is ignored, with a warning). */
export function readActivityHistoryFloor(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = (env.ACTIVITY_HISTORY_FLOOR ?? '').trim();
  if (!raw) return null;
  const m = /^(\d{4}-\d{2}-\d{2})(?:T.*)?$/.exec(raw);
  const d = m ? m[1] : '';
  const t = Date.parse(`${d}T00:00:00Z`);
  if (!d || !Number.isFinite(t) || new Date(t).toISOString().slice(0, 10) !== d) {
    console.warn(`[activity] ACTIVITY_HISTORY_FLOOR=${raw.slice(0, 40)} is not a date (YYYY-MM-DD): no floor`);
    return null;
  }
  return d;
}

/** ACTIVITY_SESSION_LOGS: prefetch remote-shell session logs in the lane (default true). */
export function readActivitySessionLogs(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.ACTIVITY_SESSION_LOGS ?? '').trim().toLowerCase() !== 'false';
}

/** ACTIVITY_DB_PATH, else DATA_DIR/activity.db (:memory: under NODE_ENV=test). */
export function readActivityDbPath(env: NodeJS.ProcessEnv = process.env): string {
  return databasePath('ACTIVITY_DB_PATH', env);
}

let zoneCache: { zone: string | null } | null = null;
/** Zone of the console's offset-less times: the hostname index's (PRESENCE_LASTSYNC_TIMEZONE, else PRESENCE_TIMEZONE, default UTC). */
export function consoleZone(): string | null {
  if (!zoneCache) zoneCache = { zone: lastSyncZone(readPresenceConfig()) };
  return zoneCache.zone;
}

// ---------------------------------------------------------------- console time

const pad = (n: number, w = 2): string => String(Math.abs(n)).padStart(w, '0');

/** Wall time of `ms` in `zone` (null = process zone) without offset: "2026-11-16T09:41:07". */
export function wallTime(ms: number, zone: string | null): string {
  const off = zone ? zoneOffsetMs(ms, zone) : -new Date(ms).getTimezoneOffset() * 60_000;
  return new Date(Math.floor(ms / 1000) * 1000 + off).toISOString().slice(0, 19);
}

/** created[min]/[max] value as the console UI sends it: wall time with the zone's offset ("2026-11-10T00:00:00+01:00"). */
export function consoleFilterTime(ms: number, zone: string | null): string {
  const off = zone ? zoneOffsetMs(ms, zone) : -new Date(ms).getTimezoneOffset() * 60_000;
  const min = Math.round(off / 60_000);
  return `${wallTime(ms, zone)}${min < 0 ? '-' : '+'}${pad(Math.floor(Math.abs(min) / 60))}:${pad(Math.abs(min) % 60)}`;
}

/** A console time (offset-less = wall time in `zone`) as epoch ms, null when unparseable. */
export function consoleTimeMs(raw: unknown, zone: string | null): number | null {
  return parseConsoleTime(raw, zone);
}

// ---------------------------------------------------------------- stored row

export interface ActivityTarget { id: string | null; name: string | null; model: number | null; type: number | null }

/** One record as activity.db keeps it: indexed columns plus the raw user / targets / details JSON. */
export interface ActivityRow {
  id: string;
  created: string;
  createdMs: number;
  userName: string | null;
  userEmail: string | null;
  userIp: string | null;
  roleName: string | null;
  recordSource: number | null;
  model: number | null;
  action: number | null;
  targetName: string | null;
  targets: ActivityTarget[];
  details: Record<string, unknown> | null;
  user: Record<string, unknown> | null;
  streamId: string | null;
  /** Lower-cased text the search box matches (names, IP, labels, endpoint, file names). */
  search: string;
}

const s = (v: unknown, max = 512): string | null => (typeof v === 'string' && v.trim() !== '' ? v.slice(0, max) : null);
const n = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

function flatStrings(v: unknown, out: string[], depth = 0): void {
  if (out.length > 60 || depth > 4) return;
  if (typeof v === 'string') { if (v.length <= 300) out.push(v); return; }
  if (Array.isArray(v)) { for (const x of v.slice(0, 20)) flatStrings(x, out, depth + 1); return; }
  if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { if (!/metadata|idpProxyMetadata|certificate/i.test(k)) flatStrings(x, out, depth + 1); }
}

/** Console record → stored row; null when it has no usable id or time. */
export function toActivityRow(r: ActivityRawRecord, zone: string | null): ActivityRow | null {
  if (!r || typeof r._id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(r._id)) return null;
  const created = s(r.created, 40);
  const createdMs = consoleTimeMs(created, zone);
  if (!created || createdMs === null) return null;
  const u = r.user && typeof r.user === 'object' ? r.user : null;
  const targets: ActivityTarget[] = (Array.isArray(r.targets) ? r.targets : []).slice(0, 50).filter(t => t && typeof t === 'object')
    .map(t => ({ id: s(t.id, 64), name: s(t.name), model: n(t.model), type: n(t.type) }));
  const details = r.details && typeof r.details === 'object' && !Array.isArray(r.details) ? r.details as Record<string, unknown> : null;
  const streamId = s(details?.streamId, 128);
  const model = n(r.model), action = n(r.action);
  const texts: string[] = [];
  flatStrings(details, texts);
  const search = [u?.userName, u?.email, u?.ip, u?.role?.name, ...targets.map(t => t.name), activityModelLabel(model), activityActionLabel(action), ...texts]
    .filter((x): x is string => typeof x === 'string' && x !== '').join('\n').toLowerCase().slice(0, 4000);
  return {
    id: r._id, created, createdMs,
    userName: s(u?.userName, 256), userEmail: s(u?.email, 256), userIp: s(u?.ip, 64), roleName: s(u?.role?.name, 256),
    recordSource: n(r.recordSource), model, action,
    targetName: targets.map(t => t.name).filter(Boolean).join(', ').slice(0, 512) || null,
    targets, details, user: u as Record<string, unknown> | null, streamId, search,
  };
}

/** A short, readable line of a record's details (the table's Details column); '' when there is nothing to say. */
export function summarizeDetails(model: number | null, action: number | null, d: Record<string, unknown> | null): string {
  if (!d) return '';
  const parts: string[] = [];
  if (typeof d.endpointName === 'string') parts.push(`Endpoint ${d.endpointName}`);
  if (typeof d.started === 'string' && typeof d.ended === 'string') {
    const a = Date.parse(`${d.started}Z`), b = Date.parse(`${d.ended}Z`);
    if (Number.isFinite(a) && Number.isFinite(b) && b >= a) parts.push(fmtDuration(b - a));
  }
  const dl = Array.isArray(d.downloadedFiles) ? d.downloadedFiles.length : 0;
  const ul = Array.isArray(d.uploadedFiles) ? d.uploadedFiles.length : 0;
  if (dl) parts.push(`${dl} file${dl === 1 ? '' : 's'} downloaded`);
  if (ul) parts.push(`${ul} file${ul === 1 ? '' : 's'} uploaded`);
  if (typeof d.status === 'number') parts.push(`Status: ${model === 32 ? INCIDENT_STATUS[d.status] ?? `status ${d.status}` : d.status}`);
  if (d.newDevice === true) parts.push('New device');
  const role = d.role && typeof d.role === 'object' ? (d.role as { name?: unknown }).name : undefined;
  if (typeof role === 'string') parts.push(`Role: ${role}`);
  if (Array.isArray(d.items)) {
    const p = d.items.map(i => (i && typeof i === 'object' ? (i as { source?: { filePath?: unknown } }).source?.filePath : undefined)).filter(x => typeof x === 'string');
    if (p.length) parts.push(String(p[0]) + (p.length > 1 ? ` (+${p.length - 1})` : ''));
  }
  if (!parts.length && !('newDevice' in d) && !('status' in d)) {
    const keys = Object.keys(d).filter(k => k !== 'streamId').slice(0, 5);
    if (keys.length) parts.push(`Changed: ${keys.join(', ')}`);
  }
  return parts.join(' · ').slice(0, 300);
}

export function fmtDuration(ms: number): string {
  const sec = Math.round(ms / 1000);
  if (sec < 60) return `${sec} s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m} min ${sec % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

// ---------------------------------------------------------------- remote-shell sessions

export interface SessionFile { path: string | null; name: string | null }

/** A remote-shell session as built from its "Session Started" / "Session Ended" records (model 96, actions 96 / 97). */
export interface SessionPatch {
  streamId: string;
  userName: string | null;
  userIp: string | null;
  shellUser: string | null;
  endpointName: string | null;
  started: string | null;
  startedMs: number | null;
  ended: string | null;
  endedMs: number | null;
  uploaded: SessionFile[] | null;
  downloaded: SessionFile[] | null;
  recordId: string;
}

function files(v: unknown): SessionFile[] | null {
  if (!Array.isArray(v)) return null;
  return v.slice(0, 500).filter(f => f && typeof f === 'object').map(f => ({ path: s((f as { path?: unknown }).path, 1024), name: s((f as { name?: unknown }).name, 512) }));
}

/** The session part of a record (any record with details.streamId; the remote-shell model in the capture). */
export function sessionPatch(row: ActivityRow, zone: string | null): SessionPatch | null {
  if (!row.streamId || !row.details) return null;
  const d = row.details;
  const started = s(d.started, 40), ended = s(d.ended, 40);
  return {
    streamId: row.streamId, userName: row.userName, userIp: row.userIp, shellUser: s(d.userName, 256), endpointName: s(d.endpointName, 512),
    started, startedMs: consoleTimeMs(started, zone), ended, endedMs: consoleTimeMs(ended, zone),
    uploaded: files(d.uploadedFiles), downloaded: files(d.downloadedFiles), recordId: row.id,
  };
}

// ---------------------------------------------------------------- windowed reader

/** What the lane needs from the console (EDRClient with noLogin in production, a fake in tests and the harness). */
export interface ActivityConsole {
  /** A console session exists (the lane never logs in itself; it waits for the shared login). */
  hasSession(): boolean;
  /** opts.expectExceptions: the console exceptions the reader handles (LogsQueryResultExceedsLimitException: it halves the window). */
  listActivity(f: ActivityFilter, opts?: { expectExceptions?: readonly string[] }): Promise<ActivityListResult>;
  remoteShellAuditExists(streamId: string): Promise<boolean>;
  openRemoteShellAuditLog(streamId: string): Promise<Readable & { statusCode?: number; headers?: Record<string, string | string[] | undefined> }>;
}

export interface RangeReadOptions {
  zone: string | null;
  /** Console pages this read may spend. */
  maxPages: number;
  pageSize?: number;
  /** A refused window is halved down to this span; a refused window of this span is skipped (default 1 s). */
  minSpanMs?: number;
  /** Go on with a window a previous read stopped in (its bounds and the page to read next). */
  resume?: ResumePoint | null;
}

/** Where a read stopped inside a window: the next read asks the same window from this page on. */
export interface ResumePoint { from: number; to: number; page: number }

export interface RangeReadResult {
  rows: ActivityRawRecord[];
  pages: number;
  /** Everything with created before this instant has been read (ms). */
  completeThroughMs: number;
  /** The whole range was read. */
  done: boolean;
  /** Set when !done: the window and page to go on with. */
  resume: ResumePoint | null;
  /** Windows the console refused as too large (and that were halved). */
  splits: number;
  /** 1 s windows the console refused even so (skipped: their records cannot be read this way). */
  skipped: Array<{ from: number; to: number }>;
}

/**
 * Read [fromMs, toMs) in time order: windows oldest first, each paged created ASC (records written meanwhile are
 * appended at the end, so pages already read do not shift). A window the console refuses as too large is split in
 * two halves; a refused window of minSpanMs (1 s) is skipped and reported (it could never be read: failing the whole
 * lane on it would block every later record). When the page budget is spent inside a window, `resume` names that
 * window and the page to read next (one page early, so a record removed meanwhile cannot make the read skip one;
 * duplicates are dropped on _id), and completeThroughMs stays at that window's start.
 */
export async function readActivityRange(c: Pick<ActivityConsole, 'listActivity'>, fromMs: number, toMs: number, o: RangeReadOptions): Promise<RangeReadResult> {
  const limit = o.pageSize ?? 100;
  const minSpan = Math.max(o.minSpanMs ?? 1000, 1000);
  const sec = (ms: number, up: boolean): number => (up ? Math.ceil(ms / 1000) : Math.floor(ms / 1000)) * 1000;
  const queue: Array<{ from: number; to: number; page: number }> = [];
  const r0 = o.resume;
  if (r0 && r0.to > r0.from && r0.page >= 1 && r0.to <= sec(toMs, true)) {
    queue.push({ from: r0.from, to: r0.to, page: r0.page });
    if (r0.to < toMs) queue.push({ from: r0.to, to: sec(toMs, true), page: 1 });
  } else {
    queue.push({ from: sec(fromMs, false), to: sec(toMs, true), page: 1 });
  }
  const rows: ActivityRawRecord[] = [];
  const skipped: Array<{ from: number; to: number }> = [];
  let pages = 0, splits = 0;
  let complete = queue[0].from;
  while (queue.length) {
    const w = queue[0];
    if (w.to <= w.from) { queue.shift(); complete = Math.max(complete, w.to); continue; }
    let page = w.page;
    let split = false;
    for (;;) {
      if (pages >= o.maxPages) {
        return { rows, pages, completeThroughMs: complete, done: false, resume: { from: w.from, to: w.to, page: Math.max(1, page - 1) }, splits, skipped };
      }
      pages++;
      let res: ActivityListResult;
      try {
        res = await c.listActivity({
          createdMin: consoleFilterTime(w.from, o.zone), createdMax: consoleFilterTime(w.to - 1000, o.zone), page, limit, dir: 'ASC',
        }, { expectExceptions: [LOGS_LIMIT_EXCEPTION] }); // handled below (the window is halved): not an error
      } catch (e) {
        if (!isLogsLimitExceeded(e)) throw e;
        if (w.to - w.from <= minSpan) {
          skipped.push({ from: w.from, to: w.to });
          queue.shift();
          complete = Math.max(complete, w.to);
          split = true;
          break;
        }
        const mid = w.from + Math.floor((w.to - w.from) / 2000) * 1000;
        queue.splice(0, 1, { from: w.from, to: mid, page: 1 }, { from: mid, to: w.to, page: 1 });
        splits++;
        split = true;
        break;
      }
      rows.push(...res.data);
      const total = typeof res.total === 'number' ? res.total : null;
      if (res.data.length < limit || (total !== null && page * limit >= total) || page >= 10_000) break;
      page++;
    }
    if (split) continue;
    queue.shift();
    complete = Math.max(complete, w.to);
  }
  return { rows, pages, completeThroughMs: complete, done: true, resume: null, splits, skipped };
}

// ---------------------------------------------------------------- adaptive single windows

/** Rows a window should hold: about three pages, well below the console's refusal threshold (above 675 in the capture). */
export const TARGET_WINDOW_ROWS = 300;
/** Consecutive answered windows after which the span may grow past the last refused one again. */
export const WINDOW_CEILING_RUNS = 3;

/**
 * The window size of a reader, kept in activity.db across runs (activity_lane): its span, the last span the console
 * refused (a ceiling while the density stays high), answered windows since then, and the largest row count the
 * console answered (a lower bound of its result limit).
 */
export interface WindowSizer { spanMs: number; ceilingMs: number | null; okStreak: number; maxOkRows: number; refusedStreak?: number }

export function newSizer(spanMs: number): WindowSizer {
  return { spanMs, ceilingMs: null, okStreak: 0, maxOkRows: 0, refusedStreak: 0 };
}

/**
 * The next window span after an answer. Refused: half (a quarter, then an eighth when refused again in a row), and the
 * refused span becomes the ceiling. Answered with `rows` (the
 * console's total for the window): sized so the next window holds about TARGET_WINDOW_ROWS at the same density
 * (between a quarter and double; empty = double), kept below the ceiling until WINDOW_CEILING_RUNS windows in a row
 * were answered. Whole seconds within [minMs, maxMs].
 */
export function nextSizer(s: WindowSizer, rows: number | null, minMs: number, maxMs: number): WindowSizer {
  const clamp = (ms: number): number => Math.min(Math.max(Math.round(ms / 1000) * 1000, minMs), maxMs);
  if (rows === null) {
    // Refused again right after a refusal: the density jumped; shrink faster (a half, then a quarter, then an eighth)
    const streak = (s.refusedStreak ?? 0) + 1;
    return { spanMs: clamp(s.spanMs / 2 ** Math.min(streak, 3)), ceilingMs: s.spanMs, okStreak: 0, maxOkRows: s.maxOkRows, refusedStreak: streak };
  }
  const factor = rows <= 0 ? 2 : Math.min(2, Math.max(0.25, TARGET_WINDOW_ROWS / rows));
  const okStreak = s.okStreak + 1;
  const ceilingMs = okStreak >= WINDOW_CEILING_RUNS ? null : s.ceilingMs;
  let span = s.spanMs * factor;
  if (ceilingMs !== null) span = Math.min(span, ceilingMs * 0.75);
  return { spanMs: clamp(span), ceilingMs, okStreak, maxOkRows: Math.max(s.maxOkRows, rows), refusedStreak: 0 };
}

export interface WindowReadResult {
  rows: ActivityRawRecord[];
  /** Console calls made (answered pages and the refused call). */
  calls: number;
  /** The console refused the window as too large (LogsQueryResultExceedsLimitException). */
  refused: boolean;
  /** Every page of the window was read. */
  done: boolean;
  /** Page to read next when not done (one early, see readActivityRange). */
  nextPage: number;
  /** The console's total for the window (from any answered page). */
  total: number | null;
}

/**
 * One window [fromMs, toMs), pages created ASC from startPage, at most maxCalls calls; no splitting: a refusal is
 * returned (the caller resizes and asks again, remembering the size).
 */
export async function readWindow(c: Pick<ActivityConsole, 'listActivity'>, fromMs: number, toMs: number, startPage: number, maxCalls: number,
  o: { zone: string | null; pageSize?: number }): Promise<WindowReadResult> {
  const limit = o.pageSize ?? 100;
  const rows: ActivityRawRecord[] = [];
  let calls = 0, page = Math.max(1, startPage), total: number | null = null;
  while (calls < maxCalls) {
    calls++;
    let res: ActivityListResult;
    try {
      res = await c.listActivity({ createdMin: consoleFilterTime(fromMs, o.zone), createdMax: consoleFilterTime(toMs - 1000, o.zone), page, limit, dir: 'ASC' },
        { expectExceptions: [LOGS_LIMIT_EXCEPTION] }); // the caller resizes the window: not an error
    } catch (e) {
      if (!isLogsLimitExceeded(e)) throw e;
      return { rows, calls, refused: true, done: false, nextPage: page, total };
    }
    rows.push(...res.data);
    if (typeof res.total === 'number') total = res.total;
    if (res.data.length < limit || (total !== null && page * limit >= total) || page >= 10_000) return { rows, calls, refused: false, done: true, nextPage: page, total };
    page++;
  }
  return { rows, calls, refused: false, done: false, nextPage: Math.max(1, page - 1), total };
}

// ---------------------------------------------------------------- session log ZIP

export const SESSION_ZIP_MAX_BYTES = 4 * 1024 * 1024;
export const SESSION_TEXT_MAX_BYTES = 16 * 1024 * 1024;
const SESSION_ZIP_MAX_ENTRIES = 4;

export interface TranscriptZip { entryName: string; text: string; textBytes: number; sha256: string; zipBytes: number }

/**
 * Check the console's session log ZIP (capture: one deflated .txt entry, not encrypted, 0.4-3 KB) and extract the
 * transcript. Rejects: not a ZIP, more than a few entries, no text entry, encryption, Zip64 / multi-disk, sizes above
 * the caps (declared AND actual: inflate is capped, so a ZIP bomb stops at the cap), a CRC mismatch.
 */
export function verifyTranscriptZip(zip: Buffer): TranscriptZip {
  if (zip.length < 22) throw new Error('not a ZIP (too short)');
  if (zip.length > SESSION_ZIP_MAX_BYTES) throw new Error(`ZIP larger than ${SESSION_ZIP_MAX_BYTES} bytes`);
  if (zip.readUInt32LE(0) !== 0x04034b50) throw new Error('not a ZIP');
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 65_535); i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('ZIP end record missing');
  const disk = zip.readUInt16LE(eocd + 4), cdDisk = zip.readUInt16LE(eocd + 6);
  const count = zip.readUInt16LE(eocd + 10);
  const cdSize = zip.readUInt32LE(eocd + 12), cdOff = zip.readUInt32LE(eocd + 16);
  if (disk !== 0 || cdDisk !== 0 || count === 0xffff || cdOff === 0xffffffff) throw new Error('multi-disk or Zip64 ZIP');
  if (count === 0) throw new Error('empty ZIP');
  if (count > SESSION_ZIP_MAX_ENTRIES) throw new Error(`ZIP with ${count} entries (at most ${SESSION_ZIP_MAX_ENTRIES})`);
  if (cdOff + cdSize > eocd) throw new Error('ZIP central directory out of range');
  let p = cdOff;
  let chosen: { name: string; method: number; csize: number; usize: number; crc: number; local: number } | null = null;
  for (let i = 0; i < count; i++) {
    if (p + 46 > eocd || zip.readUInt32LE(p) !== 0x02014b50) throw new Error('ZIP central directory damaged');
    const flags = zip.readUInt16LE(p + 8), method = zip.readUInt16LE(p + 10), crc = zip.readUInt32LE(p + 16);
    const csize = zip.readUInt32LE(p + 20), usize = zip.readUInt32LE(p + 24);
    const nl = zip.readUInt16LE(p + 28), xl = zip.readUInt16LE(p + 30), cl = zip.readUInt16LE(p + 32), local = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nl).toString('utf8');
    p += 46 + nl + xl + cl;
    if (flags & 1) throw new Error('encrypted ZIP entry');
    if (csize === 0xffffffff || usize === 0xffffffff) throw new Error('Zip64 entry');
    if (usize > SESSION_TEXT_MAX_BYTES) throw new Error(`entry larger than ${SESSION_TEXT_MAX_BYTES} bytes`);
    if (method !== 0 && method !== 8) throw new Error(`unsupported compression method ${method}`);
    if (name.endsWith('/')) continue;
    if (!chosen && /\.(txt|log)$/i.test(name)) chosen = { name, method, csize, usize, crc, local };
  }
  if (!chosen) throw new Error('no text entry in the ZIP');
  const lh = chosen.local;
  if (lh + 30 > zip.length || zip.readUInt32LE(lh) !== 0x04034b50) throw new Error('ZIP local header damaged');
  const start = lh + 30 + zip.readUInt16LE(lh + 26) + zip.readUInt16LE(lh + 28);
  if (start + chosen.csize > zip.length) throw new Error('ZIP entry out of range');
  const data = zip.subarray(start, start + chosen.csize);
  let text: Buffer;
  try {
    text = chosen.method === 0 ? Buffer.from(data) : zlib.inflateRawSync(data, { maxOutputLength: SESSION_TEXT_MAX_BYTES });
  } catch (e) {
    throw new Error(`ZIP entry does not inflate (${e instanceof Error ? e.message.slice(0, 80) : 'error'})`);
  }
  if (text.length !== chosen.usize) throw new Error('ZIP entry size mismatch');
  if (crc32(text) !== chosen.crc) throw new Error('ZIP entry CRC mismatch');
  return {
    entryName: chosen.name.replace(/[^\w.@-]/g, '_').slice(-200), text: text.toString('utf8'), textBytes: text.length,
    sha256: crypto.createHash('sha256').update(zip).digest('hex'), zipBytes: zip.length,
  };
}

let CRC_TABLE: Uint32Array | null = null;
function crc32(buf: Buffer): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRC_TABLE[i] = c >>> 0; }
  }
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Terminal transcript → plain text: ANSI / VT escape sequences removed (CSI incl. private modes, OSC up to BEL or ST,
 * other ESC sequences), carriage returns resolved per line (the last overwrite wins, as a terminal shows it),
 * backspaces applied, the remaining control characters dropped (tab and newline kept).
 */
export function stripAnsi(raw: string): string {
  /* eslint-disable no-control-regex -- terminal escape sequences are control characters by definition */
  const noEsc = raw
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')   // OSC (window title) … BEL / ST
    .replace(/\x1b[P^_][^\x1b]*(?:\x1b\\)/g, '')         // DCS / PM / APC … ST
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')              // CSI
    .replace(/\x9b[0-?]*[ -/]*[@-~]/g, '')                // 8-bit CSI
    .replace(/\x1b[ -/]*[0-~]/g, '');                     // other ESC sequences
  /* eslint-enable no-control-regex */
  return noEsc.split('\n').map(line => {
    const segs = line.replace(/\r+$/, '').split('\r');
    let out = '';
    for (const seg of segs) {
      let cur = '';
      for (const ch of seg) { if (ch === '\b') cur = cur.slice(0, -1); else cur += ch; }
      out = cur.length >= out.length ? cur : cur + out.slice(cur.length);
    }
    // eslint-disable-next-line no-control-regex
    return out.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
  }).join('\n');
}
