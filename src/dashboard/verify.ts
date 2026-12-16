/**
 * Verification report (GET /dashboard/api/verify, the Status page's "Verification report" card): after a deploy,
 * ONE read-only answer to "do the recent features work on the live system?", meant to be pasted to someone else.
 *
 * Passive by construction: it reports what the running process already knows (stored lane state, counters, last
 * errors, file facts). It never logs in, never sends a console request, never probes the session (the Status page's
 * session probe is NOT used: only the stored boot-login / login-block state), never starts or retries a lane. The
 * console account locks after a few failed logins; this report can be run as often as anyone likes.
 *
 * Privacy (the output leaves the organisation): no user names, e-mail addresses, IPs, endpoint host names, requested
 * paths, transcript text, tokens, cookies or credentials. Only counts, states, timestamps, durations, sizes, error
 * classes and sanitised messages. Every free text goes through `Scrubber.text` (the process secrets, the personal
 * values the stores hold, and patterns for URLs / e-mails / IPs / paths / host names / quoted strings), and the whole
 * report through `Scrubber.deep` (secrets + personal values) before it is returned. The console host is shown as
 * "configured", never by name.
 */
import fs from 'fs';
import path from 'path';
import { Redactor } from '../diagnostics/redact.js';
import { DATABASE_FILES, dataDir, databasePath, isMemoryPath } from '../server/data-dir.js';
import { consoleSessionFilePath, sessionPersistEnabled } from '../server/console-session-store.js';
import { buildInfo, type BuildInfo } from '../server/build-info.js';
import { errorShape } from '../diagnose/state.js';
import type { LogLine } from '../diagnose/log-ring.js';
import type { StorageStats } from '../queue/storage.js';
import type { MailStatus } from '../notify/mailer.js';
import type { ErrorLogStore } from '../errorlog/store.js';
import type { ConsoleStatusSource, QueueStatusSource } from './status.js';
import type { QueueActivity } from '../queue/job-queue.js';

export const VERIFY_FORMAT = 'bdhelper-verify';
export const VERIFY_VERSION = 1;
export const STATUSES = ['ok', 'warn', 'fail', 'pending', 'off'] as const;
export type VerifyStatus = typeof STATUSES[number];

export type FactValue = string | number | boolean | null | FactValue[] | { [k: string]: FactValue };

export interface VerifyCheck {
  id: string;
  area: string;
  status: VerifyStatus;
  summary: string;
  facts: Record<string, FactValue>;
  /** What to look at; null when ok. */
  hint: string | null;
}

export interface VerifyReport {
  format: typeof VERIFY_FORMAT;
  version: typeof VERIFY_VERSION;
  generatedAt: string;
  verdict: VerifyStatus;
  counts: Record<VerifyStatus, number>;
  checks: VerifyCheck[];
  /** Recent warn/error console lines (ring buffer), scrubbed, oldest first. */
  logs: Array<{ ts: string; level: string; msg: string }>;
}

/** Boot login not recorded this long after start: something is wrong (not just slow). */
export const BOOT_GRACE_MS = 5 * 60_000;
/** A lane may take its first interval plus this before "never succeeded" becomes a failure. */
export const LANE_GRACE_MS = 5 * 60_000;
/** Failed runs in a row from which a lane is `fail` instead of `warn`. */
export const FAIL_STREAK = 3;
export const LOG_LINES = 30;
export const TOP_ERRORS = 5;
/** Free space below this on the data volume: warn. */
export const LOW_DISK_BYTES = 1024 ** 3;

// ---------------------------------------------------------------- sources

export interface VerifySources {
  now?: () => number;
  startedAt?: Date;
  env?: NodeJS.ProcessEnv;
  build?: () => BuildInfo;
  /** Stored console login state only: probeSession / resetLogin are never called. */
  console?: Pick<ConsoleStatusSource, 'baseUrl' | 'isConfigured' | 'loginBlock' | 'bootLogin' | 'lastAuthAt'>;
  /** Login mode of the last login (the client's stored trace), else from BITDEFENDER_PLAINTEXT_LOGIN. */
  loginMode?: () => string | null;
  remoteShell?: () => Record<string, unknown> | null;
  inventory?: () => Promise<unknown>;
  quarantine?: () => Promise<unknown>;
  activity?: () => Promise<unknown>;
  /** Bulk tag editor facts (counts only): {writeEnabled, byState, last: {state, kind, finishedAt, counts} | null, active: {state} | null}. */
  tagWrites?: () => Promise<unknown>;
  queue?: Pick<QueueStatusSource, 'getStats' | 'getWorkerState'> & { getActivity?: () => Promise<QueueActivity> };
  storage?: () => Promise<StorageStats>;
  errorLog?: () => ErrorLogStore | null;
  recorderStats?: () => Record<string, unknown>;
  mail?: () => MailStatus;
  logs?: () => LogLine[];
  /** Secret values to scrub (env + live session). */
  redactor?: () => Redactor;
  /** Personal values the stores hold (requesters, hosts, paths, console users, IPs ...): scrubbed wherever they appear. */
  identities?: () => Promise<string[]>;
  /** Routes / features this build registered (names only). */
  features?: Record<string, boolean>;
}

// ---------------------------------------------------------------- privacy

const MIN_IDENTITY_LEN = 3;
/** Token separators for the personal-value lookup (paths and addresses are caught by the patterns first). */
const TOKEN_RE = /[^\s,;:()"'`[\]{}<>=|]+/g;
/** A value that contains a token separator (the token pass would only see its pieces). */
const SPLITS_TOKEN = /[\s,;:()"'`[\]{}<>=|]/;

/**
 * Words never treated as a personal value on their own (part of a display name or a path): they occur in the report's
 * own text, and replacing them would garble it without protecting anyone. A whole value equal to one is still scrubbed.
 */
const COMMON_WORDS = new Set([
  'the', 'and', 'for', 'not', 'yet', 'none', 'with', 'from', 'ext', 'admin', 'user', 'users', 'test', 'data', 'queue', 'mail', 'console',
  'activity', 'quarantine', 'inventory', 'storage', 'error', 'errors', 'build', 'config', 'logs', 'log', 'session', 'shell', 'remote',
  'host', 'hosts', 'file', 'files', 'windows', 'system32', 'program', 'appdata', 'local', 'temp', 'tmp', 'downloads', 'documents',
  'desktop', 'home', 'var', 'opt', 'srv', 'share', 'public', 'default', 'service', 'services', 'dashboard', 'login', 'presence', 'ok',
  'com', 'net', 'org', 'local', 'lan', 'corp', 'internal', 'example', 'invalid',
]);
/**
 * The tag checks' own fixed wording. The console's tag names are personal values (identityValues), so a tag named
 * "tag" or "Unused tag" turned "11 tag(s) of 100 allowed" into "11 <name>(s)". Only these exact phrases are kept:
 * the same word anywhere else (an error message, a host name) is still scrubbed.
 */
const REPORT_PHRASES = /\b\d+ tag\(s\)|\btag (?:writes|editor|operations?|sync)\b|\b\d+ operation\(s\)|\bhost\(s\) tagged\b|\bcatalogue read\b|\[tags\] lines|\bthe Tags page\b/gi;
/** Report fields that hold our own identifiers, never personal data: the last pass leaves them alone. */
const STRUCTURAL_KEYS = new Set(['id', 'area', 'status', 'verdict', 'format', 'level', 'ts', 'generatedAt']);

/** Removes secrets and personal data from texts. */
export class Scrubber {
  private readonly values = new Set<string>();

  constructor(private readonly redactor: Redactor = new Redactor(), identities: Iterable<string> = []) {
    for (const v of identities) this.add(v);
  }

  /**
   * A personal value: the whole value and its words (a display name "Jane Doe" → jane doe, jane, doe; an e-mail →
   * its local part; host.domain.tld → host). A path adds only its profile folder (after Users / home) and its file
   * name: its other folders are common words, and paths in texts are replaced whole by the patterns of `text`.
   */
  add(value: unknown): void {
    if (typeof value !== 'string') return;
    const v = value.trim().toLowerCase();
    if (v.length < MIN_IDENTITY_LEN) return;
    this.values.add(v);
    const word = (w: string | undefined): void => {
      if (!w || w.length < MIN_IDENTITY_LEN || /^\d+$/.test(w) || COMMON_WORDS.has(w)) return;
      this.values.add(w);
      const first = w.split('.')[0];
      if (first !== w && first.length >= MIN_IDENTITY_LEN && !/^\d+$/.test(first) && !COMMON_WORDS.has(first)) this.values.add(first);
    };
    if (/[\\/]/.test(v) && !/^[^\\/\s]+\\[^\\/\s]+$/.test(v)) {
      const segs = v.split(/[\\/]+/).filter(Boolean);
      segs.forEach((s, i) => { if (i > 0 && /^(?:users|home|documents and settings|profiles)$/.test(segs[i - 1])) word(s); });
      word(segs[segs.length - 1]);
      return;
    }
    for (const part of v.split(/[\s\\@,;()[\]]+/)) word(part);
  }

  /** Secrets and known personal values, nothing else (safe on our own facts: database paths, settings). */
  known(s: string): string {
    const out = this.redactor.redactString(s);
    if (this.values.size === 0) return out;
    // the report's own fixed phrases pass through; everything between them is scrubbed
    let res = '';
    let at = 0;
    for (const m of out.matchAll(REPORT_PHRASES)) {
      res += this.knownPart(out.slice(at, m.index)) + m[0];
      at = (m.index ?? 0) + m[0].length;
    }
    return res + this.knownPart(out.slice(at));
  }

  private knownPart(s: string): string {
    let out = s;
    // Values the token pass cannot see whole first (a display name, anything with a separator: on:call, a=b), then token by token
    for (const v of this.values) {
      if (SPLITS_TOKEN.test(v) && out.toLowerCase().includes(v)) out = replaceAllCi(out, v, '<name>');
    }
    return out.replace(TOKEN_RE, tok => {
      const lc = tok.toLowerCase();
      if (this.values.has(lc)) return '<name>';
      const core = lc.replace(/^[.\-_!?*#]+|[.\-_!?*#]+$/g, '');
      if (core && core !== lc && this.values.has(core)) return tok.replace(new RegExp(escapeRe(core), 'i'), '<name>');
      return tok;
    });
  }

  /** A free text (an error message, a log line): patterns for addresses, paths, host names, quoted strings, then `known`. */
  text(input: unknown, max = 300): string {
    let s = String(input ?? '').replace(/\s+/g, ' ').trim();
    if (!s) return '';
    s = this.redactor.redactString(s);
    s = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)]+/gi, '<url>');
    s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>');
    s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '<ip>');
    s = s.replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi, '<ip>');
    s = s.replace(/(?:\b[A-Za-z]:\\|\\\\)[^\s"'<>|]*/g, '<path>');
    s = s.replace(/(?<![\w<>/.:-])(?:\/[^\s/"'<>]+){2,}\/?/g, '<path>');
    s = s.replace(/'[^']{1,200}'|"[^"]{1,200}"|`[^`]{1,200}`/g, '<str>');
    s = s.replace(/\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}[A-Za-z]{2,24}\b/g, '<host>');
    const nameKey = String.raw`\b((?:requested )?by|user(?:name)?|requester|analyst|operator|for user|as user|owner|from)`;
    // the whole token up to a space, comma, semicolon or bracket (on:call, a.peeters and DOMAIN\user are one name)
    const nameTok = String.raw`([^\s,;()]*[A-Za-z][^\s,;()]*)`;
    // key=value / key: value: the value is always a name
    s = s.replace(new RegExp(`${nameKey}(\\s*[=:]\\s*)(?!<)${nameTok}`, 'gi'), (_m, k: string, sep: string) => `${k}${sep}<name>`);
    // key value: a name, unless the next word is a whole short stopword followed by a space or the end ("username or
    // password"); a stopword that only starts the token (a.peeters, an-smith, to.x, in_ops, on:call) is still a name
    s = s.replace(new RegExp(`${nameKey}(\\s+)(?!<|(?:or|and|is|was|not|the|of|to|in|on|for|with|from|a|an)(?=\\s|$))${nameTok}`, 'gi'), (_m, k: string, sep: string) => `${k}${sep}<name>`);
    s = this.known(s);
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  }

  /** Every string of a value through `known` (the last pass over the whole report). */
  deep<T>(v: T): T {
    if (typeof v === 'string') return this.known(v) as unknown as T;
    if (Array.isArray(v)) return v.map(x => this.deep(x)) as unknown as T;
    if (v && typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[k] = STRUCTURAL_KEYS.has(k) && typeof x === 'string' ? x : this.deep(x);
      return out as T;
    }
    return v;
  }
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function replaceAllCi(s: string, needle: string, by: string): string {
  return s.replace(new RegExp(escapeRe(needle), 'gi'), by);
}

// ---------------------------------------------------------------- helpers

const t = (iso: unknown): number | null => {
  if (typeof iso !== 'string' || !iso) return null;
  const n = Date.parse(iso);
  return Number.isFinite(n) ? n : null;
};

export function human(ms: number | null | undefined): string | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return null;
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172_800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86_400)} d`;
}

function bytes(n: number | null | undefined): string | null {
  if (typeof n !== 'number' || !Number.isFinite(n)) return null;
  if (n < 1024) return `${n} B`;
  const u = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const strOrNull = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

function check(id: string, area: string, status: VerifyStatus, summary: string, facts: Record<string, FactValue>, hint: string | null = null): VerifyCheck {
  return { id, area, status, summary, facts, hint: status === 'ok' ? null : hint };
}

async function attempt<T>(fn: (() => Promise<T>) | undefined, onError: (e: unknown) => void): Promise<T | null> {
  if (!fn) return null;
  try {
    return await fn();
  } catch (e) {
    onError(e);
    return null;
  }
}

function sync<T>(fn: (() => T) | undefined): T | null {
  if (!fn) return null;
  try {
    return fn();
  } catch {
    return null;
  }
}

const msgOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** The status of a background lane from its stored facts (quarantine, activity, inventory sweep). */
export function laneStatus(o: {
  enabled: boolean; lastOkAt: string | null; consecutiveFailures: number; lastError: string | null;
  intervalMs: number; sinceMs: number | null; now: number; consoleReady: boolean;
}): { status: VerifyStatus; why: string } {
  if (!o.enabled) return { status: 'off', why: 'off' };
  if (o.consecutiveFailures >= FAIL_STREAK) return { status: 'fail', why: `${o.consecutiveFailures} failed runs in a row` };
  if (!o.lastOkAt) {
    if (!o.consoleReady) return { status: 'pending', why: 'waiting for the first console session' };
    const age = o.sinceMs === null ? 0 : o.now - o.sinceMs;
    if (age <= o.intervalMs + LANE_GRACE_MS) return { status: 'pending', why: `no good run yet (within the first ${human(o.intervalMs + LANE_GRACE_MS)})` };
    return { status: 'fail', why: `no good run ${human(age)} after the start` };
  }
  if (o.consecutiveFailures > 0) return { status: 'warn', why: `${o.consecutiveFailures} failed run(s) since the last good one` };
  return { status: 'ok', why: 'ok' };
}

// ---------------------------------------------------------------- the checks

interface Ctx {
  now: number;
  startedMs: number;
  env: NodeJS.ProcessEnv;
  scrub: Scrubber;
  /** Boot login succeeded: the lanes have been started. */
  consoleReady: boolean;
  /** When the lanes could start (boot login time when it succeeded, else the process start). */
  lanesSinceMs: number;
  notes: string[];
}

function buildCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const raw = sync(src.build) ?? buildInfo(c.env);
  // Build values come from the environment: shown only in their expected shape
  const b = {
    version: shaped(raw.version, /^[0-9A-Za-z.+-]{1,32}$/), gitShort: shaped(raw.gitShort, /^[0-9a-f]{7,40}$/i),
    imageTag: shaped(raw.imageTag, /^[A-Za-z0-9_.-]{1,64}$/), buildDate: shaped(raw.buildDate, /^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/),
    nodeVersion: shaped(raw.nodeVersion, /^v\d+\.\d+\.\d+$/),
  };
  const up = c.now - c.startedMs;
  const facts: Record<string, FactValue> = {
    version: b.version, gitSha: b.gitShort, imageTag: b.imageTag, buildDate: b.buildDate, node: b.nodeVersion,
    startedAt: new Date(c.startedMs).toISOString(), uptime: human(up),
  };
  const summary = `bdhelper ${b.version} git ${b.gitShort ?? 'unknown'}${b.imageTag ? ` image ${b.imageTag}` : ''} on Node ${b.nodeVersion}, up ${human(up)}`;
  if (!b.gitShort) return check('build', 'build', 'warn', summary, facts, 'No BDHELPER_GIT_SHA in the environment: a local build, or the image was built without the build arguments; compare the image digest instead.');
  return check('build', 'build', 'ok', summary, facts);
}

/** The value when it has the expected shape, `unexpected value` when set otherwise, null when unset. */
function shaped(v: string | null | undefined, re: RegExp): string | null {
  if (v === null || v === undefined || v === '') return null;
  return re.test(v) ? v : 'unexpected value';
}

/** DATA_DIR as shown: the image's /app/data or unset (the working directory) by name, anything else only as "custom". */
function dataDirLabel(dir: string): string {
  return dir === '/app/data' || dir === '.' ? dir : 'custom';
}

/**
 * A database path as shown: its file name inside DATA_DIR (`queue.db`), `:memory:`, or `outside DATA_DIR (<file name>)`.
 * Never the full path: a custom location can name a person, a host or the directory layout.
 */
function dbLabel(p: string, absDir: string): string {
  if (isMemoryPath(p)) return ':memory:';
  const rel = path.relative(absDir, path.resolve(p));
  const base = path.basename(p);
  const plainBase = /^[A-Za-z0-9_.-]{1,64}$/.test(base) ? base : 'custom name';
  return !rel.startsWith('..') && !path.isAbsolute(rel) && !rel.includes(path.sep) ? plainBase : `outside DATA_DIR (${plainBase})`;
}

function fileFacts(p: string): { exists: boolean; size: number | null; writable: boolean | null; wal: boolean; walSize: number | null } {
  let exists = false; let size: number | null = null; let writable: boolean | null = null; let wal = false; let walSize: number | null = null;
  try {
    const st = fs.statSync(p);
    exists = true;
    size = st.size;
    try { fs.accessSync(p, fs.constants.W_OK); writable = true; } catch { writable = false; }
  } catch { /* missing */ }
  try {
    const w = fs.statSync(`${p}-wal`);
    wal = true;
    walSize = w.size;
  } catch { /* no WAL file */ }
  return { exists, size, writable, wal, walSize };
}

/** Databases a running service creates whatever the settings (the others follow their feature switch). */
function expectedDatabases(env: NodeJS.ProcessEnv, features: Record<string, boolean>): Set<string> {
  const out = new Set(['queue', 'dashboard', 'errors']);
  if ((env.INVENTORY_ENABLED || 'true').trim().toLowerCase() !== 'false') { out.add('inventory'); out.add('presence'); }
  if (features.quarantineLane) out.add('quarantine');
  if (features.activityLane) out.add('activity');
  if (features.tagWrites) out.add('tags');
  return out;
}

/** console-session.json (live console credentials): present / absent / off / memory only, never its content or size. */
function consoleSessionFileState(env: NodeJS.ProcessEnv): string {
  if (!sessionPersistEnabled(env)) return 'off';
  const p = consoleSessionFilePath(env);
  if (!p) return 'memory only';
  try { fs.statSync(p); return 'present'; } catch { return 'absent'; }
}

function dataCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const dir = dataDir(c.env);
  const absDir = path.resolve(dir);
  let dirExists = false; let dirWritable = false;
  try { dirExists = fs.statSync(absDir).isDirectory(); } catch { /* missing */ }
  try { fs.accessSync(absDir, fs.constants.W_OK); dirWritable = true; } catch { /* not writable */ }
  let freeBytes: number | null = null;
  try {
    const sf = (fs as unknown as { statfsSync?: (p: string) => { bavail: number; bsize: number } }).statfsSync?.(absDir);
    if (sf) freeBytes = Number(sf.bavail) * Number(sf.bsize);
  } catch { /* not available */ }
  const expected = expectedDatabases(c.env, src.features ?? {});
  const dbs: Record<string, FactValue> = {};
  const missing: string[] = []; const outside: string[] = []; const readOnly: string[] = [];
  for (const d of DATABASE_FILES) {
    const p = databasePath(d.variable, c.env);
    if (isMemoryPath(p)) { dbs[d.name] = { file: ':memory:', memory: true }; continue; }
    const abs = path.resolve(p);
    const inside = !path.relative(absDir, abs).startsWith('..') && !path.isAbsolute(path.relative(absDir, abs));
    const f = fileFacts(abs);
    dbs[d.name] = { file: dbLabel(p, absDir), ...(c.env[d.variable]?.trim() ? { setBy: d.variable } : {}), exists: f.exists, size: bytes(f.size), writable: f.writable, insideDataDir: inside, wal: f.wal, ...(f.wal ? { walSize: bytes(f.walSize) } : {}) };
    if (!f.exists && expected.has(d.name)) missing.push(d.name);
    if (!inside) outside.push(d.name);
    if (f.exists && f.writable === false) readOnly.push(d.name);
  }
  const facts: Record<string, FactValue> = { dataDir: dataDirLabel(dir), dataDirExists: dirExists, dataDirWritable: dirWritable, freeSpace: bytes(freeBytes), databases: dbs, consoleSessionFile: consoleSessionFileState(c.env) };
  if (!dirExists || !dirWritable) return check('data', 'data', 'fail', `DATA_DIR ${dataDirLabel(dir)} ${!dirExists ? 'does not exist' : 'is not writable'}`, facts, 'Mount the data volume at DATA_DIR (the image uses /app/data) and make it writable for the service user.');
  if (readOnly.length) return check('data', 'data', 'fail', `database file(s) not writable: ${readOnly.join(', ')}`, facts, 'Fix the owner / mode of those files on the data volume.');
  const prod = c.env.NODE_ENV === 'production';
  if (missing.length || (prod && outside.length) || (freeBytes !== null && freeBytes < LOW_DISK_BYTES)) {
    const parts = [
      missing.length ? `not created yet: ${missing.join(', ')}` : '',
      prod && outside.length ? `outside DATA_DIR: ${outside.join(', ')}` : '',
      freeBytes !== null && freeBytes < LOW_DISK_BYTES ? `only ${bytes(freeBytes)} free` : '',
    ].filter(Boolean);
    return check('data', 'data', 'warn', parts.join('; '), facts,
      outside.length && prod ? 'A database outside DATA_DIR is not on the data volume and is lost with the container: unset its *_DB_PATH or point it into DATA_DIR.'
        : missing.length ? 'A database file appears once its store opens; check the [data] / [<area>] lines at startup for an open error.' : 'Free space on the data volume.');
  }
  const files = Object.values(dbs).filter(x => obj(x)?.exists).length;
  return check('data', 'data', 'ok', `DATA_DIR ${dataDirLabel(dir)}: ${files} database file(s), all inside and writable${freeBytes !== null ? `, ${bytes(freeBytes)} free` : ''}`, facts);
}

function consoleCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const con = src.console;
  const configured = sync(con?.isConfigured) ?? true;
  const block = sync(con?.loginBlock);
  const boot = sync(con?.bootLogin) as (ReturnType<NonNullable<ConsoleStatusSource['bootLogin']>> & { skipped?: boolean; consecutiveRejects?: { count: number; since: string | null; max: number } }) | null;
  const lastAuth = sync(con?.lastAuthAt);
  const mode = sync(src.loginMode) ?? ((c.env.BITDEFENDER_PLAINTEXT_LOGIN || '').trim().toLowerCase() === 'true' ? 'plaintext' : 'encrypted');
  const guard = boot?.consecutiveRejects ?? null;
  const bootState = !boot ? 'not yet' : boot.pending ? 'pending' : boot.skipped ? 'held back' : boot.ok ? 'ok' : 'failed';
  const facts: Record<string, FactValue> = {
    consoleHost: con?.baseUrl ? 'configured' : 'not set',
    credentials: configured ? 'configured' : 'missing',
    loginMode: mode,
    bootLogin: bootState,
    bootLoginAt: boot?.at ?? null,
    bootTrigger: boot?.trigger ?? null,
    backgroundStarted: boot?.backgroundStarted ?? false,
    loginBlocked: !!block,
    ...(block ? { blockedSince: block.since.toISOString(), blockReason: c.scrub.text(block.reason, 200) } : {}),
    ...(boot && !boot.ok && boot.error ? { bootError: c.scrub.text(boot.error, 200) } : {}),
    lastLoginAt: lastAuth ? lastAuth.toISOString() : null,
    restartGuard: guard ? `${guard.count}/${guard.max || 'off'}` : null,
    ...(boot?.via ? { sessionOrigin: boot.via === 'resumed' ? 'resumed' : 'logged in' } : {}),
    ...(typeof boot?.deviceRemembered === 'boolean' ? { deviceRemembered: boot.deviceRemembered ? (boot.deviceStored ? 'yes (stored)' : 'yes') : 'no' } : {}),
  };
  if (!configured) return check('console', 'console session', 'fail', 'console credentials missing', facts, 'Set the console URL / user / password (and the MFA seed) secrets of the stack; nothing that needs the console can run.');
  if (block) return check('console', 'console session', 'fail', 'automatic logins blocked after a rejected login', facts, 'Fix the credentials, then use the administrator login retry once; every further login try counts towards the account lockout.');
  if (boot?.skipped) return check('console', 'console session', 'fail', `boot login held back by the restart guard (${guard ? `${guard.count} rejected logins in a row` : 'rejected logins'})`, facts, 'The account may lock: check the credentials, then retry the login once by hand (or delete login-rejects.json next to the queue database and restart).');
  if (!boot) {
    if (c.now - c.startedMs <= BOOT_GRACE_MS) return check('console', 'console session', 'pending', 'boot login not recorded yet', facts, `The boot login normally finishes within a minute of the start; run again in a few minutes.`);
    return check('console', 'console session', 'fail', `no boot login recorded ${human(c.now - c.startedMs)} after the start`, facts, 'Look for [AUTH] lines in the service log right after the start.');
  }
  if (boot.pending) return check('console', 'console session', 'pending', 'boot login in progress (waiting for the console / 2FA)', facts, 'Run again in a minute; if it stays pending, look at the [AUTH] lines in the service log.');
  if (!boot.ok) return check('console', 'console session', 'fail', 'boot login failed', facts, 'Read bootError and the [AUTH] lines; do not restart in a loop, every restart sends one more login.');
  if (guard && guard.count > 0) return check('console', 'console session', 'warn', `logged in, but ${guard.count} rejected login(s) are on record`, facts, 'The restart guard counter was not reset; it is cleared by the next successful login.');
  return check('console', 'console session', 'ok', `${boot.via === 'resumed' ? 'console session resumed from the data volume (no login sent)' : `boot login ok (${mode})`}, background work ${boot.backgroundStarted ? 'started' : 'not started'}`, facts);
}

function remoteShellCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const rs = sync(src.remoteShell);
  if (!rs) return check('remote-shell', 'console session', 'off', 'no remote-shell readiness source', {});
  const facts: Record<string, FactValue> = {
    checked: rs.checked !== false, ok: typeof rs.ok === 'boolean' ? rs.ok : null, enforced: rs.enforced !== false,
    reason: strOrNull(rs.reason), checkedAt: strOrNull(rs.checkedAt), connectMs: num(rs.connectMs),
    ...(typeof rs.error === 'string' && rs.error ? { error: c.scrub.text(rs.error, 200) } : {}),
  };
  if (rs.checked === false) {
    return check('remote-shell', 'console session', c.consoleReady || c.now - c.startedMs > BOOT_GRACE_MS ? 'warn' : 'pending', 'remote shell not checked yet', facts, 'It is checked after the boot login; it stays unchecked while the console login does not succeed.');
  }
  if (rs.ok === false) {
    return check('remote-shell', 'console session', rs.enforced !== false ? 'fail' : 'warn', `remote shell unavailable (${facts.reason ?? 'unknown'})${rs.enforced !== false ? ', new file requests refused' : ''}`, facts, 'Check the websocket host in the firewall check card and the [shell] lines of the service log.');
  }
  return check('remote-shell', 'console session', 'ok', 'remote shell ready', facts);
}

async function inventoryChecks(src: VerifySources, c: Ctx): Promise<VerifyCheck[]> {
  const raw = await attempt(src.inventory, e => c.notes.push(`inventory status: ${c.scrub.text(msgOf(e))}`));
  const inv = obj(raw);
  if (!inv) return [check('inventory', 'inventory', src.inventory ? 'fail' : 'off', src.inventory ? 'inventory status could not be read' : 'no inventory', {}, 'See the [inventory] lines in the service log.')];
  const cfg = obj(inv.config) ?? {};
  const counts = obj(inv.counts) ?? {};
  const lanes = obj(inv.lanes) ?? {};
  const ep = obj(lanes.endpoints) ?? {};
  const de = obj(lanes.details) ?? {};
  const pr = obj(lanes.presence) ?? {};
  const refreshMs = (num(cfg.refreshMin) ?? 60) * 60_000;
  const laneFacts = (l: Record<string, unknown>): Record<string, FactValue> => ({
    lastOkAt: strOrNull(l.lastOkAt), nextRunAt: strOrNull(l.nextRunAt), running: l.running === true,
    consecutiveFailures: num(l.consecutiveFailures) ?? 0, ...(l.lastError ? { lastError: c.scrub.text(l.lastError, 200) } : {}),
  });
  const facts: Record<string, FactValue> = {
    enabled: inv.enabled !== false, source: strOrNull(inv.source), idle: inv.idle === true, stale: inv.stale === true,
    hosts: num(counts.total), online: num(counts.online), withDetails: num(counts.withDetails), detailsCoveragePct: num(counts.detailsCoveragePct),
    sweep: laneFacts(ep), details: laneFacts(de),
    presence: { ...laneFacts(pr), enabled: pr.enabled !== false },
    ...(inv.sourceProblem ? { sourceProblem: c.scrub.text(inv.sourceProblem, 200) } : {}),
  };
  let out: VerifyCheck;
  if (inv.enabled === false) out = check('inventory', 'inventory', 'off', 'hostname index off (INVENTORY_ENABLED=false)', facts);
  else if (inv.idle === true) out = check('inventory', 'inventory', 'warn', 'hostname index idle: no usable source', facts, 'See sourceProblem: the Public API key or the console credentials are missing.');
  else {
    const s = laneStatus({
      enabled: true, lastOkAt: strOrNull(ep.lastOkAt), consecutiveFailures: num(ep.consecutiveFailures) ?? 0, lastError: strOrNull(ep.lastError),
      intervalMs: refreshMs, sinceMs: c.lanesSinceMs, now: c.now, consoleReady: c.consoleReady || inv.source === 'public-api',
    });
    const detailFails = num(de.consecutiveFailures) ?? 0;
    const summary = `${num(counts.total) ?? 0} host(s), details ${num(counts.detailsCoveragePct) ?? 0} %, last sweep ${ep.lastOkAt ? `${human(c.now - (t(ep.lastOkAt) ?? c.now))} ago` : 'never'}`;
    if (s.status !== 'ok') out = check('inventory', 'inventory', s.status, `${summary}: ${s.why}`, facts, 'See sweep.lastError and the [inventory] lines of the service log.');
    else if (inv.stale === true) out = check('inventory', 'inventory', 'warn', `${summary}: index stale`, facts, 'The last good sweep is older than 2 × INVENTORY_REFRESH_MIN; the sweep may be stuck or failing.');
    else if (detailFails > 0) out = check('inventory', 'inventory', 'warn', `${summary}: details lane failing (${detailFails} in a row)`, facts, 'See details.lastError.');
    else out = check('inventory', 'inventory', 'ok', summary, facts);
  }
  const tagsCheck = tagSyncCheck(inv, lanes, c);
  const ph = obj(inv.presenceHistory);
  if (!ph) return tagsCheck ? [out, tagsCheck] : [out];
  const migrated = obj(ph.migrated);
  const phCounts = obj(ph.counts);
  const phFacts: Record<string, FactValue> = {
    database: typeof ph.dbPath === 'string' ? dbLabel(ph.dbPath, path.resolve(dataDir(c.env))) : null, available: ph.available !== false, migration: strOrNull(ph.migration),
    ...(migrated ? { migratedAt: strOrNull(migrated.at), migratedBuckets: num(migrated.buckets), migratedTransitions: num(migrated.transitions), migrationMs: num(migrated.ms) } : {}),
    hosts: num(phCounts?.hosts), buckets: num(phCounts?.buckets), transitions: num(phCounts?.transitions),
    ...(ph.error ? { error: c.scrub.text(ph.error, 200) } : {}), ...(ph.migrationError ? { migrationError: c.scrub.text(ph.migrationError, 200) } : {}),
  };
  let phCheck: VerifyCheck;
  if (ph.available === false) phCheck = check('presence-history', 'inventory', 'fail', 'presence history database not open: history is not recorded', phFacts, 'See error and the [presence] lines; check PRESENCE_DB_PATH is on the data volume.');
  else if (ph.migration === 'failed') phCheck = check('presence-history', 'inventory', 'fail', 'moving the presence history out of inventory.db failed', phFacts, 'See migrationError; the move is retried at the next start.');
  else if (ph.migration === 'pending') phCheck = check('presence-history', 'inventory', 'pending', 'moving the presence history out of inventory.db', phFacts, 'One-time move after the upgrade; run again in a few minutes.');
  else if (ph.migration === 'done') phCheck = check('presence-history', 'inventory', 'ok', `moved (${num(migrated?.buckets) ?? 0} bucket(s), ${num(migrated?.transitions) ?? 0} transition(s)); now ${num(phCounts?.buckets) ?? 0} bucket(s), ${num(phCounts?.transitions) ?? 0} transition(s)`, phFacts);
  else phCheck = check('presence-history', 'inventory', 'ok', `no move needed; ${num(phCounts?.buckets) ?? 0} bucket(s), ${num(phCounts?.transitions) ?? 0} transition(s)`, phFacts);
  return tagsCheck ? [out, phCheck, tagsCheck] : [out, phCheck];
}

/**
 * GravityZone tag sync (counts only): tags in the catalogue, hosts with tags, assignments, unknown ids, the tag
 * limit, the last catalogue read. Off when the index source carries no tags; null for a status without a tags block.
 */
function tagSyncCheck(inv: Record<string, unknown>, lanes: Record<string, unknown>, c: Ctx): VerifyCheck | null {
  const tg = obj(inv.tags);
  if (!tg) return null;
  const lane = obj(lanes.tags) ?? {};
  const facts: Record<string, FactValue> = {
    catalogue: num(tg.catalogue), hostsTagged: num(tg.hostsTagged), assignments: num(tg.assignments), unknownIds: num(tg.unknownIds),
    maxAllowed: num(tg.maxAllowed), lastRefreshAt: strOrNull(tg.lastRefreshAt), consecutiveFailures: num(lane.consecutiveFailures) ?? 0,
    sweepRowsWithoutTagField: num(tg.sweepRowsWithoutTagField),
    ...(tg.lastError ? { lastError: c.scrub.text(tg.lastError, 200) } : {}),
  };
  if (tg.enabled === false) return check('tags', 'inventory', 'off', 'tag sync off: the index source carries no tags', facts);
  const summary = `${num(tg.catalogue) ?? 0} tag(s)${num(tg.maxAllowed) !== null ? ` of ${num(tg.maxAllowed)} allowed` : ''}, ${num(tg.hostsTagged) ?? 0} host(s) tagged, catalogue read ${tg.lastRefreshAt ? `${human(c.now - (t(tg.lastRefreshAt) ?? c.now))} ago` : 'never'}`;
  if ((num(lane.consecutiveFailures) ?? 0) > 0) return check('tags', 'inventory', 'warn', `${summary}: catalogue read failing`, facts, 'See lastError and the [tags] lines of the service log.');
  if (!tg.lastRefreshAt) return check('tags', 'inventory', 'pending', `${summary}: the catalogue is read after the next good sweep`, facts, 'Run again after the next sweep.');
  const missing = num(tg.sweepRowsWithoutTagField) ?? 0;
  if (missing > 0) return check('tags', 'inventory', 'warn', `${summary}: ${missing} swept row(s) carried no gzTagIds field`, facts, 'Those hosts are shown without tags; the console may have changed its list answer.');
  return check('tags', 'inventory', 'ok', summary, facts);
}

/**
 * Bulk tag editor (counts only): kill switch, operations per state, the last finished operation's outcome. A last
 * operation that stopped or failed is a warn (someone should read its report); nothing names a host, tag or user.
 */
async function tagWritesCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  if (!src.tagWrites) return check('tag-writes', 'inventory', 'off', 'no tag editor in this process', {});
  const t = obj(await attempt(src.tagWrites, e => c.notes.push(`tag editor status: ${c.scrub.text(msgOf(e))}`)));
  if (!t) return check('tag-writes', 'inventory', 'fail', 'tag operations could not be read', {}, 'See the [tags] lines of the service log (tags.db open error?).');
  const byState = obj(t.byState) ?? {};
  const last = obj(t.last);
  const lastCounts = obj(last?.counts);
  const active = obj(t.active);
  const facts: Record<string, FactValue> = {
    writeEnabled: t.writeEnabled === true,
    operationsByState: Object.fromEntries(Object.entries(byState).map(([k, v]) => [k, num(v) ?? 0])),
    active: active ? strOrNull(active.state) : null,
    lastState: last ? strOrNull(last.state) : null, lastKind: last ? strOrNull(last.kind) : null, lastFinishedAt: last ? strOrNull(last.finishedAt) : null,
    ...(lastCounts ? { lastHosts: num(lastCounts.hosts), lastOk: num(lastCounts.ok), lastSkipped: num(lastCounts.skipped), lastMismatch: num(lastCounts.mismatch), lastFailed: num(lastCounts.failed) } : {}),
  };
  const total = Object.entries(byState).filter(([k]) => k !== 'preview-expired').reduce((a, [, v]) => a + (num(v) ?? 0), 0);
  const summary = `tag writes ${t.writeEnabled === true ? 'enabled' : 'disabled (TAGS_WRITE_ENABLED=false)'}, ${total} operation(s)${active ? `, one ${strOrNull(active.state)}` : ''}${last ? `, last ${strOrNull(last.state)}` : ''}`;
  if (t.writeEnabled !== true) return check('tag-writes', 'inventory', 'off', summary, facts);
  if (last && (last.state === 'stopped' || last.state === 'failed')) return check('tag-writes', 'inventory', 'warn', summary, facts, 'Open the last tag operation on the Tags page and read its stop reason and report.');
  return check('tag-writes', 'inventory', 'ok', summary, facts);
}

async function quarantineCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  if (!src.quarantine) return check('quarantine', 'quarantine', 'off', 'no Quarantine tab in this process', {});
  const q = obj(await attempt(src.quarantine, e => c.notes.push(`quarantine status: ${c.scrub.text(msgOf(e))}`)));
  if (!q) return check('quarantine', 'quarantine', 'fail', 'quarantine lane state could not be read', {}, 'See the [quarantine] lines of the service log (database open error?).');
  const intervalSec = num(q.intervalSec) ?? 0;
  const facts: Record<string, FactValue> = {
    enabled: q.enabled === true, intervalSec, active: q.active === true, running: q.running === true,
    lastOkAt: strOrNull(q.lastOkAt), nextRunAt: strOrNull(q.nextRunAt), lastMs: num(q.lastMs), consecutiveFailures: num(q.consecutiveFailures) ?? 0,
    records: num(q.records), consoleTotal: num(q.consoleTotal), truncated: typeof q.truncated === 'boolean' ? q.truncated : null,
    fetchedAt: strOrNull(q.fetchedAt), ...(q.lastError ? { lastError: c.scrub.text(q.lastError, 200) } : {}),
    // incremental read (quarantine-sync.ts): first pass complete, about how many the window holds, the pass running
    complete: typeof q.complete === 'boolean' ? q.complete : null, expected: num(q.expected),
    sweeping: typeof q.sweeping === 'string' ? q.sweeping : null, maxRecords: num(q.maxRecords),
  };
  if (q.enabled !== true) {
    if (q.lastError) return check('quarantine', 'quarantine', 'fail', 'quarantine lane not running: its database could not be opened', facts, 'See lastError; the tab reads the console on demand meanwhile.');
    return check('quarantine', 'quarantine', 'off', 'background read off (QUARANTINE_SYNC_INTERVAL_SEC=0)', facts);
  }
  const s = laneStatus({
    enabled: true, lastOkAt: strOrNull(q.lastOkAt), consecutiveFailures: num(q.consecutiveFailures) ?? 0, lastError: strOrNull(q.lastError),
    intervalMs: intervalSec * 1000, sinceMs: c.lanesSinceMs, now: c.now, consoleReady: c.consoleReady,
  });
  const summary = `${num(q.records) ?? 0} record(s), last read ${q.lastOkAt ? `${human(c.now - (t(q.lastOkAt) ?? c.now))} ago` : 'never'}`;
  if (s.status !== 'ok') return check('quarantine', 'quarantine', s.status, `${summary}: ${s.why}`, facts, 'See lastError and the [quarantine] lines of the service log.');
  if (q.active !== true && c.consoleReady) return check('quarantine', 'quarantine', 'warn', `${summary}: the lane scheduler is not ticking`, facts, 'The lane stopped or was never started after the boot login; a restart starts it again.');
  if (q.truncated === true) return check('quarantine', 'quarantine', 'warn', `${summary}: list cut at the safety bound (${num(q.consoleTotal) ?? '?'} in the console)`, facts, 'Raise QUARANTINE_MAX_RECORDS if the whole 30-day window should be stored.');
  if (q.complete === false) return check('quarantine', 'quarantine', 'pending', `${summary}: first pass still reading (${num(q.records) ?? 0} of ~${num(q.expected) ?? '?'} stored)`, facts, 'The tab says the list is partial until the first pass completes (QUARANTINE_MAX_PAGES pages per 15 s tick).');
  return check('quarantine', 'quarantine', 'ok', summary, facts);
}

/** ", full history reading (back to 2025-03-12)" / ", full history complete" for the activity summary ('' when off or unknown). */
function historySummary(h: unknown): string {
  const o = obj(h);
  const st = o ? strOrNull(o.state) : null;
  if (st === 'running') return `, full history reading${strOrNull(o!.reachedDay) ? ` (back to ${strOrNull(o!.reachedDay)})` : ''}`;
  if (st === 'complete') return ', full history complete';
  if (st === 'waiting') return ', full history waiting for the backfill';
  return '';
}

async function activityCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  if (!src.activity) return check('activity', 'console activity', 'off', 'console activity off (ACTIVITY_SYNC_INTERVAL_SEC=0)', {});
  const a = obj(await attempt(src.activity, e => c.notes.push(`activity status: ${c.scrub.text(msgOf(e))}`)));
  if (!a) return check('activity', 'console activity', 'fail', 'activity lane state could not be read', {}, 'See the [activity] lines of the service log (database open error?).');
  const intervalSec = num(a.intervalSec) ?? 0;
  const logs = obj(a.sessionLogs);
  const win = obj(a.windows);
  const facts: Record<string, FactValue> = {
    enabled: a.enabled === true, intervalSec, active: a.active === true, running: a.running === true, waitingForSession: a.waitingForSession === true,
    lastOkAt: strOrNull(a.lastOkAt), nextRunAt: strOrNull(a.nextRunAt), lastMs: num(a.lastMs), consecutiveFailures: num(a.consecutiveFailures) ?? 0,
    records: num(a.records), oldestDay: strOrNull(a.oldest)?.slice(0, 10) ?? null, newestDay: strOrNull(a.newest)?.slice(0, 10) ?? null,
    backfillDays: num(a.backfillDays), retentionDays: num(a.retentionDays), completeThrough: strOrNull(a.completeThrough), backfillDone: a.backfilling === false && a.completeThrough !== null,
    windowsHalvedLastRun: num(win?.lastHalved), windowsHalvedTotal: num(win?.halvedTotal), windowsSkippedTotal: num(win?.skippedTotal), pageSize: num(win?.pageSize),
    consoleRefusedAccess: a.accessRefused === true,
    fullHistory: obj(a.history) ? {
      state: strOrNull(obj(a.history)!.state), reachedDay: strOrNull(obj(a.history)!.reachedDay), added: num(obj(a.history)!.added),
      consoleStartDay: strOrNull(obj(a.history)!.consoleStartDay), reason: strOrNull(obj(a.history)!.reason), lowerBoundDay: strOrNull(obj(a.history)!.lowerBoundDay),
      windowHours: num(obj(a.history)!.windowHours), maxWindowRows: num(obj(a.history)!.maxWindowRows),
    } : null,
    sessionLogs: logs ? { enabled: logs.enabled === true, sessions: num(logs.sessions), stored: num(logs.stored), pending: num(logs.pending), unavailable: num(logs.unavailable), failed: num(logs.failed) } : null,
    ...(a.lastError ? { lastError: c.scrub.text(a.lastError, 200) } : {}),
  };
  if (a.enabled !== true) {
    if (a.lastError) return check('activity', 'console activity', 'fail', 'activity lane not running: its database could not be opened', facts, 'See lastError and the [activity] lines.');
    return check('activity', 'console activity', 'off', 'console activity off', facts);
  }
  if (a.accessRefused === true) return check('activity', 'console activity', 'fail', 'the console refused the account access to the user activity', facts, 'Give the console account the right to read the user activity log (Accounts → role), then wait one interval.');
  const s = laneStatus({
    enabled: true, lastOkAt: strOrNull(a.lastOkAt), consecutiveFailures: num(a.consecutiveFailures) ?? 0, lastError: strOrNull(a.lastError),
    intervalMs: intervalSec * 1000, sinceMs: c.lanesSinceMs, now: c.now, consoleReady: c.consoleReady && a.waitingForSession !== true,
  });
  const summary = `${num(a.records) ?? 0} record(s)${facts.oldestDay ? ` ${facts.oldestDay} → ${facts.newestDay}` : ''}, backfill ${facts.backfillDone ? 'done' : 'running'}${historySummary(a.history)}, last read ${a.lastOkAt ? `${human(c.now - (t(a.lastOkAt) ?? c.now))} ago` : 'never'}`;
  if (s.status !== 'ok') return check('activity', 'console activity', s.status, `${summary}: ${s.why}`, facts, a.waitingForSession === true ? 'The lane never logs in itself: it waits for the shared console session.' : 'See lastError and the [activity] lines of the service log.');
  if ((num(win?.skippedTotal) ?? 0) > 0) return check('activity', 'console activity', 'warn', `${summary}: ${num(win?.skippedTotal)} one-second window(s) skipped (console: result too large)`, facts, 'Those records cannot be read with any window; they are missing from the page.');
  if ((num(logs?.failed) ?? 0) > 0) return check('activity', 'console activity', 'warn', `${summary}: ${num(logs?.failed)} session log(s) given up`, facts, 'See the [activity] session log lines; the remote-shell audit file may be gone from the console.');
  if (a.active !== true && c.consoleReady) return check('activity', 'console activity', 'warn', `${summary}: the lane scheduler is not ticking`, facts, 'The lane stopped or was never started after the boot login.');
  if (!facts.backfillDone) return check('activity', 'console activity', 'pending', `${summary}`, facts, `The first backfill reads ${num(a.backfillDays) ?? '?'} day(s) in day windows, a few pages per run; run again later.`);
  return check('activity', 'console activity', 'ok', summary, facts);
}

async function queueCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  const q = src.queue;
  if (!q) return check('queue', 'queue', 'off', 'no queue source', {});
  const stats = await attempt(() => q.getStats(), e => c.notes.push(`queue stats: ${c.scrub.text(msgOf(e))}`));
  const w = sync(() => q.getWorkerState());
  const act = await attempt(q.getActivity ? () => q.getActivity!() : undefined, e => c.notes.push(`queue activity: ${c.scrub.text(msgOf(e))}`));
  const shapes = new Map<string, { status: string; shape: string; count: number; lastSeen: string | null }>();
  for (const e of act?.recentErrors ?? []) {
    const shape = errorShape(c.scrub.text(e.error, 400));
    const key = `${e.status}\u0000${shape}`;
    const cur = shapes.get(key);
    if (cur) { cur.count++; if (e.at && (!cur.lastSeen || e.at > cur.lastSeen)) cur.lastSeen = e.at; } else shapes.set(key, { status: e.status, shape, count: 1, lastSeen: e.at });
  }
  const pending = stats?.pendingJobs ?? 0;
  const oldestPendingMs = t(act?.oldestPendingAt ?? null);
  const facts: Record<string, FactValue> = {
    pending, processing: stats?.processingJobs ?? null, completed: stats?.completedJobs ?? null, storedInConsole: stats?.storedInConsoleJobs ?? null,
    failed: stats?.failedJobs ?? null, expired: stats?.expiredJobs ?? null, cancelled: stats?.cancelledJobs ?? null,
    workerRunning: w ? w.running : null, workerPaused: w?.paused ?? null, lastCycleAt: w?.lastCycleAt ? w.lastCycleAt.toISOString() : null,
    oldestPendingAge: oldestPendingMs === null ? null : human(c.now - oldestPendingMs),
    lastCompletedAt: act?.lastCompletedAt ?? null, lastFailedAt: act?.lastFailedAt ?? null,
    recentFailureShapes: [...shapes.values()].sort((a, b) => b.count - a.count).slice(0, 5).map(s => ({ status: s.status, shape: s.shape, count: s.count, lastSeen: s.lastSeen })),
  };
  if (!stats) return check('queue', 'queue', 'fail', 'queue stats could not be read', facts, 'See the queue lines of the service log (database open error?).');
  const waiting = pending + (stats.processingJobs ?? 0);
  if (w && !w.running && waiting > 0) {
    return check('queue', 'queue', c.consoleReady ? 'fail' : 'pending', `worker not running with ${waiting} job(s) waiting`, facts, c.consoleReady ? 'The queue worker should run after the boot login; see the queue lines of the service log.' : 'The worker starts after the boot login.');
  }
  const summary = `${pending} pending, ${stats.processingJobs} processing, ${stats.completedJobs} completed, ${stats.failedJobs} failed`;
  if (oldestPendingMs !== null && c.now - oldestPendingMs > 24 * 3_600_000) return check('queue', 'queue', 'warn', `${summary}; oldest pending ${human(c.now - oldestPendingMs)}`, facts, 'Jobs waiting this long usually wait for an offline host; see recentFailureShapes.');
  return check('queue', 'queue', 'ok', summary, facts);
}

async function storageCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  if (!src.storage) return check('storage', 'storage', 'off', 'no storage source', {});
  const s = await attempt(src.storage, e => c.notes.push(`storage: ${c.scrub.text(msgOf(e))}`));
  if (!s) return check('storage', 'storage', 'fail', 'storage stats could not be read', {}, 'See the queue lines of the service log.');
  const facts: Record<string, FactValue> = {
    used: bytes(s.usedBytes), quota: s.quotaBytes > 0 ? bytes(s.quotaBytes) : 'none', percent: s.percent, retentionDays: s.retentionDays,
    jobsWithContent: s.jobsWithContent, oldestContentAt: s.oldestContentAt, evicted: { ...s.evictedCount }, lastSweepAt: s.lastSweepAt,
  };
  const summary = `${bytes(s.usedBytes)} of ${s.quotaBytes > 0 ? bytes(s.quotaBytes) : 'no quota'} (${s.percent} %), retention ${s.retentionDays} d`;
  if (s.percent >= 95) return check('storage', 'storage', 'fail', summary, facts, 'Retrieved content is evicted oldest first; raise STORAGE_QUOTA_BYTES or lower STORAGE_RETENTION_DAYS.');
  if (s.percent >= 80) return check('storage', 'storage', 'warn', summary, facts, 'Close to the quota: the oldest content will be evicted.');
  if (!s.lastSweepAt && c.now - c.startedMs > 10 * 60_000) return check('storage', 'storage', 'warn', `${summary}; no retention sweep yet`, facts, 'The first sweep runs at start; see the "Storage sweep failed" lines of the service log.');
  return check('storage', 'storage', 'ok', summary, facts);
}

async function errorLogCheck(src: VerifySources, c: Ctx): Promise<VerifyCheck> {
  const store = sync(src.errorLog);
  const rec = sync(src.recorderStats);
  const recFacts: Record<string, FactValue> = rec ? { recorded: num(rec.recorded), dropped: num(rec.dropped), writeFailures: num(rec.writeFailures) } : {};
  if (!store || store.isClosed) return check('errors', 'error log', 'fail', 'error log database not open: errors are only printed to the console', recFacts, 'See the [errorlog] line at startup (ERROR_LOG_DB_PATH on the data volume?).');
  try {
    await store.ready;
    const open = { states: ['open' as const], severities: ['error' as const, 'warn' as const] };
    const [{ rows, total }, sinceStart] = await Promise.all([
      store.list({ ...open, sort: 'count', dir: 'desc', limit: TOP_ERRORS }),
      store.list({ ...open, since: new Date(c.startedMs).toISOString(), severities: ['error'], limit: 1 }),
    ]);
    const facts: Record<string, FactValue> = {
      ...recFacts, openGroups: total, openErrorGroupsSinceStart: sinceStart.total,
      top: rows.map(g => ({ id: g.id, source: g.source, kind: g.kind ? c.scrub.text(g.kind, 60) : null, severity: g.severity, count: g.count, firstSeen: g.firstSeen, lastSeen: g.lastSeen, message: c.scrub.text(g.pattern, 200) })),
    };
    if (sinceStart.total > 0) return check('errors', 'error log', 'warn', `${total} open group(s), ${sinceStart.total} with errors since this start`, facts, 'Open the Errors card (or export it) for the samples of the top groups.');
    return check('errors', 'error log', 'ok', `${total} open group(s), none with errors since this start`, facts);
  } catch (e) {
    c.notes.push(`error log: ${c.scrub.text(msgOf(e))}`);
    return check('errors', 'error log', 'fail', 'error log could not be read', recFacts, 'See the [errorlog] lines of the service log.');
  }
}

function mailCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const m = sync(src.mail);
  if (!m) return check('mail', 'mail', 'off', 'no mailer', {});
  const facts: Record<string, FactValue> = {
    configured: m.configured, notifications: m.enabled, enabledSetting: m.enabledSetting, relay: m.configured ? 'configured' : 'not set', port: m.port,
    authentication: m.authentication, baseUrlSet: !!m.baseUrl, lastSendAt: m.lastSend?.at ?? null, lastSendOk: m.lastSend ? m.lastSend.ok : null,
    ...(m.lastSend && !m.lastSend.ok && m.lastSend.error ? { lastSendError: c.scrub.text(m.lastSend.error, 200) } : {}),
    warnings: m.warnings.length,
  };
  if (!m.configured) return check('mail', 'mail', 'off', 'no relay (SMTP_SERVER not set)', facts);
  if (m.lastSend && !m.lastSend.ok) return check('mail', 'mail', 'warn', 'the last mail failed', facts, 'Send a test mail from the Mail card and read the [mail] lines of the service log.');
  if (m.enabled && !m.baseUrl) return check('mail', 'mail', 'warn', 'notifications on, but MAIL_BASE_URL is not set', facts, 'Mails carry no dashboard link without MAIL_BASE_URL.');
  return check('mail', 'mail', 'ok', `relay configured, notifications ${m.enabled ? 'on' : 'off'}, last send ${m.lastSend ? (m.lastSend.ok ? 'ok' : 'failed') : 'none yet'}`, facts);
}

function logsCheck(lines: LogLine[], c: Ctx): VerifyCheck {
  const since = lines.filter(l => (t(l.ts) ?? 0) >= c.startedMs);
  const errors = since.filter(l => l.level === 'error').length;
  const warns = since.length - errors;
  const facts: Record<string, FactValue> = { errors, warnings: warns, buffered: lines.length };
  if (errors > 0) return check('logs', 'log', 'warn', `${errors} error line(s), ${warns} warning line(s) since the start`, facts, 'See the recent lines at the end of the report.');
  return check('logs', 'log', 'ok', `no error lines since the start (${warns} warning line(s))`, facts);
}

/** Non-secret settings that matter for these checks; `(default)` when unset. */
export const CONFIG_KEYS = [
  'NODE_ENV', 'LOG_LEVEL', 'DATA_DIR', 'DASHBOARD_THEME', 'DASHBOARD_SYNC_INTERVAL_MS', 'DASHBOARD_REQUIRE_AUTH',
  'INVENTORY_ENABLED', 'INVENTORY_SOURCE', 'INVENTORY_REFRESH_MIN', 'INVENTORY_DETAILS_REFRESH_MIN', 'INVENTORY_DETAILS_PER_SYNC', 'INVENTORY_PRESENCE_REFRESH_MIN',
  'PRESENCE_ENABLED', 'PRESENCE_TIMEZONE', 'PRESENCE_LASTSYNC_TIMEZONE',
  'QUARANTINE_SYNC_INTERVAL_SEC', 'QUARANTINE_MAX_PAGES', 'QUARANTINE_FULL_PASS_SEC', 'QUARANTINE_MAX_RECORDS',
  'ACTIVITY_SYNC_INTERVAL_SEC', 'ACTIVITY_BACKFILL_DAYS', 'ACTIVITY_RETENTION_DAYS', 'ACTIVITY_SESSION_LOGS',
  'STORAGE_QUOTA_BYTES', 'STORAGE_RETENTION_DAYS', 'STORAGE_SWEEP_INTERVAL_MS', 'QUEUE_EXPIRES_IN_DAYS',
  'ERROR_LOG_RETENTION_DAYS', 'ERROR_LOG_MAX_GROUPS', 'ERROR_LOG_MAX_SAMPLES',
  'LOGIN_MAX_CONSECUTIVE_REJECTS', 'CONSOLE_SESSION_PERSIST', 'CONSOLE_DEVICE_ID_MAX_AGE_DAYS', 'BITDEFENDER_PLAINTEXT_LOGIN', 'BITDEFENDER_TLS_INSECURE', 'REMOTE_SHELL_GATE', 'REMOTE_SHELL_RECHECK_MIN',
  'MAIL_ENABLED', 'ALLOW_DIAGNOSE', 'ALLOW_EXEC', 'DOWNLOAD_VIA_SHELL', 'DOWNLOAD_MAX_BYTES',
] as const;
/** A setting value is shown only in this shape (numbers, switches, short words): anything else is "set". */
const PLAIN_VALUE = /^(?:-?\d+(?:\.\d+)?|true|false|on|off|yes|no|[a-z][a-z0-9_-]{0,23})$/i;
/** Settings that are paths or names: shown only as set / default (DATA_DIR by its label). */
const NAME_SETTINGS = new Set(['DATA_DIR', 'PRESENCE_TIMEZONE', 'PRESENCE_LASTSYNC_TIMEZONE']);

function configCheck(src: VerifySources, c: Ctx): VerifyCheck {
  const settings: Record<string, FactValue> = {};
  for (const k of CONFIG_KEYS) {
    const v = (c.env[k] ?? '').trim();
    if (v === '') settings[k] = '(default)';
    else if (k === 'DATA_DIR') settings[k] = dataDirLabel(v);
    else if (NAME_SETTINGS.has(k)) settings[k] = /^[A-Za-z]+\/[A-Za-z_]+$|^UTC$/.test(v) ? v : 'set'; // a time zone name (Europe/Amsterdam)
    else settings[k] = PLAIN_VALUE.test(v) ? c.scrub.known(v) : 'set';
  }
  const features: Record<string, FactValue> = { ...(src.features ?? {}) };
  return check('config', 'config', 'ok', `${Object.values(settings).filter(v => v !== '(default)').length} of ${CONFIG_KEYS.length} listed settings set`, { settings, features });
}

const RANK: Record<VerifyStatus, number> = { fail: 0, warn: 1, pending: 2, ok: 3, off: 4 };

export function verdictOf(checks: Array<Pick<VerifyCheck, 'status'>>): VerifyStatus {
  if (checks.some(x => x.status === 'fail')) return 'fail';
  if (checks.some(x => x.status === 'warn')) return 'warn';
  if (checks.some(x => x.status === 'pending')) return 'pending';
  return 'ok';
}

/** Build the report. Never throws: a source that fails is a `fail` check or a note. */
export async function buildVerifyReport(src: VerifySources): Promise<VerifyReport> {
  const now = (src.now ?? Date.now)();
  const env = src.env ?? process.env;
  const startedMs = src.startedAt ? src.startedAt.getTime() : now - Math.round(process.uptime() * 1000);
  const notes: string[] = [];
  const identities = await attempt(src.identities, e => notes.push(`personal values for scrubbing: ${new Scrubber(sync(src.redactor) ?? new Redactor()).text(msgOf(e))}`)) ?? [];
  const scrub = new Scrubber(sync(src.redactor) ?? new Redactor(), identities);
  const boot = sync(src.console?.bootLogin) as { ok: boolean; pending?: boolean; at: string } | null;
  const consoleReady = !!boot && boot.ok && !boot.pending;
  const bootMs = consoleReady ? t(boot!.at) : null;
  const c: Ctx = { now, startedMs, env, scrub, consoleReady, lanesSinceMs: bootMs ?? startedMs, notes };

  const settled = async (fn: () => Promise<VerifyCheck | VerifyCheck[]>, id: string, area: string): Promise<VerifyCheck[]> => {
    try {
      const r = await fn();
      return Array.isArray(r) ? r : [r];
    } catch (e) {
      const m = scrub.text(msgOf(e));
      console.error(`[verify] the ${id} check failed: ${m}`);
      return [check(id, area, 'fail', 'check could not run', { error: m }, 'See the [verify] line of the service log.')];
    }
  };
  const groups = await Promise.all([
    settled(async () => buildCheck(src, c), 'build', 'build'),
    settled(async () => dataCheck(src, c), 'data', 'data'),
    settled(async () => consoleCheck(src, c), 'console', 'console session'),
    settled(async () => remoteShellCheck(src, c), 'remote-shell', 'console session'),
    settled(() => inventoryChecks(src, c), 'inventory', 'inventory'),
    settled(() => quarantineCheck(src, c), 'quarantine', 'quarantine'),
    settled(() => activityCheck(src, c), 'activity', 'console activity'),
    settled(() => tagWritesCheck(src, c), 'tag-writes', 'inventory'),
    settled(() => queueCheck(src, c), 'queue', 'queue'),
    settled(() => storageCheck(src, c), 'storage', 'storage'),
    settled(() => errorLogCheck(src, c), 'errors', 'error log'),
    settled(async () => mailCheck(src, c), 'mail', 'mail'),
  ]);
  const lines = sync(src.logs) ?? [];
  const checks = [...groups.flat(), logsCheck(lines, c), configCheck(src, c)];
  if (notes.length) checks.push(check('notes', 'report', 'warn', `${notes.length} source(s) could not be read`, { notes }, 'See the notes; the matching checks are incomplete.'));
  const counts = Object.fromEntries(STATUSES.map(s => [s, checks.filter(x => x.status === s).length])) as Record<VerifyStatus, number>;
  const report: VerifyReport = {
    format: VERIFY_FORMAT, version: VERIFY_VERSION, generatedAt: new Date(now).toISOString(),
    verdict: verdictOf(checks), counts, checks,
    logs: lines.slice(-LOG_LINES).map(l => ({ ts: l.ts, level: l.level, msg: scrub.text(l.msg, 300) })),
  };
  return scrub.deep(report);
}

// ---------------------------------------------------------------- text

const isScalar = (v: FactValue): boolean => v === null || typeof v !== 'object';

/** `a=1 b=x` of the non-null scalars of an object (nested values as compact JSON). */
function pairs(o: Record<string, FactValue>): string {
  return Object.entries(o)
    .filter(([, v]) => v !== null && v !== undefined && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => `${k}=${isScalar(v) ? String(v) : Array.isArray(v) && v.every(isScalar) ? v.join(',') : JSON.stringify(v)}`)
    .join(' ');
}

/** Pack `parts` into lines of at most ~160 characters. */
function pack(parts: string[], indent: string, out: string[]): void {
  let line = '';
  for (const p of parts) {
    if (line && line.length + p.length + 1 > 160) { out.push(indent + line); line = ''; }
    line = line ? `${line} ${p}` : p;
  }
  if (line) out.push(indent + line);
}

/** The facts of one check: the scalars packed, an object of objects one line per entry, a list of objects one line per item. */
function factLines(facts: Record<string, FactValue>, out: string[]): void {
  const scalars: string[] = [];
  const blocks: string[] = [];
  for (const [k, v] of Object.entries(facts)) {
    if (v === null || v === undefined) continue;
    if (isScalar(v)) { scalars.push(`${k}=${String(v)}`); continue; }
    if (Array.isArray(v)) {
      if (!v.length) { scalars.push(`${k}=none`); continue; }
      if (v.every(isScalar)) { scalars.push(`${k}=${v.join(',')}`); continue; }
      v.forEach((x, i) => blocks.push(`${k}[${i}]: ${x && typeof x === 'object' && !Array.isArray(x) ? pairs(x) : JSON.stringify(x)}`));
      continue;
    }
    const entries = Object.entries(v);
    if (entries.every(([, x]) => isScalar(x))) { blocks.push(`${k}: ${pairs(v as Record<string, FactValue>)}`); continue; }
    for (const [sub, x] of entries) blocks.push(`${k}.${sub}: ${x && typeof x === 'object' && !Array.isArray(x) ? pairs(x) : String(x)}`);
  }
  pack(scalars, '  ', out);
  for (const b of blocks) out.push(`  ${b}`);
}

/** Compact plain text for pasting into a chat: header, one block per check (worst first), the recent lines. */
export function formatVerifyText(r: VerifyReport): string {
  const out: string[] = [];
  out.push(`bdhelper verification report ${r.generatedAt}`);
  out.push(`verdict: ${r.verdict.toUpperCase()} (${STATUSES.map(s => `${s} ${r.counts[s]}`).join(', ')})`);
  const ordered = [...r.checks].sort((a, b) => RANK[a.status] - RANK[b.status]);
  for (const ck of ordered) {
    out.push('');
    out.push(`[${ck.status.toUpperCase()}] ${ck.id}: ${ck.summary}`);
    if (ck.hint) out.push(`  hint: ${ck.hint}`);
    let facts = ck.facts;
    if (ck.id === 'config') {
      // only the settings that differ from the defaults
      const settings = Object.fromEntries(Object.entries(obj(facts.settings) ?? {}).filter(([, v]) => v !== '(default)')) as Record<string, FactValue>;
      facts = { settings: Object.keys(settings).length ? settings : 'all defaults', features: facts.features ?? null };
    }
    factLines(facts, out);
  }
  out.push('');
  out.push(`recent warn/error lines (${r.logs.length}, oldest first):`);
  if (!r.logs.length) out.push('  none');
  for (const l of r.logs) out.push(`  ${l.ts} ${l.level} ${l.msg}`);
  return `${out.join('\n')}\n`;
}
