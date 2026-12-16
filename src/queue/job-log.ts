/**
 * Per-job console story (always on at LOG_LEVEL=info; JOB_LOG=quiet returns to the old one-liners).
 *
 * Everything the dashboard shows about a file request is printed here as `[JOB <shortid> <host>]` lines:
 * the attempt header (kind, host, path, requester, attempt n/max, age), one line per step with its duration and
 * outcome, a boxed verdict per failed attempt and a one-line ✅ on success. Dashboard events (created, status
 * changes, cancel, download, content deleted, mail) are one `[REQUEST <shortid> <host>]` line each.
 *
 * Never printed: csrf tokens, cookies, TOTP codes, credentials, file content. Ids and tokens inside websocket
 * frames are replaced by `<id len=N fp=xxxxxxxx>` (8-hex sha256 fingerprint, like the login log), secret keys by
 * the Redactor's `<redacted:len=N>`, and every line passes a value-based Redactor (env secrets, session cookies,
 * the csrf token, TOTP codes sent) as a last guard.
 */
import { fp8 } from '../client/login-log.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { fingerprint } from '../server/log-safe.js';

export type StepLog = (line: string) => void;

/** JOB_LOG=quiet → the old one-line job log; anything else (default) → the per-job story. */
export function jobLogVerbose(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.JOB_LOG ?? '').trim().toLowerCase() !== 'quiet';
}

/** JOB_LOG_PATHS=hash → remote paths as length + sha256 prefix; default `full` prints them as sent. */
export function jobLogPathsHashed(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.JOB_LOG_PATHS ?? '').trim().toLowerCase() === 'hash';
}

/** A remote path (or a command that embeds it) for the console: JSON-quoted so backslashes/spaces are exact. */
export function showPath(p: string | null | undefined, env: NodeJS.ProcessEnv = process.env): string {
  if (p === null || p === undefined) return '<none>';
  if (jobLogPathsHashed(env)) return `<path ${fingerprint(p)}>`;
  // As typed between plain double quotes; JSON-escaped only when it holds quotes or control characters
  // eslint-disable-next-line no-control-regex
  return /["\u0000-\u001f\u007f]/.test(p) ? JSON.stringify(p) : `"${p}"`;
}

/** `<path N chars, sha256:…>` for one remote path. */
const pathMark = (p: string): string => `<path ${fingerprint(p)}>`;

/** Start of a Windows drive or UNC path, optionally after an opening quote. */
const WIN_START = /(["'`]?)(?:\b[A-Za-z]:[\\/]|\\\\[^\s\\"'<>|]+\\)/g;
/** POSIX paths of 2+ segments without spaces (not the service's own /api/, /dashboard/, setup routes). */
// A space continues the path when the next chunk has another slash ("/home/a/My Files/x.js")
const POSIX_PATH = /(?<![\w<>.:/%-])\/(?!api\/|dashboard\/|setup\/)(?:[\w.@~+%-]+\/)+[\w.@~+%-]+(?: [\w.@~+%-]+(?:\/[\w.@~+%-]*)+)*\/?/g;
/** A quoted POSIX path (may hold spaces). */
const POSIX_QUOTED = /(["'`])(\/(?!api\/|dashboard\/|setup\/)[^"'`\r\n]*\/[^"'`\r\n]*?)\1/g;
/** A POSIX path after "label: " (may hold spaces), e.g. "Path does not exist: /home/u/My Files/x". */
const POSIX_AFTER_COLON = /(:\s+)(\/(?!api\/|dashboard\/|setup\/)[^\r\n"'`<>|]*\/[^\r\n"'`<>|]*)/g;

/**
 * Where an unquoted path that may contain spaces ends: "; ", ", ", ": ", a quote, < > |, end of line, or
 * " (" opening a remark with a space or = or : inside ("(pathExists: false)"). "report (copy).docx" stays
 * one path. When in doubt the path runs on: losing words of a message is acceptable, leaking a path is not.
 */
function pathEnd(text: string, from: number): number {
  const re = /;\s|,\s|:\s|["'`<>|\r\n]|\s\(([^)]*)\)/g;
  re.lastIndex = from;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].startsWith(' (') || /^\s\(/.test(m[0])) {
      if (m[1] !== undefined && /[\s=:]/.test(m[1])) return m.index;
      continue;
    }
    return m.index;
  }
  return text.length;
}

/** Fingerprint every Windows / UNC path, running past spaces to its end (quoted: to the closing quote). */
function scrubWindows(text: string): string {
  let out = '';
  let last = 0;
  WIN_START.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = WIN_START.exec(text)) !== null) {
    const quote = m[1];
    const startPath = m.index + quote.length;
    let endPath: number;
    if (quote) {
      const close = text.indexOf(quote, m.index + m[0].length);
      endPath = close < 0 ? pathEnd(text, m.index + m[0].length) : close;
    } else {
      endPath = pathEnd(text, m.index + m[0].length);
    }
    // trailing spaces / sentence punctuation are not part of the path
    while (endPath > startPath && /[\s.]/.test(text[endPath - 1]) && !/\.\w+$/.test(text.slice(startPath, endPath).trimEnd())) endPath--;
    while (endPath > startPath && /\s/.test(text[endPath - 1])) endPath--;
    out += text.slice(last, startPath) + pathMark(text.slice(startPath, endPath));
    last = endPath;
    WIN_START.lastIndex = Math.max(endPath, m.index + 1);
  }
  return out + text.slice(last);
}

/**
 * JOB_LOG_PATHS=hash: every remote path left in a text (an error message, a note) as a fingerprint.
 * `full` (default): the text unchanged, as the console prints it. The `<path …>` markers of showPath stay.
 */
export function scrubPaths(text: string, knownPaths: Array<string | null | undefined> = [], env: NodeJS.ProcessEnv = process.env,
  opts: { keepPosixPrefixes?: string[] } = {}): string {
  if (!jobLogPathsHashed(env) || !text) return text;
  let s = text;
  const variants: Array<[string, string]> = [];
  for (const p of knownPaths) {
    if (typeof p !== 'string' || p.length < 3) continue;
    const mark = pathMark(p);
    for (const v of [p, p.replace(/\\/g, '/'), p.replace(/\//g, '\\'), JSON.stringify(p).slice(1, -1), encodeURIComponent(p),
      encodeURIComponent(p.replace(/\\/g, '/'))]) variants.push([v, mark]);
    // The base name on its own (a file name with an extension, or a long name), as a whole word
    const base = p.split(/[\\/]/).filter(Boolean).pop() ?? '';
    if (base.length >= 3 && (base.includes('.') || base.length >= 6) && base !== p) variants.push([base, `<file ${fingerprint(base)}>`]);
  }
  variants.sort((a, b) => b[0].length - a[0].length);
  for (const [v, mark] of variants) {
    if (!v || !s.includes(v)) continue;
    const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    s = s.replace(new RegExp(`(?<![\\w.-])${esc}(?![\\w-])`, 'g'), mark);
  }
  // Windows / UNC paths are never kept; POSIX paths only under the given prefixes (the service's own code)
  const keep = (opts.keepPosixPrefixes ?? []).filter(x => x.length > 1);
  const mark = (m: string): string => (keep.some(k => m.startsWith(k)) ? m : pathMark(m));
  s = scrubWindows(s);
  s = s.replace(POSIX_QUOTED, (_m, q: string, p: string) => `${q}${mark(p)}${q}`);
  s = s.replace(POSIX_AFTER_COLON, (_m, pre: string, p: string) => {
    const end = pathEnd(p, 1);
    const path = p.slice(0, end).trimEnd();
    return `${pre}${mark(path)}${p.slice(path.length)}`;
  });
  return s.replace(POSIX_PATH, m => mark(m));
}

export const shortId = (id: string): string => (id || '').replace(/-/g, '').slice(0, 8) || '?';

/** Hostnames and usernames are printed, but only as one safe token (no spaces/control chars, 64 max). */
export const safeToken = (s: string | null | undefined): string =>
  (s ?? '').replace(/[^\w.@-]/g, '?').slice(0, 64) || '?';

export function jobPrefix(jobId: string, host: string): string {
  return `[JOB ${shortId(jobId)} ${safeToken(host)}]`;
}

export function fmtMs(ms: number): string {
  if (!Number.isFinite(ms)) return '?';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 120_000) return `${(ms / 1000).toFixed(1)} s`;
  if (ms < 7_200_000) return `${Math.round(ms / 60_000)} min`;
  if (ms < 172_800_000) return `${(ms / 3_600_000).toFixed(1)} h`;
  return `${(ms / 86_400_000).toFixed(1)} d`;
}

export function fmtSize(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '? B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB (${n} B)`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB (${n} B)`;
}

export const fmtWhen = (d: Date | string | null | undefined): string => {
  if (!d) return '?';
  const t = typeof d === 'string' ? new Date(d) : d;
  return Number.isNaN(t.getTime()) ? String(d) : t.toISOString().replace(/\.\d{3}Z$/, 'Z');
};

export const yn = (b: boolean | null | undefined): string => (b === true ? 'yes' : b === false ? 'no' : 'unknown');

/** Redactor with the env secrets; callers add session cookies / csrf token / TOTP codes. */
export function jobRedactor(): Redactor {
  return new Redactor(environmentSecrets());
}

// ---------------------------------------------------------------- websocket frames

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_ID = /^[0-9a-f]{16,}$/i;
// Opaque = long, no spaces, mixes letters AND digits (so camelCase type names like "remoteShellDownloadReady" stay readable)
const OPAQUE = /^(?=[^]*\d)(?=[^]*[A-Za-z])[A-Za-z0-9_\-+/=.:]{20,}$/;
const ID_KEY = /(^|[a-z_])(id|ids|token|key|hash|sid|ref|url|link|uri|path)$/i;
const EMBEDDED_ID = /[0-9a-f]{24,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{20,}/gi;
const masked = (v: string): string => `<id len=${v.length} fp=${fp8(v)}>`;

/** Replace the id-looking runs inside a string (URL, path); returns the input when there is none. */
function maskEmbedded(v: string): string {
  return v.replace(EMBEDDED_ID, m => (/\d/.test(m) && /[A-Za-z]/.test(m) ? masked(m) : m));
}

/** Mask an id-looking string (or the ids embedded in a URL/path) by fingerprint. */
function maskString(key: string, v: string): string {
  if (v.includes('/')) {
    const inner = maskEmbedded(v);
    if (inner !== v) return inner.length > 160 ? `<string len=${v.length} fp=${fp8(v)}>` : inner;
  }
  if (UUID.test(v) || HEX_ID.test(v) || OPAQUE.test(v)) return masked(v);
  if (ID_KEY.test(key) && v.length >= 8 && !/\s/.test(v)) {
    const inner = maskEmbedded(v);
    return inner !== v ? inner : masked(v);
  }
  if (v.length > 120) return `<string len=${v.length} fp=${fp8(v)}>`;
  return maskEmbedded(v);
}

/**
 * Deep copy for logging: the Redactor's key-based pass first (password, csrfToken, cookie, authCode, token,
 * TOTP-looking `code`...), then every id/token-looking value → `<id len fp>`, shell text → length only.
 */
export function maskForLog(value: unknown, redactor: Redactor, depth = 0): unknown {
  const walk = (v: unknown, key: string, d: number): unknown => {
    if (d > 8) return '…';
    if (typeof v === 'string') {
      if (v.startsWith('<redacted:')) return v;
      if (key === 'message' || key === 'encodedBuffer') return `<text len=${v.length}>`;
      return safeValue(key, redactor.redactString(v));
    }
    if (v === null || typeof v !== 'object') return v;
    if (Buffer.isBuffer(v)) return `<buffer len=${v.length}>`;
    if (Array.isArray(v)) return v.length > 8 ? [...v.slice(0, 8).map(x => walk(x, key, d + 1)), `…+${v.length - 8}`] : v.map(x => walk(x, key, d + 1));
    const out: Record<string, unknown> = {};
    for (const [k, child] of Object.entries(v as Record<string, unknown>)) out[safeIdent(k, 40)] = walk(child, k, d + 1);
    return out;
  };
  return walk(redactor.redact(value), '', depth);
}

/**
 * Server-controlled strings are printed only when they look like protocol words (status / type names such as
 * "success", "gather items failed", "remoteAccessUploadFinished": letters, spaces, . _ -, no digits, 40 max);
 * URL/path-shaped values under id/url/path keys keep their shape with the ids fingerprinted; everything else
 * (free text, numbers-in-strings, anything that could be file content or a credential) → `<string len fp>`.
 */
const WORDISH = /^[A-Za-z][A-Za-z ._-]{0,39}$/;
const PATHISH = /^[\w.:/\\ <>=-]+$/;
function safeValue(key: string, v: string): string {
  if (v.startsWith('<redacted:') || v.startsWith('<id ')) return v;
  if (WORDISH.test(v) || /^\d{1,3}(\.\d{1,3}){1,3}$/.test(v)) return v; // words, or a version like "2.0"
  const m = maskString(key, v);
  if (m.startsWith('<id ') || m.startsWith('<string ')) return m;
  if (ID_KEY.test(key) && m !== v && PATHISH.test(m) && m.length <= 160) return m;
  return `<string len=${v.length} fp=${fp8(v)}>`;
}

/** Event names, `payload.type` and object keys: shown when identifier-like, else fingerprinted. */
export function safeIdent(s: string, max = 60): string {
  return new RegExp(`^[A-Za-z_$][\\w$ .-]{0,${max - 1}}$`).test(s) && !OPAQUE.test(s) ? s : `<key len=${s.length} fp=${fp8(s)}>`;
}

/** True for a stream-message carrying shell output (endpoint-controlled text: never printed). */
function isShellText(message: unknown): number | null {
  const p = (message as { payload?: { type?: unknown; data?: { message?: unknown } } } | null)?.payload;
  return p && p.type === 'data' && typeof p.data?.message === 'string' ? p.data.message.length : null;
}

const cap = (s: string, n = 300): string => (s.length > n ? `${s.slice(0, n)}…(+${s.length - n})` : s);

/**
 * One line per websocket event received while waiting for the download-ready notification:
 * `"<event>" keys [a, b] payload.type=x payload keys [..] size N B · {masked json}` (300 chars max).
 */
export function describeWsEvent(event: string, message: unknown, redactor: Redactor): string {
  const ev = JSON.stringify(safeIdent(String(event)));
  const shell = isShellText(message);
  if (shell !== null) return `${ev} payload.type=data (shell output, ${shell} chars, not logged)`;
  let size = 0;
  try { size = Buffer.byteLength(JSON.stringify(message) ?? '', 'utf8'); } catch { size = -1; }
  const obj = message && typeof message === 'object' && !Array.isArray(message) ? message as Record<string, unknown> : null;
  const payload = obj && obj.payload && typeof obj.payload === 'object' ? obj.payload as Record<string, unknown> : null;
  const parts = [ev];
  if (obj) parts.push(`keys [${Object.keys(obj).slice(0, 12).map(k => safeIdent(k, 40)).join(', ')}]`);
  else parts.push(`value ${Array.isArray(message) ? `array(${message.length})` : typeof message}`);
  if (payload) {
    if (payload.type !== undefined) parts.push(`payload.type=${JSON.stringify(safeIdent(redactor.redactString(String(payload.type))))}`);
    parts.push(`payload keys [${Object.keys(payload).slice(0, 12).map(k => safeIdent(k, 40)).join(', ')}]`);
  }
  parts.push(`${size} B`);
  let json = '';
  try { json = JSON.stringify(maskForLog(message, redactor)) ?? String(message); } catch { json = '<unserialisable>'; }
  return cap(`${parts.join(' ')} · ${redactor.redactString(json)}`);
}

// ---------------------------------------------------------------- verdicts

export type JobErrorKind = 'path_missing' | 'host_offline' | 'download_ready' | 'shell_auth' | 'session_lost'
  | 'quota' | 'invalid_path' | 'remote_access' | 'shell_start' | 'other';

export function classifyJobError(message: string): JobErrorKind {
  const m = message || '';
  if (/Path does not exist on endpoint|not found|no such file|cannot find|does not exist/i.test(m)) return 'path_missing';
  if (/Invalid file path/i.test(m)) return 'invalid_path';
  if (/is offline|not online|host offline/i.test(m)) return 'host_offline';
  if (/download-ready notification not received/i.test(m)) return 'download_ready';
  if (/quota|exceeds .*(storage limit|DOWNLOAD_MAX_BYTES)|STORAGE_QUOTA_BYTES|storage is disabled/i.test(m)) return 'quota';
  if (/Remote access not authorized|does not support remote access/i.test(m)) return 'remote_access';
  if (/WebSocket authentication|websocket service rejected|Authentication failed|stream-start rejected|Remote shell start rejected/i.test(m)) return 'shell_auth';
  if (/Not authenticated|session (expired|lost)|login|csrf|HTTP 401|HTTP 403|lock expired|Remote shell (is )?closed|disconnected/i.test(m)) return 'session_lost';
  if (/Failed to start remote session|WebSocket connection|startup/i.test(m)) return 'shell_start';
  return 'other';
}

/** One-line human reading of a failed attempt, for the verdict box. */
export function jobErrorMeaning(kind: JobErrorKind, ctx: { path?: string | null; command?: string | null; waitEvents?: number | null }): string {
  switch (kind) {
    case 'path_missing':
      return `the file is not on the host AS THE REMOTE SHELL SEES IT: Test-Path answered False for the path exactly as sent${ctx.command ? ` (${ctx.command})` : ''}. Check spelling, the user profile folder, and that the path is local to the host (not a mapped drive).`;
    case 'invalid_path':
      return 'the path contains characters the remote shell allowlist refuses (quotes, $, %, ;, |, &, non-ASCII, "..").';
    case 'host_offline':
      return 'GravityZone reports the host offline; the job waits and retries when the host comes back (nothing was sent to it).';
    case 'download_ready':
      return `the console accepted prepareDownloadingProcess but no remoteAccessUploadFinished frame arrived in time: the endpoint may still be packing a large path (raise SHELL_DOWNLOAD_TIMEOUT_MS), the shell closed, or the frame looks different from the console's v15670 client. See the ${ctx.waitEvents ?? 0} websocket event(s) listed above ("ws event while waiting").`;
    case 'shell_auth':
      return 'the remote shell websocket refused the session (authenticate or stream-start / TOTP rejected); see the [REMOTE-SHELL] lines and the WebSocket row on /setup/.';
    case 'session_lost':
      return 'the console session or the remote shell connection was lost mid-attempt; the next attempt logs in / reconnects.';
    case 'quota':
      return 'a storage limit was hit (STORAGE_QUOTA_BYTES / DOWNLOAD_MAX_BYTES / the company remote-access storage limit).';
    case 'remote_access':
      return 'remote access is not allowed for this endpoint (feature disabled, unmanaged, or no remote-access support).';
    case 'shell_start':
      return 'the remote shell could not be started (websocket connect, stream-start or startup prompt); see the shell step lines above.';
    default:
      return 'see the step lines above for the last answer.';
  }
}

/** Boxed block, same look as the login summary. */
export function box(title: string, rows: Array<[string, string]>, prefix: string): string[] {
  const width = Math.max(...rows.map(([k]) => k.length), 6);
  return [
    `${prefix} ┌─ ${title}`,
    ...rows.map(([k, v]) => `${prefix} │ ${k.padEnd(width)} : ${v}`),
    `${prefix} └─`,
  ];
}

// ---------------------------------------------------------------- notes carried on errors

const NOTES = new WeakMap<object, string[]>();

/** Extra verdict rows the executor knows about (e.g. the websocket events seen while waiting). */
export function attachNotes<E>(err: E, notes: string[]): E {
  if (err && typeof err === 'object' && notes.length) NOTES.set(err as object, [...(NOTES.get(err as object) ?? []), ...notes]);
  return err;
}

export function notesOf(err: unknown): string[] {
  return err && typeof err === 'object' ? NOTES.get(err as object) ?? [] : [];
}
