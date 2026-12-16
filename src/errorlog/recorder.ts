/**
 * Error recorder: the one entry point every error source writes through (HTTP error responses,
 * console.warn/error, uncaught exceptions, queue jobs, inventory lanes, mail, login, the browser).
 *
 * - record() never throws and never waits: it redacts, fingerprints and folds the event into an
 *   in-memory map (one entry per fingerprint, bounded), flushed to the store every FLUSH_MS in one
 *   transaction. Past MAX_PENDING_GROUPS distinct new errors between two flushes, new ones are only
 *   counted as dropped.
 * - Redaction: every message, stack and context passes the Redactor (environment secrets, the Public
 *   API key, the live session cookies / csrf token once the server wires its redactor in) and the
 *   Redactor's secret-key rule for context objects (password, token, cookie, seed, ... keys).
 * - No recursion: a failed write logs ONE line to the console with capture switched off (quiet()), and
 *   the console hook skips everything written inside quiet(). Sources that record a structured event
 *   print their own console line inside quiet() so it is not stored twice.
 * - Every error still reaches the docker console as before; this store is in addition.
 */
import util from 'util';
import { Redactor } from '../diagnostics/redact.js';
import { processSecrets } from '../diagnose/log-ring.js';
import { buildInfo } from '../server/build-info.js';
import { logSafeText } from '../server/log-safe.js';
import { scrubPaths } from '../queue/job-log.js';
import { fingerprintOf, normalizeClientMessage, normalizeMessage } from './fingerprint.js';
import type { ErrorLogStore, ErrorSample, PendingGroup, Severity } from './store.js';

/** Secrets of the environment that the console redactor does not list: the SMTP password (when given inline). */
function extraSecrets(env: NodeJS.ProcessEnv = process.env): string[] {
  const smtp = env.SMTP_PASSWORD;
  return smtp && !smtp.startsWith('/') && smtp.length >= 4 ? [smtp] : [];
}

function storedSecrets(): string[] {
  return [...processSecrets(), ...extraSecrets()];
}

export const FLUSH_MS = 2000;
export const MAX_PENDING_GROUPS = 500;
export const MAX_MESSAGE = 2000;
export const MAX_STACK = 4000;
export const MAX_CONTEXT = 4000;
const PRUNE_EVERY_MS = 3_600_000;

export interface ErrorEvent {
  source: string;
  severity: Severity;
  message: string;
  /** Sub-class for grouping and filtering: job error class, inventory lane, HTTP method, console tag, ... */
  kind?: string | null;
  /** Route pattern or page (grouped as given). */
  route?: string | null;
  status?: number | null;
  context?: Record<string, unknown> | null;
  stack?: string | null;
  /** Epoch ms (default now). */
  at?: number;
}

export interface RecorderOptions {
  flushMs?: number;
  maxPendingGroups?: number;
  maxSamples?: number;
  now?: () => number;
  /** Version stamped on samples (default: package version + git sha of the build). */
  version?: () => { version: string; commit: string | null };
  /** The line printed when writing fails (default console.error, with capture off). */
  log?: (line: string) => void;
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const cap = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n)}…` : s);
/**
 * Credentials in free text the value-based Redactor does not know: Authorization / Proxy-Authorization
 * headers (Bearer, Basic, ...), Cookie / Set-Cookie header values, `apiKey=` / `password=` style pairs,
 * and user:password@ in URLs. Applied to every stored string on top of the Redactor.
 */
export function redactCredentials(s: string): string {
  return s
    .replace(/\b((?:proxy-)?authorization)(["']?\s*[:=]\s*["']?)(?:(Bearer|Basic|Digest|Token|Negotiate)\s+)?[^\s"',;]+/gi,
      (_m, k: string, sep: string, scheme?: string) => `${k}${sep}${scheme ? `${scheme} ` : ''}<redacted>`)
    .replace(/\b((?:set-)?cookie)(["']?\s*:\s*["']?)[^\r\n"']+/gi, (_m, k: string, sep: string) => `${k}${sep}<redacted>`)
    .replace(/\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret|password|passwd|pwd|token)(["']?\s*[:=]\s*["']?)(?!<redacted)[^\s"'&,;}]+/gi,
      (_m, k: string, sep: string) => `${k}${sep}<redacted>`)
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi, '$1<redacted>@');
}

/**
 * Keys whose value is never stored, whatever its type (string, number, array, object): split into words
 * (camelCase, snake_case, kebab-case) and matched against credential words, plus fused forms (apikey).
 */
const SECRET_WORDS = new Set(['password', 'passwd', 'pwd', 'pass', 'passphrase', 'secret', 'secrets', 'token', 'tokens', 'cookie',
  'cookies', 'authorization', 'auth', 'seed', 'otp', 'totp', 'hotp', 'mfa', 'csrf', 'xsrf', 'credential', 'credentials', 'phpsessid', 'bearer']);
const SECRET_FUSED = /apikey|privatekey|accesskey|secretkey|clientsecret|sessionid|sessid|setcookie|authcode|twofa/;

export function isSecretKey(key: string): boolean {
  const words = key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some(w => SECRET_WORDS.has(w)) || SECRET_FUSED.test(key.toLowerCase().replace(/[^a-z0-9]/g, ''));
}

/** Nesting kept in a stored context; anything deeper is replaced, never passed through. */
export const MAX_CONTEXT_DEPTH = 6;

/** The service's own code directories: stack frames there keep their POSIX paths (Windows / UNC never). */
function ownCodeDirs(): string[] {
  const cwd = process.cwd().replace(/\/+$/, '');
  return ['/app/dist/', '/app/src/', '/app/node_modules/', ...(cwd.length > 1 ? [`${cwd}/dist/`, `${cwd}/src/`, `${cwd}/node_modules/`] : [])];
}

/**
 * THE pipeline every stored string takes (message, labels, context keys and values, each stack line, and once
 * more the serialised context): environment / session secrets (Redactor), credential patterns, setup page
 * path, download URL fingerprint, then (JOB_LOG_PATHS=hash) remote paths.
 */
export function sanitize(s: string, r: Redactor, opts: { keepPosixPrefixes?: string[] } = {}): string {
  return scrubPaths(logSafeText(unadvertise(redactCredentials(r.redactString(s)))), [], process.env, opts);
}

/** For callers without a redactor: the same pipeline with the environment secrets. */
export function safeText(s: string): string {
  return sanitize(s, new Redactor(processSecrets()));
}

/**
 * A stack: every line through sanitize(). A server-side stack keeps the POSIX paths of frames in the service's
 * own code directories; a browser-reported stack is attacker-controlled text and keeps nothing.
 */
function safeStack(s: string, r: Redactor, trusted: boolean): string {
  const keep = trusted ? ownCodeDirs() : [];
  return s.split('\n').map(l => sanitize(l, r, trusted && /^\s+at /.test(l) ? { keepPosixPrefixes: keep } : {})).join('\n');
}

/** Deep copy: values under secret keys replaced (any type), keys and string values sanitized, depth bounded. */
function sanitizeTree(v: unknown, r: Redactor, depth = 0): unknown {
  if (typeof v === 'string') return sanitize(v, r);
  if (v === null || typeof v !== 'object') return typeof v === 'number' || typeof v === 'boolean' || v === null || v === undefined ? v : `<${typeof v}>`;
  if (depth >= MAX_CONTEXT_DEPTH) return '<nested too deep>';
  if (Array.isArray(v)) return v.slice(0, 100).map(x => sanitizeTree(x, r, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>).slice(0, 100)) {
    out[sanitize(k, r).slice(0, 80)] = isSecretKey(k) ? '<redacted>' : sanitizeTree(x, r, depth + 1);
  }
  return out;
}

/** The admin-only setup page is not advertised anywhere the API answers: console lines that name its path are stored without it. */
export const unadvertise = (s: string): string => s.replace(/\/setup\/[\w./-]*/g, '<admin page>');

export class ErrorRecorder {
  private store: ErrorLogStore | null = null;
  private pending = new Map<string, PendingGroup>();
  private timer: NodeJS.Timeout | null = null;
  private pruneTimer: NodeJS.Timeout | null = null;
  private flushing: Promise<void> | null = null;
  private failing = false;
  private muted = 0;
  private redactorOf: () => Redactor = () => new Redactor(storedSecrets());
  private versionCache: { version: string; commit: string | null } | null = null;
  private readonly flushMs: number;
  private readonly maxPendingGroups: number;
  private maxSamples: number;
  private readonly now: () => number;
  private readonly versionOf: () => { version: string; commit: string | null };
  private readonly logLine: (line: string) => void;
  /** Counters since start. */
  recorded = 0;
  dropped = 0;
  /** Browser reports refused by the rate limits (per user and for all users). */
  shed = 0;
  writeFailures = 0;
  lastWriteError: string | null = null;

  constructor(opts: RecorderOptions = {}) {
    this.flushMs = opts.flushMs ?? FLUSH_MS;
    this.maxPendingGroups = opts.maxPendingGroups ?? MAX_PENDING_GROUPS;
    this.maxSamples = opts.maxSamples ?? 5;
    this.now = opts.now ?? Date.now;
    this.versionOf = opts.version ?? (() => {
      const b = buildInfo();
      return { version: b.gitShort ? `${b.version}+${b.gitShort}` : b.version, commit: b.gitSha ?? null };
    });
    this.logLine = opts.log ?? ((l: string) => console.error(l));
  }

  /** Start writing to `store` (pending events are flushed into it); prunes now and hourly. */
  attach(store: ErrorLogStore): void {
    this.store = store;
    this.maxSamples = store.limits.maxSamples;
    this.schedule();
    const prune = () => { store.prune(this.now()).catch(e => this.fail('prune', e)); };
    prune();
    if (this.pruneTimer) clearInterval(this.pruneTimer);
    this.pruneTimer = setInterval(prune, PRUNE_EVERY_MS);
    this.pruneTimer.unref?.();
  }

  /** Flush what is pending and stop writing to the store (it is not closed here). */
  async detach(store?: ErrorLogStore): Promise<void> {
    if (store && this.store !== store) return;
    await this.flush().catch(() => undefined);
    if (this.timer) clearTimeout(this.timer);
    if (this.pruneTimer) clearInterval(this.pruneTimer);
    this.timer = null;
    this.pruneTimer = null;
    this.store = null;
  }

  get attachedStore(): ErrorLogStore | null {
    return this.store;
  }

  /** The redactor for every stored value (the server passes the one with the live session secrets). */
  setRedactor(fn: () => Redactor): void {
    this.redactorOf = fn;
  }

  /** Run fn with the console capture off (its console lines are not recorded). */
  quiet<T>(fn: () => T): T {
    this.muted++;
    try {
      return fn();
    } finally {
      this.muted--;
    }
  }

  get isQuiet(): boolean {
    return this.muted > 0;
  }

  version(): { version: string; commit: string | null } {
    if (!this.versionCache) {
      try { this.versionCache = this.versionOf(); } catch { this.versionCache = { version: 'unknown', commit: null }; }
    }
    return this.versionCache;
  }

  private redactor(): Redactor {
    try {
      const r = this.redactorOf();
      for (const v of extraSecrets()) r.addSecret(v);
      return r;
    } catch { return new Redactor(storedSecrets()); }
  }

  /** Record one occurrence. Never throws, never waits. */
  record(ev: ErrorEvent): void {
    try {
      this.recorded++;
      const r = this.redactor();
      // One pipeline (sanitize) for every field, labels included
      const clean = (s: unknown, n: number): string => cap(sanitize(String(s ?? ''), r).replace(CONTROL, ' ').trim(), n);
      const message = clean(ev.message, MAX_MESSAGE) || '(no message)';
      const kind = ev.kind ? clean(ev.kind, 80) : null;
      const route = ev.route ? clean(ev.route, 200) : null;
      const status = typeof ev.status === 'number' && Number.isFinite(ev.status) ? Math.trunc(ev.status) : null;
      const source = clean(ev.source, 30) || 'unknown';
      const severity: Severity = ev.severity === 'error' || ev.severity === 'warn' ? ev.severity : 'info';
      const pattern = source === 'client' ? normalizeClientMessage(message) : normalizeMessage(message);
      const id = fingerprintOf({ source, kind, route, status, pattern });
      const atMs = ev.at ?? this.now();
      const at = new Date(atMs).toISOString();
      const v = this.version();
      const sample: ErrorSample = {
        at,
        message,
        context: this.context(ev.context, r),
        stack: ev.stack ? cap(safeStack(String(ev.stack), r, source !== 'client'), MAX_STACK) : null,
        version: v.version,
        commit: v.commit,
      };
      const g = this.pending.get(id);
      if (g) {
        g.count++;
        if (at < g.firstAt) g.firstAt = at;
        if (at > g.lastAt) g.lastAt = at;
        if (severity === 'error' || (severity === 'warn' && g.severity === 'info')) g.severity = severity;
        g.samples.push(sample);
        if (g.samples.length > this.maxSamples) g.samples.splice(0, g.samples.length - this.maxSamples);
      } else {
        if (this.pending.size >= this.maxPendingGroups) {
          this.dropped++;
          return;
        }
        this.pending.set(id, {
          id, source, severity, kind, route, status, pattern, title: cap(message, 200), count: 1,
          firstAt: at, lastAt: at, version: v.version, samples: [sample],
        });
      }
      this.schedule();
    } catch {
      this.dropped++;
    }
  }

  private context(ctx: Record<string, unknown> | null | undefined, r: Redactor): Record<string, unknown> | null {
    if (!ctx || typeof ctx !== 'object') return null;
    let redacted: Record<string, unknown>;
    try { redacted = sanitizeTree(r.redact(ctx), r) as Record<string, unknown>; } catch { return { unreadable: true }; }
    let json: string;
    // Backstop over the serialised form; the path pass ran on every key and value (here it could split JSON escapes)
    try { json = logSafeText(unadvertise(redactCredentials(r.redactString(JSON.stringify(redacted) ?? 'null')))); } catch { return { unreadable: true }; }
    if (json.length <= MAX_CONTEXT) {
      try { return JSON.parse(json) as Record<string, unknown>; } catch { return { unreadable: true }; }
    }
    return { truncated: true, keys: Object.keys(redacted).slice(0, 40) };
  }

  private schedule(): void {
    if (!this.store || this.timer || this.pending.size === 0) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.flush();
    }, this.flushMs);
    this.timer.unref?.();
  }

  private fail(what: string, e: unknown): void {
    this.writeFailures++;
    this.lastWriteError = e instanceof Error ? e.message : String(e);
    if (this.failing) return;
    this.failing = true;
    try {
      this.quiet(() => this.logLine(`⚠️ [errorlog] ${what} of the error log failed (further failures are not logged until a write succeeds): ${this.redactor().redactString(this.lastWriteError ?? '')}`));
    } catch { /* never throw */ }
  }

  /** Write everything pending now (one transaction). Resolves when written or dropped; never rejects. */
  flush(): Promise<void> {
    if (this.flushing) return this.flushing.then(() => this.flush());
    const store = this.store;
    if (!store || this.pending.size === 0) return Promise.resolve();
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    const batch = [...this.pending.values()];
    this.pending.clear();
    const p = store.writeBatch(batch).then(() => {
      if (this.failing) {
        this.failing = false;
        try { this.quiet(() => this.logLine('✅ [errorlog] writing the error log works again')); } catch { /* ignore */ }
      }
    }, e => {
      this.dropped += batch.reduce((n, g) => n + g.count, 0);
      this.fail('write', e);
    }).finally(() => {
      this.flushing = null;
      this.schedule();
    });
    this.flushing = p;
    return p;
  }

  /** Occurrences waiting for the next flush. */
  get pendingCount(): number {
    let n = 0;
    for (const g of this.pending.values()) n += g.count;
    return n;
  }

  stats(): { recorded: number; dropped: number; shed: number; pending: number; writeFailures: number; lastWriteError: string | null } {
    return { recorded: this.recorded, dropped: this.dropped, shed: this.shed, pending: this.pendingCount, writeFailures: this.writeFailures, lastWriteError: this.lastWriteError };
  }
}

/** The process-wide recorder. */
export const errorLog = new ErrorRecorder();

/** `[mail]`, `[AUTH]`, `[QUEUE-DB]`: the tag of a console line, used as its kind. */
export function consoleTag(line: string): string | null {
  const m = /\[([A-Za-z][\w .-]{0,30})\]/.exec(line.slice(0, 120));
  return m ? m[1].trim() : null;
}

/**
 * Console hook (installed with the console ring, src/diagnose/log-ring.ts): every console.warn /
 * console.error line becomes a `console` event; an Error argument gives the stack. Lines written
 * inside quiet() and lines without a letter (separators) are skipped.
 */
export function recordConsole(level: 'warn' | 'error', args: unknown[], recorder: ErrorRecorder = errorLog): void {
  if (recorder.isQuiet) return;
  try {
    let stack: string | null = null;
    const parts = args.map(a => {
      if (a instanceof Error) {
        if (!stack && a.stack) stack = a.stack;
        return `${a.name}: ${a.message}`;
      }
      return a;
    });
    let line: string;
    try {
      line = util.formatWithOptions({ depth: 3, breakLength: Infinity, colors: false }, ...parts);
    } catch {
      line = parts.map(a => String(a)).join(' ');
    }
    line = line.replace(/\s+/g, ' ').trim();
    if (!/[A-Za-z]{2}/.test(line)) return;
    recorder.record({ source: 'console', severity: level, message: line, kind: consoleTag(line), stack });
  } catch { /* never break logging */ }
}

/** uncaughtException / unhandledRejection, with the stack when the reason is an Error. */
export function recordProcessError(kind: 'uncaughtException' | 'unhandledRejection', reason: unknown, recorder: ErrorRecorder = errorLog): void {
  try {
    const err = reason instanceof Error ? reason : null;
    let text: string;
    try {
      text = err ? `${err.name}: ${err.message}` : util.inspect(reason, { depth: 2, breakLength: Infinity });
    } catch {
      text = String(reason);
    }
    recorder.record({
      source: 'process', severity: 'error', kind, message: text, stack: err?.stack ?? null,
      context: { type: err ? err.constructor?.name ?? 'Error' : typeof reason, ...(err && (err as { code?: unknown }).code !== undefined ? { code: String((err as { code?: unknown }).code) } : {}) },
    });
  } catch { /* never throw */ }
}
