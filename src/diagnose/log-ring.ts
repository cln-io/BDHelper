/**
 * In-memory ring buffer of the last warn/error log lines (default 200), fed by a one-time hook
 * on console.warn / console.error (installed in src/server/app.ts). Every line is redacted
 * (password, seed, diagnose token, archive password, csrfToken= / PHPSESSID= patterns) and
 * capped before it is stored, so the state report and the /setup bundle can show it as-is.
 * The same hook feeds the registered console sinks (addConsoleSink: the persistent error log).
 */
import util from 'util';
import { environmentSecrets, onRuntimeSecret, Redactor } from '../diagnostics/redact.js';
import { apiKeyFromEnv } from '../inventory/public-api-client.js';

export interface LogLine {
  ts: string;
  level: 'warn' | 'error';
  msg: string;
}

export const LOG_RING_SIZE = 200;
const MAX_LINE_CHARS = 600;

export function processSecrets(env: NodeJS.ProcessEnv = process.env): string[] {
  const apiKey = apiKeyFromEnv(env);
  // The Public API key, raw and as it travels (Authorization: Basic base64(key + ':')).
  const apiKeyForms = apiKey ? [apiKey, Buffer.from(`${apiKey}:`).toString('base64')] : [];
  return [...environmentSecrets(env), ...apiKeyForms, env.DIAGNOSE_TOKEN, env.DOWNLOAD_ARCHIVE_PASSWORD].filter((s): s is string => typeof s === 'string' && s.length >= 4);
}

export class LogRing {
  private buf: LogLine[] = [];
  private redactor: Redactor;

  constructor(private readonly cap: number = LOG_RING_SIZE, secrets: string[] = processSecrets(), private readonly now: () => number = Date.now) {
    this.redactor = new Redactor(secrets);
  }

  /** Register more secret values (e.g. once secrets are loaded from files). */
  addSecrets(values: Array<string | null | undefined>): void {
    for (const v of values) this.redactor.addSecret(v);
  }

  push(level: LogLine['level'], args: unknown[]): void {
    let msg: string;
    try {
      msg = util.formatWithOptions({ depth: 3, breakLength: Infinity, colors: false }, ...args);
    } catch {
      msg = args.map(a => String(a)).join(' ');
    }
    msg = this.redactor.redactString(msg.replace(/\s+/g, ' ').trim());
    if (msg.length > MAX_LINE_CHARS) msg = `${msg.slice(0, MAX_LINE_CHARS)}…`;
    this.buf.push({ ts: new Date(this.now()).toISOString(), level, msg });
    if (this.buf.length > this.cap) this.buf.splice(0, this.buf.length - this.cap);
  }

  /** Oldest first. */
  lines(): LogLine[] {
    return this.buf.slice();
  }

  clear(): void {
    this.buf = [];
  }
}

/** The process-wide ring. */
export const logRing = new LogRing();
// Session values loaded from the data volume later on (console-session.json) are masked from then on
onRuntimeSecret(v => logRing.addSecrets([v]));

const HOOKED = Symbol.for('edr.diagnose.logRingHooked');
const SINKS = Symbol.for('edr.diagnose.consoleSinks');

/** Receives every console.warn / console.error call of a hooked console (the error log, src/errorlog). */
export type ConsoleSink = (level: LogLine['level'], args: unknown[]) => void;

type HookedConsole = Console & { [HOOKED]?: boolean; [SINKS]?: Set<ConsoleSink> };

/** Register a sink on the (hooked or later hooked) console; returns the unregister function. */
export function addConsoleSink(sink: ConsoleSink, target: Console = console): () => void {
  const t = target as HookedConsole;
  if (!t[SINKS]) t[SINKS] = new Set();
  t[SINKS].add(sink);
  return () => { t[SINKS]?.delete(sink); };
}

/**
 * Wrap console.warn / console.error once (idempotent); the original output is unchanged. Each call
 * goes to the ring and to every registered sink; a sink that logs itself is not fed its own line.
 */
export function installConsoleRing(ring: LogRing = logRing, target: Console = console): boolean {
  const t = target as HookedConsole;
  if (t[HOOKED]) return false;
  t[HOOKED] = true;
  if (!t[SINKS]) t[SINKS] = new Set();
  ring.addSecrets(processSecrets());
  let inSink = false;
  for (const level of ['warn', 'error'] as const) {
    const original = t[level].bind(t);
    t[level] = (...args: unknown[]) => {
      try { ring.push(level, args); } catch { /* never break logging */ }
      if (!inSink) {
        inSink = true;
        try {
          for (const sink of t[SINKS] ?? []) {
            try { sink(level, args); } catch { /* never break logging */ }
          }
        } finally {
          inSink = false;
        }
      }
      original(...args);
    };
  }
  return true;
}
