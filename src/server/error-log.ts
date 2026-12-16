/**
 * Console line for every HTTP response with status >= 400, whichever router produced it:
 * what the UI or an API client is shown as an error is also in the docker log, at the
 * default log level. One line per response: status, method, path, user, the error text of
 * the body (error / message / details / code / hint, plus the NAMES of invalid fields and
 * missing variables, never their values). Secrets are redacted, the query string is dropped,
 * the remote path of a download URL is fingerprinted (safeUrl). Identical lines (same method,
 * path, status, text) are printed once per ERROR_LOG_REPEAT_MS and then summed up, so a page
 * that polls a failing endpoint every few seconds does not flood the log.
 *
 * Where the text comes from:
 *  - res.locals[ERROR_LOG_BODY] when a route set it (sendJsonQuiet writes with res.end and
 *    puts its body there; the app's final error handler puts the thrown error there);
 *  - else the body given to res.json() / res.send() while the status was already >= 400
 *    (string bodies are kept up to CAPTURE_MAX characters, Buffers and success bodies are
 *    never kept);
 *  - else the status text.
 * A response whose headers went out but which never finished (a download cut off midway,
 * the server stream destroyed, the client gone) gets a warning line too; event streams
 * (SSE) and requests the client left before any answer do not.
 *
 * Every such response is also recorded in the persistent error log (src/errorlog), each occurrence
 * counted (also those the console line sums up): source `http`, the Express route pattern (or the
 * path with id-like segments replaced), status, method, user, duration. 5xx are `error`, other 4xx
 * and cut-off responses `warn`, and the expected probe answers 401 / 403 / 404 / 405 `info` (hidden
 * by the default listing). The console line itself is written with the error log's capture off, so
 * it is not stored a second time as a console line. A route that marks its answer as an expected state
 * (res.locals[ERROR_LOG_EXPECTED]: a dashboard API whose feature is off, answering 404 `disabled`; GET
 * on /mcp, refused with 405 as the Streamable HTTP spec allows) keeps its console line but is not recorded.
 */
import type { Request, RequestHandler, Response } from 'express';
import { Redactor } from '../diagnostics/redact.js';
import { processSecrets } from '../diagnose/log-ring.js';
import { errorLog, type ErrorEvent } from '../errorlog/recorder.js';
import { normalizePath } from '../errorlog/fingerprint.js';

export const ERROR_LOG_REPEAT_MS = 60_000;
/** res.locals key: a log-safe error body (only its error/message/code/hint/... fields are read). */
export const ERROR_LOG_BODY = 'errorLogBody';
/** res.locals key: the redacted stack of the error behind a 5xx (stored with the error log sample, not printed twice). */
export const ERROR_LOG_STACK = 'errorLogStack';
/** res.locals key: the route already printed its own console line for this response (still recorded in the error log). */
export const ERROR_LOG_CONSOLE_DONE = 'errorLogConsoleDone';
/** res.locals key: the user of the response when it is not the forward-auth header's (the MCP endpoint: the token's user). */
export const ERROR_LOG_USER = 'errorLogUser';
/**
 * res.locals key: the answer is an expected state, not an error (a feature switched off on this server, an optional
 * protocol probe the server may refuse): the console line is kept, nothing is recorded in the error log.
 */
export const ERROR_LOG_EXPECTED = 'errorLogExpected';
/** Statuses that answer expected probes / stale links: recorded at `info`, hidden by default. */
export const NOISE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 405]);
const MAX_KEYS = 500;
const MAX_TEXT = 400;
const CAPTURE_MAX = 4000;

export interface ErrorLogOptions {
  now?: () => number;
  warn?: (line: string) => void;
  error?: (line: string) => void;
  /** Path as logged (default: the path as requested); the query string is always dropped. */
  safeUrl?: (url: string) => string;
  /** Redactor per logged line (default: the secrets in the environment: password, seed, API key, ...). */
  redactor?: () => Redactor;
  repeatMs?: number;
  /** Persistent error log sink (default: the process-wide recorder); null = console only. */
  record?: ((ev: ErrorEvent) => void) | null;
  /** Runs the console write with the error log's console capture off (default: errorLog.quiet). */
  quiet?: (fn: () => void) => void;
}

/** Severity in the error log of an HTTP error response. */
export function httpSeverity(status: number, cutOff: boolean): ErrorEvent['severity'] {
  if (status >= 500) return 'error';
  if (cutOff) return 'warn';
  return NOISE_STATUSES.has(status) ? 'info' : 'warn';
}

/** Route for grouping: the Express route pattern when one matched, else the path with id-like segments replaced. */
function routeOf(req: Request, safePath: string): string {
  const r = (req as Request & { route?: { path?: unknown } }).route;
  if (r && typeof r.path === 'string' && r.path !== '*' && r.path !== '/*') return `${req.baseUrl || ''}${r.path === '/' && req.baseUrl ? '' : r.path}`;
  return normalizePath(safePath);
}

/** Hand the error logger a body for a response written without res.json / res.send. */
export function setErrorLogBody(res: Response, body: unknown): void {
  if (res.locals) res.locals[ERROR_LOG_BODY] = body;
}

const names = (v: unknown): string[] => {
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string');
  if (v && typeof v === 'object') return Object.keys(v);
  return [];
};

/** The error text of an error body: "error: message (code) | hint: ... [fields: a, b]". */
export function errorTextOf(body: unknown): string {
  if (typeof body === 'string') {
    const t = body.trim();
    if (t.startsWith('{') && t.length < CAPTURE_MAX) {
      try {
        return errorTextOf(JSON.parse(t));
      } catch { /* not JSON: use the text */ }
    }
    return t.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  }
  if (!body || typeof body !== 'object' || Buffer.isBuffer(body)) return '';
  const b = body as Record<string, unknown>;
  const s = (v: unknown): string => {
    if (typeof v === 'string') return v.trim();
    if (v && typeof v === 'object' && typeof (v as { message?: unknown }).message === 'string') return ((v as { message: string }).message).trim();
    return '';
  };
  const parts = [s(b.error), s(b.message), s(b.details)].filter((v, i, a) => v && a.indexOf(v) === i);
  let text = parts.join(': ');
  if (s(b.code)) text += ` (${s(b.code)})`;
  if (s(b.hint)) text += ` | hint: ${s(b.hint)}`;
  // Names only: field messages can quote the typed value (a few characters of an MFA seed).
  const fields = names(b.fields).slice(0, 12);
  if (fields.length) text += ` [fields: ${fields.join(', ')}]`;
  const missing = names(b.missing).slice(0, 12);
  if (missing.length) text += ` [missing: ${missing.join(', ')}]`;
  return text.trim();
}

// eslint-disable-next-line no-control-regex
const clean = (s: string, max: number): string => s.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, max);

export function errorResponseLogger(opts: ErrorLogOptions = {}): RequestHandler {
  const now = opts.now ?? Date.now;
  const warn = opts.warn ?? ((l: string) => console.warn(l));
  const error = opts.error ?? ((l: string) => console.error(l));
  const safeUrl = opts.safeUrl ?? ((u: string) => u);
  const redactorOf = opts.redactor ?? (() => new Redactor(processSecrets()));
  const repeatMs = opts.repeatMs ?? ERROR_LOG_REPEAT_MS;
  const record = opts.record === undefined ? (ev: ErrorEvent) => errorLog.record(ev) : opts.record;
  const quiet = opts.quiet ?? (opts.record === undefined ? (fn: () => void) => errorLog.quiet(fn) : (fn: () => void) => fn());
  const seen = new Map<string, { at: number; suppressed: number }>();

  const emit = (req: Request, res: Response, body: unknown, finished: boolean, startedAt: number): void => {
    const status = res.statusCode;
    const cutOff = !finished;
    if (status < 400 && !cutOff) return;
    const url = req.originalUrl || req.url || '';
    const redactor = redactorOf();
    const path = clean(redactor.redactString(safeUrl(url.split('?')[0])), 300);
    // The header is set by the forward-auth proxy, but a direct-port client can put anything in it
    const localUser = res.locals ? res.locals[ERROR_LOG_USER] : undefined;
    const user = clean(redactor.redactString(typeof localUser === 'string' ? localUser : req.get('x-authentik-username') || ''), 100);
    const local = res.locals ? res.locals[ERROR_LOG_BODY] : undefined;
    const raw = errorTextOf(local !== undefined ? local : body).slice(0, CAPTURE_MAX);
    let text = clean(redactor.redactString(raw).replace(/\s+/g, ' '), MAX_TEXT);
    if (!text) text = status >= 400 ? res.statusMessage || 'no error text in the response' : '';
    if (cutOff) text = `${text ? `${text}; ` : ''}response cut off before its end (client closed the connection or the server stream failed)`;
    const t = now();
    if (record && !(res.locals && res.locals[ERROR_LOG_EXPECTED] === true && !cutOff)) {
      try {
        const stack = res.locals ? res.locals[ERROR_LOG_STACK] : undefined;
        record({
          source: 'http', severity: httpSeverity(status, cutOff), kind: req.method, route: routeOf(req, path), status,
          message: text, stack: typeof stack === 'string' ? stack : null, at: t,
          context: { method: req.method, path, status, ...(user ? { user } : {}), durationMs: Math.max(0, t - startedAt), ...(cutOff ? { cutOff: true } : {}) },
        });
      } catch { /* the error log must never break a response */ }
    }
    if (res.locals && res.locals[ERROR_LOG_CONSOLE_DONE] === true && !cutOff) return;
    const key =`${req.method} ${path} ${status} ${text}`;
    const prev = seen.get(key);
    if (prev && t - prev.at < repeatMs) {
      prev.suppressed++;
      return;
    }
    const repeated = prev && prev.suppressed > 0 ? ` (+${prev.suppressed} identical since the last line)` : '';
    if (seen.size >= MAX_KEYS) {
      for (const [k, v] of seen) if (t - v.at >= repeatMs) seen.delete(k);
      if (seen.size >= MAX_KEYS) seen.clear();
    }
    seen.set(key, { at: t, suppressed: 0 });
    const line = `[http] ${status} ${req.method} ${path}${user ? ` by ${user}` : ''}: ${text}${repeated}`;
    quiet(() => (status >= 500 ? error : warn)(line));
  };

  return (req: Request, res: Response, next) => {
    const startedAt = now();
    let body: unknown;
    // Only error bodies are kept (a success body is never held until 'finish').
    const capture = (b: unknown): void => {
      if (body !== undefined || res.statusCode < 400) return;
      if (typeof b === 'string') body = b.length > CAPTURE_MAX ? b.slice(0, CAPTURE_MAX) : b;
      else if (b && typeof b === 'object' && !Buffer.isBuffer(b) && !ArrayBuffer.isView(b)) body = b;
    };
    const json = res.json;
    res.json = function (this: Response, b?: unknown) {
      try { capture(b); } catch { /* never break a response */ }
      return json.call(this, b);
    } as Response['json'];
    const send = res.send;
    res.send = function (this: Response, b?: unknown) {
      try { capture(b); } catch { /* never break a response */ }
      return send.call(this, b);
    } as Response['send'];

    let done = false;
    const end = (finished: boolean): void => {
      if (done) return;
      done = true;
      try {
        if (!finished) {
          // Nothing was answered yet (the client left first), or an event stream that simply ended: no line.
          if (!res.headersSent) return;
          if (/text\/event-stream/i.test(String(res.getHeader('content-type') ?? ''))) return;
        }
        emit(req, res, body, finished, startedAt);
      } catch {
        /* logging must never break a response */
      } finally {
        body = undefined;
      }
    };
    res.on('finish', () => end(true));
    res.on('close', () => end(res.writableFinished));
    next();
  };
}
