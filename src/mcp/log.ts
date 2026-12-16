/**
 * `[mcp]` console lines and error-log records.
 *
 * Project rule: every error a client is shown is also in the docker console at the default log level. A refused
 * request gets ONE `[mcp]` line with the reason; the HTTP error logger (src/server/error-log.ts) still records
 * the response in the error log (with the same reason, via res.locals) but does not print its own `[http]` line.
 *
 * Never logged: the token, the Authorization header, LiteLLM's x-litellm-api-key, tool arguments.
 */
import type { Response } from 'express';
import { errorLog } from '../errorlog/recorder.js';
import { ERROR_LOG_BODY, ERROR_LOG_CONSOLE_DONE, ERROR_LOG_EXPECTED, ERROR_LOG_USER } from '../server/error-log.js';
import { redactForLog } from '../server/log-safe.js';

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]+/g;

/** One printable token of at most `max` characters (values from tokens and headers are attacker-controlled). */
export function safe(value: unknown, max = 200): string {
  const s = redactForLog(String(value ?? '')).replace(CONTROL, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function mcpInfo(line: string): void {
  console.log(`[mcp] ${line}`);
}

export function mcpWarn(line: string): void {
  errorLog.quiet(() => console.warn(`[mcp] ${line}`));
}

export function mcpError(line: string): void {
  errorLog.quiet(() => console.error(`[mcp] ${line}`));
}

/**
 * A refused HTTP request: the `[mcp]` line, the reason for the error-log record of the response (written by the
 * HTTP error logger when the response finishes), the user it belongs to.
 */
export function noteRefusal(res: Response, status: number, rawReason: string, rawWho: string | null, whoVerified = true, expected = false): void {
  const reason = rawReason.replace(CONTROL, ' ');
  // A name from a token that failed its signature check is only a claim: shown as such, never the record's user
  const claimed = rawWho && !whoVerified ? ` (token claims user ${safe(rawWho, 100)}, unverified)` : '';
  const who = whoVerified ? rawWho : null;
  const line = `${status} ${reason}${who ? ` (user ${safe(who, 100)})` : claimed}`;
  // expected: a refusal the protocol foresees (GET /mcp probing for the optional SSE stream): an info line, no
  // error-log record
  if (expected) mcpInfo(line); else if (status >= 500) mcpError(line); else mcpWarn(line);
  if (res.locals) {
    if (expected) res.locals[ERROR_LOG_EXPECTED] = true;
    res.locals[ERROR_LOG_CONSOLE_DONE] = true;
    res.locals[ERROR_LOG_BODY] = { error: 'mcp', message: reason };
    if (who) res.locals[ERROR_LOG_USER] = who;
  }
}

/** A tool failure that is not an HTTP error (the MCP answer is 200 with isError): its own error-log record. */
export function recordToolError(tool: string, severity: 'info' | 'warn' | 'error', code: string, message: string, user: string, stack?: string | null): void {
  errorLog.record({
    source: 'mcp', severity, kind: code, route: `tool:${tool}`, message: `${tool}: ${message}`,
    stack: stack ?? null, context: { tool, user, code },
  });
}
