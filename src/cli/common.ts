/**
 * What every operator CLI command shares: the io seam, argument parsing, the configuration (environment plus Docker
 * secrets through the server's own loader, on a copy), the redactor every output line passes, the error kinds and the
 * one output switch (text lines or --json). Commands live in health.ts, store.ts, live.ts and mcp.ts.
 */
import type { JWTVerifyGetKey } from 'jose';
import { processSecrets } from '../diagnose/log-ring.js';
import { Redactor } from '../diagnostics/redact.js';
import { readMailConfig } from '../notify/mailer.js';
import { loadSecretFiles, unresolvedSecretPaths } from '../server/secret-env.js';
import type { Out } from './output.js';

export interface CliIo {
  env: NodeJS.ProcessEnv;
  /** stdout: the command's answer (valid JSON with --json). */
  out: (text: string) => void;
  /** stderr: errors and notes. */
  err: (text: string) => void;
  readStdin: () => Promise<string>;
  color: boolean;
  /** Test seams. */
  keys?: JWTVerifyGetKey;
  now?: () => number;
  /** Stops `errors --follow`. */
  signal?: AbortSignal;
  followIntervalMs?: number;
}

export interface Args { cmd: string[]; flags: Map<string, string | true> }

/** Flags that take a value (`--limit 20` or `--limit=20`). */
const VALUE_FLAGS = new Set(['url', 'limit', 'status', 'search', 'days', 'stage', 'host', 'incident', 'service', 'kind', 'to', 'token-file', 'state', 'since']);

/** Wrong use of the CLI: exit 2. */
export class UsageError extends Error {}
/** A check or a read failed: exit 1. */
export class CliError extends Error {}
/** The running server could not be reached: exit 3. */
export class UnreachableError extends Error {}

export function parseArgs(argv: string[]): Args {
  const cmd: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--') && a.length > 2) {
      const eq = a.indexOf('=');
      const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
      let value: string | true = true;
      if (eq > 0) value = a.slice(eq + 1);
      else if (VALUE_FLAGS.has(name)) {
        const v = argv[i + 1];
        if (v === undefined) throw new UsageError(`--${name} needs a value`);
        value = v;
        i++;
      }
      if (eq > 0 && !VALUE_FLAGS.has(name)) throw new UsageError(`--${name} takes no value (got --${a.slice(2)})`);
      flags.set(name, value);
    } else cmd.push(a);
  }
  return { cmd, flags };
}

export const flag = (a: Args, n: string): string | undefined => { const v = a.flags.get(n); return typeof v === 'string' ? v : undefined; };
export const has = (a: Args, n: string): boolean => a.flags.has(n);

/** `--limit` as a whole number in 1..max (default `def`). */
export function limitFlag(a: Args, def: number, max = 1_000): number {
  const raw = flag(a, 'limit');
  if (raw === undefined) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) throw new UsageError('--limit takes a positive whole number');
  return Math.min(n, max);
}

/** The arguments of `<command> [json]`: one JSON object (or nothing). */
export function jsonArg(raw: string | undefined, example: string): Record<string, unknown> {
  if (raw === undefined) return {};
  let v: unknown;
  try { v = JSON.parse(raw); } catch { throw new UsageError(`the arguments must be one JSON object, e.g. '${example}'`); }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new UsageError('the arguments must be one JSON object');
  return v as Record<string, unknown>;
}

// ------------------------------------------------------------------ configuration

export interface Ctx {
  /** The environment with Docker secrets loaded (a copy: process.env is never changed). */
  env: NodeJS.ProcessEnv;
  /** Names filled from the secrets directory by the server's loader. */
  fromFiles: Set<string>;
  /** Variables whose value is a path under the secrets directory that does not exist. */
  unresolved: Map<string, string>;
  /** Why the secret loader failed (unreadable secret file), else null. */
  secretError: string | null;
  redactor: Redactor;
  /** Text redaction of every output line (scrubText). */
  scrub: (text: string) => string;
}

/** Field names whose value is a secret, wherever they appear in free text or JSON text. */
const SECRET_NAMES = 'csrf[-_]?token|x-csrf-token|access[-_]?token|refresh[-_]?token|id[-_]?token|token|authcode|password|passwd|secret|api[-_]?key|phpsessid|deviceid|sessionid|mfa[-_]?seed|totp|otp|mfa[-_]?code|twofactor[-_]?code';
const mark = (_m: string, k: string, sep: string, val: string): string => `${k}${sep}<redacted:len=${val.length}>`;
const SCRUBS: Array<[RegExp, (...m: string[]) => string]> = [
  // PEM blocks (a CA bundle or a key pasted where a path belongs), also one cut before its END line
  [/-----BEGIN [A-Z0-9 ]+-----(?:[\s\S]*?-----END [A-Z0-9 ]+-----|[A-Za-z0-9+/=\s\\]*)/g, (): string => '<redacted:pem>'],
  // a bearer token in any text; Basic credentials after an Authorization name (plain "Basic" is a common word)
  [/\b(Bearer)(\s+)([A-Za-z0-9._~+/=-]{12,})/g, mark],
  [/\b(Authorization\\?"?\s*[:=]\s*\\?"?Basic)(\s+)([A-Za-z0-9+/=]{8,})/gi, mark],
  // "name": "value" (JSON text, also escaped inside a JSON string): only the quoted value, so the JSON stays valid
  [new RegExp(`\\b(${SECRET_NAMES})(\\\\?"\\s*:\\s*\\\\?")(?!<redacted)([^"\\\\]{4,})`, 'gi'), mark],
  // "totp": 123456 (a number under a one-time-code name)
  [new RegExp(`\\b(totp|otp|authcode|mfa[-_]?code|twofactor[-_]?code)(\\\\?"\\s*:\\s*)(\\d{4,})`, 'gi'), (_m, k, sep, val): string => `${k}${sep}"<redacted:len=${val.length}>"`],
  // name="value" / name='value'
  [new RegExp(`\\b(${SECRET_NAMES})(\\s*[:=]\\s*\\\\?["'])(?!<redacted)([^"'\\\\\\n]{4,})`, 'gi'), mark],
  // name=value / name: value
  [new RegExp(`\\b(${SECRET_NAMES})(\\s*[:=]\\s*)(?!<redacted)([^\\s"'&;,}<]{4,})`, 'gi'), mark],
  // a Cookie / Set-Cookie header value, whatever the cookie names (last: the named fields inside are already masked)
  [/\b((?:Set-)?Cookie)(\\?"?\s*:\s*\\?"?)([^\n"\\]{4,})/gi, mark],
];

/**
 * Every output line: the shared redactor (the configured secret values and its cookie / csrfToken patterns), then
 * the free-text forms above, which catch values this process was never told about (an error title in errors.db, a
 * server answer).
 */
export function scrubText(redactor: Redactor, text: string): string {
  let out = redactor.redactString(text);
  for (const [re, fn] of SCRUBS) out = out.replace(re, fn as (substring: string, ...args: string[]) => string);
  return out;
}

/**
 * The secret values every output line is scrubbed of: what the server's own log ring masks (password raw and
 * decoded, MFA seed, Public API key in both forms, diagnose token, archive password) plus the SMTP password and the
 * other archive passwords. Values under 4 characters are skipped by the Redactor (too collision-prone).
 */
export function secretValues(env: NodeJS.ProcessEnv, fromFiles: ReadonlySet<string>): string[] {
  let smtp = '';
  try { smtp = readMailConfig(env, undefined, fromFiles).password; } catch { /* unreadable: nothing to mask */ }
  return [...processSecrets(env), smtp, env.SMTP_PASSWORD, env.QUARANTINE_ARCHIVE_PASSWORD, env.REMOTE_ARCHIVE_PASSWORD]
    .filter((s): s is string => typeof s === 'string' && s.length > 0);
}

/** Loads the Docker secrets into a copy of the environment through src/server/secret-env.ts (path-valued variables stay paths). */
export function loadCtx(base: NodeJS.ProcessEnv): Ctx {
  const env: NodeJS.ProcessEnv = { ...base };
  let secretError: string | null = null;
  let loaded: string[] = [];
  try {
    loaded = loadSecretFiles(env);
  } catch (e) {
    // The message names the variable and the path, never a value
    secretError = e instanceof Error ? e.message : String(e);
  }
  const fromFiles = new Set(loaded);
  // The loader's map is process-wide: only what is still a path in THIS environment
  const unresolved = new Map([...unresolvedSecretPaths()].filter(([k, p]) => env[k] === p));
  const redactor = new Redactor(secretValues(env, fromFiles));
  return { env, fromFiles, unresolved, secretError, redactor, scrub: t => scrubText(redactor, t) };
}

// ------------------------------------------------------------------ output

export type Handler = (a: Args, io: CliIo, o: Out, json: boolean, ctx: Ctx) => Promise<number>;

/** Prints the collected lines, or `data` as JSON with --json (redacted as data first, then as text by the writer). */
export function emit(io: CliIo, o: Out, json: boolean, data: unknown, ctx: Ctx): void {
  if (json) io.out(`${JSON.stringify(ctx.redactor.redact(data), null, 2)}\n`);
  else if (o.lines.length) io.out(`${o.lines.join('\n')}\n`);
  o.lines = [];
}

/** A note on stderr (never mixed into --json stdout). */
export function note(io: CliIo, text: string): void {
  io.err(`note: ${text}\n`);
}
