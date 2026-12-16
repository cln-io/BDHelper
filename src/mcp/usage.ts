/**
 * What the MCP audit record keeps about a tool call's arguments, for the usage page (/dashboard/status/mcp/usage):
 *
 * - `arg_keys` (every call): the top-level argument names the model sent, sorted, at most 20. Names only: the
 *   schema's own parameter names, or a name the model made up (a sign the description misled it); a name that is not
 *   identifier-shaped (1-40 of A-Z a-z 0-9 _ . -) is stored as `[other name]`, so no free text hides in a name.
 * - `args_preview` (failed and refused calls only): a truncated, redacted JSON of the arguments, at most
 *   ARGS_PREVIEW_MAX chars: strings cut at 80 chars, arrays at 5 items, objects at 20 keys and 3 levels, values of
 *   secret-like keys (password, token, key, cookie, totp, seed, ...) replaced, other names as for arg_keys, every
 *   secret this process holds removed (redactForLog). Removed again after MCP_USAGE_RETENTION_DAYS
 *   (DashboardStore.pruneMcpArgPreviews).
 * - `issues` (calls the SDK refused before the tool ran: invalid arguments): at most 5 schema issues as
 *   `path: message` (the schema's messages name types and allowed values, not the value sent), 160 chars each.
 */
import type { z } from 'zod';
import { redactForLog } from '../server/log-safe.js';

export const ARGS_PREVIEW_MAX = 600;
const STRING_MAX = 80;
const ARRAY_MAX = 5;
const KEYS_MAX = 20;
const DEPTH_MAX = 3;
const SECRET_KEY = /pass(word|wd|phrase)?|secret|token|api[_-]?key|apikey|cookie|authori[sz]ation|auth[_-]?code|credential|bearer|session|totp|otp|mfa|seed|private[_-]?key|signature/i;
/** An argument or tool name worth keeping as written; anything else is replaced (a name can carry free text too). */
const NAME_RE = /^[A-Za-z0-9_.-]{1,40}$/;

/** A caller-supplied name as stored: identifier-shaped names as they are, anything else a fixed placeholder. */
export function safeName(k: string): string {
  return NAME_RE.test(k) ? k : '[other name]';
}

function cut(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max)}…(+${s.length - max} chars)` : s;
}

function shrink(v: unknown, depth: number): unknown {
  // Cut before the redaction pass (bounded work), then again to the stored length
  if (typeof v === 'string') return cut(redactForLog(v.slice(0, 1024)), STRING_MAX);
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return v;
  if (Array.isArray(v)) {
    if (depth >= DEPTH_MAX) return `[${v.length} items]`;
    const out: unknown[] = v.slice(0, ARRAY_MAX).map(x => shrink(x, depth + 1));
    if (v.length > ARRAY_MAX) out.push(`…(+${v.length - ARRAY_MAX} more)`);
    return out;
  }
  if (typeof v === 'object') {
    const keys = Object.keys(v as object);
    if (depth >= DEPTH_MAX) return `{${keys.length} keys}`;
    const out: Record<string, unknown> = {};
    for (const k of keys.slice(0, KEYS_MAX)) {
      out[safeName(k)] = SECRET_KEY.test(k) ? '[redacted]' : shrink((v as Record<string, unknown>)[k], depth + 1);
    }
    if (keys.length > KEYS_MAX) out['…'] = `+${keys.length - KEYS_MAX} more keys`;
    return out;
  }
  return `[${typeof v}]`;
}

/** The arguments as a short, redacted JSON text (never longer than ARGS_PREVIEW_MAX). */
export function argsPreview(args: unknown): string {
  let s: string;
  try {
    s = JSON.stringify(shrink(args ?? {}, 0)) ?? '{}';
  } catch {
    s = '"[unreadable arguments]"';
  }
  return s.length > ARGS_PREVIEW_MAX ? `${s.slice(0, ARGS_PREVIEW_MAX - 1)}…` : s;
}

/** The top-level argument names, sorted (at most 20; a name that is not identifier-shaped becomes `[other name]`). */
export function argKeys(args: unknown): string[] {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return [];
  return Object.keys(args).slice(0, 200).map(safeName).sort().slice(0, KEYS_MAX);
}

/** Why the schema refuses these arguments: at most 5 `path: message` lines (null when it accepts them). */
export function schemaIssues(schema: z.ZodType | undefined, args: unknown): string[] | null {
  if (!schema) return null;
  try {
    const r = schema.safeParse(args ?? {});
    if (r.success) return null;
    return r.error.issues.slice(0, 5).map(i => cut(redactForLog(`${i.path.length ? i.path.map(p => String(p)).join('.') : '(arguments)'}: ${i.message}`), 160));
  } catch {
    return null;
  }
}
