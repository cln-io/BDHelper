/**
 * The MCP tool registry: one place that turns tool definitions into McpServer tools.
 *
 * Per call it enforces the role (admin tools refused for other users: isError + `[mcp]` line + audit), clamps
 * `limit`, bounds the wall-clock time (MCP_TOOL_TIMEOUT_MS), catches handler errors (`[mcp] tool <name> failed`
 * + error log, isError JSON `{error, message, retryable}`), writes one audit event (DashboardStore.addEvent,
 * subject `mcp:<uuid>`, type mcp_tool_call, actor = username, detail {tool, via, args_digest, arg_keys, outcome,
 * code, ms}, plus args_preview (truncated and redacted, src/mcp/usage.ts) on failed and refused calls only) and
 * fills the request's trace for the `[mcp]` access line. The audit write is best-effort and never awaited: a slow
 * or failing store neither delays nor fails the call (a failure is one `[mcp]` warning).
 * A plain registry over McpServer.registerTool: no SDK internals are touched.
 */
import crypto from 'crypto';
import { AsyncLocalStorage } from 'async_hooks';
import type { McpServer, CallToolResult } from '@modelcontextprotocol/server';
import type { z } from 'zod';
import type { DashboardUser } from '../dashboard/authentik.js';
import type { McpTrace } from './auth.js';
import type { McpDeps } from './deps.js';
import { mcpError, mcpWarn, recordToolError, safe } from './log.js';
import { isServiceError, type ServiceError } from '../services/actor.js';
import { ConsoleSessionUnavailableError } from '../client/edr-client.js';
import { buildConsoleHostUrl, buildConsoleIncidentUrl } from '../services/console-links.js';
import { argKeys, argsPreview } from './usage.js';

export type ToolRole = 'user' | 'admin';

export interface ToolContext {
  user: DashboardUser;
  via: 'mcp';
  isAdmin: boolean;
  deps: McpDeps;
  /** Aborted when the call runs past MCP_TOOL_TIMEOUT_MS. */
  signal: AbortSignal;
  /** Absolute dashboard link (origin of MCP_RESOURCE_URL + path), or null when unknown. */
  dashboardUrl: (path: string) => string | null;
  /** The incident's page in the GravityZone console (24-hex id only; null for anything else or without a console URL). */
  consoleIncidentUrl: (id: unknown) => string | null;
  /** The host's page in the GravityZone console (24-hex protectedEntityId only; null otherwise or without a console URL). */
  consoleHostUrl: (protectedEntityId: unknown) => string | null;
}

/** An expected failure the model can act on (not found, bad argument, console not ready, ...). */
export class ToolError extends Error {
  constructor(readonly code: string, message: string, readonly retryable = false, readonly detail?: unknown, readonly retryAfterSec?: number) {
    super(message);
    this.name = 'ToolError';
  }
}

/** A ServiceError of the shared service layer → the tool error the model gets ({ error: code, message, retryable, retry_after_sec }). */
export function fromServiceError(e: ServiceError): ToolError {
  const detail = { ...(e.fields ? { fields: e.fields } : {}), ...e.details };
  return new ToolError(e.code, e.message, e.retryable, Object.keys(detail).length ? detail : undefined, e.retryAfterSec);
}

export interface ToolDefinition<I extends z.ZodObject = z.ZodObject> {
  name: string;
  title: string;
  /** What the model reads to pick and call the tool: what it returns, when to use it, how to chain it. */
  description: string;
  input: I;
  readOnly: boolean;
  role: ToolRole;
  destructive?: boolean;
  idempotent?: boolean;
  /** Clamp of the `limit` argument (when the tool has one). */
  limit?: { min: number; max: number; default: number };
  handler: (ctx: ToolContext, args: z.infer<I>) => Promise<unknown>;
}

export function defineTool<I extends z.ZodObject>(def: ToolDefinition<I>): ToolDefinition<I> {
  return def;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyTool = ToolDefinition<any>;

/** Error codes whose message quotes the caller's arguments: never logged as such. */
const ARGUMENT_CODES: ReadonlySet<string> = new Set(['not_found', 'ambiguous', 'invalid_argument', 'ambiguous_host', 'host_not_found', 'ambiguous_tag', 'tag_not_found']);

const toolSignals = new AsyncLocalStorage<AbortSignal>();

/** The abort signal of the tool call this code runs in (aborted at MCP_TOOL_TIMEOUT_MS), if any. */
export function currentToolSignal(): AbortSignal | undefined {
  return toolSignals.getStore();
}

export const MCP_AUDIT_PREFIX = 'mcp:';
export const MCP_AUDIT_TYPE = 'mcp_tool_call';

/** Stable fingerprint of the arguments (sorted keys, sha256, 16 hex): "same arguments?" without storing them. */
export function argsDigest(args: unknown): string {
  const canon = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canon);
    if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v as object).sort().map(k => [k, canon((v as Record<string, unknown>)[k])]));
    return v;
  };
  return crypto.createHash('sha256').update(JSON.stringify(canon(args ?? {}))).digest('hex').slice(0, 16);
}

export interface ToolAuditRecord {
  tool: string;
  args: unknown;
  outcome: 'ok' | 'error' | 'refused';
  ms: number;
  code?: string;
  /** Schema issues of arguments the SDK refused before the tool ran (src/mcp/index.ts). */
  issues?: string[] | null;
  /** The argument names as sent (default: those of `args`), before defaults such as the clamped limit were added. */
  keys?: string[];
}

/**
 * Writes one mcp_tool_call audit event without blocking the caller: the store's promise is not awaited and its
 * failure (or a synchronous throw) becomes one `[mcp]` warning. Failed / refused calls carry args_preview.
 */
export function writeToolAudit(deps: Pick<McpDeps, 'audit'>, username: string, r: ToolAuditRecord): void {
  if (!deps.audit) return;
  const write = deps.audit;
  const warn = (e: unknown): void => mcpWarn(`audit entry for tool ${safe(r.tool, 60)} could not be written: ${safe(e instanceof Error ? e.message : e, 300)}`);
  // Built and sent after the answer has gone out (setImmediate): digest and preview cost the call nothing
  setImmediate(() => {
    try {
      const detail: Record<string, unknown> = {
        tool: r.tool, via: 'mcp', args_digest: argsDigest(r.args), arg_keys: r.keys ?? argKeys(r.args), outcome: r.outcome,
        ...(r.code ? { code: r.code } : {}), ms: r.ms,
        ...(r.outcome !== 'ok' ? { args_preview: argsPreview(r.args) } : {}),
        ...(r.issues && r.issues.length ? { issues: r.issues } : {}),
      };
      Promise.resolve(write(`${MCP_AUDIT_PREFIX}${crypto.randomUUID()}`, MCP_AUDIT_TYPE, username, detail)).catch(warn);
    } catch (e) {
      warn(e);
    }
  });
}

export function clampLimit(value: unknown, l: { min: number; max: number; default: number }): number {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : l.default;
  return Math.min(l.max, Math.max(l.min, n));
}

function textResult(payload: unknown, isError = false): CallToolResult {
  return { content: [{ type: 'text', text: typeof payload === 'string' ? payload : JSON.stringify(payload) }], ...(isError ? { isError: true } : {}) };
}

interface CallBase {
  user: DashboardUser;
  isAdmin: boolean;
  deps: McpDeps;
  trace: McpTrace;
}

export function registerTools(server: McpServer, tools: readonly AnyTool[], base: CallBase): void {
  const { user, deps, trace } = base;
  const origin = deps.config.publicOrigin;
  const dashboardUrl = (path: string): string | null => (origin ? `${origin}${path.startsWith('/') ? '' : '/'}${path}` : null);
  const links = deps.config.consoleLinks;
  const consoleIncidentUrl = (id: unknown): string | null => (links ? buildConsoleIncidentUrl(id, links) : null);
  const consoleHostUrl = (id: unknown): string | null => (links ? buildConsoleHostUrl(id, links) : null);

  /** One audit event, best-effort: started here, never awaited by the call (see writeToolAudit). */
  const audit = (tool: string, args: unknown, keys: string[], outcome: 'ok' | 'error' | 'refused', ms: number, code?: string): void => {
    writeToolAudit(deps, user.username, { tool, args, keys, outcome, ms, ...(code ? { code } : {}) });
  };

  for (const def of tools) {
    server.registerTool(def.name, {
      title: def.title,
      description: def.description,
      inputSchema: def.input,
      // The title is not repeated in the annotations: every tools/list byte costs the client's context
      annotations: {
        readOnlyHint: def.readOnly,
        destructiveHint: def.readOnly ? false : def.destructive ?? true,
        idempotentHint: def.idempotent ?? def.readOnly,
        openWorldHint: false,
      },
    }, async (rawArgs: unknown): Promise<CallToolResult> => {
      const started = Date.now();
      trace.tool = def.name;
      const args = { ...((rawArgs ?? {}) as Record<string, unknown>) };
      const sentKeys = argKeys(args);
      if (def.role === 'admin' && !base.isAdmin) {
        trace.outcome = 'refused';
        trace.code = 'forbidden';
        mcpWarn(`tool ${def.name} refused: admin only (user ${safe(user.username, 100)})`);
        recordToolError(def.name, 'warn', 'forbidden', 'admin-only tool refused', user.username);
        audit(def.name, args, sentKeys, 'refused', Date.now() - started, 'forbidden');
        return textResult({ error: 'forbidden', message: `${def.name} is for administrators only`, retryable: false }, true);
      }
      if (def.limit) args.limit = clampLimit(args.limit, def.limit);
      const ac = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutMs = deps.config.toolTimeoutMs;
      try {
        const result = await Promise.race([
          // The signal also reaches console calls made deep inside shared helpers (currentToolSignal)
          toolSignals.run(ac.signal, () => def.handler({ user, via: 'mcp', isAdmin: base.isAdmin, deps, signal: ac.signal, dashboardUrl, consoleIncidentUrl, consoleHostUrl }, args)),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              ac.abort();
              reject(new ToolError('timeout', `no answer within ${timeoutMs} ms`, true));
            }, timeoutMs);
          }),
        ]);
        trace.outcome = 'ok';
        audit(def.name, args, sentKeys, 'ok', Date.now() - started);
        return textResult(result);
      } catch (caught) {
        // The service layer's typed error (src/services/actor.ts) maps here, in one place, to a tool error
        const e = isServiceError(caught) ? fromServiceError(caught)
          : caught instanceof ConsoleSessionUnavailableError ? new ToolError('console_unavailable', 'there is no console session right now; call get_status to see why', true, { reason: 'no_session' })
            : caught;
        const known = e instanceof ToolError;
        const code = known ? e.code : 'internal_error';
        const message = e instanceof Error ? e.message : String(e);
        const retryable = known ? e.retryable : false;
        trace.outcome = 'error';
        trace.code = code;
        // These messages quote the caller's arguments: the log gets a fixed text, the answer the detail
        const argBound = known && ARGUMENT_CODES.has(code);
        const logged = argBound ? 'the arguments did not match (details in the answer only)' : message;
        const line = `tool ${def.name} failed (${code}): ${safe(logged, 400)} (user ${safe(user.username, 100)})`;
        if (!known || code === 'console_error' || code === 'timeout') mcpError(line); else mcpWarn(line);
        const severity = !known ? 'error' : argBound ? 'info' : 'warn';
        recordToolError(def.name, severity, code, logged, user.username, !known && e instanceof Error ? e.stack ?? null : null);
        audit(def.name, args, sentKeys, 'error', Date.now() - started, code);
        return textResult({
          error: code, message, retryable,
          ...(known && e.retryAfterSec !== undefined ? { retry_after_sec: e.retryAfterSec } : {}),
          ...(known && e.detail !== undefined ? { detail: e.detail } : {}),
        }, true);
      } finally {
        if (timer) clearTimeout(timer);
      }
    });
  }
}
