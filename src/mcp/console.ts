/**
 * The console as the MCP tools see it: the REST routes' IncidentHelpers run over a ServerContext whose
 * edrClient.makeModelRequest never logs in (no session, or a session the console rejects =
 * ConsoleSessionUnavailableError, mapped to console_unavailable) and refuses to send once the tool call it runs
 * in has timed out (MCP_TOOL_TIMEOUT_MS), so a timed-out call does not keep reading pages in the background.
 */
import type { ServerContext } from '../server/context.js';
import { ConsoleSessionUnavailableError, type EDRClient } from '../client/edr-client.js';
import { currentToolSignal, ToolError } from './registry.js';

type ModelRequest = EDRClient['makeModelRequest'];

/** True while code runs inside an MCP tool call (the registry's AsyncLocalStorage). */
export function inMcpToolCall(): boolean {
  return currentToolSignal() !== undefined;
}

function assertNotTimedOut(): void {
  if (currentToolSignal()?.aborted) throw new ToolError('timeout', 'the tool call timed out before this console read', true);
}

/** The quarantine service's ensureSession for MCP calls: a held session or ConsoleSessionUnavailableError, never a login. */
export async function mcpSessionCheck(client: Pick<EDRClient, 'isAuthenticated'>): Promise<void> {
  assertNotTimedOut();
  if (!client.isAuthenticated()) throw new ConsoleSessionUnavailableError();
}

/** The quarantine service's console read for MCP calls: noLogin, stopped after the tool timeout. */
export async function mcpQuarantineRead(client: Pick<EDRClient, 'listQuarantine'>, f: Parameters<EDRClient['listQuarantine']>[0]): ReturnType<EDRClient['listQuarantine']> {
  assertNotTimedOut();
  return client.listQuarantine(f, { noLogin: true });
}

export function noLoginModelRequest(client: Pick<EDRClient, 'makeModelRequestNoLogin'>): ModelRequest {
  return (async (service: string, action: string, method: string, data?: unknown) => {
    const signal = currentToolSignal();
    if (signal?.aborted) throw new ToolError('timeout', 'the tool call timed out before this console read', true);
    return client.makeModelRequestNoLogin(service, action, method, data ?? {});
  }) as ModelRequest;
}

/** A ServerContext view for IncidentHelpers: everything as on ctx, edrClient.makeModelRequest replaced. */
export function mcpConsoleContext(ctx: ServerContext): ServerContext {
  const makeModelRequest = noLoginModelRequest(ctx.edrClient);
  const client = new Proxy(ctx.edrClient, {
    get(target, prop, receiver) {
      if (prop === 'makeModelRequest') return makeModelRequest;
      const v = Reflect.get(target, prop, receiver);
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  return new Proxy(ctx, {
    get(target, prop, receiver) {
      if (prop === 'edrClient') return client;
      return Reflect.get(target, prop, receiver);
    },
  });
}
