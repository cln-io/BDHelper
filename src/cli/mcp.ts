/**
 * MCP commands of the operator CLI (docs/cli.md):
 *   mcp list                     the tools, resources and prompts a client of THIS instance sees, built in process
 *                                from the real server registry (src/mcp/skills-doc.ts listMcpServerInProcess: no HTTP
 *                                server, no console call), with each tool's role and whether the CLI may call it
 *   mcp call <tool> [json]       ONE read-only tool through the running server's /mcp, as the caller of
 *                                --token-file <path|-> (their OAuth access token). Write-back, response-action and Live
 *                                Search tools are refused: proposals are made by the chat client and decided on the
 *                                dashboard (Actions); a Live Search run acts on endpoints.
 *   mcp usage [--days]           see store.ts
 * A tool is never called in process: its handlers need the server's console session.
 */
import { PROTOCOL, listMcpServerInProcess } from '../mcp/skills-doc.js';
import { TOOLS } from '../mcp/server.js';
import { LIVE_TOOL_NAMES } from '../mcp/tools/live-search.js';
import { RESPONSE_TOOL_NAMES, WRITE_TOOL_NAMES } from '../mcp/tools/write-actions.js';
import { readMcpConfig } from '../mcp/config.js';
import { CliError, emit, jsonArg, UsageError, type Handler } from './common.js';
import { readToken } from './health.js';
import { line, paint, plain, table } from './output.js';
import { mayCarryCredentials, request, serverTarget } from './server.js';
import { mcpUsageCmd } from './store.js';

/** Why the CLI will not call a tool, or null when it may. */
export function refusalOf(name: string): string | null {
  const def = TOOLS.find(t => t.name === name);
  if (!def) return null;
  if (WRITE_TOOL_NAMES.has(name) || RESPONSE_TOOL_NAMES.has(name)) return 'write-back / response action: proposals come from the chat client and are approved or rejected on the dashboard (Actions page); the CLI never proposes or decides';
  if (LIVE_TOOL_NAMES.has(name) && !def.readOnly) return 'Live Search run: it executes SQL on endpoints; run it from the chat client where it is audited per user';
  if (!def.readOnly) return 'not a read-only tool';
  return null;
}

const flagsOf = (env: NodeJS.ProcessEnv): Record<string, string | undefined> => ({ MCP_LIVE_SEARCH_ENABLED: env.MCP_LIVE_SEARCH_ENABLED, MCP_WRITE_ACTIONS_ENABLED: env.MCP_WRITE_ACTIONS_ENABLED, MCP_RESPONSE_ACTIONS_ENABLED: env.MCP_RESPONSE_ACTIONS_ENABLED });

const list: Handler = async (_a, io, o, json, ctx) => {
  const l = await listMcpServerInProcess(flagsOf(ctx.env));
  const tools = l.tools.map(t => {
    const name = String(t.name);
    const def = TOOLS.find(x => x.name === name);
    return { name, title: typeof t.title === 'string' ? t.title : null, role: def?.role ?? null, read_only: def?.readOnly ?? null, cli_call: refusalOf(name) === null ? 'allowed' : 'refused' };
  });
  const resources = l.resources.map(r => ({ uri: String(r.uri), name: String(r.name), mime: typeof r.mimeType === 'string' ? r.mimeType : null }));
  const prompts = l.prompts.map(p => ({ name: String(p.name), title: typeof p.title === 'string' ? p.title : null }));
  const enabled = readMcpConfig(ctx.env).enabled;
  table(o, ['tool', 'role', 'read-only', 'cli call', 'title'], tools.map(t => [t.name, t.role ?? '?', t.read_only === null ? '?' : t.read_only ? 'yes' : 'no', t.cli_call, t.title ?? '']));
  line(o);
  table(o, ['resource', 'name', 'mime'], resources.map(r => [r.uri, r.name, r.mime ?? '']));
  line(o);
  table(o, ['prompt', 'title'], prompts.map(p => [p.name, p.title ?? '']));
  line(o, paint(o, 'gray', `${tools.length} tool(s), ${resources.length} resource(s), ${prompts.length} prompt(s) with this instance's feature flags${enabled ? '' : ' · MCP_ENABLED is not true: /mcp is not mounted'}`));
  emit(io, o, json, { enabled, tools, resources, prompts }, ctx);
  return 0;
};

const call: Handler = async (a, io, o, json, ctx) => {
  const name = a.cmd[2];
  if (!name || !/^[a-z][a-z0-9_]{0,63}$/.test(name)) throw new UsageError('mcp call <tool> [json-arguments] --token-file <path|->');
  const why = refusalOf(name);
  if (why) throw new CliError(`${name} is refused by the CLI: ${why}`);
  if (!TOOLS.some(t => t.name === name)) throw new CliError(`no tool ${plain(name)} (run \`mcp list\`)`);
  const args = jsonArg(a.cmd[3], '{"limit":5}');
  const cfg = readMcpConfig(ctx.env);
  if (!cfg.enabled) throw new CliError('MCP_ENABLED is not true here: the server has no /mcp');
  const t = serverTarget(a, ctx.env);
  if (!mayCarryCredentials(t)) throw new UsageError('the access token is only sent to this machine or over https');
  const bearer = await readToken(a, io, undefined, ctx);
  // The server accepts the Host of MCP_RESOURCE_URL (and MCP_ALLOWED_HOSTS); a loopback call names it explicitly
  const host = cfg.resourceUrl ? new URL(cfg.resourceUrl).host : t.base.host;
  const body = {
    jsonrpc: '2.0', id: 1, method: 'tools/call',
    params: { name, arguments: args, _meta: { 'io.modelcontextprotocol/protocolVersion': PROTOCOL, 'io.modelcontextprotocol/clientInfo': { name: 'bdhelper-cli', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } },
  };
  const r = await request(t, '/mcp', {
    method: 'POST', body, timeoutMs: cfg.toolTimeoutMs + 15_000,
    headers: { Authorization: `Bearer ${bearer}`, Host: host, Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': PROTOCOL, 'Mcp-Method': 'tools/call', 'Mcp-Name': name },
  });
  if (r.status === 401 || r.status === 403) throw new CliError(`/mcp refused the token (HTTP ${r.status}); run \`token explain -\` on it`);
  if (r.status === 503) throw new CliError('/mcp answers 503: the MCP configuration has errors or the JWKS is unreachable (run `doctor`)');
  const raw = (r.headers['content-type'] ?? '').includes('text/event-stream') ? r.text.split('\n').find(l => l.startsWith('data:'))?.slice(5) ?? '' : r.text;
  let msg: { result?: { content?: Array<{ type: string; text?: string }>; isError?: boolean }; error?: { code?: number; message?: string } };
  try { msg = JSON.parse(raw) as typeof msg; } catch { throw new CliError(`/mcp answered HTTP ${r.status} without JSON-RPC`); }
  if (!msg.result) throw new CliError(`JSON-RPC error ${msg.error?.code ?? '?'}${msg.error?.message ? `: ${msg.error.message}` : ''} (HTTP ${r.status})`);
  for (const c of msg.result.content ?? []) line(o, c.type === 'text' ? c.text ?? '' : `[${c.type} content]`);
  if (msg.result.isError) line(o, paint(o, 'red', 'the tool answered with an error'));
  emit(io, o, json, msg.result, ctx);
  return msg.result.isError ? 1 : 0;
};

export const mcp: Handler = async (a, io, o, json, ctx) => {
  const sub = a.cmd[1];
  if (sub === 'list') return list(a, io, o, json, ctx);
  if (sub === 'call') return call(a, io, o, json, ctx);
  if (sub === 'usage') return mcpUsageCmd(a, io, o, json, ctx);
  throw new UsageError('mcp list | mcp call <tool> [json] --token-file <path|-> | mcp usage [--days 1|7|31]');
};
