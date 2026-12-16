/**
 * MCP endpoint (POST /mcp) and its OAuth protected-resource metadata (RFC 9728).
 *
 * Traefik routes these paths WITHOUT the Authentik forward-auth middleware (docs/mcp.md): the bearer token is
 * the only gate here, X-Authentik-* headers are removed before anything reads them (stripMcpHeaders, mounted
 * first in src/server/app.ts) and never yield an identity. LiteLLM's own key (x-litellm-api-key) is removed too:
 * it is not ours to check and never logged.
 *
 * POST /mcp, in this order: method (POST only, else 405) · Host (host of MCP_RESOURCE_URL or MCP_ALLOWED_HOSTS,
 * else 403) · Origin (absent = server-to-server, fine; present and not in MCP_ALLOWED_ORIGINS = 403) · bearer token
 * (src/mcp/auth.ts: 401 / 403 insufficient_scope / 503 JWKS unreachable) · group gate (403) · per-user rate
 * limit (429) · JSON body (MCP_BODY_LIMIT) · the SDK's createMcpHandler (2026-07-28 per-request envelope, and the
 * 2025 `initialize` handshake served statelessly by its legacy fallback). Every refusal: one `[mcp]` line with
 * the reason; every call that gets through: one `[mcp]` access line (method, tool, status, ms, user). A tools/call
 * the SDK answered without running the tool (unknown tool name, arguments its schema refuses) is audited here too
 * (code unknown_tool / invalid_arguments, the schema issues, a truncated args_preview): the registry never sees it.
 *
 * The metadata document and the WWW-Authenticate URL are built from MCP_RESOURCE_URL only, never from the
 * request's Host: LiteLLM relays them to LibreChat from an internal address.
 */
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { createMcpHandler, type AuthInfo } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { JWTVerifyGetKey } from 'jose';
import { BRAND_NAME } from '../brand.js';
import { readMcpConfig, STANDARD_SCOPES, type McpConfig } from './config.js';
import { createTokenVerifier, groupRefusal, McpAuthError, wwwAuthenticate, type McpAuthExtra } from './auth.js';
import { createMcpServer, TOOLS, toolsForConfig } from './server.js';
import { writeToolAudit, type AnyTool } from './registry.js';
import { safeName, schemaIssues } from './usage.js';
import type { McpDeps } from './deps.js';
import { mcpError, mcpInfo, mcpWarn, noteRefusal, safe } from './log.js';
import { LiveRunLimiter } from './tools/live-search.js';

export const MCP_PATH = '/mcp';
export const METADATA_PATH = '/.well-known/oauth-protected-resource';

/** Express 4 routing is case-insensitive and ignores a trailing slash: the checks below must match the same paths. */
function normPath(path: string): string {
  return path.toLowerCase().replace(/\/+$/, '');
}

/** Paths where Traefik does not run forward auth: identity headers are never trusted here. */
export function isMcpPath(path: string): boolean {
  const p = normPath(path);
  return p === MCP_PATH || p === METADATA_PATH || p.startsWith(`${METADATA_PATH}/`);
}

/**
 * Mounted first (before the error logger reads x-authentik-username): on the MCP paths every X-Authentik-*
 * header and LiteLLM's x-litellm-api-key are removed, whatever MCP_ENABLED says.
 */
export const stripMcpHeaders: RequestHandler = (req, _res, next) => {
  if (isMcpPath(req.path)) {
    for (const name of Object.keys(req.headers)) {
      if (name.startsWith('x-authentik-') || name === 'x-litellm-api-key') delete req.headers[name];
    }
    // rawHeaders too: nothing downstream (the SDK's request conversion) may see them
    const raw = req.rawHeaders;
    for (let i = raw.length - 2; i >= 0; i -= 2) {
      const n = raw[i].toLowerCase();
      if (n.startsWith('x-authentik-') || n === 'x-litellm-api-key') raw.splice(i, 2);
    }
  }
  next();
};

/** The global body parsers skip /mcp: its router parses with its own limit. */
export function skipsGlobalBodyParser(path: string): boolean {
  return normPath(path) === MCP_PATH;
}

export interface McpOptions {
  env?: NodeJS.ProcessEnv;
  /** Already read configuration (tests); default readMcpConfig(env). */
  config?: McpConfig;
  /** JWKS key source override (tests). */
  keys?: JWTVerifyGetKey;
  /** Tool set override (tests). */
  tools?: readonly AnyTool[];
  now?: () => number;
}

export interface McpHandle {
  config: McpConfig;
  /** MCP_ENABLED=true and the configuration is complete. */
  active: boolean;
  close: () => Promise<void>;
}

/** Protected-resource metadata (RFC 9728), from the configuration only. */
export function protectedResourceMetadata(cfg: McpConfig): Record<string, unknown> {
  const scopes = [...new Set([...STANDARD_SCOPES, ...(cfg.requiredScope ? [cfg.requiredScope] : [])])];
  return {
    resource: cfg.resourceUrl,
    authorization_servers: [cfg.issuer],
    scopes_supported: scopes,
    bearer_methods_supported: ['header'],
    resource_name: BRAND_NAME,
  };
}

function hostnameOf(hostHeader: string): string {
  const h = hostHeader.trim().toLowerCase();
  if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1);
  const i = h.lastIndexOf(':');
  return i >= 0 && h.indexOf(':') === i ? h.slice(0, i) : h;
}

function originAllowed(origin: string, allowed: string[]): boolean {
  let o: URL;
  try { o = new URL(origin); } catch { return false; }
  return allowed.some(a => {
    if (a.includes('://')) {
      try { return new URL(a).origin === o.origin; } catch { return false; }
    }
    return a.toLowerCase() === o.hostname.toLowerCase();
  });
}

/** Fixed one-minute windows per token subject. */
export class RateLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();
  private lastSweep = 0;
  constructor(private readonly perMinute: number, private readonly now: () => number = Date.now) {}
  /** Seconds until the window resets when over the limit, else 0. */
  hit(key: string): number {
    if (this.perMinute <= 0) return 0;
    const t = this.now();
    let w = this.windows.get(key);
    if (!w || t - w.start >= 60_000) {
      // Expired windows are dropped at most once a minute (not a full scan for every new subject)
      if (t - this.lastSweep >= 60_000) {
        this.lastSweep = t;
        for (const [k, v] of this.windows) if (t - v.start >= 60_000) this.windows.delete(k);
      }
      w = { start: t, count: 0 };
      this.windows.set(key, w);
    }
    w.count++;
    return w.count > this.perMinute ? Math.max(1, Math.ceil((w.start + 60_000 - t) / 1000)) : 0;
  }
}

function jsonError(res: Response, status: number, body: Record<string, unknown>, headers: Record<string, string> = {}): void {
  res.status(status);
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.setHeader('Cache-Control', 'no-store');
  res.json(body);
}

/** Registers the endpoint (or the 503 answer of an incomplete configuration). MCP_ENABLED=false mounts nothing. */
export function registerMcp(app: express.Application, deps: Omit<McpDeps, 'config'>, opts: McpOptions = {}): McpHandle {
  const cfg = opts.config ?? readMcpConfig(opts.env ?? process.env);
  if (!cfg.enabled) {
    mcpInfo('MCP endpoint off (MCP_ENABLED is not true): /mcp answers 404');
    return { config: cfg, active: false, close: async () => undefined };
  }
  if (cfg.errors.length) {
    mcpError(`MCP endpoint NOT available, /mcp answers 503: ${cfg.errors.join('; ')}`);
    const unavailable = (req: Request, res: Response): void => {
      noteRefusal(res, 503, `configuration incomplete: ${cfg.errors.join('; ')}`, null);
      jsonError(res, 503, { error: 'temporarily_unavailable', error_description: 'The MCP endpoint is not configured correctly; see the service log.' });
    };
    app.all([MCP_PATH, METADATA_PATH, `${METADATA_PATH}/*rest`], unavailable);
    return { config: cfg, active: false, close: async () => undefined };
  }

  if (cfg.includeOrganizationIncidentsProblem) mcpWarn(`[CONFIG] ${cfg.includeOrganizationIncidentsProblem}`);
  for (const p of cfg.liveSearch.problems) mcpWarn(`[CONFIG] ${p}`);
  for (const p of cfg.companions.problems) mcpWarn(`[CONFIG] ${p}`);
  mcpInfo(cfg.liveSearch.enabled
    ? `Live Search ON (MCP_LIVE_SEARCH_ENABLED=true): run_live_query runs SQL on at most ${cfg.liveSearch.maxEndpoints} named endpoint(s) per call, ${cfg.liveSearch.maxRunsPer10Min} run(s) per user per 10 minutes, every run audited`
    : 'Live Search off (MCP_LIVE_SEARCH_ENABLED is not true): its tools are not registered');
  for (const p of cfg.writeActions.problems) mcpWarn(`[CONFIG] ${p}`);
  if (cfg.writeActions.enabled && !deps.actions) mcpError('write actions ON (MCP_WRITE_ACTIONS_ENABLED=true) but the dashboard\'s action store is not wired: the propose tools answer unavailable');
  mcpInfo(cfg.writeActions.enabled
    ? `write actions ON (MCP_WRITE_ACTIONS_ENABLED=true): propose_incident_note / propose_incident_update only PROPOSE; a person approves on /dashboard/actions (expiry ${cfg.writeActions.ttlMin} min, ${cfg.writeActions.maxPending} pending and ${cfg.writeActions.maxPerHour} proposals per hour per user)`
    : 'write actions off (MCP_WRITE_ACTIONS_ENABLED is not true): the propose tools are not registered');
  mcpInfo(cfg.writeActions.responseActions
    ? `response actions ON (MCP_RESPONSE_ACTIONS_ENABLED=true): propose_response_action (administrators only, one host per action, the approving administrator types the host name; ${cfg.writeActions.responseMaxPending} pending and ${cfg.writeActions.responseMaxPerHour} per hour per administrator; kill, quarantine, blocklist hash, isolate, remove isolation; never-isolate list: ${cfg.writeActions.isolateDenyHosts.length ? cfg.writeActions.isolateDenyHosts.join(' ') : 'empty'})`
    : 'response actions off (MCP_RESPONSE_ACTIONS_ENABLED and MCP_WRITE_ACTIONS_ENABLED are not both true): propose_response_action is not registered');
  const verifier = createTokenVerifier(cfg, { keys: opts.keys, now: opts.now });
  const limiter = new RateLimiter(cfg.rateLimitPerMin, opts.now);
  const allowedHosts = [new URL(cfg.resourceUrl).hostname.toLowerCase(), ...cfg.allowedHosts.map(hostnameOf)];
  const fullDeps: McpDeps = { ...deps, config: cfg, liveRuns: deps.liveRuns ?? new LiveRunLimiter(cfg.liveSearch.maxRunsPer10Min) };
  // The tools every server of this endpoint registers (whatever is in TOOLS, so a new tool needs no change here)
  const registered = new Map(toolsForConfig(opts.tools ?? TOOLS, cfg).map(t => [t.name, t]));

  // ---- metadata (public, GET / HEAD)
  const metadataPaths = [...new Set([METADATA_PATH, `${METADATA_PATH}${cfg.resourcePath}`, `${METADATA_PATH}${MCP_PATH}`])];
  const metadata = protectedResourceMetadata(cfg);
  app.options(metadataPaths, (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.status(204).end();
  });
  app.get(metadataPaths, (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.json(metadata);
  });
  app.all(metadataPaths, (req, res) => {
    noteRefusal(res, 405, `method ${safe(req.method, 10)} not allowed on ${req.path}`, null);
    jsonError(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, HEAD, OPTIONS' });
  });

  // ---- the MCP handler (one fresh server per request; legacy 2025 traffic served statelessly)
  const handler = createMcpHandler(ctx => {
    const extra = ctx.authInfo?.extra as McpAuthExtra | undefined;
    if (!extra?.user) throw new Error('MCP request without a verified user');
    return createMcpServer({ user: extra.user, via: 'mcp', deps: fullDeps, trace: extra.trace, tools: opts.tools });
  }, {
    legacy: 'stateless',
    onerror: e => mcpWarn(`request rejected by the MCP layer: ${safe(e.message, 300)}`),
  });
  const node = toNodeHandler(handler, { maxRequestBodySize: cfg.bodyLimitBytes, onerror: e => mcpError(`MCP handler failed: ${safe(e.message, 300)}`) });

  const methodGate: RequestHandler = (req, res, next) => {
    if (req.method === 'POST') return next();
    // GET is a client probing for the optional SSE stream, which the Streamable HTTP spec lets a server refuse
    // with 405: expected, so an info line and no error-log record. Other methods stay recorded.
    noteRefusal(res, 405, `method ${safe(req.method, 10)} not allowed (POST only; this endpoint is stateless)`, null, true, req.method === 'GET');
    jsonError(res, 405, { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed.' }, id: null }, { Allow: 'POST' });
  };

  const hostGate: RequestHandler = (req, res, next) => {
    const host = hostnameOf(String(req.headers.host ?? ''));
    if (host && allowedHosts.includes(host)) return next();
    noteRefusal(res, 403, `host "${safe(req.headers.host ?? '', 100)}" not allowed (allowed: ${allowedHosts.join(', ')}; an internal service name goes in MCP_ALLOWED_HOSTS)`, null);
    jsonError(res, 403, { error: 'forbidden', error_description: 'Host not allowed' });
  };

  const originGate: RequestHandler = (req, res, next) => {
    const origin = req.headers.origin;
    if (origin === undefined || originAllowed(String(origin), cfg.allowedOrigins)) return next();
    noteRefusal(res, 403, `origin "${safe(origin, 100)}" not allowed (MCP_ALLOWED_ORIGINS: ${cfg.allowedOrigins.join(', ') || 'none'})`, null);
    jsonError(res, 403, { error: 'forbidden', error_description: 'Origin not allowed' });
  };

  const authGate: RequestHandler = async (req, res, next) => {
    const header = req.headers.authorization;
    const m = typeof header === 'string' ? /^Bearer[ ]+([^\s]+)\s*$/i.exec(header) : null;
    if (!m) {
      noteRefusal(res, 401, header ? 'Authorization header is not a Bearer token' : 'no bearer token', null);
      jsonError(res, 401, { error: 'unauthorized', error_description: 'A bearer access token is required.' }, { 'WWW-Authenticate': wwwAuthenticate(cfg, null) });
      return;
    }
    let auth: AuthInfo;
    try {
      auth = await verifier.verifyAccessToken(m[1]);
    } catch (e) {
      const err = e instanceof McpAuthError ? e : new McpAuthError(401, 'invalid_token', `token check failed: ${e instanceof Error ? e.message : String(e)}`);
      noteRefusal(res, err.status, err.reason, err.who, err.whoVerified);
      if (err.status === 503) {
        jsonError(res, 503, { error: 'temporarily_unavailable', error_description: 'The token keys cannot be read right now; try again shortly.' }, { 'Retry-After': '30' });
      } else {
        const code = err.oauthError === 'insufficient_scope' ? 'insufficient_scope' : 'invalid_token';
        jsonError(res, err.status, {
          error: code,
          error_description: code === 'insufficient_scope' ? `The token lacks the scope ${cfg.requiredScope}.` : 'The access token is not valid for this resource.',
        }, { 'WWW-Authenticate': wwwAuthenticate(cfg, code) });
      }
      return;
    }
    const extra = auth.extra as McpAuthExtra;
    const refusal = groupRefusal(extra.user, cfg.userGroup);
    if (refusal) {
      noteRefusal(res, 403, refusal, extra.user.username);
      jsonError(res, 403, { error: 'forbidden', error_description: 'Your account is not allowed to use this endpoint.' });
      return;
    }
    (req as Request & { auth?: AuthInfo }).auth = auth;
    res.locals.mcpUser = extra.user.username;
    next();
  };

  const rateGate: RequestHandler = (req, res, next) => {
    const extra = (req as Request & { auth?: AuthInfo }).auth?.extra as McpAuthExtra;
    const wait = limiter.hit(extra.sub);
    if (!wait) return next();
    noteRefusal(res, 429, `rate limit ${cfg.rateLimitPerMin}/min exceeded`, extra.user.username);
    jsonError(res, 429, { jsonrpc: '2.0', error: { code: -32000, message: `Rate limit exceeded; retry in ${wait} s.` }, id: null }, { 'Retry-After': String(wait) });
  };

  const jsonParser = express.json({ limit: cfg.bodyLimitBytes });
  const bodyGate: RequestHandler = (req, res, next) => {
    jsonParser(req, res, err => {
      const user = res.locals.mcpUser ?? null;
      if (!err) {
        // body-parser 2 (Express 5) no longer sets req._body: a parsed body is one that is no longer undefined
        if (req.body !== undefined) return next();
        // Not parsed here = not a JSON body: never handed to the SDK's own (larger) body reader
        const json = req.is('application/json');
        noteRefusal(res, json ? 400 : 415, json ? 'empty body' : `Content-Type "${safe(req.headers['content-type'] ?? '(none)', 80)}" is not application/json`, user);
        jsonError(res, json ? 400 : 415, { jsonrpc: '2.0', error: { code: json ? -32700 : -32600, message: json ? 'Parse error.' : 'Content-Type must be application/json.' }, id: null });
        return;
      }
      const e = err as { status?: number; type?: string };
      const status = e.status === 413 ? 413 : e.status === 415 ? 415 : 400;
      // The parser's message can quote the body: the log gets its type only
      const reason = status === 413 ? `body over MCP_BODY_LIMIT (${cfg.bodyLimit})` : status === 415 ? `unsupported body encoding or charset (${safe(e.type ?? 'unknown', 40)})` : `invalid JSON body (${safe(e.type ?? 'parse error', 40)})`;
      noteRefusal(res, status, reason, user);
      jsonError(res, status, { jsonrpc: '2.0', error: { code: status === 400 ? -32700 : -32600, message: status === 413 ? 'Request body too large.' : status === 415 ? 'Unsupported body encoding or charset.' : 'Parse error.' }, id: null });
    });
  };

  const serve = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const started = Date.now();
    const extra = (req as Request & { auth?: AuthInfo }).auth?.extra as McpAuthExtra;
    const body = req.body; // only reached through bodyGate, so a parsed JSON body
    const rpc = Array.isArray(body) ? 'batch' : typeof body?.method === 'string' ? safe(body.method, 60) : '?';
    const askedTool = rpc === 'tools/call' && typeof body?.params?.name === 'string' ? safe(body.params.name, 60) : null;
    // The resource a resources/read asks for: named only when it is one of our own URI shapes (a docs topic or a
    // skill file), never a client-chosen string that could carry anything
    const askedUri = rpc === 'resources/read' && typeof body?.params?.uri === 'string'
      ? (/^(bdhelper:\/\/docs\/[a-z_]{1,40}|skill:\/\/[a-z0-9-]{1,64}\/[A-Za-z0-9._-]{1,64})$/.test(body.params.uri) ? body.params.uri : '(other uri)')
      : null;
    res.setHeader('X-Accel-Buffering', 'no');
    res.setHeader('Cache-Control', 'no-store');
    let logged = false;
    const access = (): void => {
      if (logged) return;
      logged = true;
      const t = extra.trace;
      const tool = t.tool ?? askedTool;
      const outcome = t.outcome ?? (askedTool ? 'not run (unknown tool or invalid arguments)' : null);
      mcpInfo(`${rpc}${tool ? ` ${tool}` : ''}${askedUri ? ` ${askedUri}` : ''} -> ${res.statusCode}${outcome ? ` ${outcome}${t.code ? ` (${t.code})` : ''}` : ''} ${Date.now() - started} ms user ${safe(extra.user.username, 100)}`);
      // Only a request (with an id) whose answer was fully sent: not a notification, not a dropped connection
      if (askedTool && !t.tool && res.statusCode < 400 && res.writableFinished && body?.id !== undefined && body?.id !== null) {
        auditNotRun(body?.params?.arguments, Date.now() - started);
      }
    };
    // A tools/call the SDK answered without calling the tool: the model's mistake, worth seeing on the usage page
    const auditNotRun = (args: unknown, ms: number): void => {
      try {
        const def = registered.get(String(body.params.name));
        // A made-up name is kept only when identifier-shaped (it may carry free text otherwise)
        const name = def ? def.name : safeName(String(body.params.name));
        const issues = def ? schemaIssues(def.input, args) : null;
        const code = !def ? 'unknown_tool' : issues ? 'invalid_arguments' : 'not_run';
        mcpWarn(`tool ${name} not run (${code})${issues ? `: ${safe(issues.join('; '), 400)}` : ''} (user ${safe(extra.user.username, 100)})`);
        writeToolAudit(fullDeps, extra.user.username, { tool: name, args, outcome: 'error', code, ms, issues });
      } catch (e) {
        mcpWarn(`audit of a tool call that did not run failed: ${safe(e instanceof Error ? e.message : e, 300)}`);
      }
    };
    res.on('finish', access);
    res.on('close', access);
    try {
      await node(req as never, res as never, body);
    } catch (e) {
      next(e);
    }
  };

  app.all(MCP_PATH, methodGate, hostGate, originGate, authGate, rateGate, bodyGate, serve);
  mcpInfo(`MCP endpoint on POST ${MCP_PATH} (resource ${cfg.resourceUrl}, issuer ${cfg.issuer}, JWKS ${cfg.jwksUrl}, audience ${cfg.audience}, scope ${cfg.requiredScope || '(none)'}, algs ${cfg.allowedAlgs.join(',')}, hosts ${allowedHosts.join(',')}${cfg.userGroup ? `, group ${cfg.userGroup}` : ''}, ${cfg.rateLimitPerMin || 'no'} req/min per user)`);
  return { config: cfg, active: true, close: () => handler.close() };
}
