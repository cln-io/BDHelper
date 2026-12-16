/**
 * /api/diagnose routes. Mounted first in setupRoutes(); everything is gated by ALLOW_DIAGNOSE=true.
 *
 *   GET  /api/diagnose                    staged checklist (see stages.ts)
 *   POST /api/diagnose/rpc                raw RPC passthrough {service,kind,action,method,data}
 *   POST /api/diagnose/ws                 Socket.IO shell probe {endpointId, command?, seconds?}
 *   GET  /api/diagnose/har-expectations   static HAR request/response shapes per stage
 *   GET  /api/diagnose/connectivity       config → dns → tcp → tls → http → auth → probe → ws chain (JSON or SSE), src/diagnose
 *   GET  /api/diagnose/state              "why is nothing moving" report from local state, src/diagnose
 *
 * Every route except GET /har-expectations additionally requires X-Diagnose-Token == DIAGNOSE_TOKEN
 * (GET / can log in and open a shell, so it is gated like the POSTs); /rpc is read-only unless
 * DIAGNOSE_ALLOW_WRITE_RPC=true. No CORS headers are ever sent; 10 requests/min per IP.
 */
import express, { Request, Response, NextFunction, Router } from 'express';
import { ClientAdapter } from './client-adapter.js';
import { HAR_EXPECTATIONS } from './har-expectations.js';
import { ALLOWED_KINDS, ALLOWED_SERVICES, ServiceKind, ServiceName } from './payloads.js';
import { environmentSecrets, Redactor } from './redact.js';
import { createContext, runStages, StageDef, traceToReport } from './runner.js';
import { ALL_STAGES, selectStages } from './stages.js';
import { httpsTransport, Transport } from './transport.js';
import { RPC_BODY_LIMIT, truncateBody } from './truncate.js';
import { CookieMode, IoFactory, runWsProbe } from './ws-probe.js';
import { respondConnectivity } from '../diagnose/http.js';
import { parseEndpointId } from '../diagnose/plan.js';
import { createDiagnoseService, type DiagnoseService } from '../diagnose/service.js';
import { diagnoseGuard, isReadOnlyRpc, isRefusedRpc, mountFirst, RateLimiter, readOnlyAllowlist, requireToken } from './security.js';

export interface DiagnosticsOptions {
  allowed: boolean;
  /** Override ALLOW_EXEC (defaults to process.env.ALLOW_EXEC === 'true' at request time). */
  allowExec?: boolean;
  transport?: Transport;
  ioFactory?: IoFactory;
  stages?: StageDef[];
  tlsVerify?: boolean;
  /** Override DIAGNOSE_TOKEN (default: read from env per request). */
  token?: string;
  /** Override DIAGNOSE_ALLOW_WRITE_RPC (default: env per request). */
  allowWriteRpc?: boolean;
  /** Rate limit per IP (default 10 requests / 60 s). */
  rateLimit?: { max: number; windowMs: number };
  /** Connectivity chain + state report (src/diagnose); default: one over process.env. */
  diagnose?: DiagnoseService;
}

const NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

function queryRecord(req: Request): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(req.query)) out[k] = typeof v === 'string' ? v : Array.isArray(v) ? String(v[0]) : undefined;
  return out;
}

function tlsVerifyFromEnv(): boolean {
  // Same opt-out as the orchestrator/client: verify unless BITDEFENDER_TLS_INSECURE=true.
  return process.env.BITDEFENDER_TLS_INSECURE !== 'true';
}

function makeRedactor(client: ClientAdapter): Redactor {
  const r = new Redactor(environmentSecrets());
  r.addCookies(client.getCookies());
  r.addSecret(client.getCsrfToken());
  return r;
}

export function registerDiagnosticsRoutes(app: express.Application, rawClient: unknown, options: DiagnosticsOptions): void {
  const router: Router = express.Router();
  const client = new ClientAdapter(rawClient);
  const transport = options.transport ?? httpsTransport;
  const tlsVerify = options.tlsVerify ?? tlsVerifyFromEnv();
  const stagesAll = options.stages ?? ALL_STAGES;
  const limiter = new RateLimiter(options.rateLimit?.max ?? 10, options.rateLimit?.windowMs ?? 60_000);
  const diagnose = options.diagnose ?? createDiagnoseService();
  const tokenGate = requireToken(() => options.token ?? process.env.DIAGNOSE_TOKEN);
  // Runs before the global CORS middleware: strips Access-Control-* headers, answers preflights, rate-limits.
  mountFirst(app, '/api/diagnose', diagnoseGuard(limiter));

  router.use((_req: Request, res: Response, next: NextFunction) => {
    if (!options.allowed) {
      res.status(403).json({
        success: false,
        error: 'Diagnostics API is disabled',
        hint: 'Set ALLOW_DIAGNOSE=true in the server environment and restart to enable /api/diagnose (it exposes raw console RPC access).',
      });
      return;
    }
    // Never cache diagnostic output.
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  /**
   * @swagger
   * /api/diagnose/har-expectations:
   *   get:
   *     summary: Static HAR request/response shapes per diagnose stage
   *     description: Needs ALLOW_DIAGNOSE=true only (no token). See DIAGNOSE.md.
   *     tags:
   *       - Diagnostics
   *     responses:
   *       200: { description: "{ success: true, stages }" }
   *       403: { description: "ALLOW_DIAGNOSE is not true ({ success: false, error, hint })" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   */
  router.get('/har-expectations', (_req: Request, res: Response) => {
    res.json({ success: true, stages: HAR_EXPECTATIONS });
  });

  // Everything below (including the 404) needs the token: GET / can force logins and open a shell.
  router.use(tokenGate);

  /**
   * @swagger
   * /api/diagnose:
   *   get:
   *     summary: Staged checklist against the console (login, devices, incidents, quarantine, tasks, WebSocket)
   *     description: "Requires ALLOW_DIAGNOSE=true and header X-Diagnose-Token (can log in with the shared client and, with shell=true, open a remote shell). Secrets are redacted. See DIAGNOSE.md."
   *     tags:
   *       - Diagnostics
   *     parameters:
   *       - { in: header, name: X-Diagnose-Token, required: true, schema: { type: string } }
   *       - { in: query, name: host, schema: { type: string }, description: Hostname for the device_resolve stage }
   *       - { in: query, name: incident, schema: { type: string }, description: "Incident id, or auto" }
   *       - { in: query, name: incidentType, schema: { type: integer } }
   *       - { in: query, name: endpoint, schema: { type: string }, description: "Endpoint id, or auto (from device_resolve); needs shell=true" }
   *       - { in: query, name: shell, schema: { type: string, enum: ['true'] }, description: Open a real remote shell in the WebSocket stage }
   *       - { in: query, name: ws, schema: { type: string, enum: [auth] }, description: Test only the WebSocket authenticate ack }
   *       - { in: query, name: cookies, schema: { type: string, enum: [all, none, phpsessid], default: all } }
   *       - { in: query, name: login, schema: { type: string, enum: ['false'] } }
   *       - { in: query, name: only, schema: { type: string }, description: Comma-separated stage ids }
   *       - { in: query, name: skip, schema: { type: string }, description: Comma-separated stage ids }
   *     responses:
   *       200: { description: "{ summary, warnings? (TLS verification disabled), startedAt, env { baseUrl, hasMfaSeed, hasUsername, hasPassword, nodeVersion, logLevel, tlsVerify, allowExec, wsUrlEnv, clientCapabilities }, query, stages[] }" }
   *       403: { description: "ALLOW_DIAGNOSE is not true, DIAGNOSE_TOKEN is not set, or X-Diagnose-Token is missing/invalid ({ success: false, error, hint? })" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   */
  router.get('/', async (req: Request, res: Response) => {
    const query = queryRecord(req);
    const redactor = makeRedactor(client);
    const ctx = createContext({ client, transport, redactor, query, tlsVerify });
    const started = new Date().toISOString();
    const { summary, stages } = await runStages(selectStages(query, stagesAll), ctx);
    res.json(
      redactor.redact({
        summary,
        ...(tlsVerify ? {} : { warnings: ['TLS verification disabled'] }),
        startedAt: started,
        env: {
          baseUrl: client.getBaseUrl(),
          hasMfaSeed: Boolean(process.env.BITDEFENDER_MFA_SEED),
          hasUsername: Boolean(process.env.BITDEFENDER_USERNAME),
          hasPassword: Boolean(process.env.BITDEFENDER_PASSWORD),
          nodeVersion: process.version,
          logLevel: process.env.LOG_LEVEL ?? null,
          tlsVerify,
          allowExec: options.allowExec ?? process.env.ALLOW_EXEC === 'true',
          wsUrlEnv: process.env.BITDEFENDER_WS_URL ?? null,
          clientCapabilities: client.capabilities(),
        },
        query,
        stages,
      })
    );
  });

  /**
   * @swagger
   * /api/diagnose/rpc:
   *   post:
   *     summary: Raw console RPC (read-only allowlist unless DIAGNOSE_ALLOW_WRITE_RPC=true)
   *     tags:
   *       - Diagnostics
   *     parameters:
   *       - { in: header, name: X-Diagnose-Token, required: true, schema: { type: string } }
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [service, action, method]
   *             properties:
   *               service: { type: string, enum: [CCORE, CEPS, CloudEndpoints, Integration], example: CCORE }
   *               kind: { type: string, enum: [model, system], default: model }
   *               action: { type: string, pattern: '^[A-Za-z][A-Za-z0-9_]{0,63}$', example: ProtectedEntitiesEPS }
   *               method: { type: string, pattern: '^[A-Za-z][A-Za-z0-9_]{0,63}$', example: getRoot }
   *               data: { description: "Object or array (default {})" }
   *               via: { type: string, enum: [raw, client], default: raw }
   *               jar: { type: string, enum: [client, anon], default: client }
   *               ensureSession: { type: boolean, default: true, description: "jar=client only: log in first when needed" }
   *               csrf: { type: boolean, default: true, description: "via=raw only: send the csrf token" }
   *     responses:
   *       200: { description: "Redacted trace, also when the RPC failed (success false): raw { success, via, jar, session, ms, request, response, classification, error? }; client { success, via, session, ms, response | error }" }
   *       400: { description: "Invalid body ({ success: false, errors[], example })" }
   *       403: { description: "Disabled, bad token, or (without DIAGNOSE_ALLOW_WRITE_RPC=true) not on the read-only allowlist ({ success: false, error, hint, allowlist })" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   */
  router.post('/rpc', async (req: Request, res: Response) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const service = b.service as ServiceName;
    const kind = (b.kind ?? 'model') as ServiceKind;
    const errors: string[] = [];
    if (!ALLOWED_SERVICES.includes(service)) errors.push(`service must be one of ${ALLOWED_SERVICES.join(', ')}`);
    if (!ALLOWED_KINDS.includes(kind)) errors.push(`kind must be one of ${ALLOWED_KINDS.join(', ')}`);
    if (typeof b.action !== 'string' || !NAME_RE.test(b.action)) errors.push('action must match /^[A-Za-z][A-Za-z0-9_]{0,63}$/');
    if (typeof b.method !== 'string' || !NAME_RE.test(b.method)) errors.push('method must match /^[A-Za-z][A-Za-z0-9_]{0,63}$/');
    if (b.data !== undefined && (b.data === null || typeof b.data !== 'object')) errors.push('data must be an object or array');
    const via = (b.via ?? 'raw') as string;
    if (via !== 'raw' && via !== 'client') errors.push('via must be "raw" or "client"');
    const jar = (b.jar ?? 'client') as string;
    if (jar !== 'client' && jar !== 'anon') errors.push('jar must be "client" or "anon"');
    if (errors.length) {
      res.status(400).json({ success: false, errors, example: { service: 'CCORE', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'getRoot', data: {} } });
      return;
    }
    const action = b.action as string;
    const method = b.method as string;
    const allowWrite = options.allowWriteRpc ?? process.env.DIAGNOSE_ALLOW_WRITE_RPC === 'true';
    if (isRefusedRpc(action, method)) {
      res.status(403).json({
        success: false,
        error: `${action}.${method} is refused: it changes custom detection rules, which this service never does (also with DIAGNOSE_ALLOW_WRITE_RPC=true)`,
        allowlist: readOnlyAllowlist(),
      });
      return;
    }
    if (!allowWrite && !isReadOnlyRpc(action, method)) {
      res.status(403).json({
        success: false,
        error: `${action}.${method} is not on the read-only allowlist`,
        hint: 'Set DIAGNOSE_ALLOW_WRITE_RPC=true (and restart) to allow non-read RPCs through /api/diagnose/rpc.',
        allowlist: readOnlyAllowlist(),
      });
      return;
    }
    const redactor = makeRedactor(client);
    const data = (b.data ?? {}) as unknown;
    let session: unknown = 'not requested';
    if (jar === 'client' && b.ensureSession !== false) {
      try {
        session = (await client.ensureSession(false)).via;
      } catch (e) {
        session = { error: e instanceof Error ? e.message : String(e) };
      }
      redactor.addCookies(client.getCookies());
      redactor.addSecret(client.getCsrfToken());
    }
    if (via === 'client') {
      const t0 = Date.now();
      try {
        const body = await client.clientRpc(service, kind, action, method, data);
        res.json(redactor.redact({ success: true, via, session, ms: Date.now() - t0, response: { status: null, body: truncateBody(body, RPC_BODY_LIMIT) } }));
      } catch (e) {
        res.json(redactor.redact({ success: false, via, session, ms: Date.now() - t0, error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }));
      }
      return;
    }
    const ctx = createContext({ client, transport, redactor, tlsVerify });
    const trace = await ctx.rpc({ service, kind, action, method, data, jar: jar as 'client' | 'anon', csrf: b.csrf === false ? false : true, timeoutMs: 30000 });
    const rep = traceToReport(trace, RPC_BODY_LIMIT);
    res.json(
      redactor.redact({
        success: trace.classification.kind === 'result',
        via,
        jar,
        session,
        ms: trace.ms,
        request: rep.request,
        response: rep.response,
        classification: trace.classification,
        ...(trace.error ? { error: trace.error } : {}),
      })
    );
  });

  /**
   * @swagger
   * /api/diagnose/ws:
   *   post:
   *     summary: Socket.IO remote-shell handshake probe (typing a command needs ALLOW_EXEC=true)
   *     tags:
   *       - Diagnostics
   *     parameters:
   *       - { in: header, name: X-Diagnose-Token, required: true, schema: { type: string } }
   *     requestBody:
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               endpointId: { type: string, pattern: '^[A-Za-z0-9_-]{6,64}$', description: "Endpoint id (specifics.endpointId), not a hostname; required unless authOnly is true" }
   *               authOnly: { type: boolean, description: "Only connect + authenticate, no stream-start" }
   *               command: { type: string, maxLength: 1000, description: Typed into the shell (needs ALLOW_EXEC=true) }
   *               seconds: { type: integer, minimum: 1, maximum: 15, default: 3, description: How long frames are collected }
   *               cookies: { type: string, enum: [all, none, phpsessid], default: all }
   *               oneFrame: { type: boolean }
   *               cols: { type: integer }
   *               rows: { type: integer }
   *     responses:
   *       200: { description: "Redacted frame-by-frame probe { success, session, microservicesUrl, report }, or { success: false, session, error, productInfo } when no microservicesUrl is known" }
   *       400: { description: "Missing/invalid endpointId or command too long ({ success: false, error })" }
   *       403: { description: "Disabled, bad token, or command without ALLOW_EXEC=true" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   */
  router.post('/ws', async (req: Request, res: Response) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const endpointId = typeof b.endpointId === 'string' ? b.endpointId : undefined;
    const command = typeof b.command === 'string' && b.command.length ? b.command : undefined;
    const authOnly = b.authOnly === true;
    if (!endpointId && !authOnly) {
      res.status(400).json({ success: false, error: 'endpointId (string) is required unless authOnly:true' });
      return;
    }
    if (endpointId && !/^[A-Za-z0-9_-]{6,64}$/.test(endpointId)) {
      res.status(400).json({ success: false, error: 'endpointId must be the 24-hex endpointId (specifics.endpointId), not a hostname' });
      return;
    }
    if (command && command.length > 1000) {
      res.status(400).json({ success: false, error: 'command longer than 1000 chars' });
      return;
    }
    const allowExec = options.allowExec ?? process.env.ALLOW_EXEC === 'true';
    if (command && !allowExec) {
      res.status(403).json({ success: false, error: 'Typing a command requires ALLOW_EXEC=true', hint: 'Omit "command" to test only the handshake, or set ALLOW_EXEC=true.' });
      return;
    }
    const seconds = Math.min(Math.max(Number(b.seconds ?? 3) || 3, 1), 15);
    const cookieMode = (['all', 'none', 'phpsessid'].includes(String(b.cookies)) ? b.cookies : 'all') as CookieMode;
    const redactor = makeRedactor(client);
    let session: unknown;
    try {
      session = (await client.ensureSession(false)).via;
    } catch (e) {
      session = { error: e instanceof Error ? e.message : String(e) };
    }
    const cookies = client.getCookies();
    redactor.addCookies(cookies);
    redactor.addSecret(client.getCsrfToken());
    // microservicesUrl via an anonymous getProductInfo (no session side effects).
    const ctx = createContext({ client, transport, redactor, tlsVerify });
    const pi = await ctx.rpc({ service: 'CCORE', kind: 'system', action: 'SecurityManager', method: 'getProductInfo', jar: 'anon' });
    const result = (pi.parsed as { result?: { microservicesUrl?: unknown } } | undefined)?.result;
    const ms = typeof result?.microservicesUrl === 'string' ? result.microservicesUrl : process.env.BITDEFENDER_WS_URL?.replace(/^wss:/, 'https:');
    if (!ms) {
      res.json(redactor.redact({ success: false, session, error: 'no microservicesUrl from getProductInfo and no BITDEFENDER_WS_URL', productInfo: traceToReport(pi, 2048) }));
      return;
    }
    const report = await runWsProbe({
      microservicesUrl: ms,
      consoleBaseUrl: client.getBaseUrl(),
      cookies,
      csrfToken: client.getCsrfToken(),
      cookieMode,
      endpointId,
      startShell: Boolean(endpointId) && !authOnly,
      authCode: () => {
        const c = client.generateTotp();
        redactor.addSecret(c);
        return c;
      },
      collectMs: seconds * 1000,
      command,
      oneFrame: b.oneFrame === true,
      hardCapMs: 20000,
      tlsVerify,
      size: b.cols && b.rows ? { cols: Number(b.cols), rows: Number(b.rows) } : undefined,
      ioFactory: options.ioFactory,
    });
    res.json(redactor.redact({ success: report.ok, session, microservicesUrl: ms, report }));
  });

  /**
   * @swagger
   * /api/diagnose/connectivity:
   *   get:
   *     summary: Connectivity chain config → dns → tcp → tls → http → auth → probe → ws with the running configuration
   *     description: "Connectivity chain (throwaway login, never the shared session). JSON DiagReport, or SSE (Accept text/event-stream or ?stream=1) with events plan, step…, state, report. ?ws=false skips the socket step, ?endpointId=<id> adds stream-start. Works while the console is unconfigured (verdict not_configured). Requires ALLOW_DIAGNOSE=true and X-Diagnose-Token. See DIAGNOSE.md."
   *     tags:
   *       - Diagnostics
   *     parameters:
   *       - { in: header, name: X-Diagnose-Token, required: true, schema: { type: string } }
   *       - { in: query, name: stream, schema: { type: string, enum: ['1', 'true'] }, description: "SSE instead of JSON (also with Accept: text/event-stream)" }
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *       - { in: query, name: endpointId, schema: { type: string, pattern: '^[A-Za-z0-9_-]{6,64}$' } }
   *     responses:
   *       200:
   *         description: "DiagReport { source, verdict healthy|degraded|failed|not_configured, headline, likelyCause, target, plan, steps[], warnings, generatedAt, durationMs, state }, or the SSE stream (events plan, step, state, report, error)"
   *         content:
   *           application/json:
   *             schema: { type: object }
   *           text/event-stream:
   *             schema: { type: string }
   *       400: { description: "Invalid endpointId ({ success: false, error })" }
   *       403: { description: "ALLOW_DIAGNOSE is not true, DIAGNOSE_TOKEN is not set, or X-Diagnose-Token is missing/invalid ({ success: false, error, hint? })" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "JSON mode: the run itself failed ({ error })" }
   */
  router.get('/connectivity', async (req: Request, res: Response) => {
    const ep = parseEndpointId(req.query.endpointId);
    if (!ep.ok) {
      res.status(400).json({ success: false, error: ep.reason });
      return;
    }
    const plan = diagnose.runningPlan({ wsProbe: req.query.ws !== 'false', endpointId: ep.value });
    await respondConnectivity(req, res, hooks => diagnose.run(plan, hooks), { json: (r, status, body) => { r.status(status).json(body); } });
  });

  /**
   * @swagger
   * /api/diagnose/state:
   *   get:
   *     summary: Why is nothing moving? Findings from local state (session, workers, queue, inventory, storage, recent errors)
   *     description: "State report from local state (session, workers, queue, inventory, storage, recent errors). Requires ALLOW_DIAGNOSE=true and X-Diagnose-Token."
   *     tags:
   *       - Diagnostics
   *     parameters:
   *       - { in: header, name: X-Diagnose-Token, required: true, schema: { type: string } }
   *     responses:
   *       200: { description: "DiagStateReport { headline, severity critical|warning|info|ok, likelyCause, findings[], errorShapes[], recentErrors[], timeline[], generatedAt }" }
   *       403: { description: "ALLOW_DIAGNOSE is not true, DIAGNOSE_TOKEN is not set, or X-Diagnose-Token is missing/invalid ({ success: false, error, hint? })" }
   *       429: { description: "Rate limited (10 requests/min per IP across /api/diagnose): { success: false, error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "The state report failed ({ success: false, error })" }
   */
  router.get('/state', async (_req: Request, res: Response) => {
    try {
      res.json(await diagnose.state());
    } catch (e) {
      res.status(500).json({ success: false, error: `state report failed: ${e instanceof Error ? e.name : 'error'}` });
    }
  });

  router.use((req: Request, res: Response) => {
    res.status(404).json({ success: false, error: `Unknown diagnose route ${req.method} ${req.path}`, routes: ['GET /api/diagnose', 'POST /api/diagnose/rpc', 'POST /api/diagnose/ws', 'GET /api/diagnose/har-expectations', 'GET /api/diagnose/connectivity', 'GET /api/diagnose/state'] });
  });

  app.use('/api/diagnose', router);
}
