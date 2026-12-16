/**
 * /setup/api: admin-only helpers for the interactive setup page. Nothing here changes the
 * running server's configuration; secrets typed by the admin are used for one throwaway
 * connectivity run and never echoed back or logged.
 *
 *   GET  /setup/api/current            variables of this process (set/unset, source, length) + shared session state
 *   POST /setup/api/totp               {seed} -> current + next TOTP, seconds left
 *   GET  /setup/api/connectivity       connectivity chain with the RUNNING configuration (JSON, or SSE with ?stream=1)
 *   POST /setup/api/connectivity       same chain with the form values {baseUrl, username, password, passwordIsBase64, mfaSeed, wsUrl?, tlsInsecure?, apiUrl?, apiKey?}
 *   POST /setup/api/apikey             the `api_key` step alone: form {apiUrl?, apiKey, tlsInsecure?}, or {} for the running BITDEFENDER_API_* settings
 *   GET  /setup/api/state              "why is nothing moving" report from local state
 *   GET  /setup/api/bundle             everything above, redacted, as one JSON for pasting into a support chat
 *   POST /setup/api/validate           alias of POST /connectivity (JSON, report + legacy {summary, stages})
 *   POST /setup/api/validate-current   alias of GET /connectivity (JSON, report + legacy {summary, stages})
 *
 * Not in the published OpenAPI spec (UNPUBLISHED_ROUTE_PREFIXES in src/server/swagger-config.ts): the doc blocks
 * below keep the OpenAPI shape for reference but carry no @swagger marker, so swagger-jsdoc never reads them.
 */
import express from 'express';
import type { NextFunction, Request, Response, RequestHandler } from 'express';
import { authentikMiddleware, requireAdmin, sendJsonQuiet } from '../dashboard/authentik.js';
import { sameOriginOnly } from '../dashboard/routes.js';
import { createSessionProbe, packageVersion, type ConsoleStatusSource } from '../dashboard/status.js';
import { RateLimiter } from '../diagnostics/security.js';
import type { Transport } from '../diagnostics/transport.js';
import type { IoFactory } from '../diagnostics/ws-probe.js';
import { respondConnectivity } from '../diagnose/http.js';
import { runApiKeyStep } from '../diagnose/api-key.js';
import { apiKeyPlanFromBody, apiKeyPlanFromEnv, inputFromEnv, parseBaseUrl, parseEndpointId, parseValidateBody, planFromInput, type ApiKeyPlan } from '../diagnose/plan.js';
import { defaultDiagDeps, legacyView, type ConsoleClientFactory, type DiagDeps } from '../diagnose/runner.js';
import { createDiagnoseService, type DiagnoseService } from '../diagnose/service.js';
import type { DiagReport, DiagStepKey } from '../diagnose/types.js';
import { baseUrlHost, describeVariables, publicApiSummary } from './current.js';
import { totpInfo } from './totp.js';

export { parseBaseUrl, parseValidateBody, inputFromEnv } from '../diagnose/plan.js';

export const SETUP_BODY_LIMIT = '8kb';

export interface SetupApiOptions {
  /** The server's shared client, for the read-only session probe in /current. */
  console?: ConsoleStatusSource;
  /** Connectivity + state service (built in app.ts); default: one over `env` and the fakes below. */
  diagnose?: DiagnoseService;
  clientFactory?: ConsoleClientFactory;
  transport?: Transport;
  ioFactory?: IoFactory;
  /** Network primitive overrides (tests: lookup / tcpConnect / tlsProbe). */
  diagDeps?: Partial<DiagDeps>;
  /** Connectivity runs per IP (default 5 / 60 s, like diagnostics). */
  rateLimit?: { max: number; windowMs: number };
  /** Seed checks / config reads per IP (default 60 / 60 s: the page re-checks on typing and on each 30 s rollover). */
  lightRateLimit?: { max: number; windowMs: number };
  totalCapMs?: number;
  stepTimeouts?: Partial<Record<DiagStepKey, number>>;
  /** Extra sections of GET /bundle. */
  bundle?: {
    inventoryStatus?: () => Promise<unknown>;
    queueStats?: () => Promise<unknown>;
    dashboardStatus?: () => Promise<unknown>;
  };
  env?: NodeJS.ProcessEnv;
  now?: () => number;
}

type Body = Record<string, unknown>;

function limit(limiter: RateLimiter, what: string): RequestHandler {
  return (req, res, next) => {
    const wait = limiter.check(req.ip || req.socket?.remoteAddress || 'unknown');
    if (wait > 0) {
      const s = Math.ceil(wait / 1000);
      res.setHeader('Retry-After', String(s));
      sendJsonQuiet(res, 429, { error: `Rate limit exceeded for ${what}`, retryAfterSeconds: s });
      return;
    }
    next();
  };
}

async function settle<T>(fn: (() => Promise<T>) | undefined): Promise<T | { unavailable: string } | null> {
  if (!fn) return null;
  try {
    return await fn();
  } catch (e) {
    return { unavailable: e instanceof Error ? e.message : String(e) };
  }
}

export function createSetupApiRouter(opts: SetupApiOptions = {}): express.Router {
  const env = opts.env ?? process.env;
  const heavy = new RateLimiter(opts.rateLimit?.max ?? 5, opts.rateLimit?.windowMs ?? 60_000);
  const light = new RateLimiter(opts.lightRateLimit?.max ?? 60, opts.lightRateLimit?.windowMs ?? 60_000);
  const probe = createSessionProbe(opts.console, 15_000, opts.now);
  const fakes: Partial<DiagDeps> = {
    ...(opts.clientFactory ? { clientFactory: opts.clientFactory } : {}),
    ...(opts.transport ? { transport: opts.transport } : {}),
    ...(opts.ioFactory ? { ioFactory: opts.ioFactory } : {}),
    ...(opts.diagDeps ?? {}),
  };
  const diagnose = opts.diagnose ?? createDiagnoseService({ env, deps: fakes, stepTimeouts: opts.stepTimeouts, totalCapMs: opts.totalCapMs });
  const r = express.Router();

  const currentPayload = async (): Promise<Record<string, unknown>> => {
    const s = await probe();
    return {
      variables: describeVariables(env).map(({ name, set, source, length }) => ({ name, set, source, length })),
      session: { state: s.session, checkedAt: s.checkedAt, ...(s.error ? { error: s.error } : {}) },
      baseUrlHost: baseUrlHost(env),
      publicApi: publicApiSummary(env),
    };
  };
  const wsProbeOf = (req: Request): boolean => req.query.ws !== 'false' && (req.body as Body | undefined)?.wsProbe !== false;
  const endpointOf = (raw: unknown): { ok: true; value?: string } | { ok: false; reason: string } => parseEndpointId(raw);
  const withLegacy = (report: DiagReport) => ({ ...report, ...legacyView(report) });

  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireAdmin());
  r.use(express.json({ limit: SETUP_BODY_LIMIT }));

  /**
   * /setup/api/current:
   *   get:
   *     summary: Configuration variables of the running process (never their values) + shared session state
   *     description: "Admin only (DASHBOARD_ADMIN_GROUP; direct access counts as admin). Each variable: name, set, source (env | file | path-missing | unset), length. session from the cached (15 s) session probe of the shared client. bootLogin and loginBlocked as in console on GET /dashboard/api/status."
   *     responses:
   *       200:
   *         description: "{ variables[{name, set, source, length}], session: { state none|pending2fa|ok, checkedAt, error? }, baseUrlHost, publicApi: { configured, host, urlVariable, keyVariable, keyFromSecretPath, keyLength, problem, inventorySource, inventorySourceMode }, bootLogin: { at, ok, error, trigger, pending?, backgroundStarted } | null, loginBlocked: { since, reason } | null }"
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (60 requests/min per IP, per route): { error, retryAfterSeconds } with Retry-After" }
   */
  r.get('/current', limit(light, '/setup/api/current'), async (_req, res, next) => {
    try {
      sendJsonQuiet(res, 200, { ...await currentPayload(), bootLogin: opts.console?.bootLogin ? opts.console.bootLogin() : null, loginBlocked: opts.console?.loginBlock ? (() => { const b = opts.console!.loginBlock!(); return b ? { since: b.since.toISOString(), reason: b.reason } : null; })() : null });
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/totp:
   *   post:
   *     summary: Current and next TOTP for an MFA seed (compare with the authenticator app)
   *     description: "Admin only. The seed is a base32 string (spaces, dashes, padding and lower case are accepted) or an otpauth:// URI; 16 to 256 characters. An invalid seed still answers 200 with valid false and the reason. The seed is never echoed."
   *     requestBody:
   *       content:
   *         application/json:
   *           schema: { type: object, properties: { seed: { type: string } } }
   *     responses:
   *       200:
   *         description: "{ valid, reason? (when invalid), code | null, next | null, secondsLeft, period: 30, digits: 6, serverTime }"
   *       400: { description: "Invalid JSON body ({ error })" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       413: { description: "Body larger than 8 kB ({ error })" }
   *       429: { description: "Rate limited (60 requests/min per IP, per route): { error, retryAfterSeconds } with Retry-After" }
   */
  /**
   * /setup/api/reset-login:
   *   post:
   *     summary: Clear the login block and log in once with the running configuration; on success scheduled work starts
   *     description: Admin only. No request body.
   *     responses:
   *       200:
   *         description: "{ ok, error (null on success), backgroundStarted (boolean, null when unknown) }; a failed login is still 200 with ok false"
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (60 requests/min per IP, per route): { error, retryAfterSeconds } with Retry-After" }
   *       501: { description: "No console client wired ({ error: not available })" }
   */
  r.post('/reset-login', limit(light, '/setup/api/reset-login'), async (_req, res) => {
    if (!opts.console?.resetLogin) { sendJsonQuiet(res, 501, { error: 'not available' }); return; }
    const r0 = await opts.console.resetLogin();
    sendJsonQuiet(res, 200, { ...r0, backgroundStarted: opts.console.bootLogin?.()?.backgroundStarted ?? null });
  });

  r.post('/totp', limit(light, '/setup/api/totp'), (req, res) => {
    const b = (req.body && typeof req.body === 'object' ? req.body : {}) as Body;
    sendJsonQuiet(res, 200, totpInfo(b.seed, opts.now ? opts.now() : Date.now()));
  });

  /**
   * /setup/api/connectivity:
   *   get:
   *     summary: Connectivity chain against the console with the RUNNING configuration
   *     description: "Admin only. config → dns → tcp → tls → http → sso → auth (login with a throwaway client, never the shared session) → probe (one CEPS readRecordsNirvana page) → ws (Socket.IO connect + authenticate) → api_key (when a Public API key is configured). JSON DiagReport, or with Accept text/event-stream / ?stream=1 an SSE stream of events plan, step…, state, report (error when the run breaks). ?ws=false skips the socket step; ?endpointId=<id> also sends stream-start. Secrets are never echoed."
   *     parameters:
   *       - { in: query, name: stream, schema: { type: string, enum: ['1', 'true'] } }
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *       - { in: query, name: endpointId, schema: { type: string, pattern: '^[A-Za-z0-9_-]{6,64}$' } }
   *     responses:
   *       200:
   *         description: "DiagReport { source, verdict healthy|degraded|failed|not_configured, headline, likelyCause, target, plan, steps[{key,label,status ok|warn|fail|skipped,durationMs,detail,evidence,hint,skippedBecause}], warnings, generatedAt, durationMs, state }, or the SSE stream"
   *         content:
   *           application/json:
   *             schema: { type: object }
   *           text/event-stream:
   *             schema: { type: string }
   *       400: { description: "Invalid endpointId ({ error })" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "JSON mode: the run itself failed ({ error })" }
   *   post:
   *     summary: Same connectivity chain with values typed into the setup form (throwaway session)
   *     description: "Admin only. Nothing is stored; the values are used for this one run and never echoed or logged. With apiKey the chain also runs the api_key step (apiUrl defaults to baseUrl). ?ws=false or wsProbe false skips the socket step; ?stream=1 / Accept text/event-stream streams SSE as the GET does. JSON body limit 8 kB."
   *     parameters:
   *       - { in: query, name: stream, schema: { type: string, enum: ['1', 'true'] } }
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *     requestBody:
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [baseUrl, username, password, mfaSeed]
   *             properties:
   *               baseUrl: { type: string, maxLength: 512, description: "https:// console origin, no path or credentials" }
   *               username: { type: string, maxLength: 256 }
   *               password: { type: string, maxLength: 1024 }
   *               passwordIsBase64: { type: boolean, description: The password is already base64 (decoded before use) }
   *               mfaSeed: { type: string, description: "base32 seed or otpauth:// URI (16 to 256 characters)" }
   *               wsUrl: { type: string, maxLength: 512, description: "wss:// (or https://) override of the websocket URL" }
   *               tlsInsecure: { type: boolean }
   *               plaintextLogin: { type: boolean }
   *               wsProbe: { type: boolean, default: true }
   *               endpointId: { type: string, pattern: '^[A-Za-z0-9_-]{6,64}$', description: Also send stream-start for this endpoint }
   *               apiUrl: { type: string, description: Public API URL (default baseUrl) }
   *               apiKey: { type: string, maxLength: 512, description: Public API key; adds the api_key step }
   *     responses:
   *       200:
   *         description: "DiagReport (JSON, source form) or the SSE stream"
   *         content:
   *           application/json:
   *             schema: { type: object }
   *           text/event-stream:
   *             schema: { type: string }
   *       400: { description: "Validation failed ({ error, fields } per input, fixed messages), or invalid JSON body ({ error })" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       413: { description: "Body larger than 8 kB ({ error })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "JSON mode: the run itself failed ({ error })" }
   */
  r.get('/connectivity', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const ep = endpointOf(req.query.endpointId);
      if (!ep.ok) { sendJsonQuiet(res, 400, { error: ep.reason }); return; }
      const plan = diagnose.runningPlan({ wsProbe: wsProbeOf(req), endpointId: ep.value });
      await respondConnectivity(req, res, hooks => diagnose.run(plan, hooks), { json: sendJsonQuiet, onDone: logRun('running') });
    } catch (e) {
      next(e);
    }
  });

  r.post('/connectivity', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const b = (req.body && typeof req.body === 'object' ? req.body : {}) as Body;
      const parsed = parseValidateBody(b, wsProbeOf(req));
      const ep = endpointOf(b.endpointId);
      if ('fields' in parsed || !ep.ok) {
        sendJsonQuiet(res, 400, { error: 'Validation failed', fields: { ...('fields' in parsed ? parsed.fields : {}), ...(!ep.ok ? { endpointId: ep.reason } : {}) } });
        return;
      }
      // Optional Public API values posted with the console values: the chain also runs api_key.
      let apiKey: ApiKeyPlan | null = null;
      if (typeof b.apiKey === 'string' && b.apiKey.trim()) {
        const ap = apiKeyPlanFromBody(b, parsed.input.baseUrl);
        if ('fields' in ap) { sendJsonQuiet(res, 400, { error: 'Validation failed', fields: ap.fields }); return; }
        apiKey = ap.plan;
      }
      const plan = planFromInput(parsed.input, { endpointId: ep.value, apiKey });
      await respondConnectivity(req, res, hooks => diagnose.run(plan, hooks), { json: sendJsonQuiet, onDone: logRun('form') });
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/apikey:
   *   post:
   *     summary: Test a GravityZone Public API key (the connectivity chain's api_key step alone)
   *     description: "Admin only. DNS/TCP/TLS to the API host (or TCP to the proxy when HTTP(S)_PROXY applies and the host is not in NO_PROXY), then general.getApiKeyDetails: HTTP status, enabled APIs (the hostname index needs Network), scope names, ms. Body {apiUrl?, apiKey, tlsInsecure?} tests typed values (apiUrl defaults to baseUrl, then the running BITDEFENDER_BASE_URL); an empty body tests the running BITDEFENDER_API_URL / BITDEFENDER_API_KEY (or the ENRICHER_* aliases). The key is never echoed."
   *     requestBody:
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               apiUrl: { type: string }
   *               apiKey: { type: string, maxLength: 512 }
   *               baseUrl: { type: string, description: Console URL used as the apiUrl default }
   *               tlsInsecure: { type: boolean }
   *     responses:
   *       200: { description: "{ source: running|form, step: DiagStep { key: api_key, label, status ok|warn|fail|skipped, durationMs, detail, evidence, hint } } (redacted)" }
   *       400: { description: "Validation failed ({ error, fields }: apiKey / apiUrl), no Public API key configured for the running check ({ error }), or invalid JSON body" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       413: { description: "Body larger than 8 kB ({ error })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   */
  r.post('/apikey', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const b = (req.body && typeof req.body === 'object' ? req.body : {}) as Body;
      let plan: ApiKeyPlan | null;
      if (typeof b.apiKey === 'string' && b.apiKey.trim()) {
        const typedBase = parseBaseUrl(b.baseUrl);
        const envBase = parseBaseUrl(env.BITDEFENDER_BASE_URL);
        const ap = apiKeyPlanFromBody(b, typedBase.ok ? typedBase.value : envBase.ok ? envBase.value : null);
        if ('fields' in ap) { sendJsonQuiet(res, 400, { error: 'Validation failed', fields: ap.fields }); return; }
        plan = ap.plan;
      } else {
        plan = apiKeyPlanFromEnv(env);
        if (!plan) { sendJsonQuiet(res, 400, { error: 'No Public API key is configured (BITDEFENDER_API_KEY): type one into the form to test it' }); return; }
      }
      const ctl = new AbortController();
      res.on('close', () => { if (!res.writableFinished) ctl.abort(new Error('client closed')); });
      const deps = { ...defaultDiagDeps, ...fakes, env };
      const step = await runApiKeyStep(plan, deps, { signal: ctl.signal, budgetMs: opts.stepTimeouts?.api_key });
      if (ctl.signal.aborted) return;
      const redactor = diagnose.redactor();
      if (plan.config) {
        redactor.addSecret(plan.config.apiKey);
        redactor.addSecret(Buffer.from(`${plan.config.apiKey}:`).toString('base64'));
      }
      const safe = redactor.redact(step);
      console.log(`[setup] api key check (${plan.source}): ${safe.status} · ${safe.durationMs} ms`);
      sendJsonQuiet(res, 200, { source: plan.source, step: safe });
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/validate:
   *   post:
   *     summary: Alias of POST /setup/api/connectivity (JSON only), plus the legacy summary/stages view
   *     description: "Admin only. Console fields as POST /setup/api/connectivity (baseUrl, username, password, passwordIsBase64, mfaSeed, wsUrl, tlsInsecure, plaintextLogin, wsProbe); endpointId, apiUrl and apiKey are ignored. ?ws=false skips the socket step. No SSE, no state section."
   *     parameters:
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *     requestBody:
   *       content:
   *         application/json:
   *           schema: { type: object }
   *     responses:
   *       200: { description: "DiagReport + { summary { ok, pass, fail, skip, failed[], ms }, stages[{id,title,status pass|fail|skip,ms,observed,expected,hint}] }" }
   *       400: { description: "Validation failed ({ error, fields }), or invalid JSON body" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       413: { description: "Body larger than 8 kB ({ error })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   */
  r.post('/validate', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const b = (req.body && typeof req.body === 'object' ? req.body : {}) as Body;
      const parsed = parseValidateBody(b, wsProbeOf(req));
      if ('fields' in parsed) {
        sendJsonQuiet(res, 400, { error: 'Validation failed', fields: parsed.fields });
        return;
      }
      const report = await diagnose.run(planFromInput(parsed.input), {}, false);
      logRun('form')(report);
      sendJsonQuiet(res, 200, withLegacy(report));
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/validate-current:
   *   post:
   *     summary: Alias of GET /setup/api/connectivity (JSON only), plus the legacy summary/stages view
   *     description: "Admin only. ?ws=false skips the socket step. No SSE, no state section."
   *     parameters:
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *     responses:
   *       200: { description: "DiagReport + { summary, stages[] }" }
   *       400: { description: "A required variable (BITDEFENDER_BASE_URL, _USERNAME, _PASSWORD, _MFA_SEED) is unset: { error, missing[], fields }" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   */
  r.post('/validate-current', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const pre = inputFromEnv(env, true);
      if ('missing' in pre && pre.missing.length) {
        sendJsonQuiet(res, 400, { error: 'The running configuration is incomplete', missing: pre.missing, fields: pre.fields ?? {} });
        return;
      }
      const report = await diagnose.run(diagnose.runningPlan({ wsProbe: wsProbeOf(req) }), {}, false);
      logRun('running')(report);
      sendJsonQuiet(res, 200, withLegacy(report));
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/state:
   *   get:
   *     summary: Why is nothing moving? Findings from local state (session, workers, queue, inventory, storage, recent errors)
   *     description: "Admin only. No console call except the cached session probe. Findings {code, severity critical|warning|info|ok, title, detail, remediation}, errorShapes (messages grouped with ids/numbers collapsed), recentErrors (ring buffer of the last 200 warn/error lines, redacted), timeline."
   *     responses:
   *       200: { description: "DiagStateReport { headline, severity, likelyCause, findings[], errorShapes[], recentErrors[], timeline[], generatedAt }" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (60 requests/min per IP, per route): { error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "The state report failed ({ error: Internal error })" }
   */
  r.get('/state', limit(light, '/setup/api/state'), async (_req, res, next) => {
    try {
      sendJsonQuiet(res, 200, await diagnose.state());
    } catch (e) {
      next(e);
    }
  });

  /**
   * /setup/api/bundle:
   *   get:
   *     summary: One redacted diagnostics bundle (connectivity report, state, configuration, inventory, queue, status) for a support chat
   *     description: "Admin only. Runs the connectivity chain with the running configuration (?connectivity=false skips it, report is then null; ?ws=false skips the socket step); always counts as a connectivity run for the rate limit. A section whose source fails shows { unavailable: <why> }; one that is not wired is null. dashboardStatus is the admin view of GET /dashboard/api/status without the download and mail blocks. Every password, seed, token, cookie and csrfToken is redacted. Content-Disposition inline; filename=edr-diagnostics-<generatedAt>.json."
   *     parameters:
   *       - { in: query, name: connectivity, schema: { type: string, enum: ['false'] } }
   *       - { in: query, name: ws, schema: { type: string, enum: ['false'] } }
   *     responses:
   *       200: { description: "{ generatedAt, version, node, report (DiagReport | null), state, current, inventoryStatus, queueStats, dashboardStatus }" }
   *       403: { description: "Not in DASHBOARD_ADMIN_GROUP, or a cross-site / cross-origin browser request ({ error: Forbidden, message, userGroups? })" }
   *       429: { description: "Rate limited (5 requests/min per IP, shared by connectivity, apikey, validate, validate-current and bundle): { error, retryAfterSeconds } with Retry-After" }
   *       500: { description: "Internal error ({ error })" }
   */
  r.get('/bundle', limit(heavy, 'connectivity checks'), async (req, res, next) => {
    try {
      const ctl = new AbortController();
      res.on('close', () => { if (!res.writableFinished) ctl.abort(new Error('client closed')); });
      const skip = req.query.connectivity === 'false';
      const [report, state, current, inventoryStatus, queueStats, dashboardStatus] = await Promise.all([
        skip ? Promise.resolve(null) : diagnose.run(diagnose.runningPlan({ wsProbe: req.query.ws !== 'false' }), { signal: ctl.signal }, false),
        settle(() => diagnose.state()),
        settle(currentPayload),
        settle(opts.bundle?.inventoryStatus),
        settle(opts.bundle?.queueStats),
        settle(opts.bundle?.dashboardStatus),
      ]);
      if (ctl.signal.aborted) return;
      const bundle = {
        generatedAt: new Date(opts.now ? opts.now() : Date.now()).toISOString(),
        version: packageVersion(),
        node: process.version,
        report,
        state,
        current,
        inventoryStatus,
        queueStats,
        dashboardStatus,
      };
      res.setHeader('Content-Disposition', `inline; filename="edr-diagnostics-${bundle.generatedAt.replace(/[:.]/g, '-')}.json"`);
      sendJsonQuiet(res, 200, diagnose.redactor().redact(bundle));
    } catch (e) {
      next(e);
    }
  });

  r.use((req, res) => {
    sendJsonQuiet(res, 404, { error: `Unknown setup route ${req.method} ${req.path}` });
  });

  // Never log or echo request bodies (they carry credentials).
  r.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const e = err as { type?: string; status?: number };
    if (e?.type === 'entity.too.large') {
      sendJsonQuiet(res, 413, { error: `Request body too large (max ${SETUP_BODY_LIMIT})` });
      return;
    }
    if (e?.type === 'entity.parse.failed') {
      sendJsonQuiet(res, 400, { error: 'Invalid JSON body' });
      return;
    }
    console.error(`[setup] request failed: ${err instanceof Error ? err.name : 'error'}`);
    sendJsonQuiet(res, 500, { error: 'Internal error' });
  });

  return r;
}

/** One info line per run (verdict + step statuses; the report itself is already redacted). */
function logRun(source: string): (report: DiagReport) => void {
  return report => {
    console.log(`[setup] connectivity (${source}): ${report.verdict} · ${report.steps.map(s => `${s.key}:${s.status}`).join(' ')} · ${report.durationMs} ms`);
  };
}
