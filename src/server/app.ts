import express from 'express';
import { RemoteShellGate } from './remote-shell-readiness.js';
import { buildInfoLine } from './build-info.js';
import { backgroundStartLine, configSummaryLines, readyLine } from './startup-banner.js';
import cors from 'cors';
import { loadSwaggerSpec } from './swagger-config.js';
import { registerApiDocs } from './api-docs.js';
import { registerDashboard, type DashboardHandle } from '../dashboard/index.js';
import { readTagsConfig } from '../tags/config.js';
import { TagOpsStore } from '../tags/store.js';
import { TagEngine, type TagConsolePort } from '../tags/engine.js';
import { createJobQueuePort, createResolverDeviceLookup } from '../dashboard/in-process.js';
import { EDRClient } from '../client/edr-client.js';
import { FileRetrievalQueue } from '../queue/file-retrieval-queue.js';
import FileUploadQueue from '../queue/file-upload-queue.js';
import { RemoteSessionOrchestrator } from '../orchestrator/remote-session-orchestrator.js';
import { registerDiagnosticsRoutes } from '../diagnostics/index.js';
import { registerSetup } from '../setup/index.js';
import { createDiagnoseService, type DiagnoseService } from '../diagnose/service.js';
import { installConsoleRing, logRing } from '../diagnose/log-ring.js';
import { createSessionProbe } from '../dashboard/status.js';
import { 
  ResolvedDevice,
  BitdefenderConfig,
  DebugConfig,
} from '../types/index.js';
import { DeviceResolver } from './device-resolver.js';
import { readDownloadArchivePassword } from './config.js';
import { errorResponseLogger, setErrorLogBody, ERROR_LOG_STACK } from './error-log.js';
import { openErrorLog, type ErrorLogHandle } from '../errorlog/index.js';
import { errorLog } from '../errorlog/recorder.js';
import { processSecrets } from '../diagnose/log-ring.js';
import { Redactor, environmentSecrets } from '../diagnostics/redact.js';
import { LoginRejectCounter, maxConsecutiveRejects, bootLoginSkipped } from './login-reject-counter.js';
import { ConsoleSessionStore, CONSOLE_SESSION_FILE } from './console-session-store.js';

/** Request URLs for logs (src/server/log-safe.ts): the remote path of a download URL is fingerprinted. */
export { logSafeUrl } from './log-safe.js';
import { logSafeUrl, redactForLog } from './log-safe.js';
import type { ServerConfig, ServerContext } from './context.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerDeviceRoutes } from './routes/devices.js';
import { registerHealthRoutes } from './routes/health.js';
import { IncidentHelpers, registerIncidentRoutes } from './routes/incidents.js';
import { registerMcp, skipsGlobalBodyParser, stripMcpHeaders, type McpHandle } from '../mcp/index.js';
import { mcpConsoleContext, inMcpToolCall, mcpSessionCheck, mcpQuarantineRead, noLoginModelRequest } from '../mcp/console.js';
import { registerQuarantineRoutes } from './routes/quarantine.js';
import { rulesLaneConsole, rulesPublicApiFromEnv } from '../dashboard/rules-console.js';
import { registerTaskRoutes } from './routes/tasks.js';
import { registerQueueRoutes } from './routes/queue.js';
import { registerShellRoutes } from './routes/shell.js';
import { Inventory, registerInventoryRoutes } from '../inventory/index.js';
import { consoleHostTemplateProblem, consoleIncidentTemplateProblem, consoleHostUrl, consoleIncidentUrl } from '../services/console-links.js';
import { readDigestConfig } from '../notify/digest-config.js';
import { strictModelRequest } from '../notify/digest-build.js';


export class EDRAPIServer implements ServerContext {
  readonly app: express.Application;
  readonly edrClient: EDRClient;
  readonly fileQueue: FileRetrievalQueue;
  readonly uploadQueue: FileUploadQueue;
  readonly sessionOrchestrator: RemoteSessionOrchestrator;
  readonly config: ServerConfig;
  private dashboard?: DashboardHandle;
  /** MCP endpoint (src/mcp): inactive unless MCP_ENABLED=true with a complete configuration. */
  private mcp?: McpHandle;
  /** The listening HTTP server (start()); closed first by stop(). */
  private httpServer?: import('http').Server;
  /** Hostname index (src/inventory): local endpoint inventory, consulted by the resolver first */
  readonly inventory: Inventory;
  /** Bulk tag editor: operations database (TAGS_DB_PATH) and the job engine (a lane on the inventory scheduler). */
  private tagStore: TagOpsStore | null = null;
  private tagEngine: TagEngine | null = null;
  private tagConsole: TagConsolePort | null = null;
  /** BITDEFENDER_* settings that are missing; empty when the console is configured. */
  private readonly consoleMissing: string[];
  private get consoleConfigured(): boolean {
    return this.consoleMissing.length === 0;
  }
  /** Scheduled work (queue workers + inventory) runs only after a valid console session (boot gate). */
  private backgroundStarted = false;
  private bootLogin: { at: string; ok: boolean; error: string | null; trigger: 'boot' | 'reset'; pending?: boolean; skipped?: boolean } | null = null;
  /** Consecutive rejected logins across restarts (login-rejects.json next to the queue DB); gates the boot login. */
  private readonly loginRejects = LoginRejectCounter.fromEnv();
  private readonly maxLoginRejects = maxConsecutiveRejects();
  /** Console session + console-issued deviceId on the data volume (console-session.json; CONSOLE_SESSION_PERSIST). */
  readonly consoleSession: ConsoleSessionStore;
  private storedDeviceAdopted = false;

  getBootLogin(): { at: string; ok: boolean; error: string | null; trigger: 'boot' | 'reset'; pending?: boolean; skipped?: boolean; backgroundStarted: boolean; consecutiveRejects: { count: number; since: string | null; max: number }; via?: 'login' | 'resumed'; deviceRemembered?: boolean; deviceStored?: boolean } | null {
    const r = this.loginRejects.read();
    if (!this.bootLogin) return null;
    let origin: ReturnType<EDRClient['getSessionOrigin']> = null;
    try { origin = this.edrClient.getSessionOrigin?.() ?? null; } catch { origin = null; }
    return {
      ...this.bootLogin, backgroundStarted: this.backgroundStarted, consecutiveRejects: { count: r.count, since: r.firstAt, max: this.maxLoginRejects },
      ...(origin && { via: origin.via, deviceRemembered: origin.deviceRemembered, deviceStored: origin.deviceStored })
    };
  }

  /** Put the console-issued deviceId from the data volume into the client's jar (once per process). */
  private adoptStoredDevice(): void {
    if (this.storedDeviceAdopted) return;
    this.storedDeviceAdopted = true;
    const d = this.consoleSession.loadDevice();
    if (d) this.edrClient.adoptStoredDevice?.(d.id, d.issuedAt);
  }

  /**
   * Boot only: continue the session stored before the restart with ONE getUserInfo. Not a login attempt (the restart
   * guard never counts it); a failure of any kind just discards the stored session and the normal login follows.
   */
  private async tryResumeStoredSession(): Promise<boolean> {
    const load = this.consoleSession.loadSession();
    if (!load.ok) {
      if (load.reason) console.log(`🔐 [AUTH] stored session no longer valid (${load.reason}): logging in`);
      return false;
    }
    let result: Awaited<ReturnType<EDRClient['resumeSession']>>;
    try {
      result = await this.edrClient.resumeSession(load.session);
    } catch (e) {
      result = { ok: false, reason: e instanceof Error ? e.message : String(e), network: true };
    }
    if (result.ok) {
      const ageMin = Math.max(0, Math.round((Date.now() - Date.parse(result.loginAt)) / 60000));
      const age = ageMin < 120 ? `${ageMin} min` : `${Math.round(ageMin / 60)} h`;
      console.log(`🔐 [AUTH] console session resumed from the data volume (logged in ${age} ago, no login sent)`);
      return true;
    }
    this.consoleSession.dropSession(null);
    const line = `[AUTH] stored session no longer valid (${redactForLog(result.reason)}): logging in`;
    // A network failure is an error worth seeing at LOG_LEVEL=info; it is not a login attempt (no rejection counted)
    if (result.network) console.warn(`⚠️ ${line}`); else console.log(`🔐 ${line}`);
    return false;
  }

  /** Every finished login: count credential rejections across restarts, reset on success; lines for the summary box. */
  private onLoginOutcome(o: { ok: boolean; rejected: boolean; trigger: string }): string[] {
    if (o.ok) {
      const prev = this.loginRejects.read();
      if (prev.count > 0) console.log(`✅ [AUTH] Rejected-login counter reset (was ${prev.count} consecutive since ${prev.firstAt})`);
      this.loginRejects.reset();
      return [];
    }
    if (!o.rejected) return [];
    const s = this.loginRejects.recordRejection();
    const max = this.maxLoginRejects;
    const file = this.loginRejects.filePath ?? '(none)';
    console.warn(`⚠️ [AUTH] ${s.count} consecutive rejected login${s.count === 1 ? '' : 's'} since ${(s.firstAt ?? '').slice(0, 16)} (this ${o.trigger === 'boot' ? 'boot' : 'login'} included). The account may lock.`);
    const guard = max === 0 ? 'restart guard OFF (LOGIN_MAX_CONSECUTIVE_REJECTS=0): EVERY RESTART SENDS ONE LOGIN.'
      : !this.loginRejects.persisted ? `restart guard: ${s.count}/${max}, in memory only (QUEUE_DB_PATH is :memory: or its directory is not writable): EVERY RESTART SENDS ONE LOGIN.`
      : s.count >= max ? `restart guard: ${s.count}/${max} → restarts send NO boot login from now on (override: "Retry login & start jobs" on /setup/, delete ${file}, or LOGIN_MAX_CONSECUTIVE_REJECTS=0).`
      : `restart guard: ${s.count}/${max} (${file}): each restart still sends one login; at ${max} the boot login is skipped.`;
    return [`rejected logins: ${s.count} consecutive since ${s.firstAt}`, guard];
  }

  /** One login with the running configuration; on success start the queue workers and the inventory lanes (once). */
  async loginAndStartBackgroundWork(trigger: 'boot' | 'reset'): Promise<{ ok: boolean; error: string | null }> {
    if (trigger === 'boot') {
      const s = this.loginRejects.read();
      if (bootLoginSkipped(s, this.maxLoginRejects)) {
        // Restart guard: the account already answered N rejections in a row; one more restart must not burn another
        const message = `Boot login skipped: ${s.count} consecutive rejected logins since ${s.firstAt} (LOGIN_MAX_CONSECUTIVE_REJECTS=${this.maxLoginRejects}); the account may lock. An administrator retry or a fix of the credentials is needed.`;
        this.bootLogin = { at: new Date().toISOString(), ok: false, error: message, trigger, skipped: true };
        // Console requests must not send the login the guard just held back: they answer 503 until an administrator retries the login
        this.edrClient.holdLogins?.(message);
        [
          `\n⛔ [AUTH] BOOT LOGIN SKIPPED: ${s.count} consecutive rejected logins since ${s.firstAt}, last ${s.lastAt} (limit LOGIN_MAX_CONSECUTIVE_REJECTS=${this.maxLoginRejects})`,
          '   why: every restart sends one login and the console locks the account after a few rejections; nothing was sent to the console.',
          `   override: "Retry login & start jobs" on /setup/ (always sends exactly one login), or delete ${this.loginRejects.filePath ?? 'the counter file'} and restart, or set LOGIN_MAX_CONSECUTIVE_REJECTS=0.`,
          '   scheduled work NOT started; console API requests answer 503 (no login is sent for them) until then.'
        ].forEach(l => errorLog.quiet(() => console.error(l)));
        errorLog.record({ source: 'login', severity: 'error', kind: 'boot_login_skipped', message, context: { trigger, consecutiveRejects: s.count, since: s.firstAt, max: this.maxLoginRejects } });
        return { ok: false, error: message };
      }
    }
    this.bootLogin = { at: new Date().toISOString(), ok: false, error: null, trigger, pending: true };
    try {
      if (!this.edrClient.isAuthenticated()) {
        // The operator retry always sends a real login: a stored session is not tried for it
        if (trigger === 'reset') this.consoleSession.dropSession('operator retry: a real login is sent');
        if (this.consoleSession.enabled) this.adoptStoredDevice();
        if (trigger === 'boot' && this.consoleSession.enabled) await this.tryResumeStoredSession();
      }
      if (!this.edrClient.isAuthenticated()) this.edrClient.labelNextLogin?.(trigger === 'boot' ? 'boot' : 'retry from /setup/');
      await this.edrClient.ensureSession();
      this.bootLogin = { at: new Date().toISOString(), ok: true, error: null, trigger };
      // Remote-shell readiness: one websocket connect + authenticate with the fresh session (≤ 8 s), then on a timer.
      await this.remoteShell.check();
      this.remoteShell.start();
      if (!this.backgroundStarted) {
        this.backgroundStarted = true;
        console.log(backgroundStartLine(!!this.dashboard?.activity));
        this.fileQueue.startWorker();
        this.uploadQueue.startWorker();
        this.inventory.startSync();
        // Background read of the Quarantine tab's list (same boot gate as the inventory lanes: no login of its own)
        this.dashboard?.quarantine?.startSync();
        // Console activity lane (same boot gate; its calls never log in)
        this.dashboard?.activity?.startSync();
        // Rules lane (same boot gate; its console calls never log in)
        this.dashboard?.rules?.startSync();
      }
      return { ok: true, error: null };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.bootLogin = { at: new Date().toISOString(), ok: false, error: message, trigger };
      errorLog.quiet(() => {
        console.error(`\n⛔ [STARTUP] Console login failed (${trigger}): ${message}`);
        console.error('⛔ [STARTUP] Scheduled work NOT started. Fix the configuration on /setup/ and use "Retry login" there (or restart).');
      });
      errorLog.record({ source: 'login', severity: 'error', kind: `startup_${trigger}`, message: `Console login failed, scheduled work not started: ${message}`, context: { trigger, backgroundStarted: this.backgroundStarted } });
      return { ok: false, error: message };
    }
  }
  lastAuthError: string | undefined;
  // The EDR client owns the session; this only mirrors it (no second auth state to drift)
  get isAuthenticated(): boolean {
    return !!this.edrClient?.isAuthenticated();
  }
  
  // Removed WebSocket health monitoring - connections are now on-demand only

  /** Connectivity chain + state report shared by /setup/api and /api/diagnose. */
  private diagnose!: DiagnoseService;
  private readonly startedAt = new Date();
  /** Websocket connect + authenticate probe after each login; refuses new jobs and pauses the workers while the socket rejects the session. */
  readonly remoteShell: RemoteShellGate;
  /** Persistent error log (ERROR_LOG_DB_PATH): every error of the process, grouped, for later collection. */
  readonly errorLog: ErrorLogHandle;

  constructor() {
    // Last 200 warn/error lines (redacted) for the /setup state report; hooked once per process
    installConsoleRing();
    // The same hook (and the HTTP error logger, the queues, the inventory, mail and login) feed the error log;
    // stored values pass the redactor with the live session secrets once the diagnose service exists
    this.errorLog = openErrorLog({ redactor: () => (this.diagnose ? this.diagnose.redactor() : new Redactor(processSecrets())) });
    // Handle all configuration internally from environment variables
    this.config = {
      port: parseInt(process.env.PORT || '3000'),
      edrBaseUrl: process.env.BITDEFENDER_BASE_URL || '',
      edrCredentials: {
        username: process.env.BITDEFENDER_USERNAME || '',
        password: process.env.BITDEFENDER_PASSWORD ?
          Buffer.from(process.env.BITDEFENDER_PASSWORD, 'base64').toString('utf8') :
          ''
      },
      allowExec: process.env.ALLOW_EXEC === 'true',
      downloadArchivePassword: readDownloadArchivePassword()
    };
    this.app = express();
    // Express 5 defaults to the "simple" query parser; keep Express 4's "extended" (qs) so API clients that send
    // lists the axios/PHP way (?status[]=open&status[]=closed) still filter as before
    this.app.set('query parser', 'extended');

    // Parse debug configuration from environment variables (defaults disabled for clean output)
    const debugConfig: DebugConfig = {
      harStyleLogging: process.env.DEBUG_HAR_STYLE === 'true',         // Default: false
      logHeaders: process.env.DEBUG_LOG_HEADERS === 'true',            // Default: false
      logBodies: process.env.DEBUG_LOG_BODIES === 'true',              // Default: false
      logTiming: process.env.DEBUG_LOG_TIMING === 'true',              // Default: false
      logWebSocketMessages: process.env.DEBUG_LOG_WEBSOCKET === 'true', // Default: false
      logCookies: process.env.DEBUG_LOG_COOKIES === 'true',            // Default: false
      maxBodyLogSize: parseInt(process.env.DEBUG_MAX_BODY_SIZE || '50000'),
      logLevel: (process.env.LOG_LEVEL as any) || 'info'          // Default: info
    };

    // EDR client configuration - now using the internal config
    const edrConfig: BitdefenderConfig = {
      baseUrl: this.config.edrBaseUrl,
      wsUrl: process.env.BITDEFENDER_WS_URL, // Optional - will be discovered dynamically if not provided
      username: this.config.edrCredentials.username,
      password: this.config.edrCredentials.password,
      mfaSeed: process.env.BITDEFENDER_MFA_SEED || '',
      debug: debugConfig
    };
    
    // Console credentials are OPTIONAL at boot: without them the server still serves
    // /setup/ (guided validation), the dashboard and /health; console-backed routes
    // answer 503 until the secrets are in place and the service is restarted.
    this.consoleMissing = (['baseUrl', 'username', 'password', 'mfaSeed'] as const)
      .filter(k => !edrConfig[k])
      .map(k => ({ baseUrl: 'BITDEFENDER_BASE_URL', username: 'BITDEFENDER_USERNAME', password: 'BITDEFENDER_PASSWORD', mfaSeed: 'BITDEFENDER_MFA_SEED' })[k]);
    for (const linkProblem of [consoleIncidentTemplateProblem(process.env), consoleHostTemplateProblem(process.env)]) {
      if (linkProblem) console.error(`⚠️  [CONFIG] ${linkProblem}`);
    }
    this.edrClient = new EDRClient(edrConfig);
    this.edrClient.setLoginOutcomeHook?.(o => this.onLoginOutcome(o));
    this.consoleSession = ConsoleSessionStore.fromEnv({ baseUrl: edrConfig.baseUrl, username: edrConfig.username });
    if (this.consoleSession.enabled && this.consoleConfigured) {
      const store = this.consoleSession;
      this.edrClient.setSessionPersistence?.({
        deviceIssued: (id, expiresAt) => store.saveDevice(id, expiresAt),
        deviceDropped: reason => store.dropDevice(reason),
        sessionSaved: snapshot => store.saveSession(snapshot),
        sessionCleared: reason => store.dropSession(reason)
      });
      console.log(`🔐 [AUTH] console session + device id ${store.persisted ? `kept on the data volume (${CONSOLE_SESSION_FILE} next to the queue database, mode 0600)` : 'kept in memory only (QUEUE_DB_PATH is :memory: or not set in tests)'}; CONSOLE_SESSION_PERSIST=false turns this off`);
    }
    this.remoteShell = new RemoteShellGate({
      client: this.edrClient,
      enforce: process.env.REMOTE_SHELL_GATE !== 'false',
      recheckMs: (Number(process.env.REMOTE_SHELL_RECHECK_MIN) || 10) * 60_000,
      tlsVerify: process.env.BITDEFENDER_TLS_INSECURE !== 'true',
      pendingJobs: async () => (await this.fileQueue.countJobs({ status: 'pending' })) + (await this.uploadQueue.countJobs({ status: 'pending' }))
    });
    if (!this.consoleConfigured) {
      console.warn(`\n⚠️  [STARTUP] Console not configured (missing ${this.consoleMissing.join(', ')}).`);
      console.warn('⚠️  [STARTUP] Open /setup/ to validate credentials and generate the configuration; console routes return 503 until then.\n');
    }
    this.deviceResolverInstance = new DeviceResolver(this.edrClient);
    this.inventory = new Inventory(this.deviceResolverInstance, () => this.edrClient.ensureSession(), {
      isConfigured: () => this.consoleConfigured,
      autoStart: false,
      // Tags lane (catalogue after each sweep): its calls never log in (noLogin), it waits for the shared login
      tags: {
        listTags: (page, limit) => this.edrClient.listTags(page, limit, { noLogin: true }),
        maxAllowedTags: () => this.edrClient.maxAllowedTags({ noLogin: true }),
        hasSession: () => this.edrClient.isAuthenticated()
      }
    });
    // Bulk tag editor: every console call noLogin (the engine and the tag routes never log in); results reach the
    // web side only through tags.db; the engine rides on the inventory scheduler (started after the boot login).
    {
      const tagsConfig = readTagsConfig();
      const c = this.edrClient;
      this.tagConsole = {
        hasSession: () => c.isAuthenticated(),
        listTags: (page, limit) => c.listTags(page, limit, { noLogin: true }),
        maxAllowedTags: () => c.maxAllowedTags({ noLogin: true }),
        readEntities: (filter, page, limit) => c.readEntitiesForTags(filter, page, limit, { noLogin: true }),
        assignTags: p => c.assignTags(p, { noLogin: true }),
        unassignTags: p => c.unassignTags(p, { noLogin: true }),
        checkTagNameUnique: (name, id) => c.checkTagNameUnique(name, id, { noLogin: true }),
        getTagById: id => c.getTagById(id, { noLogin: true }),
        updateTag: t => c.updateTag(t, { noLogin: true }),
        removeTag: id => c.removeTag(id, { noLogin: true })
      };
      const ts = new TagOpsStore(tagsConfig.dbPath);
      this.tagStore = ts;
      ts.ready.then(() => {
        console.log(`[tags] tag operations database ${ts.dbPath} (writes ${tagsConfig.writeEnabled ? 'enabled' : 'DISABLED by TAGS_WRITE_ENABLED=false'}; batch ${tagsConfig.batchSize}, read-back ${tagsConfig.verifyTimeoutSec} s, max ${tagsConfig.maxHosts} hosts)`);
      }, e => {
        console.error(`[tags] tag operations database ${ts.dbPath} could not be opened, the tag editor is off: ${e instanceof Error ? e.message : String(e)}`);
      });
      const engine = new TagEngine(ts, this.tagConsole, this.inventory.store, { config: tagsConfig });
      this.tagEngine = engine;
      this.inventory.sync.attachExtraLane('tag operations', () => { ts.ready.then(() => engine.kick(), () => undefined); });
    }
    // One resolver for routes, orchestrator and queues: hostnames work everywhere, and the
    // orchestrator's per-host lock is keyed on the same endpoint id.
    this.sessionOrchestrator = new RemoteSessionOrchestrator(this.edrClient, {
      resolveDeviceRef: async (ref: string) => {
        const device = await this.deviceResolver.resolve(ref, { exactOnly: true });
        if (device.remoteAccessCapable === false) throw new Error('This endpoint does not support remote access');
        return device.endpointId;
      }
    });
    // Both queues share this orchestrator (one session per host) and one SQLite connection
    this.fileQueue = new FileRetrievalQueue(this.deviceResolver, this.sessionOrchestrator);
    this.uploadQueue = new FileUploadQueue(this.deviceResolver, this.sessionOrchestrator);
    this.fileQueue.setPauseCheck(() => this.remoteShell.pauseReason());
    this.uploadQueue.setPauseCheck(() => this.remoteShell.pauseReason());
    // Presence lane watch list: the hosts that waiting (pending) file / upload requests target.
    this.inventory.watchHosts(async () => {
      const jobs = [
        ...(await this.fileQueue.listJobs({ status: 'pending', limit: 500 })),
        ...(await this.uploadQueue.listJobs({ status: 'pending', limit: 500 }))
      ];
      return jobs.map(j => j.payload?.protectedEntityId || j.endpointId || j.deviceId).filter((k): k is string => typeof k === 'string' && k.length > 0);
    });
    this.setupMiddleware();
    this.setupRoutes();
  }

  /** Routes whose JSON body carries a base64 file (larger body limit) */
  static readonly UPLOAD_PATHS = [/^\/api\/devices\/[^/]+\/upload\/?$/, /^\/api\/queue\/uploads\/?$/];

  private setupMiddleware(): void {
    // Before everything: the MCP paths are routed without forward auth, so their X-Authentik-* headers (and
    // LiteLLM's key) are removed before any middleware (the error logger's user field included) can read them.
    this.app.use(stripMcpHeaders);
    // First in the chain: every response with status >= 400 gets one console line (what the UI
    // shows as an error is also in the docker log), whichever router answers.
    this.app.use(errorResponseLogger({
      safeUrl: logSafeUrl,
      // Every secret this process knows (env, Public API key, SMTP password, live session cookies/csrf)
      redactor: () => (this.diagnose ? this.diagnose.redactor() : new Redactor(environmentSecrets()))
    }));

    // Body parsers, scoped by path:
    //  - /dashboard/* and /setup/* are skipped: their routers parse their own bodies (16 KB / 8 KB),
    //    which only takes effect if nothing upstream has consumed the stream already.
    //  - the two base64 upload routes get UPLOAD_BODY_LIMIT (default 50mb).
    //  - everything else gets JSON_BODY_LIMIT (default 2mb) to limit unauthenticated DoS.
    const keepRawBody = (req: any, _res: unknown, buf: Buffer) => {
      req.rawBody = buf.toString('utf8');
    };
    const parsersFor = (limit: string): express.RequestHandler[] => [
      express.json({ limit, verify: keepRawBody }),
      express.urlencoded({ extended: true, limit })
    ];
    const defaultParsers = parsersFor(process.env.JSON_BODY_LIMIT || '2mb');
    const uploadParsers = parsersFor(process.env.UPLOAD_BODY_LIMIT || '50mb');
    this.app.use((req, res, next) => {
      if (req.path === '/dashboard' || req.path.startsWith('/dashboard/')) return next();
      if (req.path === '/setup' || req.path.startsWith('/setup/')) return next();
      // POST /mcp parses its own body (MCP_BODY_LIMIT) after the token check (src/mcp/index.ts)
      if (skipsGlobalBodyParser(req.path)) return next();
      const [json, urlencoded] = req.method === 'POST' && EDRAPIServer.UPLOAD_PATHS.some(r => r.test(req.path))
        ? uploadParsers
        : defaultParsers;
      json(req, res, err => (err ? next(err) : urlencoded(req, res, next)));
    });

    // Add global error handler for JSON parsing errors
    this.app.use((error: any, req: any, res: any, next: any) => {
      if (error instanceof SyntaxError && 'body' in error) {
        // The 400 below is recorded in the error log by the HTTP error logger; these lines are console only
        errorLog.quiet(() => {
        console.error('❌ [JSON] Malformed JSON in request:');
        console.error('❌ [JSON] URL:', req.url);
        console.error('❌ [JSON] Method:', req.method);
        console.error('❌ [JSON] Content-Type:', req.headers['content-type']);
        console.error('❌ [JSON] Raw body (first 200 chars):', 
          req.rawBody ? req.rawBody.substring(0, 200) : 'N/A');
        console.error('❌ [JSON] Parse error:', error.message);
        });

        return res.status(400).json({
          error: 'Invalid JSON in request body',
          details: error.message,
          hint: 'Please check that your JSON is properly formatted and escaped',
          timestamp: new Date().toISOString()
        });
      }
      next(error);
    });

    // Per-request logging is OFF by default (LOG_REQUESTS=true turns it on); errors are still logged by the route helpers
    if (process.env.LOG_REQUESTS === 'true') this.app.use((req, res, next) => {
      const timestamp = new Date().toISOString();
      const method = req.method;
      const url = logSafeUrl(req.url);
      const userAgent = req.get('User-Agent') || 'Unknown';
      const contentType = req.get('Content-Type') || 'N/A';
      
      // Log the request
      console.log(`📝 [REQUEST] ${timestamp} ${method} ${url}`);
      console.log(`   User-Agent: ${userAgent.substring(0, 80)}${userAgent.length > 80 ? '...' : ''}`);
      
      if (method !== 'GET') {
        console.log(`   Content-Type: ${contentType}`);
        if (req.body && Object.keys(req.body).length > 0) {
          console.log(`   Body keys: [${Object.keys(req.body).join(', ')}]`);
        }
      }

      // Log the response when it finishes
      const originalSend = res.send;
      res.send = function(body: any) {
        console.log(`📤 [RESPONSE] ${method} ${url} → ${res.statusCode} ${res.statusMessage || ''}`);
        if (res.statusCode >= 400) {
          console.log(`   Error Response: ${typeof body === 'string' ? body.substring(0, 200) : JSON.stringify(body).substring(0, 200)}...`);
        }
        return originalSend.call(this, body);
      };

      next();
    });
    
    // CORS is handled by reverse proxy (nginx, cloudflare, etc.) in production
    // For local development, allow all origins
    if (process.env.NODE_ENV === 'development' || !process.env.NODE_ENV) {
      this.app.use(cors({
        origin: true,
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization']
      }));
    }

    // Raw spec + the docs viewers (Scalar, Swagger UI, Redoc; src/server/api-docs.ts). The spec is dist/openapi.json
    // from `npm run build` (runtime-generated from the JSDoc when running from sources or when the file is
    // missing); the server URL follows the browser's host.
    const specForRequest = (req: express.Request): Record<string, unknown> => {
      const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
      const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000';
      return {
        ...loadSwaggerSpec(),
        servers: [{ url: `${protocol}://${host}`, description: 'Current server (auto-detected from browser)' }]
      };
    };
    this.app.get('/api-docs.json', (req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.json(specForRequest(req));
    });
    registerApiDocs(this.app);

    console.log('API docs at /api-docs (Scalar), /api-docs/swagger, /api-docs/redoc (raw spec: /api-docs.json)');

  }

  // Delegates to the EDR client's shared single-flight login, so routes recover after a session expiry
  async ensureAuthenticated(): Promise<void> {
    try {
      await this.edrClient.ensureSession();
      this.lastAuthError = undefined;
    } catch (error) {
      this.lastAuthError = error instanceof Error ? error.message : 'Authentication failed';
      console.error('❌ EDR authentication failed:', this.lastAuthError);
      // cause: routes map the original (login rejected, console unreachable, login held back) to 502/503
      throw new Error(`EDR Authentication failed: ${this.lastAuthError}`, { cause: error });
    }
  }

  private setupRoutes(): void {
    // Unconfigured console: answer console-backed API routes with a 503 + the missing names (the setup page is not advertised)
    this.app.use('/api', (req, res, next) => {
      if (this.consoleConfigured) return next();
      if (req.path === '/health' || req.path.startsWith('/diagnose/har-expectations') || req.path.startsWith('/inventory/status')) return next();
      // A Public API index needs no console: its reads (Hosts tab) and a manual sync work before the login does
      if (this.inventory.sourceKind === 'public-api' && req.path.startsWith('/inventory/')) return next();
      // The connectivity chain and the state report explain the unconfigured state themselves
      if (req.path === '/diagnose/connectivity' || req.path === '/diagnose/state') return next();
      const missing = this.consoleMissing;
      res.status(503).json({
        error: `Console not configured: set ${missing.join(', ')}`,
        missing,
        timestamp: new Date().toISOString()
      });
    });
    const sessionProbe = createSessionProbe({
      probeSession: () => this.edrClient.probeSession(),
      isAuthenticated: () => this.edrClient.isAuthenticated(),
      isConfigured: () => this.consoleConfigured
    });
    // ONE getUserInfo per 15 s for the whole process: the dashboard status (polled every 3-5 s per open tab),
    // the setup page and the diagnose state report all share this cache instead of each probing the console.
    const sharedProbeSession = async () => {
      const r = await sessionProbe();
      if (r.error) throw new Error(r.error);
      return r.session;
    };
    this.diagnose = createDiagnoseService({
      secrets: () => [...Object.values(this.edrClient.getSessionCookies?.() ?? {}), this.edrClient.getSessionInfo?.()?.csrfToken ?? null],
      state: {
        startedAt: this.startedAt,
        console: {
          isConfigured: () => this.consoleConfigured,
          missing: () => this.consoleMissing,
          probe: () => sessionProbe(),
          lastAuthAt: () => this.edrClient.getLastAuthAt(),
          lastAuthError: () => this.edrClient.getLastAuthError(),
          bootLogin: () => this.getBootLogin(),
          loginBlock: () => this.edrClient.getLoginBlock()
        },
        queues: [
          { name: 'File retrieval', queue: this.fileQueue },
          { name: 'File upload', queue: this.uploadQueue }
        ],
        inventory: () => this.inventory.getStatus(),
        storage: () => this.fileQueue.getStorageStats(),
        logs: () => logRing.lines()
      }
    });
    registerDiagnosticsRoutes(this.app, this.edrClient, { allowed: process.env.ALLOW_DIAGNOSE === 'true', diagnose: this.diagnose });
    // Status page sources, shared with the MCP endpoint's get_status
    const statusSources = {
      queue: this.fileQueue,
      storage: () => this.fileQueue.getStorageStats(),
      console: {
        baseUrl: this.config.edrBaseUrl,
        probeSession: sharedProbeSession,
        isAuthenticated: () => this.edrClient.isAuthenticated(),
        isConfigured: () => this.consoleConfigured,
        lastAuthAt: () => this.edrClient.getLastAuthAt(),
        // Status page / navbar health: login block and boot login state
        loginBlock: () => this.edrClient.getLoginBlock(),
        bootLogin: () => this.getBootLogin()
      },
      inventory: () => this.inventory.getStatus(),
      remoteShell: () => {
        const r = this.remoteShell.get();
        return r ? { ...r, enforced: this.remoteShell.isEnforced() } : { checked: false, enforced: this.remoteShell.isEnforced() };
      }
    };
    this.dashboard = registerDashboard(this.app, {
      port: this.config.port,
      queuePort: (() => {
        const port = createJobQueuePort(this.fileQueue, this.deviceResolver);
        // New dashboard requests are refused while the remote shell is known to be unusable (503 remote_shell_unavailable).
        return { ...port, submit: async (input: Parameters<typeof port.submit>[0]) => { await this.remoteShell.assertReady(); return port.submit(input); } };
      })(),
      deviceLookup: createResolverDeviceLookup(this.deviceResolver),
      presence: this.inventory.presence.lookup(),
      // Firewall check on the Status page (GET /dashboard/api/network), redacted with the live session secrets
      network: { redactor: () => this.diagnose.redactor() },
      archivePassword: this.config.downloadArchivePassword,
      // Quarantine tab: the existing quarantine client flow (as behind /api/quarantine), the shared session handling
      quarantine: {
        console: {
          // Inside an MCP tool call (the shared quarantine service reads the console when its stored list cannot
          // answer) no login is started: no session = console_unavailable, and nothing is sent after the tool timeout
          ensureSession: () => (inMcpToolCall() ? mcpSessionCheck(this.edrClient) : this.ensureAuthenticated()),
          listQuarantine: f => (inMcpToolCall() ? mcpQuarantineRead(this.edrClient, f) : this.edrClient.listQuarantine(f)),
          validateQuarantineRetrieval: id => this.edrClient.validateQuarantineRetrieval(id),
          retrieveQuarantineFile: (records, name, pw) => this.edrClient.retrieveQuarantineFile(records, name, pw),
          validateRetrievedFile: id => this.edrClient.validateRetrievedFile(id),
          openQuarantineArchive: id => this.edrClient.openQuarantineArchive(id)
        },
        // The background lane's reads never log in (noLogin): without a session it waits for the shared login
        lane: {
          hasSession: () => this.edrClient.isAuthenticated(),
          listQuarantine: f => this.edrClient.listQuarantine(f, { noLogin: true })
        }
      },
      // Console activity page (navbar Console activity): the lane's calls never log in (noLogin), the download route uses the shared session
      activity: {
        lane: {
          hasSession: () => this.edrClient.isAuthenticated(),
          listActivity: (f, o) => this.edrClient.listActivity(f, { ...o, noLogin: true }),
          remoteShellAuditExists: id => this.edrClient.remoteShellAuditExists(id, { noLogin: true }),
          openRemoteShellAuditLog: id => this.edrClient.openRemoteShellAuditLog(id, { noLogin: true })
        },
        console: {
          remoteShellAuditExists: async id => { await this.ensureAuthenticated(); return this.edrClient.remoteShellAuditExists(id); },
          openRemoteShellAuditLog: async id => { await this.ensureAuthenticated(); return this.edrClient.openRemoteShellAuditLog(id); }
        }
      },
      // Rules page (navbar Rules): custom detection rules + incidents linked from alerts; the lane never logs in
      rules: { lane: rulesLaneConsole(this.edrClient), publicApi: rulesPublicApiFromEnv() },
      retentionDays: this.fileQueue.getStoragePolicy()?.retentionDays ?? null,
      // Bulk tag editor API (/dashboard/api/tags)
      ...(this.tagStore && this.tagConsole ? {
        tags: {
          store: this.tagStore,
          engine: this.tagEngine,
          index: this.inventory.store,
          console: this.tagConsole,
          config: this.tagEngine!.config,
          isStale: () => this.inventory.sync.isStale()
        }
      } : {}),
      // Daily SOC digest: rides on the inventory scheduler (attachExtraLane below), its console reads never log in
      // (makeModelRequestNoLogin) and an incident list answer without data throws instead of reading as "no incidents"
      digest: (() => {
        const config = readDigestConfig();
        const port = new IncidentHelpers({ edrClient: { makeModelRequest: strictModelRequest((svc, action, method, data) => this.edrClient.makeModelRequestNoLogin(svc, action, method, data)) } } as unknown as ServerContext);
        return {
          config,
          sources: () => ({
            port,
            hostLookup: (id: string) => this.inventory.store.lookup(id),
            consoleIncidentUrl: (id: unknown) => consoleIncidentUrl(id),
            consoleHostUrl: (id: unknown) => consoleHostUrl(id),
            includeOrganizationIncidents: config.includeOrganizationIncidents,
            warn: (m: string) => console.warn(`[digest] ${m}`),
          }),
          console: {
            hasSession: () => this.consoleConfigured && this.edrClient.isAuthenticated() && !this.edrClient.getLoginBlock(),
            unavailableReason: () => {
              if (!this.consoleConfigured) return `the console is not configured (missing ${this.consoleMissing.join(', ')})`;
              const block = this.edrClient.getLoginBlock();
              if (block) return `console logins are blocked after a rejected login (${redactForLog(block.reason)}); an administrator has to retry the login on /setup/`;
              const boot = this.getBootLogin();
              if (boot?.pending) return 'the console login is still running';
              if (boot && !boot.ok && boot.error) return `the console login failed: ${redactForLog(boot.error)}`;
              return 'the service is not logged in to the console right now';
            }
          }
        };
      })(),
      // Verification report (GET /dashboard/api/verify): stored facts only, never a console request
      verify: {
        loginMode: () => {
          const t = this.edrClient.getLoginTrace?.();
          return t ? (t.attempts?.length ? t.attempts.join(' -> ') : t.mode) : null;
        },
        redactor: () => this.diagnose.redactor(),
        identities: () => this.inventory.store.identityValues(),
        queue: {
          getStats: () => this.fileQueue.getStats(),
          getWorkerState: () => this.fileQueue.getWorkerState(),
          getActivity: () => this.fileQueue.getActivity()
        },
        recorderStats: () => errorLog.stats()
      },
      // MCP write actions approved on /dashboard/actions: one console request per approval over the held session,
      // never a login (no session = the action stays pending and the page says why), never retried
      actions: {
        console: { call: (service, model, method, data) => this.edrClient.makeModelRequestNoLogin(service, model, method, data) },
        consoleBlocked: () => {
          if (!this.consoleConfigured) return 'the console is not configured';
          const block = this.edrClient.getLoginBlock();
          if (block) return 'console logins are blocked after a rejected login (see /setup/)';
          return this.edrClient.isAuthenticated() ? null : 'there is no console session right now';
        }
      },
      // Console tasks page and MCP list_tasks: Tasks.readRecords and Tasks.readSubTasks on CloudEndpoints/model (as the research HAR and
      // EDRClient.listTasks), over the held session only (never a login); nothing else of the Tasks model is called.
      // Inside an MCP tool call, nothing is sent once the call timed out (noLoginModelRequest).
      tasks: {
        call: data => noLoginModelRequest(this.edrClient)('CloudEndpoints', 'Tasks', 'readRecords', data),
        callSubTasks: data => noLoginModelRequest(this.edrClient)('CloudEndpoints', 'Tasks', 'readSubTasks', data),
        unavailableReason: () => {
          if (!this.consoleConfigured) return `the console is not configured (missing ${this.consoleMissing.join(', ')})`;
          const block = this.edrClient.getLoginBlock();
          if (block) return 'console logins are blocked after a rejected login: an administrator has to retry the login on /setup/';
          const boot = this.getBootLogin();
          if (boot?.pending) return 'the console login is still running';
          return this.edrClient.isAuthenticated() ? null : 'the service is not logged in to the console right now';
        }
      },
      status: statusSources
    });

    const dashboard = this.dashboard;
    // The digest lane rides on the shared scheduler (kicked every tick after the first valid console session)
    if (dashboard.digest) {
      const digest = dashboard.digest;
      this.inventory.sync.attachExtraLane('daily digest', () => digest.kick());
    }
    registerSetup(this.app, {
      console: {
        probeSession: sharedProbeSession,
        isAuthenticated: () => this.edrClient.isAuthenticated(),
        isConfigured: () => this.consoleConfigured,
        loginBlock: () => this.edrClient.getLoginBlock(),
        bootLogin: () => this.getBootLogin(),
        resetLogin: async () => { this.edrClient.resetLoginBlock(); return this.loginAndStartBackgroundWork('reset'); }
      },
      diagnose: this.diagnose,
      bundle: {
        inventoryStatus: () => this.inventory.getStatus(),
        queueStats: async () => {
          const [files, uploads] = await Promise.all([this.fileQueue.getStats(), this.uploadQueue.getStats()]);
          return { files, uploads, workers: { files: this.fileQueue.getWorkerState(), uploads: this.uploadQueue.getWorkerState() } };
        },
        dashboardStatus: () => dashboard.status()
      }
    });

    // Hostname Resolution and Device Incidents (registered before /:id to avoid route conflict)

    // Remote Operations - The Core Features
    
    // Incident Management - HAR-Validated Endpoints

    registerHealthRoutes(this);
    registerAuthRoutes(this);
    registerDeviceRoutes(this);
    registerIncidentRoutes(this);
    registerQuarantineRoutes(this);
    registerTaskRoutes(this);
    registerShellRoutes(this);
    // Queue routes must be registered before the catch-all 404 below
    registerQueueRoutes(this);
    registerInventoryRoutes(this.app, { store: this.inventory.store, sync: this.inventory.sync, getStatus: () => this.inventory.getStatus() });
    // MCP endpoint (POST /mcp, OAuth bearer tokens; MCP_ENABLED=false mounts nothing): outside the dashboard's
    // middleware, before the catch-all 404. Its tools only read: the status sources, the inventory, the incident helpers.
    const consoleGate = {
      configured: () => this.consoleConfigured,
      isAuthenticated: () => this.edrClient.isAuthenticated(),
      loginBlock: () => this.edrClient.getLoginBlock(),
      bootLogin: () => this.getBootLogin()
    };
    const mcpModelRequest = noLoginModelRequest(this.edrClient);
    this.mcp = registerMcp(this.app, {
      audit: (subjectId, type, actor, detail) => dashboard.store.addEvent(subjectId, type, actor, detail),
      status: { ...statusSources, quarantine: dashboard.quarantine?.status, activity: dashboard.activity?.status, rules: dashboard.rules?.status },
      inventory: { store: this.inventory.store, presence: this.inventory.presence.lookup(), status: () => this.inventory.getStatus() },
      // Own helpers over a client view that never logs in (an expired session = console_unavailable, no re-login)
      // and stops sending once the tool call timed out
      incidents: { port: new IncidentHelpers(mcpConsoleContext(this)), console: consoleGate },
      // search_events and Live Search: CCORE/model over the held session (no login, stopped after the tool timeout)
      hunting: {
        port: {
          call: (action, method, data) => mcpModelRequest('CCORE', action, method, data),
          company: () => this.edrClient.consoleCompany({ noLogin: true })
        },
        console: consoleGate
      },
      // Live Search run ownership and the persisted per-user run count, from the audit table
      liveRunStore: {
        owner: id => dashboard.store.liveSearchRunOwner(id),
        requestedSince: since => dashboard.store.liveSearchRunsSince(since)
      },
      // The dashboard's own quarantine service instance (shared caches and limits; called with mcpActor(user))
      quarantine: dashboard.services.quarantine,
      // The Rules page's service (reads rules.db only; called with mcpActor(user))
      rules: dashboard.services.rules,
      // The Console activity page's service (reads activity.db only; called with mcpActor(user))
      activity: dashboard.services.activity,
      // Write-back: PROPOSE only (MCP_WRITE_ACTIONS_ENABLED=true); approval exists on the dashboard alone
      actions: { settings: dashboard.actions.settings, type: n => dashboard.actions.type(n), propose: input => dashboard.actions.propose(input) },
      // list_tasks: the Console tasks page's service (one cache for both; its console call never logs in)
      tasks: dashboard.services.tasks ? { service: dashboard.services.tasks, console: consoleGate } : null,
      // remove_isolation proposals: one fresh Network-grid read of the host, as the console sends it (captured
      // 2026-12-10): getRoot for the company node id, then readRecordsNirvana by name (held session, no login)
      hostRows: {
        byName: async name => {
          const root = (await mcpModelRequest('CCORE', 'ProtectedEntitiesEPS', 'getRoot', {}))?.result as { _id?: unknown } | undefined;
          const nodeId = typeof root?._id === 'string' && /^[0-9a-f]{24}$/.test(root._id) ? root._id : null;
          if (!nodeId) throw new Error('ProtectedEntitiesEPS.getRoot returned no company node id');
          const r = (await mcpModelRequest('CEPS', 'ProtectedEntitiesEPS', 'readRecordsNirvana', {
            page: 1, limit: 100, viewType: 10, nodeId, additionalFilters: { depth: 1 }, filter: [{ property: 'name', value: name }], paginationType: 0
          }))?.result as { data?: unknown; total?: unknown } | undefined;
          return { data: Array.isArray(r?.data) ? r!.data as unknown[] : [], total: Number(r?.total) || 0 };
        }
      }

    });
    this.app.use((req, res) => {
      res.status(404).json({
        success: false,
        error: 'Route not found',
        timestamp: new Date().toISOString()
      });
    });
    // Last error handler: an error passed to next() by any route or middleware (body parser 413/415,
    // a static file that cannot be read, a throw in a sync handler) answers JSON instead of Express's
    // HTML page (which shows the stack outside production), and the [http] line carries the error text.
    this.app.use((err: unknown, req: express.Request, res: express.Response, next: express.NextFunction) => {
      if (res.headersSent) return next(err);
      let status = 500;
      let message = 'error';
      let expose = false;
      try {
        const e = (err ?? {}) as { status?: unknown; statusCode?: unknown; expose?: unknown; type?: unknown };
        const raw = Number(e.status ?? e.statusCode);
        if (Number.isInteger(raw) && raw >= 400 && raw < 600) status = raw;
        expose = e.expose === true;
        message = err instanceof Error ? err.message : String(err);
        setErrorLogBody(res, { error: `${err instanceof Error ? err.name : 'Error'}: ${message}`, ...(typeof e.type === 'string' ? { code: e.type } : {}) });
      } catch { /* an odd error object: answer with the generic text */ }
      if (status >= 500 && err instanceof Error && err.stack) {
        try {
          const stack = this.diagnose.redactor().redactString(err.stack);
          // The error log stores the stack with the [http] record of this response (not as a console line of its own)
          res.locals[ERROR_LOG_STACK] = stack;
          errorLog.quiet(() => console.error(`[http] stack of the ${status} on ${req.method} ${logSafeUrl(req.path)}: ${stack}`));
        } catch { /* ignore */ }
      }
      res.status(status).json({
        error: status < 500 && expose ? message : status < 500 ? 'Bad request' : 'Internal error',
        timestamp: new Date().toISOString()
      });
    });
  }

  // =====================
  // Device helpers — lookup logic lives in DeviceResolver (src/server/device-resolver.ts)
  // =====================
  private deviceResolverInstance?: DeviceResolver;

  /** Shared resolver: hostname / endpoint id / protected entity id → DeviceSummary (incl. isOnline) */
  public get deviceResolver(): DeviceResolver {
    if (!this.deviceResolverInstance) {
      this.deviceResolverInstance = new DeviceResolver(this.edrClient);
    }
    return this.deviceResolverInstance;
  }

  /** Resolve any device reference. Throws HttpError 404/409 (see DeviceResolver.resolve). */
  public async resolveDevice(ref: string, options: { exactOnly?: boolean } = {}): Promise<ResolvedDevice> {
    return this.deviceResolver.resolve(ref, options);
  }

  /**
   * ref (hostname / endpoint id / protected entity id) → endpoint id, for state-changing
   * routes (exec/upload/download/queue). Exact name/FQDN or a real id only: no prefix match.
   */
  async resolveDeviceRefToEndpointId(ref: string): Promise<string> {
    return (await this.resolveDevice(ref, { exactOnly: true })).endpointId;
  }

  // WebSocket connection testing methods have been removed - connections are now on-demand only

  // WebSocket availability checking has been removed - connections are now on-demand only

  public async start(): Promise<void> {
    // One line per fact: the API itself is documented at /api-docs (no endpoint listing in the log)
    console.log(`\n🏷️  [STARTUP] ${buildInfoLine()}`);
    for (const line of configSummaryLines({
      port: this.config.port,
      baseUrl: this.config.edrBaseUrl,
      missing: this.consoleMissing,
      allowExec: this.config.allowExec,
      allowExecRaw: process.env.ALLOW_EXEC,
      queueRetryDays: this.fileQueue.defaultExpiresInDays,
      nodeEnv: process.env.NODE_ENV
    })) console.log(line);

    // Queue schema (and legacy row migration) must exist before serving; start each worker once
    await Promise.all([this.fileQueue.ready, this.uploadQueue.ready]);
    // Listen FIRST: the dashboard, /setup/ and /health must answer while the boot login (2FA, up to ~40 s
    // with the remote-shell probe) runs. Scheduled work (queue workers, inventory sweeps) starts only after
    // ONE valid console session; a failed boot login leaves it off (no retry loop burning the account's
    // failed-login allowance) until an operator fixes the configuration and retries from /setup/.
    const port = await new Promise<number>((resolve, reject) => {
      // Express 5 hands a listen error (EADDRINUSE, EACCES) to this callback instead of throwing it: reject, so
      // the startup failure block (src/server/index.ts) logs it, instead of a "ready" line for a server not listening
      const httpServer = this.app.listen(this.config.port, (error?: Error) => {
        if (error) return reject(error);
        const addr = httpServer.address();
        resolve(addr && typeof addr === 'object' ? addr.port : this.config.port);
      });
      this.httpServer = httpServer;
    });
    console.log(readyLine(port, process.uptime() * 1000));
    // The digest lane's backstop: kicks it while the shared scheduler does not (no console login yet, index off)
    this.dashboard?.digest?.startWatchdog();
    if (this.consoleConfigured) {
      void this.loginAndStartBackgroundWork('boot');
    } else {
      console.log('\n📦 [STARTUP] Scheduled work NOT started: console not configured (see /setup/)');
    }
  }

  public async stop(): Promise<void> {
    console.log('\n🚪 [SHUTDOWN] Shutting down BitDefender Helper tool...');
    // No new requests while the queues and databases close (open keep-alive connections are dropped)
    const httpServer = this.httpServer;
    this.httpServer = undefined;
    if (httpServer) { httpServer.close(); httpServer.closeIdleConnections?.(); }
    await this.mcp?.close().catch(() => undefined);
    // No logout: the console session must survive the restart (resumed on the next boot); save its latest cookies
    if (this.consoleSession?.enabled && this.edrClient.isAuthenticated?.()) {
      try {
        this.edrClient.persistSessionNow?.();
        console.log('🔐 [SHUTDOWN] console session kept for the next start (no logout sent)');
      } catch (e) {
        console.error(`❌ [SHUTDOWN] console session could not be saved: ${redactForLog(e)}`);
      }
    }

    // Stop both workers (waiting for in-flight cycles); the shared DB closes with the last queue
    console.log('🚪 [SHUTDOWN] Stopping job queues...');
    await Promise.all([this.fileQueue.close(), this.uploadQueue.close()]);
    console.log('✅ [SHUTDOWN] Job queues stopped, queue database closed');

    // The tag engine stops between batches (an unverified batch is verified after the restart)
    await this.tagEngine?.stop();
    await this.tagStore?.close().catch(() => undefined);

    if (this.dashboard) {
      await this.dashboard.stop();
      console.log('✅ [SHUTDOWN] Dashboard sync stopped, dashboard database closed');
    }

    await this.inventory.stop();
    this.remoteShell.stop();

    await this.errorLog.stop().catch(() => undefined);

    // Queues do not own the orchestrator
    console.log('🚪 [SHUTDOWN] Stopping session orchestrator...');
    await this.sessionOrchestrator.close();
    console.log('✅ [SHUTDOWN] Session orchestrator stopped');
  }
}
