/**
 * File request dashboard: UI at /dashboard, JSON API at /dashboard/api.
 *
 * registerDashboard(app, { port }) is called at the top of EDRAPIServer.setupRoutes().
 * By default it talks to the queue and device routes of this same server over
 * HTTP (INTERNAL_API_BASE, default http://127.0.0.1:<port>). The integration
 * pass can pass `queuePort` / `deviceLookup` to use in-process implementations.
 */
import express from 'express';
import { buildStatus, computeHealth, createSessionProbe } from './status.js';
import type { NetworkCheckOptions } from '../diagnose/network-route.js';
import fs from 'fs';
import path from 'path';
import { DashboardStore } from './store.js';
import { createHttpQueuePort, type FileQueuePort } from './queue-port.js';
import { createHttpDeviceLookup, type DeviceLookup } from './hosts.js';
import { createDashboardApiRouter } from './routes.js';
import { startSyncLoop } from './sync.js';
import type { StatusSources } from './status.js';
import { readTheme } from './theme.js';
import type { PresenceLookup } from '../inventory/presence.js';
import { Mailer, readMailConfig } from '../notify/mailer.js';
import { RequestNotifier } from '../notify/notifications.js';
import { readDownloadArchivePassword } from '../server/config.js';
import { jobLogVerbose } from '../queue/job-log.js';
import { attachEventLog } from './event-log.js';
import { createClientErrorRouter, createErrorLogRouter, type ErrorLogRouteDeps } from '../errorlog/routes.js';
import { errorLog } from '../errorlog/recorder.js';
import { createQuarantineRouter } from './quarantine-routes.js';
import { QuarantineService, type QuarantineConsole } from './quarantine.js';
import { QuarantineSync, offLaneStatus, quarantineLaneStatus, readQuarantineSyncInterval, type QuarantineLaneConsole, type QuarantineLaneStatus } from './quarantine-sync.js';
import { QuarantineStore, readQuarantineDbPath } from './quarantine-store.js';
import { redactForLog } from '../server/log-safe.js';
import { databasePath } from '../server/data-dir.js';
import { createActivityRouter } from './activity-routes.js';
import { ActivityStore } from './activity-store.js';
import { ActivitySync, activityLaneStatus, offActivityStatus, type ActivityLaneStatus } from './activity-sync.js';
import { readActivityDbPath, readActivitySessionLogs, readActivitySyncInterval, type ActivityConsole } from './activity.js';
import { createVerifyRouter } from './verify-routes.js';
import { createMcpSkillsRouter } from './mcp-skills-routes.js';
import { createMcpUsageRouter } from './mcp-usage-routes.js';
import { readMcpUsageRetentionDays } from './mcp-usage.js';
import { readMcpConfig, type McpConfig } from '../mcp/config.js';
import { TOOLS as MCP_TOOLS, toolsForConfig as mcpToolsForConfig } from '../mcp/server.js';
import type { VerifySources } from './verify.js';
import { logRing } from '../diagnose/log-ring.js';
import { createTagsRouter, type TagRoutesDeps } from '../tags/routes.js';
import type { DashboardServices } from '../services/index.js';
import { createFileRequestService } from '../services/file-requests.js';
import { createQuarantineAccess } from '../services/quarantine.js';
import { createActivityService } from '../services/activity.js';
import { createRulesService } from '../services/rules.js';
import { createRulesRouter } from './rules-routes.js';
import { RulesStore, readRulesDbPath } from './rules-store.js';
import { RulesSync, offRulesStatus, rulesLaneStatus, type RulesLaneConsole, type RulesLaneStatus, type RulesPublicApi } from './rules-sync.js';
import { readRulesAlertReads, readRulesIncidentMaxPages, readRulesIncidentRuleFilter, readRulesIncidentWindowDays, readRulesSource, readRulesSyncInterval, type RulesSource } from './rules.js';
import { createTagService } from '../services/tags.js';
import { quarantineArchivePassword } from './quarantine-routes.js';
import { DigestStore, readDigestDbPath } from '../notify/digest-store.js';
import { DigestLane, digestStatus, type DigestConsole, type DigestStatus } from '../notify/digest-lane.js';
import { readDigestConfig, type DigestConfig } from '../notify/digest-config.js';
import type { DigestSources } from '../notify/digest-build.js';
import { createDigestRouter } from './digest-routes.js';
import { formatClock } from '../notify/digest-time.js';
import { createActionsRouter } from './actions-routes.js';
import { ActionService } from '../actions/service.js';
import type { ActionConsole } from '../actions/types.js';
import { writeActionSettings, type WriteActionSettings } from '../mcp/config.js';
import { ConsoleTasksService } from '../services/console-tasks.js';
import { createTasksRouter } from './tasks-routes.js';
import { consoleZone } from './activity.js';

export interface DashboardOptions {
  port: number;
  queuePort?: FileQueuePort;
  deviceLookup?: DeviceLookup;
  dbPath?: string;
  syncIntervalMs?: number;
  /** Set false to skip the background sync (tests). */
  startSync?: boolean;
  publicDir?: string;
  /** DOWNLOAD_ARCHIVE_PASSWORD shown to analysts (default: read from the environment). */
  archivePassword?: string;
  /** Sources for GET /dashboard/api/status (queue, console). */
  status?: StatusSources;
  /** STORAGE_RETENTION_DAYS shown as "expires …" on ready requests. */
  retentionDays?: number | null;
  /** Visual theme (default: DASHBOARD_THEME, else `gravityzone`). */
  theme?: string;
  /** Host presence tracker lookup (adds `presence` to host results and request rows). */
  presence?: PresenceLookup;
  /** Mail notifications (default: from MAIL_ENABLED / SMTP_* / EMAIL_FROM_ADDRESS). */
  mailer?: Mailer;
  /** Backoff base between mail retries (default 5 s; tests use 0). */
  mailBackoffMs?: number;
  /** Firewall check of GET /dashboard/api/network (admins): redactor, primitive overrides, rate limit. */
  network?: NetworkCheckOptions;
  /** Error log API (/dashboard/api/errors, /dashboard/api/client-errors); default: the store the process-wide recorder writes to. */
  errorLog?: Partial<ErrorLogRouteDeps>;
  /** Quarantine tab (/dashboard/api/quarantine): the console's quarantine methods; absent = no quarantine API. */
  quarantine?: {
    console: QuarantineConsole;
    /**
     * The background lane's console calls: they must never log in (EDRClient with noLogin + hasSession in production).
     * Absent: `console.listQuarantine` (tests and the harness, whose fakes never log in).
     */
    lane?: QuarantineLaneConsole;
    service?: QuarantineService;
    /** Background read of the default window (default QUARANTINE_SYNC_INTERVAL_SEC, else 300; 0 = on demand only). */
    syncIntervalSec?: number;
    /** The lane's SQLite file (default QUARANTINE_DB_PATH, else ./quarantine.db; :memory: under NODE_ENV=test). */
    dbPath?: string;
  };
  /**
   * Console activity page (/dashboard/console-activity, navbar Console activity) and its lane: `lane` = the console
   * calls of the background lane (never log in), `console` = the download route's single try (shared session handling).
   * Absent or ACTIVITY_SYNC_INTERVAL_SEC=0 = no activity API.
   */
  activity?: {
    lane: ActivityConsole;
    console?: Pick<ActivityConsole, 'remoteShellAuditExists' | 'openRemoteShellAuditLog'>;
    syncIntervalSec?: number;
    sessionLogs?: boolean;
    /** Default ACTIVITY_DB_PATH, else DATA_DIR/activity.db (:memory: under NODE_ENV=test). */
    dbPath?: string;
  };
  /**
   * Rules page (/dashboard/rules, navbar Rules) and its lane: the custom detection rules and the incidents linked to
   * them from their alerts. `lane` = the console calls (never log in), `publicApi` = the Public API client for
   * RULES_SOURCE=public-api. Absent or RULES_SYNC_INTERVAL_SEC=0 = no rules API.
   */
  rules?: {
    lane: RulesLaneConsole;
    publicApi?: () => RulesPublicApi;
    syncIntervalSec?: number;
    source?: RulesSource;
    windowDays?: number;
    /** Default RULES_DB_PATH, else DATA_DIR/rules.db (:memory: under NODE_ENV=test). */
    dbPath?: string;
  };
  /**
   * Extra sources of the verification report (GET /dashboard/api/verify, verify.ts) on top of what the dashboard
   * already has (status sources without the session probe, lane states, mailer, error log): login mode, the queue's
   * activity, the redactor with the live secrets, more personal values to scrub (the inventory's hosts), recorder counters.
   */
  verify?: Partial<VerifySources>;
  /**
   * Bulk tag editor API (/dashboard/api/tags): the operations store (tags.db), the job engine, the index and the
   * never-login console calls. The audit trail is this dashboard's store (wired here). Absent = no tag editor API.
   */
  tags?: Omit<TagRoutesDeps, 'audit'>;
  /** MCP settings for the MCP briefing (/dashboard/api/mcp/skills*); default: read from the environment. */
  mcpConfig?: McpConfig;
  /**
   * Daily SOC digest (DIGEST_*; /dashboard/api/digest, the Status page's Digest card): the console reads (never a
   * login) and the session state. The lane is kicked by the shared scheduler (DashboardHandle.digest.kick). Absent =
   * no digest API.
   */
  digest?: {
    /** The reads and link builders; baseUrl defaults to MAIL_BASE_URL (the dashboard's mailer). */
    sources: () => (Omit<DigestSources, 'baseUrl'> & { baseUrl?: string }) | null;
    console: DigestConsole;
    config?: DigestConfig;
    /** Default DIGEST_DB_PATH, else DATA_DIR/digest.db (:memory: under NODE_ENV=test). */
    dbPath?: string;
    now?: () => number;
  };
  /**
   * MCP write actions (/dashboard/api/actions, page /dashboard/actions): the console calls an approval makes (never a
   * login) and why the console cannot take a write now. Settings default to MCP_WRITE_ACTIONS_* of the environment.
   */
  actions?: { console?: ActionConsole | null; consoleBlocked?: () => string | null; settings?: WriteActionSettings };
  /**
   * Console tasks (/dashboard/api/tasks, page /dashboard/tasks; MCP list_tasks): one Tasks.readRecords call with the
   * given body (never a login) and why the console cannot be read now. Absent = no tasks API (and no list_tasks).
   */
  tasks?: { call: (data: Record<string, unknown>) => Promise<unknown>; callSubTasks?: (data: Record<string, unknown>) => Promise<unknown>; unavailableReason: () => string | null; zone?: string | null };
}

export interface DashboardHandle {
  store: DashboardStore;
  ready: Promise<void>;
  /** Request notifications (ready / failed / expired mails). */
  notifier: RequestNotifier;
  /** The admin view of GET /dashboard/api/status (without the download block), for the /setup bundle. */
  status: () => Promise<Record<string, unknown>>;
  /** Quarantine lane (null without the Quarantine tab): the server starts it after the first valid console session. */
  quarantine: { startSync: () => void; status: () => Promise<QuarantineLaneStatus> } | null;
  /** Console activity lane (null when off): started after the first valid console session, like the quarantine lane. */
  activity: { startSync: () => void; status: () => Promise<ActivityLaneStatus> } | null;
  /** Rules lane (null when off): started after the first valid console session, like the quarantine lane. */
  rules: { startSync: () => void; status: () => Promise<RulesLaneStatus> } | null;
  /** Daily digest lane (null without options.digest): kick() is the shared scheduler's tick (attachExtraLane). */
  digest: { kick: () => void; startWatchdog: () => void; status: () => Promise<DigestStatus> } | null;
  /** The service layer behind the routes (one instance each, shared with the MCP tools). */
  services: DashboardServices;
  /** MCP write actions: the MCP tools get its propose side only (src/mcp/deps.ts ProposePort). */
  actions: ActionService;
  stop: () => Promise<void>;
}

/**
 * Strict CSP for the dashboard. Every asset (Bootstrap 5.3.8, lucide icons, the
 * <edr-navbar> component) is vendored under public/ and served same-origin, so
 * 'self' suffices for scripts/styles. `img-src data:` is what the vendored CSS
 * needs: lucide-icons.css draws each glyph as a `data:` SVG `mask-image`, and
 * Bootstrap's select chevrons / checkmarks are `data:` SVG backgrounds (CSS image
 * loads, masks included, fall under img-src). The gravityzone theme's web fonts
 * (vendor/fonts/) are same-origin, covered by font-src 'self'.
 */
export const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

/**
 * The dashboard's own views, routed client-side with the History API (app.js parseRoute):
 * /dashboard/audit, /dashboard/status, /dashboard/requests/<id>, /dashboard/status/requests/<id> (earlier
 * builds; the page replaces it with /dashboard/requests/<id>),
 * /dashboard/hosts, /dashboard/hosts/<id or hostname>, /dashboard/tags, /dashboard/tags/operations[/<id>] and /dashboard/tags/host-list (tags.js), /dashboard/status/errors and
 * /dashboard/status/errors/<group id> (the Errors card, errors.js), /dashboard/status/verify (the Verification
 * report card, verify.js), /dashboard/status/mcp (the MCP briefing card, mcp-skills.js), /dashboard/status/mcp/usage
 * (the MCP usage card, mcp-usage.js), /dashboard/status/digest (the daily digest card, digest.js),
 * /dashboard/quarantine and
 * /dashboard/quarantine/<record id> (the Quarantine tab, quarantine.js) (optional trailing slash). A reload or a
 * deep link to one of them is answered with index.html; anything else under /dashboard that is
 * neither a static file nor /dashboard/api still answers 404.
 * Every entry must also be in one page of the navbar's NAV (public/components/edr-navbar.js), with `hidden: true`
 * when it needs no link: tests/dashboard/nav.test.ts fails otherwise.
 */
export const PAGE_PATHS = [
  '/dashboard/requests/:id', '/dashboard/status', '/dashboard/status/requests/:id',
  '/dashboard/status/errors', '/dashboard/status/errors/:id', '/dashboard/status/verify', '/dashboard/status/mcp', '/dashboard/status/mcp/usage', '/dashboard/status/digest',
  '/dashboard/audit', '/dashboard/hosts', '/dashboard/hosts/:ref', '/dashboard/tags', '/dashboard/tags/operations', '/dashboard/tags/operations/:id', '/dashboard/tags/host-list',
  '/dashboard/quarantine', '/dashboard/quarantine/:id',
  // Console activity (navbar Console activity; activity.js)
  '/dashboard/console-activity', '/dashboard/console-activity/sessions', '/dashboard/console-activity/sessions/:sid', '/dashboard/console-activity/:id',
  // Custom detection rules (navbar Rules; rules.js)
  '/dashboard/rules', '/dashboard/rules/:id',
  // MCP write actions awaiting approval (navbar Pending actions; actions.js)
  '/dashboard/actions', '/dashboard/actions/:id',
  // The console's tasks (navbar Console tasks; tasks.js)
  '/dashboard/tasks', '/dashboard/tasks/:id',
];
/** The exact shape of a view path (PAGE_PATHS plus the id / reference limits). */
export const PAGE_ROUTE = /^\/dashboard\/(?:audit|status(?:\/requests\/[A-Za-z0-9_-]{1,64}|\/errors(?:\/[0-9a-f]{24})?|\/verify|\/mcp(?:\/usage)?|\/digest)?|requests\/[A-Za-z0-9_-]{1,64}|hosts(?:\/[^/]{1,512})?|tags(?:\/operations(?:\/[0-9a-f-]{36})?|\/host-list)?|quarantine(?:\/[0-9a-fA-F]{24})?|console-activity(?:\/sessions(?:\/[A-Za-z0-9_-]{8,128})?|\/[A-Za-z0-9_-]{1,64})?|rules(?:\/[0-9a-fA-F]{24})?|actions(?:\/[0-9a-f-]{36})?|tasks(?:\/[0-9a-fA-F]{24})?)\/?$/;

/** Vendored web fonts (public/vendor/fonts/*.woff2|ttf): cached for 30 days instead of revalidated. */
const FONT_FILE = /[\\/]vendor[\\/]fonts[\\/][^\\/]+\.(woff2?|ttf)$/i;
const FONT_MAX_AGE_S = 30 * 24 * 60 * 60;

/**
 * Locate the static UI. tsc does not copy non-TS files, so in a dist/ build the
 * files must be copied to dist/dashboard/public (or set DASHBOARD_PUBLIC_DIR).
 */
export function resolvePublicDir(explicit?: string): string | null {
  const candidates = [
    explicit,
    process.env.DASHBOARD_PUBLIC_DIR,
    path.resolve(process.cwd(), 'dist/dashboard/public'),
    path.resolve(process.cwd(), 'src/dashboard/public'),
  ].filter((c): c is string => typeof c === 'string' && c.length > 0);
  return candidates.find(c => fs.existsSync(path.join(c, 'index.html'))) ?? null;
}

export function registerDashboard(app: express.Application, options: DashboardOptions): DashboardHandle {
  const internalBase = process.env.INTERNAL_API_BASE || `http://127.0.0.1:${options.port}`;
  const dbPath = options.dbPath ?? databasePath('DASHBOARD_DB_PATH');
  const interval = options.syncIntervalMs
    ?? (parseInt(process.env.DASHBOARD_SYNC_INTERVAL_MS || '', 10) || 5000);

  const store = new DashboardStore(dbPath);
  const port = options.queuePort ?? createHttpQueuePort(internalBase);
  const lookup = options.deviceLookup ?? createHttpDeviceLookup(internalBase);
  const ready = store.ready.catch(e => {
    console.error(`[dashboard] database initialisation failed: ${e instanceof Error ? e.message : String(e)}`);
    throw e;
  });
  ready.catch(() => undefined);

  const mailer = options.mailer ?? new Mailer(readMailConfig());
  const detachEventLog = jobLogVerbose() ? attachEventLog(store) : () => undefined;
  const notifier = new RequestNotifier({
    store, mailer,
    archivePassword: options.archivePassword ?? readDownloadArchivePassword(),
    retentionDays: options.retentionDays ?? null,
    backoffMs: options.mailBackoffMs,
  });
  for (const w of mailer.config.warnings) console.warn(`[mail] ${w}`);
  if (mailer.configured && !mailer.enabled) {
    console.log(`[mail] relay ${mailer.config.host}:${mailer.config.port} set but request notifications are off (MAIL_ENABLED=false); test mails from the Status page still work`);
  }
  if (mailer.enabled) {
    if (!mailer.config.baseUrl) console.warn('[mail] MAIL_BASE_URL is not set: notification mails carry no dashboard link');
    notifier.attach();
    ready.then(() => notifier.catchUp(), () => 0)
      .then(n => { if (n) console.log(`[mail] catch-up: ${n} notification(s) sent after restart`); })
      .catch(e => console.warn(`[mail] catch-up failed: ${e instanceof Error ? e.message : String(e)}`));
    const c = mailer.config;
    console.log(`[mail] request notifications on (relay ${c.host || 'injected transport'}:${c.port}, auth ${c.authentication}, STARTTLS ${c.secure ? 'n/a (implicit TLS)' : c.startTlsAuto ? 'auto' : 'off'}, from ${c.from}${c.enabledSetting === 'unset' ? '; MAIL_ENABLED unset = on because SMTP_SERVER is set' : ''})`);
  }

  app.use('/dashboard', (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', CSP);
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });
  // Error log (src/errorlog/routes.ts): admins read it, every dashboard page reports its own browser errors
  const errorLogDeps: ErrorLogRouteDeps = { store: () => errorLog.attachedStore, ...(options.errorLog ?? {}) };
  app.use('/dashboard/api/errors', createErrorLogRouter(errorLogDeps));
  app.use('/dashboard/api/client-errors', createClientErrorRouter(errorLogDeps));
  // Quarantine tab + its background lane. The lane and the routes only meet in the quarantine database
  // (QUARANTINE_DB_PATH, src/dashboard/quarantine-store.ts): the lane could run in a process of its own.
  let quarantineLane: QuarantineSync | null = null;
  let quarantineStore: QuarantineStore | null = null;
  let quarantineHandle: DashboardHandle['quarantine'] = null;
  let quarantineAccess: DashboardServices['quarantine'] = null;
  let activityService: DashboardServices['activity'] = null;
  let tagService: DashboardServices['tags'] = null;
  let statusSources = options.status;
  if (options.quarantine) {
    const q = options.quarantine;
    const intervalSec = q.syncIntervalSec ?? readQuarantineSyncInterval();
    const service = q.service ?? new QuarantineService(q.console);
    let laneStatus: () => Promise<QuarantineLaneStatus> = async () => offLaneStatus(intervalSec);
    if (intervalSec > 0) {
      const qs = new QuarantineStore(q.dbPath ?? readQuarantineDbPath());
      quarantineStore = qs;
      service.useSnapshot({ store: qs, staleAfterMs: intervalSec * 1000 });
      quarantineLane = new QuarantineSync(qs, q.lane ?? { listQuarantine: f => q.console.listQuarantine(f) }, { intervalSec });
      laneStatus = () => quarantineLaneStatus(qs, intervalSec);
      qs.ready.then(() => {
        console.log(`[quarantine] list database ${qs.dbPath} (background read every ${intervalSec} s)`);
      }, e => {
        // No crash: the tab reads the console on demand, the lane never starts, the Status card says why
        service.useSnapshot(null);
        console.error(`[quarantine] list database ${qs.dbPath} could not be opened, the Quarantine tab reads the console on demand: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
        laneStatus = async () => ({ ...offLaneStatus(intervalSec), lastError: `quarantine database ${qs.dbPath} could not be opened: ${redactForLog(e instanceof Error ? e.message : String(e))}` });
      });
    } else {
      console.log('[quarantine] background read off (QUARANTINE_SYNC_INTERVAL_SEC=0): the Quarantine tab reads the console on demand');
    }
    const lane = quarantineLane;
    const qstore = quarantineStore;
    quarantineHandle = {
      startSync: () => { if (lane && qstore) qstore.ready.then(() => lane.start(), () => undefined); },
      status: () => laneStatus(),
    };
    statusSources = { ...(options.status ?? {}), quarantine: () => laneStatus() };
    const quarantineArchive = options.archivePassword ?? readDownloadArchivePassword();
    quarantineAccess = createQuarantineAccess({ store, console: q.console, service, password: quarantineArchivePassword(quarantineArchive) });
    app.use('/dashboard/api/quarantine', createQuarantineRouter({
      store, console: q.console, service, archivePassword: quarantineArchive, access: quarantineAccess,
    }));
  }
  // Console activity page + its lane: they meet only in activity.db (ACTIVITY_DB_PATH, activity-store.ts)
  let activityLane: ActivitySync | null = null;
  let activityStore: ActivityStore | null = null;
  let activityHandle: DashboardHandle['activity'] = null;
  if (options.activity) {
    const a = options.activity;
    const intervalSec = a.syncIntervalSec ?? readActivitySyncInterval();
    const sessionLogs = a.sessionLogs ?? readActivitySessionLogs();
    if (intervalSec > 0) {
      const as = new ActivityStore(a.dbPath ?? readActivityDbPath());
      activityStore = as;
      const lane = new ActivitySync(as, a.lane, { intervalSec, sessionLogs });
      activityLane = lane;
      let laneStatus: () => Promise<ActivityLaneStatus> = () => activityLaneStatus(as, intervalSec, sessionLogs);
      as.ready.then(() => {
        console.log(`[activity] activity database ${as.dbPath} (background read every ${intervalSec} s)`);
      }, e => {
        const msg = redactForLog(e instanceof Error ? e.message : String(e));
        console.error(`[activity] activity database ${as.dbPath} could not be opened, the console activity page has no data: ${msg}`);
        laneStatus = async () => offActivityStatus(intervalSec, `activity database ${as.dbPath} could not be opened: ${msg}`);
      });
      activityHandle = {
        startSync: () => { as.ready.then(() => lane.start(), () => undefined); },
        status: () => laneStatus(),
      };
      statusSources = { ...(statusSources ?? {}), activity: () => laneStatus() };
      const activityDeps = { store, activity: as, console: a.console, lane: () => laneStatus(), sessionLogs };
      activityService = createActivityService(activityDeps);
      app.use('/dashboard/api/activity', createActivityRouter({ ...activityDeps, service: activityService }));
    } else {
      console.log('[activity] console activity off (ACTIVITY_SYNC_INTERVAL_SEC=0)');
    }
  }
  // Rules page + its lane: they meet only in rules.db (RULES_DB_PATH, rules-store.ts)
  let rulesLane: RulesSync | null = null;
  let rulesStore: RulesStore | null = null;
  let rulesHandle: DashboardHandle['rules'] = null;
  let rulesService: DashboardServices['rules'] = null;
  if (options.rules) {
    const ro = options.rules;
    const settings = {
      intervalSec: ro.syncIntervalSec ?? readRulesSyncInterval(), source: ro.source ?? readRulesSource(), windowDays: ro.windowDays ?? readRulesIncidentWindowDays(),
      maxPages: readRulesIncidentMaxPages(), alertReads: readRulesAlertReads(), ruleFilter: readRulesIncidentRuleFilter().property,
    };
    if (readRulesIncidentRuleFilter().invalid) console.error('[rules] RULES_INCIDENT_RULE_FILTER ignored: letters, digits, "." and "_" only (up to 100); incident links come from the alerts only');
    if (settings.intervalSec > 0) {
      const rs = new RulesStore(ro.dbPath ?? readRulesDbPath());
      rulesStore = rs;
      const lane = new RulesSync(rs, ro.lane, { ...settings, publicApi: ro.publicApi });
      rulesLane = lane;
      let laneStatus: () => Promise<RulesLaneStatus> = () => rulesLaneStatus(rs, settings);
      rs.ready.then(() => {
        console.log(`[rules] rules database ${rs.dbPath} (source ${settings.source}, background read every ${settings.intervalSec} s)`);
      }, e => {
        const msg = redactForLog(e instanceof Error ? e.message : String(e));
        console.error(`[rules] rules database ${rs.dbPath} could not be opened, the Rules page has no data: ${msg}`);
        laneStatus = async () => offRulesStatus(settings, `rules database ${rs.dbPath} could not be opened: ${msg}`);
      });
      rulesHandle = {
        startSync: () => { rs.ready.then(() => lane.start(), () => undefined); },
        status: () => laneStatus(),
      };
      statusSources = { ...(statusSources ?? {}), rules: () => laneStatus() };
      rulesService = createRulesService({ store: rs, lane: () => laneStatus(), windowDays: settings.windowDays });
      app.use('/dashboard/api/rules', createRulesRouter({ store: rs, service: rulesService }));
    } else {
      console.log('[rules] Rules page off (RULES_SYNC_INTERVAL_SEC=0)');
    }
  }
  // Bulk tag editor: routes + engine meet in tags.db; audit events go to this dashboard's store
  if (options.tags) {
    const t = options.tags;
    const audit: TagRoutesDeps['audit'] = (requestId, type, actor, detail) => store.addEvent(requestId, type, actor, detail);
    t.engine?.setAudit(audit);
    tagService = createTagService({ ...t, audit });
    app.use('/dashboard/api/tags', createTagsRouter({ ...t, audit, service: tagService }));
  }
  // Daily SOC digest: the lane (on the shared scheduler) and the routes meet only in digest.db
  let digestLane: DigestLane | null = null;
  let digestStore: DigestStore | null = null;
  let digestHandle: DashboardHandle['digest'] = null;
  if (options.digest) {
    const d = options.digest;
    const config = d.config ?? readDigestConfig();
    const ds = new DigestStore(d.dbPath ?? readDigestDbPath());
    digestStore = ds;
    const sources = (): DigestSources | null => {
      const src = d.sources();
      return src ? { ...src, baseUrl: src.baseUrl ?? mailer.config.baseUrl } : null;
    };
    const lane = new DigestLane({ store: ds, mailer, config, sources, console: d.console, now: d.now });
    digestLane = lane;
    for (const w of config.warnings) console.warn(`[digest] ${w}`);
    ds.ready.then(() => {
      console.log(config.enabled
        ? `[digest] daily digest on: ${formatClock(config.time)} ${config.timeZone}${config.skipWeekends ? ' (not on weekends)' : ''} to ${config.recipients.length} recipient(s), catch-up ${config.catchUpHours} h, database ${ds.dbPath}`
        : `[digest] daily digest off (DIGEST_ENABLED is not true); preview on the Status page still works (database ${ds.dbPath})`);
      if (config.enabled && !mailer.configured) console.error('[digest] DIGEST_ENABLED=true but SMTP_SERVER is not set: no digest is sent');
    }, e => {
      console.error(`[digest] digest database ${ds.dbPath} could not be opened, the daily digest is off: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
    });
    digestHandle = {
      kick: () => { ds.ready.then(() => lane.kick(), () => undefined); },
      startWatchdog: () => { ds.ready.then(() => lane.startWatchdog(), () => undefined); },
      status: () => digestStatus(ds, config, mailer.configured),
    };
    app.use('/dashboard/api/digest', createDigestRouter({ store: ds, config, mailConfigured: () => mailer.configured, now: d.now }));
  }
  const tagsForVerify = options.tags;
  // Verification report (admins, passive): the console block WITHOUT probeSession / resetLogin, lane states from their databases
  const qStoreForVerify = quarantineStore;
  const aStoreForVerify = activityStore;
  const verifySources = (): VerifySources => {
    const st = statusSources ?? {};
    const con = st.console;
    const extra = options.verify ?? {};
    return {
      now: st.now, startedAt: st.startedAt,
      console: con ? { baseUrl: con.baseUrl, isConfigured: con.isConfigured, loginBlock: con.loginBlock, bootLogin: con.bootLogin, lastAuthAt: con.lastAuthAt } : undefined,
      remoteShell: st.remoteShell, inventory: st.inventory, quarantine: st.quarantine, activity: st.activity,
      queue: st.queue, storage: st.storage, mail: () => mailer.status(), logs: () => logRing.lines(),
      errorLog: errorLogDeps.store,
      ...(tagsForVerify ? {
        tagWrites: async () => {
          const [st, active] = await Promise.all([tagsForVerify.store.stats(), tagsForVerify.store.activeOperation()]);
          return { writeEnabled: tagsForVerify.config.writeEnabled, byState: st.byState, last: st.last, active: active ? { state: active.state } : null };
        },
      } : {}),
      ...extra,
      identities: async () => {
        const lists = await Promise.all([
          store.identityValues(),
          aStoreForVerify ? aStoreForVerify.identityValues() : Promise.resolve([]),
          extra.identities ? extra.identities() : Promise.resolve([]),
        ]);
        return lists.flat();
      },
      features: {
        sessionProbeRoute: true, downloadStartSignal: true, errorLog: true,
        quarantineTab: !!options.quarantine, quarantineLane: !!qStoreForVerify,
        rulesPage: !!rulesStore,
        activityPage: !!aStoreForVerify, activityLane: !!aStoreForVerify, activitySessionLogs: !!aStoreForVerify && (options.activity?.sessionLogs ?? readActivitySessionLogs()),
        mail: mailer.configured, tagWrites: !!tagsForVerify, ...(extra.features ?? {}),
      },
    };
  };
  app.use('/dashboard/api/verify', createVerifyRouter(verifySources));
  // MCP usage report (the Status page's MCP usage card, mcp-usage.js), from the mcp_tool_call audit events; the tool
  // list is the endpoint's own (TOOLS), so a new tool shows up there without a change here
  const usageMcpConfig = options.mcpConfig ?? readMcpConfig();
  const usageRetention = readMcpUsageRetentionDays();
  if (usageRetention.problem) console.warn(`[mcp-usage] [CONFIG] ${usageRetention.problem}`);
  app.use('/dashboard/api/mcp/usage', createMcpUsageRouter({
    store,
    tools: () => mcpToolsForConfig(MCP_TOOLS, usageMcpConfig).map(t => ({ name: t.name, title: t.title, role: t.role })),
    retentionDays: usageRetention.days,
    liveSearchEnabled: usageMcpConfig.liveSearch.enabled,
  }));
  // Argument previews of failed MCP calls are kept MCP_USAGE_RETENTION_DAYS (0 = no limit): hourly, from startup
  let usagePruneTimer: ReturnType<typeof setInterval> | null = null;
  if (usageRetention.days > 0) {
    let prunedUntil: string | null = null; // the first sweep reads the whole history, later ones only what expired since
    const pruneUsage = (): void => {
      const before = new Date(Date.now() - usageRetention.days * 86_400_000).toISOString();
      store.pruneMcpArgPreviews(before, prunedUntil).then(n => {
        prunedUntil = before;
        if (n) console.log(`[mcp-usage] argument previews of ${n} MCP call(s) older than ${usageRetention.days} days removed`);
      }, e => console.error(`[mcp-usage] removing old MCP argument previews failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`));
    };
    if (options.startSync !== false && process.env.NODE_ENV !== 'test') {
      ready.then(pruneUsage, () => undefined);
      usagePruneTimer = setInterval(pruneUsage, 3_600_000);
      usagePruneTimer.unref?.();
    }
  }
  // MCP briefing (SKILLS.md) for chat clients: the Status page's MCP briefing card (mcp-skills.js)
  // MCP write actions: proposals from the MCP tools, approved or rejected here only
  const actionSettings = options.actions?.settings ?? options.mcpConfig?.writeActions ?? writeActionSettings(process.env);
  const actionService = new ActionService({
    store: store.actions,
    settings: actionSettings,
    audit: (id, type, actor, detail) => store.addEvent(id, type, actor, detail),
    console: options.actions?.console ?? null,
    consoleBlocked: options.actions?.consoleBlocked,
  });
  app.use('/dashboard/api/actions', createActionsRouter(actionService));
  // Console tasks (navbar Console tasks; MCP list_tasks): a bounded live read, shared cache; bdhelper's approved
  // actions are only READ here (the actions table), to show which task a response action likely created
  const tasksOpt = options.tasks;
  const tasksService = tasksOpt ? new ConsoleTasksService({
    call: tasksOpt.call,
    callSubTasks: tasksOpt.callSubTasks ?? null,
    zone: tasksOpt.zone !== undefined ? tasksOpt.zone : consoleZone(),
    serviceAccount: () => (process.env.BITDEFENDER_USERNAME ?? '').trim() || null,
    approvedActions: async () => (await store.actions.list({ ownerUid: null, limit: 200, offset: 0 })).rows,
  }) : null;
  if (tasksOpt && tasksService) {
    app.use('/dashboard/api/tasks', createTasksRouter({
      service: tasksService,
      unavailableReason: tasksOpt.unavailableReason,
      baseUrl: () => (process.env.BITDEFENDER_BASE_URL ?? '').trim(),
    }));
  }
  // Decided actions are removed after MCP_WRITE_ACTIONS_RETENTION_DAYS (audit events stay): hourly, from startup
  let actionsPruneTimer: ReturnType<typeof setInterval> | null = null;
  if (actionSettings.enabled && actionSettings.retentionDays > 0 && options.startSync !== false && process.env.NODE_ENV !== 'test') {
    ready.then(() => actionService.prune(), () => undefined);
    actionsPruneTimer = setInterval(() => { void actionService.prune(); }, 3_600_000);
    actionsPruneTimer.unref?.();
  }
  app.use('/dashboard/api/mcp', createMcpSkillsRouter({ mcpConfig: options.mcpConfig, fallbackOrigin: () => mailer.config.baseUrl || null, port: options.port }));
  const requestService = createFileRequestService({
    store, port, lookup, archivePassword: options.archivePassword ?? readDownloadArchivePassword(), presence: options.presence,
    retentionDays: options.retentionDays ?? null, baseUrl: () => mailer.config.baseUrl,
  });
  app.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup, archivePassword: options.archivePassword, status: statusSources, retentionDays: options.retentionDays, theme: options.theme, presence: options.presence, network: options.network, mailer, requests: requestService, features: { writeActions: actionSettings.enabled } }));

  const publicDir = resolvePublicDir(options.publicDir);
  if (publicDir) {
    // The theme stylesheet chosen by DASHBOARD_THEME, served under a fixed URL
    // (index.html links theme.css after style.css). no-store: a theme switch
    // (env change + restart) must not be masked by a cached copy.
    /**
     * @swagger
     * /dashboard/theme.css:
     *   get:
     *     summary: Dashboard theme stylesheet chosen by DASHBOARD_THEME
     *     description: "Serves public/theme-<theme>.css for DASHBOARD_THEME (gravityzone or brick; unknown or empty values fall back to gravityzone) under one fixed URL, with Cache-Control no-store so a theme switch (env change + restart) is not masked by a cached copy. Only registered when the static UI is found (DASHBOARD_PUBLIC_DIR, dist/dashboard/public or src/dashboard/public)."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200:
     *         description: The theme stylesheet
     *         content:
     *           text/css:
     *             schema: { type: string }
     */
    app.get('/dashboard/theme.css', (_req, res, next) => {
      // root + relative name: Express 5's sendFile applies `dotfiles` (default ignore = 404) to every directory of an
      // absolute path, so a deployment under a dot-directory would 404; with root only the name is checked
      res.sendFile(`theme-${readTheme(options.theme)}.css`, { root: publicDir, headers: { 'Cache-Control': 'no-store' }, cacheControl: false }, err => {
        if (err) next(err);
      });
    });
    // Browsers and tools ask for /favicon.ico unprompted: the same file as /dashboard/favicon.ico, with the
    // headers of the other static files (no-cache, so a changed icon shows up on the next load).
    /**
     * @swagger
     * /favicon.ico:
     *   get:
     *     summary: Site icon (ICO, 16 and 32 px)
     *     description: "The service's icon for clients that request /favicon.ico on their own; the pages link /dashboard/favicon.svg, /dashboard/favicon-32.png and /dashboard/apple-touch-icon.png. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200:
     *         description: The icon
     *         content:
     *           image/x-icon:
     *             schema: { type: string, format: binary }
     */
    app.get('/favicon.ico', (_req, res, next) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', CSP);
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.type('image/x-icon');
      res.sendFile('favicon.ico', { root: publicDir, headers: { 'Cache-Control': 'no-cache' }, cacheControl: false }, err => {
        if (err) next(err);
      });
    });
    app.use('/dashboard', express.static(publicDir, {
      index: 'index.html',
      // Everything revalidates (no-cache) except the vendored web fonts: they
      // never change between builds, and a revalidation round trip on every
      // page load made the navbar paint in the fallback font and then reflow
      // (brand, build badge and nav items jumping) once Montserrat arrived.
      setHeaders: (res, filePath) => res.setHeader('Cache-Control',
        FONT_FILE.test(filePath) ? `public, max-age=${FONT_MAX_AGE_S}` : 'no-cache'),
    }));
    // Deep links / reloads of the client-side views (after the static files: a real file always wins).
    // The header middleware above already set the CSP and the other security headers.
    /**
     * @swagger
     * /dashboard/requests/{id}:
     *   get:
     *     summary: "Dashboard page with request {id} open (the link in notification mails)"
     *     description: "The dashboard page (index.html) for one of its client-side views, so a link or a reload opens that view. Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' }, description: Request id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id or reference) }
     * /dashboard/status:
     *   get:
     *     summary: "Dashboard page: Status view"
     *     description: "The dashboard page (index.html) for one of its client-side views, so a link or a reload opens that view. Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/status/requests/{id}:
     *   get:
     *     summary: "Dashboard page: request {id} (link of earlier builds)"
     *     description: "Links of earlier builds that opened request {id} on the Status view: the page replaces the address with /dashboard/requests/{id} and shows that request there (Status page rows now link to /dashboard/requests/{id}). Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' }, description: Request id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id or reference) }
     * /dashboard/status/errors:
     *   get:
     *     summary: "Dashboard page: Status view with the Errors card in view (admins)"
     *     description: "The dashboard page (index.html); the Errors card (the persistent error log, GET /dashboard/api/errors) is scrolled into view. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/status/errors/{id}:
     *   get:
     *     summary: "Dashboard page: Status view with error group {id} open (admins)"
     *     description: "The dashboard page (index.html) with one error group of the Errors card expanded (its samples). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f]{24}$' }, description: Error group id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/status/verify:
     *   get:
     *     summary: "Dashboard page: Status view with the Verification report card in view and run (admins)"
     *     description: "The dashboard page (index.html); the Verification report card (GET /dashboard/api/verify, passive: no console request) is scrolled into view and run once. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/status/mcp:
     *   get:
     *     summary: "Dashboard page: Status view with the MCP briefing card open"
     *     description: "The dashboard page (index.html); the MCP briefing card (GET /dashboard/api/mcp/skills: SKILLS.md for chat clients, copy and download) is scrolled into view with the document shown. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/status/mcp/usage:
     *   get:
     *     summary: "Dashboard page: Status view with the MCP usage card open"
     *     description: "The dashboard page (index.html); the MCP usage card (GET /dashboard/api/mcp/usage: calls per tool and over time, failures, latency, never-used tools) is scrolled into view and shown, for the window in ?days=1|7|31 (default 7). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: query, name: days, schema: { type: integer, enum: [1, 7, 31], default: 7 } }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/status/digest:
     *   get:
     *     summary: "Dashboard page: Status view with the Digest card in view (admins)"
     *     description: "The dashboard page (index.html); the daily SOC digest card (GET /dashboard/api/digest) is scrolled into view and the latest preview is shown. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/audit:
     *   get:
     *     summary: "Dashboard page: Audit tab (admins)"
     *     description: "The dashboard page (index.html) for one of its client-side views, so a link or a reload opens that view. Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/hosts:
     *   get:
     *     summary: "Dashboard page: Hosts view"
     *     description: "The dashboard page (index.html) for one of its client-side views, so a link or a reload opens that view. Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/hosts/{ref}:
     *   get:
     *     summary: "Dashboard page: Hosts view with host {ref} open"
     *     description: "The dashboard page (index.html) for one of its client-side views, so a link or a reload opens that view. Other paths under /dashboard that are not static files or /dashboard/api answer 404. Links of earlier builds (/dashboard/#requests/{id}, #status, #status/requests/{id}, #hosts/{ref}, #audit) still work: the page converts them to the path form on load. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: ref, required: true, schema: { type: string, maxLength: 512 }, description: "Protected entity id, endpoint id, hostname or FQDN (URL-encoded)" }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id or reference) }
     * /dashboard/tags:
     *   get:
     *     summary: "Dashboard page: Tags (GravityZone tags with host counts)"
     *     description: "The dashboard page (index.html) for the Tags view; search, type, usage and sort are in the query string (q, type=custom|automatic, use=used|unused, sort, dir). Every signed-in user. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/tags/operations:
     *   get:
     *     summary: "Dashboard page: tag operations (admins)"
     *     description: "The dashboard page (index.html) with the list of bulk tag operations (page in the query string). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/tags/operations/{id}:
     *   get:
     *     summary: "Dashboard page: one tag operation (progress, result, revert)"
     *     description: "The dashboard page (index.html) with one bulk tag operation open (result filter and page in the query string). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f-]{36}$' }, description: Operation id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/tags/host-list:
     *   get:
     *     summary: "Dashboard page: paste a host list for the tag editor (admins)"
     *     description: "The dashboard page (index.html) where an admin pastes host names, FQDNs or IPs, validates them against the local host index and opens the tag editor on the matched hosts. Result filter, page and a preset tag in the query string (show, page, edit=add:<tag id>|remove:<tag id>); the pasted text never is. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/quarantine:
     *   get:
     *     summary: "Dashboard page: Quarantine tab (the console's quarantine)"
     *     description: "The dashboard page (index.html); filters, sort and page are in the query string (from, to, q, host, threat, status, sort, dir, page). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/quarantine/{id}:
     *   get:
     *     summary: "Dashboard page: Quarantine tab with record {id} open"
     *     description: "The dashboard page (index.html) with one quarantine record open (on = its quarantine day in the query string). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-fA-F]{24}$' }, description: Quarantine record id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/console-activity:
     *   get:
     *     summary: "Dashboard page: console activity (what the console's users did)"
     *     description: "The dashboard page (index.html) for the console activity view (navbar Console activity): what the GravityZone console's own users did. Every dashboard user. Filters, sort and page are in the query string (from, to, q, user, ip, target, model, action, flag, sort, dir, page). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/console-activity/sessions:
     *   get:
     *     summary: "Dashboard page: console activity, remote-shell sessions"
     *     description: "The dashboard page (index.html) with the remote-shell sessions view (from, to, user, endpoint, state, sort, dir, page in the query string)."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/console-activity/sessions/{sid}:
     *   get:
     *     summary: "Dashboard page: console activity with remote-shell session {sid} open"
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: sid, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{8,128}$' }, description: Remote-shell stream id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/rules:
     *   get:
     *     summary: "Dashboard page: custom detection rules (navbar Rules)"
     *     description: "The dashboard page (index.html) for the Rules view: the console's custom detection rules with the incidents linked to them. Every dashboard user. Filters, sort and page are in the query string (q, enabled, severity, kind, hits, sort, dir, page). Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/rules/{id}:
     *   get:
     *     summary: "Dashboard page: Rules view with rule {id} open"
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-fA-F]{24}$' }, description: Rule id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/actions:
     *   get:
     *     summary: "Dashboard page: MCP write actions (proposals waiting for approval)"
     *     description: "The dashboard page (index.html) listing the viewer's MCP write proposals (admins: everyone's), status filter in the query string. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/actions/{id}:
     *   get:
     *     summary: "Dashboard page: one MCP write action (the confirmation page an assistant links to)"
     *     description: "Shows the exact console request; approving or rejecting is a POST from this page, never this GET."
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-f-]{36}$' }, description: Action id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/tasks:
     *   get:
     *     summary: "Dashboard page: the console's tasks (Network > Tasks), read live"
     *     description: "The dashboard page (index.html); days, status, type and owner filters in the query string. Only registered when the static UI is found."
     *     tags:
     *       - Dashboard
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     * /dashboard/tasks/{id}:
     *   get:
     *     summary: "Dashboard page: the console's tasks with one task opened (its target hosts)"
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-fA-F]{24}$' }, description: Task id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     * /dashboard/console-activity/{id}:
     *   get:
     *     summary: "Dashboard page: console activity with record {id} open"
     *     tags:
     *       - Dashboard
     *     parameters:
     *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[A-Za-z0-9_-]{1,64}$' }, description: Activity record id }
     *     responses:
     *       200: { description: The dashboard page (index.html), content: { text/html: { schema: { type: string } } } }
     *       404: { description: Not a dashboard view (malformed id) }
     */
    app.get(PAGE_PATHS, (req, res, next) => {
      if (!PAGE_ROUTE.test(req.path)) return next(); // e.g. a malformed request id: 404 as before
      res.sendFile('index.html', { root: publicDir, headers: { 'Cache-Control': 'no-cache' }, cacheControl: false }, err => {
        if (err) {
          console.error(`[dashboard] could not send index.html for ${req.path}: ${err.message}`);
          next(err);
        }
      });
    });
  } else {
    console.warn('[dashboard] static UI not found (set DASHBOARD_PUBLIC_DIR); API is still available at /dashboard/api');
  }

  let stopSync: () => void = () => undefined;
  if (options.startSync !== false && process.env.NODE_ENV !== 'test') {
    ready.then(() => {
      stopSync = startSyncLoop(store, port, interval);
    }, () => undefined);
  }
  console.log(`[dashboard] file request dashboard at /dashboard (sync every ${interval} ms)`);

  const probe = createSessionProbe(statusSources?.console, statusSources?.sessionCacheMs, statusSources?.now);
  return {
    store,
    ready,
    notifier,
    quarantine: quarantineHandle,
    services: { requests: requestService, quarantine: quarantineAccess, activity: activityService, tags: tagService, rules: rulesService, tasks: tasksService },
    actions: actionService,
    activity: activityHandle,
    rules: rulesHandle,
    digest: digestHandle,
    status: async () => {
      await ready;
      const sources = statusSources ?? {};
      const [payload, inventory] = await Promise.all([
        buildStatus({ store, port, sources, probe, owner: null }),
        sources.inventory ? sources.inventory().catch(() => null) : Promise.resolve(null),
      ]);
      return { ...payload, inventory, health: computeHealth({ ...payload, inventory }, (sources.now ?? Date.now)()) };
    },
    stop: async (): Promise<void> => {
      stopSync();
      if (usagePruneTimer) clearInterval(usagePruneTimer);
      if (actionsPruneTimer) clearInterval(actionsPruneTimer);
      if (quarantineLane) await quarantineLane.stop(); // an in-flight read releases its claim before the DB closes
      if (activityLane) await activityLane.stop();
      if (rulesLane) await rulesLane.stop();
      if (digestLane) await digestLane.stop();
      if (digestStore) await digestStore.close().catch(e => console.error(`[digest] closing the digest database failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`));
      if (rulesStore) await rulesStore.close().catch(e => console.error(`[rules] closing the rules database failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`));
      if (activityStore) await activityStore.close().catch(e => console.error(`[activity] closing the activity database failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`));
      if (quarantineStore) await quarantineStore.close().catch(e => console.error(`[quarantine] closing the list database failed: ${redactForLog(e instanceof Error ? e.message : String(e))}`));
      notifier.detach();
      detachEventLog();
      await notifier.idle(10_000); // an in-flight send records its event before the DB closes (else catch-up resends)
      await store.close();
    },
  };
}
