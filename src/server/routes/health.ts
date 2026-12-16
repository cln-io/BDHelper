/**
 * Health and self-test routes: / (redirect to docs), /health (container probe),
 * /api/health and /api/self-test.
 */
import type { ServerContext } from '../context.js';
import { buildInfo } from '../build-info.js';
import type { RemoteOperation } from '../../orchestrator/remote-session-orchestrator.js';
import { ShellHelpers } from './shell.js';

export function registerHealthRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const shell = new ShellHelpers(ctx);

  /**
   * @swagger
   * components:
   *   schemas:
   *     BuildInfo:
   *       type: object
   *       description: Build provenance baked into the image (BDHELPER_VERSION, BDHELPER_GIT_SHA, BDHELPER_BUILD_DATE, BDHELPER_IMAGE_TAG); null on a local build
   *       properties:
   *         version: { type: string, example: 1.1.412, description: "Release version <major>.<minor>.<commit count> (BDHELPER_VERSION, set by the image build). Without it the package.json version, with -dev appended on a local build without a git sha ('unknown' when package.json is unreadable)" }
   *         gitSha: { type: string, nullable: true, description: Full commit sha }
   *         gitShort: { type: string, nullable: true, description: First 7 characters of gitSha }
   *         buildDate: { type: string, nullable: true }
   *         imageTag: { type: string, nullable: true }
   *         nodeVersion: { type: string, example: v26.13.0 }
   *     ConsoleNotConfigured:
   *       type: object
   *       description: "503 answer of /api routes while BITDEFENDER_* console settings are missing"
   *       properties:
   *         error: { type: string, example: "Console not configured: set BITDEFENDER_USERNAME, BITDEFENDER_PASSWORD" }
   *         missing: { type: array, items: { type: string } }
   *         timestamp: { type: string, format: date-time }
   *     ConsoleFailure:
   *       type: object
   *       description: |
   *         Console login or transport failure of a console-backed route. `code` says what happened:
   *         503 `login_held_back` (the rejected-login guard skipped the boot login; no login is sent until an administrator retries it),
   *         503 `login_blocked` (an earlier login was rejected or the account is locked; automatic logins stopped),
   *         503 `console_unreachable` (connection refused, DNS, timeout; with a Retry-After header),
   *         502 `login_rejected`, `login_2fa_rejected`, `login_2fa_failed`, `account_locked`, `login_captcha`, `login_zone`, `login_failed`
   *         (the console refused the login or answered it unexpectedly), 502 `console_tls_failed`,
   *         502 `console_bad_response` (not JSON), 502 `console_session_rejected` (401/403 right after a re-login).
   *       properties:
   *         error: { type: string, example: "Console rejected the login" }
   *         message: { type: string, description: What the client saw (redacted) }
   *         code: { type: string, example: login_rejected }
   *         errno: { type: string, description: "Transport error code (console_unreachable, console_tls_failed)", example: ECONNREFUSED }
   *         exceptionType: { type: string, description: Console exception type of a rejected login }
   *         rpcCode: { type: integer, description: Console exception code of a rejected login }
   *         hint: { type: string, description: What the operator should do }
   *         timestamp: { type: string, format: date-time }
   *   responses:
   *     ConsoleNotConfigured:
   *       description: |
   *         Console not configured (missing BITDEFENDER_* settings; ConsoleNotConfigured), or the console is unreachable
   *         (`console_unreachable`, Retry-After 30) or the login is held back / blocked (`login_held_back`, `login_blocked`;
   *         ConsoleFailure).
   *       headers:
   *         Retry-After:
   *           description: Seconds to wait (console_unreachable only)
   *           schema: { type: integer }
   *       content:
   *         application/json:
   *           schema:
   *             oneOf:
   *               - $ref: '#/components/schemas/ConsoleNotConfigured'
   *               - $ref: '#/components/schemas/ConsoleFailure'
   *     ConsoleLoginFailed:
   *       description: |
   *         GravityZone RPC failed (`{error: "GravityZone RPC failed", message, exceptionType, code}`), or the console login
   *         failed: rejected credentials or 2FA code, locked account, captcha, unusable zone, TLS failure or a non-JSON answer
   *         (ConsoleFailure with a string `code`).
   *       content:
   *         application/json:
   *           schema:
   *             oneOf:
   *               - $ref: '#/components/schemas/Error'
   *               - $ref: '#/components/schemas/ConsoleFailure'
   */

  /**
   * @swagger
   * /:
   *   get:
   *     summary: Redirect to the dashboard
   *     description: Redirects to the file request dashboard (API docs live at /api-docs)
   *     tags:
   *       - System
   *     responses:
   *       302:
   *         description: Redirect to /dashboard/
   */
  app.get('/', (req, res) => {
    res.redirect('/dashboard/');
  });

  /**
   * @swagger
   * /health:
   *   get:
   *     summary: Container health probe (no console call)
   *     description: Always 200. `status` is `degraded` while there is no console session (also when the console is not configured).
   *     tags:
   *       - System
   *     responses:
   *       200:
   *         description: Probe result
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 status: { type: string, enum: [healthy, degraded] }
   *                 authenticated: { type: boolean }
   *                 uptime: { type: integer, description: Process uptime in seconds (rounded) }
   *                 build:
   *                   $ref: '#/components/schemas/BuildInfo'
   *                 timestamp: { type: string, format: date-time }
   */
  app.get('/health', (req, res) => {
    const payload = {
      status: ctx.isAuthenticated ? 'healthy' : 'degraded',
      authenticated: ctx.isAuthenticated,
      uptime: Math.round(process.uptime()),
      build: buildInfo(),
      timestamp: new Date().toISOString()
    } as const;
    res.json(payload);
  });

  /**
   * @swagger
   * /api/health:
   *   get:
   *     summary: Service health (API, authentication state, WebSocket mode)
   *     description: |
   *       No console call; reads the cached session state. Answers also while the console is not
   *       configured (exempt from the /api 503). `version` is the running build's version (as in GET /health `build.version`); the rest of the build provenance is on GET /health.
   *     tags:
   *       - System
   *     responses:
   *       200:
   *         description: "`status` is degraded without a console session"
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 status: { type: string, enum: [healthy, degraded, unhealthy] }
   *                 timestamp: { type: string, format: date-time }
   *                 version: { type: string, example: 1.1.412 }
   *                 services:
   *                   type: object
   *                   properties:
   *                     api:
   *                       type: object
   *                       properties:
   *                         healthy: { type: boolean }
   *                         uptime: { type: number, description: Process uptime in seconds }
   *                     authentication:
   *                       type: object
   *                       properties:
   *                         healthy: { type: boolean }
   *                         connected: { type: boolean }
   *                         lastError: { type: string, nullable: true, description: Last login error (absent after a good login) }
   *                     websocket:
   *                       type: object
   *                       properties:
   *                         mode: { type: string, enum: [on-demand] }
   *                         description: { type: string }
   *       500:
   *         description: "Health check failed: {status: unhealthy, timestamp, error, services}"
   */
  app.get('/api/health', async (req, res) => {
    try {
      const health = {
        status: 'healthy' as 'healthy' | 'degraded' | 'unhealthy',
        timestamp: new Date().toISOString(),
        version: buildInfo().version,
        services: {
          api: {
            healthy: true,
            uptime: process.uptime()
          },
          authentication: {
            healthy: ctx.isAuthenticated,
            connected: ctx.isAuthenticated,
            lastError: ctx.lastAuthError
          },
          websocket: {
            mode: 'on-demand',
            description: 'WebSocket connections are established only when needed for API operations'
          }
        }
      };

      // Derive overall status
      const apiHealthy = health.services.api.healthy;
      const authHealthy = health.services.authentication.healthy;
      if (!apiHealthy) {
        health.status = 'unhealthy';
      } else if (!authHealthy) {
        health.status = 'degraded';
      }
      res.json(health);
    } catch (error) {
      res.status(500).json({
        status: 'unhealthy',
        timestamp: new Date().toISOString(),
        error: error instanceof Error ? error.message : 'Health check failed',
        services: {
          api: { healthy: false },
          authentication: { healthy: false, connected: false },
          websocket: { mode: 'on-demand', healthy: false }
        }
      });
    }
  });

  /**
   * @swagger
   * /api/self-test:
   *   get:
   *     summary: Verify core functionality (auth, websocket, exec, upload/download)
   *     description: |
   *       Live self-test against the configured console. `quick`: authenticate + discoverWebSocketUrl.
   *       `full` adds, with `deviceId`: resolveDevice (getEndpointIdFromProtectedEntity), remoteExec (`whoami`,
   *       skipped when ALLOW_EXEC=false), uploadFile (self-test.txt to `uploadPath`) and downloadFile (only with
   *       `downloadPath`). Failed checks are reported in `tests`, not as an HTTP error; any skip turns
   *       `overall` pass into warning. 503 while the console is not configured.
   *     tags:
   *       - System
   *     parameters:
   *       - in: query
   *         name: level
   *         schema: { type: string, enum: [quick, full], default: quick }
   *       - in: query
   *         name: deviceId
   *         schema: { type: string }
   *         description: Protected entity ID (or endpoint ID) for the remote checks (level=full)
   *       - in: query
   *         name: downloadPath
   *         schema: { type: string }
   *         description: Path to download in the downloadFile check (e.g. /etc/hosts); the check is skipped without it
   *       - in: query
   *         name: uploadPath
   *         schema: { type: string, default: /tmp }
   *         description: Upload destination directory
   *     responses:
   *       200:
   *         description: Report (also when checks fail)
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 overall: { type: string, enum: [pass, warning, fail] }
   *                 timestamp: { type: string, format: date-time }
   *                 duration: { type: integer, description: milliseconds }
   *                 summary:
   *                   type: object
   *                   properties:
   *                     total: { type: integer }
   *                     passed: { type: integer }
   *                     failed: { type: integer }
   *                     warnings: { type: integer }
   *                     skipped: { type: integer }
   *                 tests:
   *                   type: array
   *                   items:
   *                     type: object
   *                     properties:
   *                       name: { type: string }
   *                       status: { type: string, enum: [pass, fail, skip] }
   *                       duration: { type: integer }
   *                       error: { type: string }
   *                       reason: { type: string, description: Why the check was skipped }
   *                 environment:
   *                   type: object
   *                   properties:
   *                     allowExec: { type: boolean }
   *                     hasMfaSeed: { type: boolean }
   *                     baseUrl: { type: string }
   *       500:
   *         description: Unexpected error outside a check (same report shape, overall fail)
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/self-test', async (req, res) => {
    const started = Date.now();
    const tests: any[] = [];
    const report: any = {
      overall: 'pass',
      timestamp: new Date().toISOString(),
      duration: 0,
      summary: { total: 0, passed: 0, failed: 0, warnings: 0, skipped: 0 },
      tests,
      environment: {
        allowExec: ctx.config.allowExec,
        hasMfaSeed: !!process.env.BITDEFENDER_MFA_SEED,
        baseUrl: ctx.config.edrBaseUrl
      }
    };

    const level = ((req.query.level as string) || 'quick').toLowerCase();
    const deviceRef = (req.query.deviceId as string) || '';
    const downloadPath = (req.query.downloadPath as string) || '';
    const uploadPath = (req.query.uploadPath as string) || '/tmp';

    const run = async (name: string, fn: () => Promise<void>) => {
      const t = Date.now();
      try {
        await fn();
        tests.push({ name, status: 'pass', duration: Date.now() - t });
        report.summary.passed++;
      } catch (e: any) {
        tests.push({ name, status: 'fail', duration: Date.now() - t, error: e?.message || String(e) });
        report.summary.failed++;
        report.overall = 'fail';
      } finally {
        report.summary.total++;
      }
    };

    const skip = (name: string, reason: string) => {
      tests.push({ name, status: 'skip', reason });
      report.summary.skipped++;
      report.summary.total++;
      if (report.overall === 'pass') report.overall = 'warning';
    };

    try {
      await run('authenticate', async () => {
        await ctx.ensureAuthenticated();
      });

      await run('discoverWebSocketUrl', async () => {
        const url = await ctx.edrClient.discoverWebSocketUrl();
        if (!url) throw new Error('No URL discovered');
      });

      if (level === 'full') {
        if (!deviceRef) {
          skip('resolveDevice', 'deviceId not provided');
          skip('remoteExec', 'deviceId not provided');
          skip('uploadFile', 'deviceId not provided');
          skip('downloadFile', downloadPath ? 'deviceId not provided' : 'no deviceId and no downloadPath');
        } else {
          let endpointId = deviceRef;
          await run('resolveDevice', async () => {
            endpointId = await ctx.edrClient.getEndpointIdFromProtectedEntity(deviceRef);
          });

          if (!ctx.config.allowExec) {
            skip('remoteExec', 'ALLOW_EXEC=false');
          } else {
            await run('remoteExec', async () => {
              const operations: RemoteOperation[] = [{ type: 'command', data: { command: 'whoami' } }];
              const results = await ctx.sessionOrchestrator.executeOperations({
                deviceId: endpointId,
                requestType: 'api',
                requestId: `selftest-cmd-${Date.now()}`,
                operations,
                priority: 1,
                timeoutMs: 60_000
              });
              const r = results[0];
              if (!r?.success) throw new Error(r?.error || 'Command failed');
              if (!r?.output?.length) throw new Error('No output from whoami');
            });
          }

          await run('uploadFile', async () => {
            const content = Buffer.from('self-test-' + new Date().toISOString(), 'utf8');
            const resp = await shell.uploadFileToEndpoint(endpointId, content, 'self-test.txt', uploadPath);
            if (resp.error || resp.data?.success !== true) throw new Error(resp.error || 'Upload failed');
          });

          if (!downloadPath) {
            skip('downloadFile', 'downloadPath not provided');
          } else {
            await run('downloadFile', async () => {
              const resp = await shell.downloadFileFromEndpoint(endpointId, downloadPath);
              if (resp.error || resp.data?.success !== true) throw new Error(resp.error || 'Download failed');
            });
          }
        }
      }

      report.duration = Date.now() - started;
      res.json(report);
    } catch (error) {
      report.duration = Date.now() - started;
      report.overall = 'fail';
      tests.push({ name: 'self-test', status: 'fail', error: error instanceof Error ? error.message : 'Unknown error' });
      report.summary.failed++;
      report.summary.total++;
      res.status(500).json(report);
    }
  });
}
