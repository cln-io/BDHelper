/**
 * Authentication routes. The EDR client owns the session; these only trigger or report it
 * and never return session secrets (csrfToken, PHPSESSID).
 */
import type express from 'express';
import type { ServerContext } from '../context.js';

export class AuthHelpers {
  constructor(private readonly ctx: ServerContext) {}

  // Shared by POST /api/auth and POST /api/authenticate; never returns session secrets
  async handleAuthRequest(res: express.Response, forceRelogin: boolean): Promise<void> {
    try {
      if (forceRelogin) {
        try {
          await this.ctx.edrClient.authenticate();
          this.ctx.lastAuthError = undefined;
        } catch (error) {
          this.ctx.lastAuthError = error instanceof Error ? error.message : 'Authentication failed';
          throw error;
        }
      } else {
        await this.ctx.ensureAuthenticated();
      }
      const user = this.ctx.edrClient.getSessionProfile()?.userName;
      res.json({
        success: true,
        authenticated: true,
        ...(user && { user }),
        timestamp: new Date().toISOString()
      });
    } catch (error) {
      console.error('Authentication error:', error instanceof Error ? error.message : error);
      res.status(401).json({
        success: false,
        authenticated: false,
        error: error instanceof Error ? error.message : 'Authentication failed',
        timestamp: new Date().toISOString()
      });
    }
  }
}

export function registerAuthRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new AuthHelpers(ctx);

  /**
   * @swagger
   * components:
   *   schemas:
   *     AuthResult:
   *       type: object
   *       properties:
   *         success: { type: boolean }
   *         authenticated: { type: boolean }
   *         user: { type: string, description: Console user name (when the session profile has one) }
   *         error: { type: string, description: Login error (401 only) }
   *         timestamp: { type: string, format: date-time }
   */

  /**
   * @swagger
   * /api/authenticate:
   *   post:
   *     summary: Force a fresh console login
   *     description: Like POST /api/auth, but always logs in again (environment credentials and MFA seed), even with a live session. Request body is ignored. Session tokens are never returned.
   *     tags:
   *       - Authentication
   *     responses:
   *       200:
   *         description: Logged in
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/AuthResult'
   *       401:
   *         description: Login failed (success false, authenticated false, error)
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/AuthResult'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.post('/api/authenticate', async (req, res) => {
    await h.handleAuthRequest(res, true);
  });

  /**
   * @swagger
   * /api/auth:
   *   post:
   *     summary: Log in if there is no session (optional; every route logs in on demand)
   *     description: Uses the shared single-flight login (environment credentials, RSA-encrypted like the console, TOTP from the MFA seed). Never returns session tokens.
   *     tags:
   *       - Authentication
   *     responses:
   *       200:
   *         description: Session ready (existing or new)
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/AuthResult'
   *       401:
   *         description: Login failed (success false, authenticated false, error)
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/AuthResult'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.post('/api/auth', async (req, res) => {
    await h.handleAuthRequest(res, false);
  });

  /**
   * @swagger
   * /api/auth/status:
   *   get:
   *     summary: Live session state (SecurityManager.getUserInfo)
   *     description: |
   *       Probes the console session (getUserInfo, no login). `state` is none | pending2fa | ok, or unknown
   *       when the probe failed (`probeError`). `session` reports which cookies/tokens are present, as booleans only.
   *     tags:
   *       - Authentication
   *     responses:
   *       200:
   *         description: Session state
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 authenticated: { type: boolean, description: "state === ok" }
   *                 state: { type: string, enum: [none, pending2fa, ok, unknown] }
   *                 sessionTimeout: { type: integer, description: Console session timeout in minutes (from the profile, when known) }
   *                 probeError: { type: string, description: Only when the probe failed }
   *                 session:
   *                   type: object
   *                   properties:
   *                     phpsessid: { type: boolean }
   *                     deviceId: { type: boolean }
   *                     csrfToken: { type: boolean }
   *                 lastAuthError: { type: string, nullable: true }
   *                 timestamp: { type: string, format: date-time }
   *       500:
   *         description: "{success: false, error, timestamp}"
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/auth/status', async (req, res) => {
    try {
      // Live three-state check against the console (getUserInfo): none | pending2fa | ok
      let state: string = 'unknown';
      let probeError: string | undefined;
      try {
        state = await ctx.edrClient.probeSession();
      } catch (error) {
        probeError = error instanceof Error ? error.message : String(error);
      }
      const sessionInfo = ctx.edrClient.getSessionInfo();
      const profile = ctx.edrClient.getSessionProfile();
      res.json({
        authenticated: state === 'ok',
        state,
        sessionTimeout: profile?.sessionTimeout,
        ...(probeError && { probeError }),
        session: {
          phpsessid: !!sessionInfo.sessionId,
          deviceId: !!sessionInfo.deviceId,
          csrfToken: !!sessionInfo.csrfToken
        },
        lastAuthError: ctx.lastAuthError,
        timestamp: new Date().toISOString()
      });
    } catch (error) {
      res.status(500).json({
        success: false,
        error: error instanceof Error ? error.message : 'Failed to get authentication status',
        timestamp: new Date().toISOString()
      });
    }
  });
}
