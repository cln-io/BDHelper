/**
 * Hardening for /api/diagnose: token gate, read-only RPC allowlist, CORS stripping, rate limit.
 */
import crypto from 'crypto';
import type express from 'express';
import type { NextFunction, Request, Response } from 'express';

export const TOKEN_HEADER = 'x-diagnose-token';

/** Constant-time comparison (hashes first so differing lengths do not leak via timing). */
export function tokenMatches(provided: unknown, expected: string): boolean {
  if (typeof provided !== 'string' || !expected) return false;
  const a = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

/** Express handler factory: require `X-Diagnose-Token` == token (token resolved per request). */
export function requireToken(getToken: () => string | undefined) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = getToken();
    if (!token) {
      res.status(403).json({
        success: false,
        error: 'This diagnose route requires DIAGNOSE_TOKEN',
        hint: 'Set DIAGNOSE_TOKEN=<long random string> (e.g. `openssl rand -hex 32`) in the server environment, restart, and send it as header "X-Diagnose-Token".',
      });
      return;
    }
    if (!tokenMatches(req.headers[TOKEN_HEADER], token)) {
      res.status(403).json({ success: false, error: 'Missing or invalid X-Diagnose-Token header' });
      return;
    }
    next();
  };
}

/** action.method pairs used by the diagnose stages. */
const STAGE_PAIRS = new Set([
  'SecurityManager.getProductInfo',
  'SecurityManager.getLoginFormCaptcha',
  'SecurityManager.getAuthenticationKey',
  'SecurityManager.getUserInfo',
  'ProtectedEntitiesEPS.getRoot',
  'ProtectedEntitiesEPS.readRecordsNirvana',
  'UnifiedIncidents.readRecords',
  'XdrAlerts.getAlertsForIncident',
  'XdrNodes.getNodesForIncident',
  'XdrRisks.getXdrRisksSummary',
  'EdrNodes.getNodesForIncident',
  'EdrNodes.readRecords',
  'QuarantineEndpoints.readRecords',
  'Tasks.readRecords',
  'Company.getCompanyCentralizedStorageLimit',
  // Custom detection rules (console bundle edrCustomDetectionRules.js / the describe API; no HAR of their answers yet):
  // the reads the Rules page would use, so their answers can be checked live without a capture
  'DetectionRules.getDetails',
  'DetectionRules.getQuery',
  'DetectionRules.getIncidentsGridFilterData',
  // Alerts of an EDR incident, carrying userDetectionRuleId / userDetectionDetails / userDetectionRules (HAR-seen, null there)
  'EdrEvents.readRecordsByIncidentIds',
  'EdrEvents.getEventDetails',
]);

/**
 * Pairs refused even with DIAGNOSE_ALLOW_WRITE_RPC=true: they create, change, delete or run custom detection rules
 * (bdhelper is read-only towards them; the GravityZone console is the place to change a rule).
 */
const REFUSED_PAIRS = new Set([
  'DetectionRules.createRecords',
  'DetectionRules.updateRecords',
  'DetectionRules.removeRecords',
  'DetectionRules.startScan',
]);

/** Never sent through /api/diagnose/rpc, whatever DIAGNOSE_ALLOW_WRITE_RPC says. */
export function isRefusedRpc(action: string, method: string): boolean {
  return REFUSED_PAIRS.has(`${action}.${method}`);
}

/** Read-only method names allowed on any action. */
const READ_METHODS = new Set([
  'readRecords',
  'readRecordsNirvana',
  'readSubTasks',
  'getEntityInfo',
  'getNodesForIncident',
  'getAlertsForIncident',
  'getXdrRisksSummary',
  'getResponseActions',
  'getIncidentsEntities',
  'readViews',
  'getAvailableUsersForAssigneeFilter',
  'getCompanyCentralizedStorageLimit',
]);

export function isReadOnlyRpc(action: string, method: string): boolean {
  if (isRefusedRpc(action, method)) return false;
  return STAGE_PAIRS.has(`${action}.${method}`) || READ_METHODS.has(method);
}

export function readOnlyAllowlist(): { pairs: string[]; methods: string[]; refused: string[] } {
  return { pairs: [...STAGE_PAIRS], methods: [...READ_METHODS], refused: [...REFUSED_PAIRS] };
}

const MAX_KEYS = 10000;

/** Tiny fixed-window-per-IP sliding limiter (in memory, per process, at most MAX_KEYS keys). */
export class RateLimiter {
  private hits = new Map<string, number[]>();
  constructor(
    private readonly max: number,
    private readonly windowMs: number,
    private readonly now: () => number = Date.now
  ) {}

  /** Returns 0 when allowed, otherwise the number of ms until the next slot frees up. */
  check(key: string): number {
    const t = this.now();
    const list = (this.hits.get(key) ?? []).filter((x) => t - x < this.windowMs);
    if (list.length >= this.max) {
      this.hits.set(key, list);
      return this.windowMs - (t - list[0]);
    }
    list.push(t);
    this.hits.delete(key); // re-inserted last: the key cap below drops the least recently used first
    this.hits.set(key, list);
    if (this.hits.size > MAX_KEYS) {
      for (const [k, v] of this.hits) if (!v.length || t - v[v.length - 1] >= this.windowMs) this.hits.delete(k);
      // Still over (many distinct live keys): drop the oldest inserted, so the map stays bounded
      for (const k of this.hits.keys()) {
        if (this.hits.size <= MAX_KEYS) break;
        this.hits.delete(k);
      }
    }
    return 0;
  }
}

/**
 * Front-of-stack middleware for /api/diagnose: drops every Access-Control-* header (whatever the
 * global CORS middleware sets), answers preflights without CORS headers, and rate-limits.
 */
export function diagnoseGuard(limiter: RateLimiter) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const origSetHeader = res.setHeader.bind(res);
    res.setHeader = ((name: string, value: number | string | readonly string[]) =>
      /^access-control-/i.test(name) ? res : origSetHeader(name, value)) as typeof res.setHeader;
    for (const h of res.getHeaderNames()) if (/^access-control-/i.test(h)) res.removeHeader(h);
    const wait = limiter.check(req.ip || req.socket?.remoteAddress || 'unknown');
    if (wait > 0) {
      res.setHeader('Retry-After', String(Math.ceil(wait / 1000)));
      res.status(429).json({ success: false, error: 'Rate limit exceeded for /api/diagnose', retryAfterSeconds: Math.ceil(wait / 1000) });
      return;
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  };
}

interface RouterLike {
  stack?: Array<{ name?: string }>;
}

/**
 * Mount `handler` at `path` and move it to the front of the app stack (Express 5: app.router, no
 * query/expressInit layers of its own any more; skipped if present) so it runs before any
 * globally registered CORS middleware.
 * Falls back to a normal mount if the Express internals are not as expected.
 */
export function mountFirst(app: express.Application, path: string, handler: express.RequestHandler): boolean {
  app.use(path, handler);
  const stack = (app as unknown as { router?: RouterLike }).router?.stack;
  if (!Array.isArray(stack) || stack.length < 2) return false;
  const layer = stack.pop();
  if (!layer) return false;
  let idx = 0;
  while (idx < stack.length && (stack[idx].name === 'query' || stack[idx].name === 'expressInit')) idx++;
  stack.splice(idx, 0, layer);
  return true;
}
