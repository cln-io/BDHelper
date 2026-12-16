/**
 * Shared service layer: who acts, through which entry point, and the typed error every service throws.
 *
 * The dashboard routes (src/dashboard/*-routes.ts, src/tags/routes.ts) and the MCP tools call the same
 * service functions (src/services/*.ts) with an explicit Actor, so both apply the same rules: validation
 * and caps, ownership and role checks, kill switches and gates, rate limits, the store / console calls and
 * the audit write. docs/services.md lists every function.
 */
import type { Request, Response } from 'express';
import {
  actorName as nameOf, adminGroupName, currentUser, isAdmin, isDashboardUser, userGroupName, DIRECT_ACCESS_USER,
  type DashboardUser,
} from '../dashboard/authentik.js';

export { DIRECT_ACCESS_USER };

/** Entry point of a call; written as `via` into the detail of every audit event a service records. */
export type Via = 'dashboard' | 'mcp';

/**
 * The acting user. `user: null` is direct access to the dashboard (no forward-auth proxy, only possible
 * while DASHBOARD_REQUIRE_AUTH is not true): it counts as admin, a dashboard-only legacy rule. MCP calls
 * always carry a real user. `ip` keys the rate limits of direct access (as the routes did with req.ip).
 */
export type Actor =
  | { user: DashboardUser; via: Via; ip?: string }
  | { user: null; via: 'dashboard'; ip?: string };

/** Audit / log name: the username, `anonymous` on direct access. */
export function actorName(user: DashboardUser | null): string {
  return nameOf(user);
}

/** The actor of a dashboard request (res.locals.user from the Authentik middleware). */
export function dashboardActor(req: Request, res: Response): Actor {
  const user = currentUser(res);
  return user ? { user, via: 'dashboard', ip: req.ip } : { user: null, via: 'dashboard', ip: req.ip };
}

/** The actor of an MCP call: always a real user. */
export function mcpActor(user: DashboardUser): Actor {
  return { user, via: 'mcp' };
}

export function who(actor: Actor): string {
  return actorName(actor.user);
}

/** DASHBOARD_ADMIN_GROUP (same isAdmin as the dashboard: direct access counts as admin). */
export function actorIsAdmin(actor: Actor): boolean {
  return isAdmin(actor.user);
}

/** Rate-limit key of the file-request / quarantine / activity limiters: u:<username>, ip:<ip> on direct access. */
export function rateKey(actor: Actor): string {
  return actor.user ? `u:${actor.user.username}` : `ip:${actor.ip || 'unknown'}`;
}

/** An audit event's detail with the entry point added (`via` last; null detail becomes { via }). */
export function withVia(actor: Actor, detail: Record<string, unknown> | null = null): Record<string, unknown> {
  return { ...(detail ?? {}), via: actor.via };
}

export interface ServiceErrorOptions {
  /** Worth retrying later unchanged (default: 429 and 5xx other than 501). */
  retryable?: boolean;
  /** Per-field validation messages (fixed strings, no request data). */
  fields?: Record<string, string>;
  /** Extra fields of the error body (after error / code / fields). */
  details?: Record<string, unknown>;
  /** Seconds until a rate-limited call may be retried (the routes send Retry-After). */
  retryAfterSec?: number;
  /** Server-side context only (the dashboard logs it at LOG_LEVEL=debug, redacted); never sent. */
  log?: Record<string, unknown>;
  /**
   * Whether the dashboard's JSON body carries `code`. Some dashboard errors answered without a code
   * before the service layer existed; they keep doing so (false). MCP always gets the code.
   */
  codeInBody?: boolean;
}

/** The one error type of the service layer: routes and MCP tools map it the same way. */
export class ServiceError extends Error {
  readonly retryable: boolean;
  readonly fields?: Record<string, string>;
  readonly details: Record<string, unknown>;
  readonly retryAfterSec?: number;
  readonly log: Record<string, unknown>;
  readonly codeInBody: boolean;

  constructor(readonly code: string, readonly httpStatus: number, message: string, opts: ServiceErrorOptions = {}) {
    super(message);
    this.name = 'ServiceError';
    this.retryable = opts.retryable ?? (httpStatus === 429 || (httpStatus >= 500 && httpStatus !== 501));
    this.fields = opts.fields;
    this.details = opts.details ?? {};
    this.retryAfterSec = opts.retryAfterSec;
    this.log = opts.log ?? {};
    this.codeInBody = opts.codeInBody ?? true;
  }
}

export function isServiceError(e: unknown): e is ServiceError {
  return e instanceof ServiceError;
}

/** The dashboard's JSON error body: { error, code?, fields?, ...details }. */
export function serviceErrorBody(e: ServiceError): Record<string, unknown> {
  return {
    error: e.message,
    ...(e.codeInBody ? { code: e.code } : {}),
    ...(e.fields ? { fields: e.fields } : {}),
    ...e.details,
  };
}

/** Send a ServiceError the dashboard way (Retry-After when set). */
export function sendServiceError(res: Response, e: ServiceError): void {
  if (e.retryAfterSec !== undefined) res.setHeader('Retry-After', String(e.retryAfterSec));
  res.status(e.httpStatus).json(serviceErrorBody(e));
}

/**
 * DASHBOARD_USER_GROUP (requireUserGroup's rule). The dashboard routers check it in their middleware
 * first; services check it again so a caller without that middleware (MCP) gets the same rule.
 */
export function requireUserRole(actor: Actor): void {
  if (isDashboardUser(actor.user)) return;
  throw new ServiceError('forbidden', 403, `Requires group: ${userGroupName()}`, { codeInBody: false, retryable: false });
}

/** DASHBOARD_ADMIN_GROUP (requireAdmin's rule). */
export function requireAdminRole(actor: Actor, message?: string): void {
  if (actorIsAdmin(actor)) return;
  throw new ServiceError('forbidden', 403, message ?? `Requires group: ${adminGroupName() || '(no admin group configured)'}`, { codeInBody: false, retryable: false });
}

/** Optional numeric/string query value clamped to [min, max]; anything else gives `def`. */
export function intInput(v: unknown, def: number, min: number, max: number): number {
  const n = typeof v === 'number' ? Math.trunc(v) : typeof v === 'string' ? parseInt(v, 10) : NaN;
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(n, min), max);
}

/** Trimmed string input ('' for anything else). */
export function strInput(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

export function pageMeta(total: number, page: number, perPage: number): { total: number; page: number; per_page: number; total_pages: number } {
  return { total, page, per_page: perPage, total_pages: Math.max(Math.ceil(total / perPage), 1) };
}
