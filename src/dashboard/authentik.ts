/**
 * Authentik forward-auth integration.
 *
 * Traefik routes the service through the `sso-auth@swarm` forward-auth
 * middleware; Authentik then injects identity headers on every request:
 *   X-Authentik-Username, X-Authentik-Name, X-Authentik-Email,
 *   X-Authentik-Groups (group NAMES joined with '|'), X-Authentik-Uid
 *
 * These headers are only trustworthy when the whole service sits behind the
 * forward-auth middleware. Without the proxy anyone can forge them.
 *
 * Header values (and cookies / Authorization) are never logged by this module.
 */
import type { Request, Response, NextFunction, RequestHandler } from 'express';

export interface DashboardUser {
  username: string;
  name: string;
  email: string;
  groups: string[];
  uid: string;
}

export const DEFAULT_LOGOUT_URL = '/outpost.goauthentik.io/sign_out';
export const DEFAULT_ADMIN_GROUP = 'edr-admins';

/**
 * Write a JSON response with res.end() instead of res.json()/res.send().
 * The host server's error logger (src/server/error-log.ts) reads only the error /
 * message / code / hint fields and the names of `fields` / `missing` from the body put
 * in res.locals.errorLogBody below; 401/403 bodies also carry header-derived data
 * (the user's group names) that must not reach the logs, and those are never read.
 */
export function sendJsonQuiet(res: Response, status: number, body: unknown): void {
  if (status >= 400 && res.locals) res.locals.errorLogBody = body;
  res.status(status);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

function header(req: Request, name: string): string {
  const v = req.headers[name];
  if (Array.isArray(v)) return (v[0] || '').trim();
  return (v || '').trim();
}

/** Split Authentik's group header. Pipe is the ONLY separator (group names may contain commas). */
export function parseGroups(raw: string): string[] {
  if (!raw) return [];
  return raw
    .split('|')
    .map(g => g.trim())
    .filter(g => g.length > 0);
}

export function userFromHeaders(req: Request): DashboardUser | null {
  const username = header(req, 'x-authentik-username');
  if (!username) return null;
  return {
    username,
    name: header(req, 'x-authentik-name') || username,
    email: header(req, 'x-authentik-email'),
    groups: parseGroups(header(req, 'x-authentik-groups')),
    uid: header(req, 'x-authentik-uid'),
  };
}

export function logoutUrl(): string {
  return process.env.AUTHENTIK_LOGOUT_URL || DEFAULT_LOGOUT_URL;
}

export function requireAuthEnabled(): boolean {
  return (process.env.DASHBOARD_REQUIRE_AUTH || '').trim().toLowerCase() === 'true';
}

export function userGroupName(): string {
  return (process.env.DASHBOARD_USER_GROUP || '').trim();
}

export function adminGroupName(): string {
  const v = process.env.DASHBOARD_ADMIN_GROUP;
  return v === undefined ? DEFAULT_ADMIN_GROUP : v.trim();
}

/**
 * Populates res.locals.user ({username,name,email,groups,uid} or null) and
 * res.locals.logoutUrl. A null user means direct access (no proxy in front);
 * it is rejected with 401 when DASHBOARD_REQUIRE_AUTH=true.
 */
export const authentikMiddleware: RequestHandler = (req: Request, res: Response, next: NextFunction): void => {
  const user = userFromHeaders(req);
  res.locals.logoutUrl = logoutUrl();
  if (!user && requireAuthEnabled()) {
    sendJsonQuiet(res, 401, {
      error: 'Unauthorized',
      message: 'No X-Authentik-Username header on this request: it did not come through the Authentik forward-auth proxy (direct port access?).',
      hint: 'Either reach the service through Traefik + Authentik, or set DASHBOARD_REQUIRE_AUTH=false (direct access then counts as admin) and restart the service.',
      requireAuth: 'DASHBOARD_REQUIRE_AUTH',
    });
    return;
  }
  res.locals.user = user;
  next();
};

export function currentUser(res: Response): DashboardUser | null {
  return (res.locals.user as DashboardUser | null | undefined) ?? null;
}

/** True for direct access (null user) or members of DASHBOARD_ADMIN_GROUP. */
export function isAdmin(user: DashboardUser | null): boolean {
  if (user === null) return true;
  const admin = adminGroupName();
  return admin.length > 0 && user.groups.includes(admin);
}

/** Audit / log name of a dashboard user: the Authentik username, `anonymous` on direct access. */
export const DIRECT_ACCESS_USER = 'anonymous';
export function actorName(user: DashboardUser | null): string {
  return user ? user.username : DIRECT_ACCESS_USER;
}

/**
 * The group rule of requireGroup without the request: true when no non-empty group name is given,
 * or the user is in any of them, or in DASHBOARD_ADMIN_GROUP. (A null user is decided by the caller:
 * the dashboard lets direct access through.)
 */
export function inAnyGroup(user: DashboardUser, names: string[]): boolean {
  const wanted = names.map(n => (n || '').trim()).filter(n => n.length > 0);
  if (wanted.length === 0) return true;
  const admin = adminGroupName();
  return wanted.some(n => user.groups.includes(n)) || (admin.length > 0 && user.groups.includes(admin));
}

/** The DASHBOARD_USER_GROUP rule (requireUserGroup) for a user; null = direct access, which passes. */
export function isDashboardUser(user: DashboardUser | null): boolean {
  return user === null || inAnyGroup(user, [userGroupName()]);
}

/**
 * Pass if the user is null (direct access), if no non-empty group name is
 * given, or if the user is in any of the groups. Admins are implicitly users:
 * members of DASHBOARD_ADMIN_GROUP pass every group gate.
 */
export function requireGroup(...names: string[]): RequestHandler {
  const wanted = names.map(n => (n || '').trim()).filter(n => n.length > 0);
  return (_req: Request, res: Response, next: NextFunction): void => {
    const user = currentUser(res);
    if (user === null || inAnyGroup(user, wanted)) {
      next();
      return;
    }
    sendJsonQuiet(res, 403, {
      error: 'Forbidden',
      message: `Requires group: ${wanted.join(' or ')}`,
      userGroups: user.groups,
    });
  };
}

/** DASHBOARD_USER_GROUP gate, evaluated per request. */
export function requireUserGroup(): RequestHandler {
  return (req, res, next) => requireGroup(userGroupName())(req, res, next);
}

/** DASHBOARD_ADMIN_GROUP gate, evaluated per request. */
export function requireAdmin(): RequestHandler {
  return (_req, res, next) => {
    const user = currentUser(res);
    if (isAdmin(user)) {
      next();
      return;
    }
    sendJsonQuiet(res, 403, {
      error: 'Forbidden',
      message: `Requires group: ${adminGroupName() || '(no admin group configured)'}`,
      userGroups: user ? user.groups : [],
    });
  };
}
