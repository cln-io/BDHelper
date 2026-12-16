/**
 * Who owns a pending action, and who may see / approve / reject it.
 *
 * The proposer is an MCP identity (the bearer token: `sub`), the approver a dashboard identity (Authentik forward
 * auth: X-Authentik-Uid). Ownership is matched on ONE value both sides carry: the Authentik user uid. The MCP
 * provider's Subject mode "Based on the User's hashed ID" (Authentik's default, docs/mcp.md) makes the token `sub`
 * equal to the uid the proxy outpost sends as X-Authentik-Uid. Compared exactly (only surrounding white space trimmed;
 * printable ASCII, at most 128 characters): no case folding, so distinct subjects never share an owner. Names and e-mail addresses are never used for ownership (they can change or repeat).
 *
 * Fail closed: when either side has no uid (another Subject mode, a header missing) nobody but a dashboard admin
 * sees or approves the action. The owner is always taken from the verified token at proposal time and from the
 * proxy headers at approval time, never from a request body.
 */
import type { DashboardUser } from '../dashboard/authentik.js';
import { isAdmin } from '../dashboard/authentik.js';
import type { PendingAction } from './types.js';

const UID = /^[\x21-\x7e]{1,128}$/;

/** The owner key of a user (MCP: sub; dashboard: X-Authentik-Uid), or null when it is missing / unusable. */
export function ownerKey(user: Pick<DashboardUser, 'uid'> | null | undefined): string | null {
  const v = (user?.uid ?? '').trim();
  return UID.test(v) ? v : null;
}

/** A dashboard admin with a name (direct access without the proxy is never an approver). */
export function namedAdmin(user: DashboardUser | null): boolean {
  return user !== null && !!user.username && isAdmin(user);
}

/** Owner of the action: both uids present and equal. */
export function isOwner(user: DashboardUser | null, action: Pick<PendingAction, 'proposer'>): boolean {
  const mine = ownerKey(user);
  const theirs = ownerKey({ uid: action.proposer.uid });
  return mine !== null && theirs !== null && mine === theirs;
}

/**
 * May this dashboard viewer see the action? The owner or a named dashboard admin. Direct access without the proxy
 * (null user, which the rest of the dashboard treats as admin) sees nothing here: proposals carry note texts and
 * identities. Anyone else gets the same not_found as for an unknown id.
 */
export function mayView(user: DashboardUser | null, action: Pick<PendingAction, 'proposer'>): boolean {
  return namedAdmin(user) || isOwner(user, action);
}

/**
 * May this viewer approve or reject? A named user only (the audit needs an approver), the owner or a dashboard admin;
 * for an admin-only action type the approver must be an admin as well.
 */
export function mayDecide(user: DashboardUser | null, action: Pick<PendingAction, 'proposer'>, role: 'user' | 'admin'): boolean {
  if (user === null || !user.username) return false;
  if (role === 'admin') return namedAdmin(user);
  return namedAdmin(user) || isOwner(user, action);
}
