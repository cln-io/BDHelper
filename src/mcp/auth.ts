/**
 * Bearer-token check of the MCP endpoint.
 *
 * The tokens come from a dedicated Authentik OAuth2/OpenID provider (docs/mcp.md): JWTs signed with the
 * provider's RS256/ES256 key, `aud` = the client id = MCP_RESOURCE_URL. Traefik routes /mcp WITHOUT forward auth,
 * so this check is the only gate: X-Authentik-* headers are stripped before anything runs (src/mcp/index.ts) and
 * the user comes from the token only.
 *
 * Checks, in this order, each refusal with its own reason (logged by the caller, never the token):
 *   compact JWS (3 parts) · alg in MCP_ALLOWED_ALGS (never HS* / none) · exact `iss` (checked before the
 *   signature so a token of another provider says "issuer mismatch", not "kid not in JWKS") · signature with the
 *   key of `kid` from MCP_JWKS_URL (jose remote JWKS: cached, refetched on an unknown kid after a cooldown;
 *   unreachable = 503) · `aud` contains MCP_AUDIENCE · `exp` / `nbf` with MCP_CLOCK_SKEW_SEC · non-empty `sub` ·
 *   access-token shape (`scope` and `azp` present: an ID token has neither) · MCP_REQUIRED_SCOPE in `scope` (403).
 */
import { createRemoteJWKSet, decodeJwt, decodeProtectedHeader, errors as joseErrors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import type { AuthInfo, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { adminGroupName, isAdmin, userGroupName, type DashboardUser } from '../dashboard/authentik.js';
import type { McpConfig } from './config.js';

/** Per-request facts the tool registry fills in for the `[mcp]` access line (src/mcp/index.ts). */
export interface McpTrace {
  tool?: string;
  outcome?: 'ok' | 'error' | 'refused';
  code?: string;
}

export interface McpAuthExtra {
  user: DashboardUser;
  sub: string;
  trace: McpTrace;
  [key: string]: unknown;
}

/** A refused token: HTTP status, OAuth error code (null = no token was presented), reason for the log. */
export class McpAuthError extends Error {
  constructor(
    readonly status: 401 | 403 | 503,
    readonly oauthError: 'invalid_token' | 'insufficient_scope' | 'temporarily_unavailable' | null,
    readonly reason: string,
    readonly who: string | null = null,
    /** false: `who` comes from a token whose signature was not (or could not be) verified: a claim, not an identity */
    readonly whoVerified = true,
  ) {
    super(reason);
    this.name = 'McpAuthError';
  }
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '');

/** Token claims → the dashboard's user shape (username = preferred_username, uid = sub). */
export function claimsToUser(p: JWTPayload): DashboardUser {
  const sub = str(p.sub);
  const username = str(p.preferred_username) || sub;
  const groups = Array.isArray(p.groups) ? (p.groups as unknown[]).filter((g): g is string => typeof g === 'string' && g.length > 0) : [];
  return { username, name: str(p.name) || username, email: str(p.email), groups, uid: sub };
}

/**
 * Group gate: DASHBOARD_USER_GROUP (when set) AND MCP_USER_GROUP (when set); members of DASHBOARD_ADMIN_GROUP
 * always pass (as in the dashboard). There is no null user here: the dashboard's "direct access = admin" never applies.
 * Returns the refusal reason, or null.
 */
export function groupRefusal(user: DashboardUser, mcpGroup: string): string | null {
  if (isAdmin(user)) return null;
  const dash = userGroupName();
  if (dash && !user.groups.includes(dash)) return `user not in group ${dash} (DASHBOARD_USER_GROUP)`;
  if (mcpGroup && !user.groups.includes(mcpGroup)) return `user not in group ${mcpGroup} (MCP_USER_GROUP)`;
  return null;
}

export function userIsAdmin(user: DashboardUser): boolean {
  return adminGroupName().length > 0 && isAdmin(user);
}

function audList(aud: unknown): string[] {
  if (typeof aud === 'string') return [aud];
  return Array.isArray(aud) ? aud.filter((a): a is string => typeof a === 'string') : [];
}

// eslint-disable-next-line no-control-regex
const short = (raw: string, n = 120): string => { const v = raw.replace(/[\u0000-\u001f\u007f]+/g, ' '); return v.length > n ? `${v.slice(0, n - 1)}…` : v; };

export interface TokenVerifierOptions {
  /** Key source override (tests); default: jose's remote JWKS of cfg.jwksUrl. */
  keys?: JWTVerifyGetKey;
  now?: () => number;
}

export interface McpTokenVerifier extends OAuthTokenVerifier {
  verifyAccessToken(token: string): Promise<AuthInfo>;
}

/** The SDK's OAuthTokenVerifier over a local JWT check (no introspection round trip). */
export function createTokenVerifier(cfg: McpConfig, opts: TokenVerifierOptions = {}): McpTokenVerifier {
  const now = opts.now ?? Date.now;
  const remote = opts.keys ?? createRemoteJWKSet(new URL(cfg.jwksUrl), {
    timeoutDuration: 5_000,
    cooldownDuration: 30_000,
    cacheMaxAge: 10 * 60_000,
  });
  // Key lookup: an unknown kid is the token's fault (401); a JWKS that cannot be read is ours (503)
  const keys: JWTVerifyGetKey = async (header, input) => {
    try {
      return await remote(header, input);
    } catch (e) {
      const code = (e as { code?: unknown })?.code;
      if (code === 'ERR_JWKS_NO_MATCHING_KEY') throw new McpAuthError(401, 'invalid_token', `kid ${header.kid ? `"${short(String(header.kid), 80)}"` : '(none)'} not in JWKS (${header.alg})`);
      if (code === 'ERR_JWKS_MULTIPLE_MATCHING_KEYS') throw new McpAuthError(401, 'invalid_token', 'token has no kid and several JWKS keys match');
      const why = e instanceof Error ? e.message : String(e);
      throw new McpAuthError(503, 'temporarily_unavailable', `JWKS unreachable at ${cfg.jwksUrl}: ${short(why, 200)}`);
    }
  };
  const algs = new Set(cfg.allowedAlgs);
  const resource = new URL(cfg.resourceUrl);

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const parts = token.split('.');
      if (parts.length === 5) throw new McpAuthError(401, 'invalid_token', 'encrypted token (JWE) not supported');
      if (parts.length !== 3 || parts.some(p => !/^[A-Za-z0-9_-]*$/.test(p))) throw new McpAuthError(401, 'invalid_token', `not a compact JWS (${parts.length} part${parts.length === 1 ? '' : 's'}; an opaque token? the provider must issue JWT access tokens)`);
      let alg = '';
      let unverified: JWTPayload;
      try {
        alg = str(decodeProtectedHeader(token).alg);
        unverified = decodeJwt(token);
      } catch {
        throw new McpAuthError(401, 'invalid_token', 'malformed JWT header or payload');
      }
      const who = str(unverified.preferred_username) || str(unverified.sub) || null;
      if (!algs.has(alg)) {
        const hint = /^HS/.test(alg) ? ': select a signing key in the provider (HS256 = signed with the client secret)' : '';
        throw new McpAuthError(401, 'invalid_token', `alg ${short(alg, 20) || '(none)'} not allowed (allowed: ${[...algs].join(', ')})${hint}`, who, false);
      }
      const iss = str(unverified.iss);
      if (iss !== cfg.issuer) {
        throw new McpAuthError(401, 'invalid_token', `issuer mismatch: got "${short(iss)}" expected "${short(cfg.issuer)}"${iss.replace(/\/$/, '') === cfg.issuer.replace(/\/$/, '') ? ' (trailing slash differs)' : ''}`, who, false);
      }
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(token, keys, {
          algorithms: [...algs],
          issuer: cfg.issuer,
          audience: cfg.audience,
          clockTolerance: cfg.clockSkewSec,
          requiredClaims: ['exp', 'sub'],
          currentDate: new Date(now()),
        }));
      } catch (e) {
        if (e instanceof McpAuthError) throw new McpAuthError(e.status, e.oauthError, e.reason, who, false);
        // jose checks the claims only after the signature: an expired / wrong-aud token is still authentic
        const signed = e instanceof joseErrors.JWTExpired || e instanceof joseErrors.JWTClaimValidationFailed;
        throw new McpAuthError(401, 'invalid_token', joseReason(e, unverified, cfg, now()), who, signed);
      }
      const sub = str(payload.sub);
      if (!sub) throw new McpAuthError(401, 'invalid_token', 'empty sub', who);
      if (typeof payload.scope !== 'string' || !str(payload.azp)) {
        throw new McpAuthError(401, 'invalid_token', `not an access token (no ${typeof payload.scope !== 'string' ? 'scope' : ''}${typeof payload.scope !== 'string' && !str(payload.azp) ? ' / ' : ''}${!str(payload.azp) ? 'azp' : ''} claim): an ID token was sent?`, who);
      }
      const scopes = payload.scope.split(' ').filter(Boolean);
      if (cfg.requiredScope && !scopes.includes(cfg.requiredScope)) {
        throw new McpAuthError(403, 'insufficient_scope', `missing scope ${cfg.requiredScope} (token has: ${short(scopes.join(' ') || 'none', 200)})`, who);
      }
      const user = claimsToUser(payload);
      const extra: McpAuthExtra = { user, sub, trace: {} };
      return {
        token,
        clientId: str(payload.azp),
        scopes,
        expiresAt: Number(payload.exp),
        resource,
        resourceMetadataUrl: cfg.resourceMetadataUrl,
        extra,
      };
    },
  };
}

/** A jose verification error → the reason for the log. */
function joseReason(e: unknown, p: JWTPayload, cfg: McpConfig, nowMs: number): string {
  const nowSec = Math.floor(nowMs / 1000);
  if (e instanceof joseErrors.JWTExpired) {
    const exp = Number(p.exp);
    return Number.isFinite(exp) ? `expired ${nowSec - exp}s ago (clock skew allowed ${cfg.clockSkewSec}s)` : 'expired';
  }
  if (e instanceof joseErrors.JWTClaimValidationFailed) {
    if (e.claim === 'aud') return `aud mismatch: got ${short(JSON.stringify(audList(p.aud)), 200)} expected "${short(cfg.audience)}" (the client id must equal MCP_AUDIENCE / MCP_RESOURCE_URL)`;
    if (e.claim === 'nbf') return `not yet valid: nbf is ${Number(p.nbf) - nowSec}s in the future`;
    if (e.claim === 'iss') return `issuer mismatch: got "${short(str(p.iss))}" expected "${short(cfg.issuer)}"`;
    return `claim ${e.claim} invalid: ${e.reason}`;
  }
  if (e instanceof joseErrors.JWSSignatureVerificationFailed) return 'signature verification failed';
  if (e instanceof joseErrors.JOSEAlgNotAllowed) return 'alg not allowed';
  if (e instanceof joseErrors.JWTInvalid || e instanceof joseErrors.JWSInvalid) return `malformed token: ${e.message}`;
  return `token rejected: ${e instanceof Error ? e.message : String(e)}`;
}

/** `WWW-Authenticate` of a 401 / 403 (resource_metadata always from MCP_RESOURCE_URL). */
export function wwwAuthenticate(cfg: McpConfig, error: 'invalid_token' | 'insufficient_scope' | null): string {
  let v = `Bearer resource_metadata="${cfg.resourceMetadataUrl}"`;
  if (cfg.requiredScope) v += `, scope="${cfg.requiredScope}"`;
  if (error) v += `, error="${error}"`;
  return v;
}
