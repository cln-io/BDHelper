/**
 * MCP endpoint settings (POST /mcp, OAuth bearer tokens from a dedicated Authentik provider).
 *
 * Read once at startup. MCP_ENABLED=false (the default) mounts nothing: /mcp and the metadata documents answer
 * the server's ordinary 404. MCP_ENABLED=true with an invalid or incomplete configuration does NOT crash the
 * service: one startup error line names every problem and /mcp (and the metadata documents) answer 503.
 *
 * The token issuer and the JWKS URL are separate, explicit settings: a provider's tokens carry its own issuer
 * (per-provider by default in Authentik), which is not the issuer of the website login.
 */
import { getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/server';
import { consoleLinkConfig, type ConsoleLinkConfig } from '../services/console-links.js';
import { DENY_PATTERN } from '../actions/response.js';

/** Asymmetric JWS algorithms only: HS* (signed with the client secret) and `none` are never accepted. */
export const ASYMMETRIC_ALGS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'] as const;
export const DEFAULT_ALGS = ['RS256', 'ES256'];
export const DEFAULT_REQUIRED_SCOPE = 'bdhelper-mcp';
/** The scopes the provider is set up with (docs/mcp.md), advertised in the protected-resource metadata. */
export const STANDARD_SCOPES = ['openid', 'email', 'profile', 'offline_access'];

export interface McpConfig {
  enabled: boolean;
  /** Problems found (MCP_ENABLED=true only); non-empty = /mcp answers 503. */
  errors: string[];
  /** Public URL of the endpoint (the token's audience by default), e.g. https://bdhelper.example.com/mcp */
  resourceUrl: string;
  /** Exact `iss` the tokens must carry (trailing slash included). */
  issuer: string;
  jwksUrl: string;
  audience: string;
  /** Empty = no scope required. */
  requiredScope: string;
  allowedAlgs: string[];
  clockSkewSec: number;
  /** Optional extra group (narrows DASHBOARD_USER_GROUP; admins always pass). */
  userGroup: string;
  /** Full origins (https://chat.example.com) or bare host names; an absent Origin always passes. */
  allowedOrigins: string[];
  /** Host names accepted besides the host of MCP_RESOURCE_URL (an internal service name LiteLLM calls). */
  allowedHosts: string[];
  /** Requests per user (token `sub`) per minute; 0 = off. */
  rateLimitPerMin: number;
  /** JSON body limit of POST /mcp. */
  bodyLimit: string;
  /** bodyLimit in bytes: the same limit for the JSON parser and the SDK's own body reader. */
  bodyLimitBytes: number;
  /** Wall-clock limit of one tool call (below Traefik's 60 s entrypoint readTimeout). */
  toolTimeoutMs: number;
  /** RFC 9728 metadata URL built from MCP_RESOURCE_URL (never from the request's Host). */
  resourceMetadataUrl: string;
  /** Path of MCP_RESOURCE_URL ("/mcp"): the metadata document is also served under it. */
  resourcePath: string;
  /** Origin of MCP_RESOURCE_URL: dashboard links in tool results. */
  publicOrigin: string;
  /** BITDEFENDER_BASE_URL + CONSOLE_INCIDENT_URL / CONSOLE_HOST_URL: the console incident and host links (consoleUrl) in tool results. */
  consoleLinks: ConsoleLinkConfig;
  /** MCP_INCLUDE_ORGANIZATION_INCIDENTS: whether list_incidents without a `type` (and no host) also lists organization (XDR) incidents. */
  includeOrganizationIncidents: boolean;
  /** Why MCP_INCLUDE_ORGANIZATION_INCIDENTS was not understood (one startup warning; the default applies), else null. */
  includeOrganizationIncidentsProblem: string | null;
  /** Live Search (osquery SQL run ON endpoints): off unless MCP_LIVE_SEARCH_ENABLED=true; see liveSearchSettings. */
  liveSearch: LiveSearchSettings;
  /** MCP_COMPANION_*_SERVER / MCP_PROMPT_COMPANION_HINTS: how the workflow prompts name the other MCP servers. */
  companions: CompanionSettings;
  /** Write-back proposals (notes, incident updates) confirmed on the dashboard: off unless MCP_WRITE_ACTIONS_ENABLED=true. */
  writeActions: WriteActionSettings;
}

/**
 * The other MCP servers the chat client may also have (threat intelligence such as MISP, log search such as Splunk).
 * bdhelper never calls them: the workflow prompts (src/mcp/prompts.ts) only tell the model to use them when present.
 * Operator text that lands in a prompt: control characters and newlines are stripped, the length is capped, and a
 * problem message never repeats the value.
 */
export interface CompanionSettings {
  /** MCP_COMPANION_MISP_SERVER: the threat-intel server's name as the client shows it; '' = generic wording; null = "none" (not connected). */
  misp: string | null;
  /** MCP_COMPANION_SPLUNK_SERVER: the log-search server's name; '' = generic wording; null = "none". */
  splunk: string | null;
  /** MCP_PROMPT_COMPANION_HINTS: one line of extra guidance appended to the workflow prompts ('' = none). */
  hints: string;
  /** Settings that were not understood or were shortened (startup warnings; never the value itself). */
  problems: string[];
}

export const COMPANION_NAME_MAX = 64;
export const COMPANION_HINTS_MAX = 500;
const COMPANION_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._:\/-]*$/;

/** Control characters (newlines included) → one space; runs of spaces collapsed (unless collapse is false); trimmed. */
export function oneLine(v: string, collapse = true): string {
  // eslint-disable-next-line no-control-regex
  const s = v.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ');
  return (collapse ? s.replace(/ {2,}/g, ' ') : s).trim();
}

/** The companion settings. A name that is not understood falls back to the generic wording (one warning, no echo). */
export function companionSettings(env: NodeJS.ProcessEnv): CompanionSettings {
  const problems: string[] = [];
  const name = (key: string): string | null => {
    const v = oneLine(env[key] ?? '');
    if (!v) return '';
    if (v.toLowerCase() === 'none') return null;
    if (v.length > COMPANION_NAME_MAX || !COMPANION_NAME.test(v)) {
      problems.push(`${key} is not a server name (letters, digits, space . _ : / -, at most ${COMPANION_NAME_MAX} characters): the generic wording applies`);
      return '';
    }
    return v;
  };
  let hints = oneLine(env.MCP_PROMPT_COMPANION_HINTS ?? '');
  if (hints.length > COMPANION_HINTS_MAX) {
    problems.push(`MCP_PROMPT_COMPANION_HINTS is longer than ${COMPANION_HINTS_MAX} characters: it was shortened`);
    hints = hints.slice(0, COMPANION_HINTS_MAX).trim();
  }
  return { misp: name('MCP_COMPANION_MISP_SERVER'), splunk: name('MCP_COMPANION_SPLUNK_SERVER'), hints, problems };
}

/**
 * Write-back from MCP (src/actions): the tools only PROPOSE (a pending action in the dashboard database); a person
 * approves it on the dashboard, which performs the console write. Off by default: the propose tools are then not
 * registered and the dashboard's actions API answers `disabled`.
 */
export interface WriteActionSettings {
  /** MCP_WRITE_ACTIONS_ENABLED: exactly "true" (any case) turns it on; anything else keeps it off. */
  enabled: boolean;
  /** MCP_WRITE_ACTIONS_TTL_MIN: minutes a proposal can be approved (5-1440, default 30). */
  ttlMin: number;
  /** MCP_WRITE_ACTIONS_MAX_PENDING: pending proposals per user at one time (1-100, default 10). */
  maxPending: number;
  /** MCP_WRITE_ACTIONS_MAX_PER_HOUR: proposals per user per hour (1-500, default 20). */
  maxPerHour: number;
  /**
   * MCP_WRITE_ACTIONS_RETENTION_DAYS: days a decided action (done / failed / unknown / rejected / expired) stays in
   * the pending_actions table (0-3650, default 31 = the storage retention; 0 = keep forever). The audit events stay.
   */
  retentionDays: number;
  /**
   * MCP_RESPONSE_ACTIONS_ENABLED: exactly "true" (any case) AND MCP_WRITE_ACTIONS_ENABLED=true register
   * propose_response_action (isolate / restore a host, kill a process, quarantine or blocklist a file; administrators
   * only). Off by default; checked again at approval.
   */
  responseActions: boolean;
  /** MCP_RESPONSE_ACTIONS_MAX_PENDING: pending response-action proposals per administrator (1-10, default 2). */
  responseMaxPending: number;
  /** MCP_RESPONSE_ACTIONS_MAX_PER_HOUR: response-action proposals per administrator per hour (1-50, default 3). */
  responseMaxPerHour: number;
  /**
   * MCP_RESPONSE_ISOLATE_DENY_HOSTS: hosts that are never isolated through MCP (comma / space separated globs over
   * the host name, its short name and FQDN, case-insensitive; only letters, digits, . _ - and the wildcards * ?).
   * Checked at proposal and again at approval. One entry that is not understood = every isolation is refused ("*"),
   * never a silently shorter list.
   */
  isolateDenyHosts: string[];
  /** Settings that were not understood (startup warnings; the safe default applies). */
  problems: string[];
}

export const WRITE_ACTIONS_DEFAULT_TTL_MIN = 30;
export const WRITE_ACTIONS_DEFAULT_MAX_PENDING = 10;
export const WRITE_ACTIONS_DEFAULT_MAX_PER_HOUR = 20;
export const WRITE_ACTIONS_DEFAULT_RETENTION_DAYS = 31;
export const RESPONSE_ACTIONS_DEFAULT_MAX_PENDING = 2;
export const RESPONSE_ACTIONS_DEFAULT_MAX_PER_HOUR = 3;

/** The write-back settings. A value that is not understood never turns anything on and never widens a limit. */
export function writeActionSettings(env: NodeJS.ProcessEnv): WriteActionSettings {
  const problems: string[] = [];
  const raw = (env.MCP_WRITE_ACTIONS_ENABLED ?? '').trim().toLowerCase();
  if (raw !== '' && raw !== 'true' && raw !== 'false') {
    problems.push(`MCP_WRITE_ACTIONS_ENABLED="${raw.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not true or false: write actions stay off`);
  }
  const rawResponse = (env.MCP_RESPONSE_ACTIONS_ENABLED ?? '').trim().toLowerCase();
  if (rawResponse !== '' && rawResponse !== 'true' && rawResponse !== 'false') {
    problems.push(`MCP_RESPONSE_ACTIONS_ENABLED="${rawResponse.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not true or false: response actions stay off`);
  }
  if (rawResponse === 'true' && raw !== 'true') problems.push('MCP_RESPONSE_ACTIONS_ENABLED=true has no effect without MCP_WRITE_ACTIONS_ENABLED=true: response actions stay off');
  const int = (name: string, def: number, min: number, max: number): number => {
    const v = (env[name] ?? '').trim();
    if (!v) return def;
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max) {
      problems.push(`${name}="${v.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not an integer between ${min} and ${max}: the default ${def} applies`);
      return def;
    }
    return n;
  };
  return {
    enabled: raw === 'true',
    ttlMin: int('MCP_WRITE_ACTIONS_TTL_MIN', WRITE_ACTIONS_DEFAULT_TTL_MIN, 5, 1440),
    maxPending: int('MCP_WRITE_ACTIONS_MAX_PENDING', WRITE_ACTIONS_DEFAULT_MAX_PENDING, 1, 100),
    maxPerHour: int('MCP_WRITE_ACTIONS_MAX_PER_HOUR', WRITE_ACTIONS_DEFAULT_MAX_PER_HOUR, 1, 500),
    retentionDays: int('MCP_WRITE_ACTIONS_RETENTION_DAYS', WRITE_ACTIONS_DEFAULT_RETENTION_DAYS, 0, 3650),
    // Both flags, or nothing: a response action is a write action
    responseActions: raw === 'true' && rawResponse === 'true',
    responseMaxPending: int('MCP_RESPONSE_ACTIONS_MAX_PENDING', RESPONSE_ACTIONS_DEFAULT_MAX_PENDING, 1, 10),
    responseMaxPerHour: int('MCP_RESPONSE_ACTIONS_MAX_PER_HOUR', RESPONSE_ACTIONS_DEFAULT_MAX_PER_HOUR, 1, 50),
    isolateDenyHosts: isolateDenyHosts(env.MCP_RESPONSE_ISOLATE_DENY_HOSTS, problems),
    problems,
  };
}

/** MCP_RESPONSE_ISOLATE_DENY_HOSTS → the globs; an entry that is not understood = ['*'] (fail closed) and one problem line. */
function isolateDenyHosts(raw: string | undefined, problems: string[]): string[] {
  const parts = (raw ?? '').split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  const bad = parts.filter(p => !DENY_PATTERN.test(p));
  if (bad.length) {
    problems.push(`MCP_RESPONSE_ISOLATE_DENY_HOSTS has ${bad.length} entr${bad.length === 1 ? 'y' : 'ies'} that ${bad.length === 1 ? 'is' : 'are'} not a host glob (letters, digits, . _ - * ? only): every isolation through MCP is refused until it is fixed`);
    return ['*'];
  }
  return parts;
}

/**
 * Live Search is the one MCP feature that acts on endpoints (each targeted endpoint runs the SQL). Off by default:
 * its tools (run_live_query, get_live_query_results, list_live_queries) are then not registered at all.
 */
export interface LiveSearchSettings {
  /** MCP_LIVE_SEARCH_ENABLED: exactly "true" (any case) turns it on; anything else keeps it off. */
  enabled: boolean;
  /** MCP_LIVE_SEARCH_MAX_ENDPOINTS: endpoints one run may target (1-50, default 5). Never "all endpoints". */
  maxEndpoints: number;
  /** MCP_LIVE_SEARCH_MAX_RUNS: runs per user per 10 minutes (1-100, default 5), on top of MCP_RATE_LIMIT_PER_MIN. */
  maxRunsPer10Min: number;
  /** Settings that were not understood (startup warnings; the safe default applies). */
  problems: string[];
}

export const LIVE_SEARCH_DEFAULT_MAX_ENDPOINTS = 5;
export const LIVE_SEARCH_DEFAULT_MAX_RUNS = 5;

/** The Live Search settings. A value that is not understood never turns anything on and never widens a limit. */
export function liveSearchSettings(env: NodeJS.ProcessEnv): LiveSearchSettings {
  const problems: string[] = [];
  const raw = (env.MCP_LIVE_SEARCH_ENABLED ?? '').trim().toLowerCase();
  if (raw !== '' && raw !== 'true' && raw !== 'false') {
    problems.push(`MCP_LIVE_SEARCH_ENABLED="${raw.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not true or false: Live Search stays off`);
  }
  const int = (name: string, def: number, max: number): number => {
    const v = (env[name] ?? '').trim();
    if (!v) return def;
    const n = Number(v);
    if (!Number.isInteger(n) || n < 1 || n > max) {
      problems.push(`${name}="${v.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not an integer between 1 and ${max}: the default ${def} applies`);
      return def;
    }
    return n;
  };
  return {
    enabled: raw === 'true',
    maxEndpoints: int('MCP_LIVE_SEARCH_MAX_ENDPOINTS', LIVE_SEARCH_DEFAULT_MAX_ENDPOINTS, 50),
    maxRunsPer10Min: int('MCP_LIVE_SEARCH_MAX_RUNS', LIVE_SEARCH_DEFAULT_MAX_RUNS, 100),
    problems,
  };
}

/** MCP_INCLUDE_ORGANIZATION_INCIDENTS: true / false (any case); unset or empty = false; anything else = false plus a warning. */
export function organizationIncidentsSetting(env: NodeJS.ProcessEnv): { value: boolean; problem: string | null } {
  const raw = (env.MCP_INCLUDE_ORGANIZATION_INCIDENTS ?? '').trim().toLowerCase();
  if (raw === '' || raw === 'false') return { value: false, problem: null };
  if (raw === 'true') return { value: true, problem: null };
  return { value: false, problem: `MCP_INCLUDE_ORGANIZATION_INCIDENTS="${raw.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not true or false: organization incidents stay excluded by default` };
}

const list = (v: string | undefined): string[] => (v ?? '').split(',').map(s => s.trim()).filter(Boolean);

function intSetting(env: NodeJS.ProcessEnv, name: string, def: number, min: number, max: number, errors: string[]): number {
  const raw = (env[name] ?? '').trim();
  if (!raw) return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    errors.push(`${name}="${raw}" is not an integer between ${min} and ${max}`);
    return def;
  }
  return n;
}

function absoluteUrl(env: NodeJS.ProcessEnv, name: string, errors: string[], opts: { required: boolean }): URL | null {
  const raw = (env[name] ?? '').trim();
  if (!raw) {
    if (opts.required) errors.push(`${name} is not set`);
    return null;
  }
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('not http(s)');
    if (u.hash || u.search) throw new Error('no query or fragment allowed');
    return u;
  } catch (e) {
    errors.push(`${name}="${raw}" is not an absolute http(s) URL (${e instanceof Error ? e.message : String(e)})`);
    return null;
  }
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

/** "512kb" / "1mb" / "2048" (bytes) → bytes, else null. */
export function parseByteSize(v: string): number | null {
  const m = /^(\d+)\s*(b|kb|mb)?$/.exec(v.trim().toLowerCase());
  if (!m) return null;
  const n = Number(m[1]);
  return m[2] === 'mb' ? n * 1024 * 1024 : m[2] === 'kb' ? n * 1024 : n;
}

export function mcpEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.MCP_ENABLED ?? '').trim().toLowerCase() === 'true';
}

export function readMcpConfig(env: NodeJS.ProcessEnv = process.env): McpConfig {
  const errors: string[] = [];
  const enabled = mcpEnabled(env);
  const resource = absoluteUrl(env, 'MCP_RESOURCE_URL', errors, { required: true });
  const jwks = absoluteUrl(env, 'MCP_JWKS_URL', errors, { required: true });
  const issuer = (env.MCP_ISSUER ?? '').trim();
  if (!issuer) errors.push('MCP_ISSUER is not set (the exact `iss` of the provider\'s tokens, e.g. https://auth.example.com/application/o/bdhelper-mcp/)');
  const resourceUrl = resource ? resource.href.replace(/\/$/, resource.pathname === '/' ? '/' : '') : '';
  const audience = (env.MCP_AUDIENCE ?? '').trim() || resourceUrl;
  const requiredScope = env.MCP_REQUIRED_SCOPE === undefined ? DEFAULT_REQUIRED_SCOPE : env.MCP_REQUIRED_SCOPE.trim();
  if (/\s/.test(requiredScope)) errors.push(`MCP_REQUIRED_SCOPE="${requiredScope}" must be one scope name`);
  const algs = list(env.MCP_ALLOWED_ALGS);
  const allowedAlgs = algs.length ? algs : [...DEFAULT_ALGS];
  const bad = allowedAlgs.filter(a => !(ASYMMETRIC_ALGS as readonly string[]).includes(a));
  if (bad.length) errors.push(`MCP_ALLOWED_ALGS has ${bad.join(', ')}: only asymmetric algorithms are allowed (${ASYMMETRIC_ALGS.join(', ')}); select a signing key in the provider instead of HS256`);
  const clockSkewSec = intSetting(env, 'MCP_CLOCK_SKEW_SEC', 30, 0, 300, errors);
  const rateLimitPerMin = intSetting(env, 'MCP_RATE_LIMIT_PER_MIN', 120, 0, 100_000, errors);
  const toolTimeoutMs = intSetting(env, 'MCP_TOOL_TIMEOUT_MS', 45_000, 1_000, 600_000, errors);
  const bodyLimit = (env.MCP_BODY_LIMIT ?? '').trim().toLowerCase() || '512kb';
  const bodyLimitBytes = parseByteSize(bodyLimit);
  if (bodyLimitBytes === null || bodyLimitBytes < 1024 || bodyLimitBytes > 16 * 1024 * 1024) {
    errors.push(`MCP_BODY_LIMIT="${bodyLimit}" is not a size between 1kb and 16mb (e.g. 512kb, 1mb)`);
  }
  // Signing keys decide who gets in: fetched over TLS (plain http only to this machine, for tests and sidecars)
  if (jwks && jwks.protocol === 'http:' && !LOOPBACK.has(jwks.hostname)) {
    errors.push(`MCP_JWKS_URL="${jwks.href}" must be https (whoever can alter the key list can mint accepted tokens)`);
  }
  const allowedOrigins = list(env.MCP_ALLOWED_ORIGINS);
  for (const o of allowedOrigins) {
    if (o.includes('://')) {
      try { new URL(o); } catch { errors.push(`MCP_ALLOWED_ORIGINS entry "${o}" is not a valid origin`); }
    }
  }
  const allowedHosts = list(env.MCP_ALLOWED_HOSTS).map(h => h.toLowerCase());
  const orgIncidents = organizationIncidentsSetting(env);
  return {
    enabled,
    errors: enabled ? errors : [],
    resourceUrl,
    issuer,
    jwksUrl: jwks ? jwks.href : '',
    audience,
    requiredScope,
    allowedAlgs,
    clockSkewSec,
    userGroup: (env.MCP_USER_GROUP ?? '').trim(),
    allowedOrigins,
    allowedHosts,
    rateLimitPerMin,
    bodyLimit,
    bodyLimitBytes: bodyLimitBytes ?? 512 * 1024,
    toolTimeoutMs,
    resourceMetadataUrl: resource ? getOAuthProtectedResourceMetadataUrl(new URL(resourceUrl)) : '',
    resourcePath: resource ? resource.pathname.replace(/\/$/, '') : '',
    publicOrigin: resource ? resource.origin : '',
    consoleLinks: consoleLinkConfig(env),
    includeOrganizationIncidents: orgIncidents.value,
    includeOrganizationIncidentsProblem: orgIncidents.problem,
    liveSearch: liveSearchSettings(env),
    companions: companionSettings(env),
    writeActions: writeActionSettings(env),
  };
}
