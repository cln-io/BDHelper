import https from 'https';
import crypto from 'crypto';
import {
  RPCRequest,
  RPCResponse,
  RemoteSessionAuth,
  EndpointDetails,
  BitdefenderConfig,
  SessionData,
  SessionExpiredError,
  HARRequestResponse,
  TaskFilter,
  TaskListResponse,
  QuarantineRetrievalResponse,
  QuarantineFileValidationResponse,
  DebugConfig,
  RPCException,
  isRPCExceptionResponse,
  RPCExceptionResponse,
  AuthenticatedUser,
  SessionProbeState,
  SessionProfile,
  ActivityFilter,
  ActivityListResult,
  ConsoleCallOptions,
  GzTagListResult,
  GzTagRecord
} from '../types/index.js';
import {
  assertCustomTag, assertWritablePayload, checkTagName, CUSTOM_TAG_TYPE, TAG_DESCRIPTION_MAX, TagPayloadGuardError,
  type AssignTagsPayload, type UnassignTagsPayload
} from '../tags/payload.js';
import { Redactor } from '../diagnostics/redact.js';
import { errorLog } from '../errorlog/recorder.js';
import {
  fp8, loginLogVerbose, describeCookiesSent, describeSetCookie, describeHeaders, keyBits, describeCiphertext,
  describeEncryptionInput, describeUsername, describePassword, describePayloadFlags, meaningOf, describeJar
} from './login-log.js';

export { RPCException, SessionExpiredError };

const SYSTEM_PATH = '/webservice/CCORE/system';
/** Remote-shell stream ids ("<socket id>-<uuid>", 57 characters in the capture). */
export const STREAM_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
/** exceptionType of a Logs.readRecords result set the console finds too large ("Query result exceeds maximum limit"). */
export const LOGS_LIMIT_EXCEPTION = 'LogsQueryResultExceedsLimitException';

export function isLogsLimitExceeded(e: unknown): boolean {
  const t = e && typeof e === 'object' ? (e as { exceptionType?: unknown }).exceptionType : undefined;
  return typeof t === 'string' && t.includes(LOGS_LIMIT_EXCEPTION);
}
/** exceptionType of the normal "password accepted, 2FA pending" answer of authenticate (and of a getUserInfo probe then). */
export const TWO_FACTOR_PENDING_EXCEPTION = 'WaitingForTwoFactorAuthenticationConfirmation';

/**
 * Is `exceptionType` one the caller marked as expected? Exact name, with or without a namespace
 * ("Exceptions\\X" matches "X"); never a substring, so a different exception of the same RPC stays an error.
 */
export function isExpectedException(exceptionType: string | undefined, expected: readonly string[] | undefined): boolean {
  if (!exceptionType || !expected || expected.length === 0) return false;
  const bare = exceptionType.split('\\').pop() ?? exceptionType;
  return expected.some(x => x === exceptionType || x === bare);
}
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0';
// RPCs whose request bodies carry credentials or one-time codes: never logged, not even with DEBUG_LOG_BODIES
const SECRET_RPC_METHODS = new Set(['authenticate', 'submitTwoFactorCode']);
// RPCs whose bodies (request and response) are never logged: only status + byte length
const NO_BODY_LOG_RPC_METHODS = new Set(['authenticate', 'submitTwoFactorCode', 'getAuthenticationKey', 'getUserInfo']);
// Keys whose values are replaced by <redacted:len=N> at any depth before serialising a log entry
const SECRET_KEY_PATTERN = /csrfToken|password|cookie|authorization|totp|mfaSeed|seed/i;
// Belt-and-braces pass over the final string; tolerates escaped quotes (\"csrfToken\":\"...\")
const CSRF_TEXT_PATTERN = /(\\?"?csrfToken\\?"?\s*[:=]\s*\\?"?)[^&\s"\\,}]+/gi;
export type HttpLogPhase = 'request' | 'response' | 'error' | 'session';

const LOG_LEVEL_ORDER: ReadonlyArray<NonNullable<DebugConfig['logLevel']>> = ['none', 'error', 'info', 'debug', 'trace'];
const HTTP_PHASE_LEVEL: Record<HttpLogPhase, NonNullable<DebugConfig['logLevel']>> = {
  request: 'debug', response: 'debug', session: 'info', error: 'error'
};

/** Does `[EDR-HTTP] <phase>` print at LOG_LEVEL `level`? (request/response: debug+, session: info+, error: error+) */
export function httpPhaseLogged(level: DebugConfig['logLevel'] | undefined, phase: HttpLogPhase): boolean {
  const known = LOG_LEVEL_ORDER.indexOf(level ?? 'info');
  const current = known < 0 ? LOG_LEVEL_ORDER.indexOf('info') : known; // unknown LOG_LEVEL values act as info
  return current > 0 && current >= LOG_LEVEL_ORDER.indexOf(HTTP_PHASE_LEVEL[phase]);
}

/** One RPC of the last login, for diagnostics: shapes and fingerprints only, never values. */
export interface LoginTraceStep {
  rpc: string;
  httpStatus: number | null;
  /** sha256(PHPSESSID)[:8] sent with the request / set by its response (null = none). */
  sessionIdSent: string | null;
  sessionIdSet: string | null;
  resultType: 'null' | 'boolean' | 'object' | 'array' | 'string' | 'number' | 'undefined' | 'exception' | 'error';
  resultKeys: string[] | null;
  /** Redacted JSON of the result, 300 chars. */
  resultExcerpt: string | null;
  /** Host the RPC was sent to (console host, or the SSO login front). */
  host?: string | null;
  /** Cookie NAMES sent with the request (values never). */
  cookiesSent?: string[] | null;
  /** Raw HTTP answer: content type, byte length, top-level JSON keys, redacted excerpt (300 chars). */
  contentType?: string | null;
  bytes?: number | null;
  bodyKeys?: string[] | null;
  bodyExcerpt?: string | null;
}

export interface LoginTrace {
  /** Mode of the attempt that was accepted (or the last one tried). */
  mode: 'encrypted' | 'plaintext';
  /** Modes tried in order (auto mode: encrypted first, plaintext fallback on an empty/null answer). */
  attempts?: Array<'encrypted' | 'plaintext'>;
  /** getSsoDomain answer; when it is another host the password step is done there (2fa_login HAR). */
  ssoDomain?: string | null;
  /** Raw getSsoDomain answer (type + 120 chars) so an unexpected shape is visible. */
  ssoDomainRaw?: string | null;
  loginHost?: string | null;
  /** The SSO host was unreachable from this process; the password step fell back to the console host. */
  ssoHostError?: string | null;
  /** sha256 of the PEM from getAuthenticationKey, first 8 hex (compare two runs). */
  keyFingerprint: string | null;
  /** authenticate carried the PHPSESSID that getAuthenticationKey left in the jar. */
  sessionCookieCarried: boolean | null;
  steps: LoginTraceStep[];
}

/** One raw console round trip as the login log sees it: shapes and fingerprints only. */
interface RoundTrip {
  rpc: string; status: number | null; sidSent: string | null; sidSet: string | null; cookiesSent?: string[]; host?: string;
  contentType?: string | null; bytes?: number; bodyKeys?: string[] | null; bodyExcerpt?: string | null;
  tid?: number; ms?: number;
  /** `lang, PHPSESSID(fp …)` */
  cookiesSentDesc?: string;
  /** One description per Set-Cookie header (name, fingerprint, attributes). */
  setCookieDesc?: string[];
  headersDesc?: string;
  /** Where an exception sat: the classic top-level envelope or inside `result` (SSO host). */
  envelope?: 'top-level' | 'result' | null;
  /** safeBody(body), 600 chars (redacted). */
  body600?: string;
}

/**
 * Console session material the app keeps across restarts (src/server/console-session-store.ts). The client reports
 * what the console issued; it never reads or writes files itself.
 */
export interface PersistedConsoleSession {
  /** Session cookies (PHPSESSID, GZ_AUTH_DOMAIN, lang, …) without deviceId. */
  cookies: Record<string, string>;
  cookieAttrs?: Record<string, { domain: string | null; path: string | null }>;
  csrfToken: string;
  loginAt: string;
  sessionTimeoutMinutes: number | null;
  loginMode: string | null;
  discoveredWsUrl?: string;
}

export interface ConsoleSessionPersistence {
  /** The console issued (or re-issued) the deviceId cookie; expiresAt from Max-Age / Expires. */
  deviceIssued(id: string, expiresAt: Date | null): void;
  /** The login failed while it carried the stored device id, or the console deleted the cookie. */
  deviceDropped(reason: string): void;
  /** The live session (after a login, a resume, a PHPSESSID rotation, activity). */
  sessionSaved(s: PersistedConsoleSession): void;
  /** The session is gone (expired, probe answered logged out, a new login starts). */
  sessionCleared(reason: string): void;
}

/** How the current session came to be (status surfaces): a login in this process, or resumed from the data volume. */
export interface SessionOrigin {
  via: 'login' | 'resumed';
  /** When the console login happened (for a resumed session: the original login, before the restart). */
  loginAt: string | null;
  resumedAt: string | null;
  deviceRemembered: boolean;
  /** The device id in use came from the data volume. */
  deviceStored: boolean;
}

export type ResumeResult = { ok: true; loginAt: string } | { ok: false; reason: string; network: boolean };

/** What the boot/app layer learns about each finished login (restart counter); returns extra summary-box lines. */
export type LoginOutcomeHook = (outcome: { ok: boolean; rejected: boolean; trigger: string; message: string | null }) => string[] | void;

/**
 * Why automatic logins are blocked: the console rejected the credentials, the account is locked, or the
 * cross-restart rejected-login guard skipped the boot login (no login is sent until an administrator retries the login).
 */
export type LoginBlockKind = 'rejected' | 'locked' | 'restart-guard';

/** Automatic logins are blocked after the console rejected the credentials, until an operator resets it. */
export class LoginBlockedError extends Error {
  readonly since: Date;
  readonly reason: string;
  readonly kind: LoginBlockKind;
  constructor(since: Date, reason: string, kind: LoginBlockKind = 'rejected') {
    super(kind === 'restart-guard'
      ? `Automatic login is held back since ${since.toISOString()}: ${reason}`
      : `Automatic login is blocked since ${since.toISOString()}: ${reason}. Fix the credentials/secrets, then have an administrator reset the block or restart the service.`);
    this.name = 'LoginBlockedError';
    this.since = since;
    this.reason = reason;
    this.kind = kind;
  }
}

/**
 * What a failed login was, as the client saw it. Attached (non-enumerable `loginFailure`) to every error a
 * login throws, so callers can tell a login failure from a failure of the request that needed the session.
 */
export interface LoginFailureInfo {
  /** The console rejected the credentials or the TOTP (isCredentialRejection). */
  rejected: boolean;
  /** The step that failed was submitTwoFactorCode. */
  twoFactor: boolean;
  locked: boolean;
  captcha: boolean;
  zone: boolean;
}

/** A login failed for a reason other than a typed console exception; `cause` is the original error. */
export class ConsoleLoginError extends Error {
  constructor(message: string, cause: unknown) {
    super(message, { cause });
    this.name = 'ConsoleLoginError';
  }
}

/** The console answered something that is not JSON (an HTML error page, a proxy page, a truncated body). */
export class ConsoleResponseError extends Error {
  readonly rpc: string;
  readonly httpStatus: number;
  constructor(rpc: string, httpStatus: number) {
    super(`Non-JSON response from ${rpc} (HTTP ${httpStatus})`);
    this.name = 'ConsoleResponseError';
    this.rpc = rpc;
    this.httpStatus = httpStatus;
  }
}

/** The console rejected the credentials or the TOTP (as opposed to a network error or an empty answer). */
export function isCredentialRejection(err: unknown): boolean {
  if (!(err instanceof RPCException)) return false;
  const t = `${err.exceptionType ?? ''} ${err.rpcMessage ?? ''}`;
  return /AuthenticationFailed|InvalidCredentials|BadCredentials|WrongPassword|InvalidPassword|TwoFactor\w*(Invalid|Failed|Wrong|Mismatch)|InvalidTwoFactor|AccountLock|Lockdown|UserBlocked/i.test(t);
}

/**
 * getAvailabilityZones reports failedLoginAttemptsExceeded for the account's zone: the console locked it. No
 * authenticate is sent; the in-process breaker engages, but the cross-restart rejection counter does not count it.
 */
export class AccountLockedError extends Error {
  readonly zone: string | null;
  constructor(zone: string | null) {
    super(`Account locked: the console reports failed login attempts exceeded for this account${zone ? ` (zone "${zone}")` : ''}; unlock it in GravityZone, then have an administrator retry the login or restart the service`);
    this.name = 'AccountLockedError';
    this.zone = zone;
  }
}

/** getAvailabilityZones answered no usable zone (empty, no zone for the console host, SAML hand-off): no authenticate sent. */
export class LoginZoneError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LoginZoneError';
  }
}

/** A zone from SecurityManager.getAvailabilityZones (2fa_login HAR #64). */
export interface AvailabilityZone {
  metadataUrl?: string;
  type?: number;
  name?: string;
  url?: string;
  failedLoginAttemptsExceeded?: boolean;
  [key: string]: unknown;
}

export class CaptchaRequiredError extends Error {
  constructor() {
    super('Captcha required: getLoginFormCaptcha returned a challenge (too many failed logins?). Log in once in a browser or wait for it to clear.');
    this.name = 'CaptchaRequiredError';
  }
}

/** Thrown when the console credentials are not configured (server boots anyway so /setup/ can guide the admin). */
export class ConsoleNotConfiguredError extends Error {
  readonly missing: string[];
  constructor(missing: string[]) {
    super(`Console not configured: set ${missing.join(', ')}`);
    this.name = 'ConsoleNotConfiguredError';
    this.missing = missing;
  }
}

/** A tag write the console answered without {success:true} (the captures only ever show success:true). */
export class TagWriteRejectedError extends Error {
  readonly rpc: string;
  constructor(rpc: string, result: unknown) {
    const shape = result === null || result === undefined ? String(result) : typeof result === 'object' ? `{${Object.keys(result as object).slice(0, 8).join(', ')}}` : typeof result;
    super(`${rpc} did not answer success:true (result ${shape})`);
    this.name = 'TagWriteRejectedError';
    this.rpc = rpc;
  }
}

/** A call made with noLogin found no console session (the lane waits for the shared login instead of sending one). */
export class ConsoleSessionUnavailableError extends Error {
  constructor() {
    super('No console session (this call never logs in: it waits for the next shared login)');
    this.name = 'ConsoleSessionUnavailableError';
  }
}

export class EDRClient {
  private config: BitdefenderConfig;
  private session: SessionData | null = null;
  private lastAuthAt: Date | null = null;
  private lastAuthError: { at: Date; message: string } | null = null;
  /** Set after a credentials rejection: every automatic login short-circuits until resetLoginBlock() (lockout protection). */
  private loginBlock: { since: Date; reason: string; kind: LoginBlockKind } | null = null;
  private loginTrace: LoginTrace | null = null;
  /** Set during performLogin so the key round trip lands in the login trace. */
  private onKeyFetched: ((response: { result?: unknown }) => void) | null = null;
  /** Last raw round trip (status + session cookie fingerprints), read by the login trace. */
  private lastRoundTrip: RoundTrip | null = null;
  /** Label of the next login in the summary box ('boot', 'retry from /setup/'); consumed by performLogin. */
  private nextLoginLabel: string | null = null;
  private loginOutcomeHook: LoginOutcomeHook | null = null;
  /** Values generated during the login (TOTP codes) that the login log must never print. */
  private loginSecrets: string[] = [];
  private sessionCookies: Map<string, string> = new Map();
  /** Set-Cookie attributes seen per cookie (domain/path), for diagnostics: is PHPSESSID host-only or domain-wide? */
  private cookieAttrs: Map<string, { domain: string | null; path: string | null }> = new Map();
  private requestId: number = 1;
  private httpsAgent: https.Agent;
  private baseUrl: string;
  private debugConfig: DebugConfig;
  // Single in-flight login shared by all callers (never double-login or reuse a TOTP)
  private loginPromise: Promise<SessionData> | null = null;
  private sessionProfile: SessionProfile | null = null;
  /** Keeps the session and the console-issued deviceId across restarts (null = memory only). */
  private persistence: ConsoleSessionPersistence | null = null;
  /** The deviceId value adopted from the data volume (null = none, or the console issued another since). */
  private storedDeviceId: string | null = null;
  /** In-flight resume check: callers wait for it instead of starting a login next to it. */
  private resumePromise: Promise<ResumeResult> | null = null;
  private sessionVia: 'login' | 'resumed' = 'login';
  private resumedAt: Date | null = null;
  private lastPersistAt = 0;

  constructor(config: BitdefenderConfig) {
    this.config = config;
    this.baseUrl = config.baseUrl.replace(/\/$/, '');
    this.debugConfig = config.debug || {};

    // Verify certificates unless explicitly opted out (same switch as the orchestrator and diagnostics)
    const tlsInsecure = config.tlsInsecure ?? process.env.BITDEFENDER_TLS_INSECURE === 'true';
    if (tlsInsecure) console.warn('⚠️ [TLS] TLS verification disabled (BITDEFENDER_TLS_INSECURE): console certificates are NOT verified');
    this.httpsAgent = new https.Agent({
      rejectUnauthorized: !tlsInsecure,
      timeout: 30000,
      keepAlive: true
    });

    // Initialize with language preference
    this.sessionCookies.set('lang', 'en_US');

    // Log debug configuration if enabled
    if (this.logLevel === 'debug' || this.logLevel === 'trace') {
      console.log('🔧 [DEBUG-CONFIG] Initialized with:', {
        harStyleLogging: this.debugConfig.harStyleLogging,
        logHeaders: this.debugConfig.logHeaders,
        logBodies: this.debugConfig.logBodies,
        logTiming: this.debugConfig.logTiming,
        logCookies: this.debugConfig.logCookies,
        maxBodyLogSize: this.debugConfig.maxBodyLogSize || 10000,
        logLevel: this.logLevel
      });
    }
  }

  private get logLevel(): NonNullable<DebugConfig['logLevel']> {
    return this.debugConfig.logLevel ?? 'info';
  }

  // Extract session data from cookies
  private extractPhpSessionId(): string {
    return this.sessionCookies.get('PHPSESSID') || '';
  }

  private extractDeviceId(): string {
    return this.sessionCookies.get('deviceId') || '';
  }

  private getCookieString(): string {
    return Array.from(this.sessionCookies.entries())
      .map(([key, value]) => `${key}=${value}`)
      .join('; ');
  }

  // Parse one Set-Cookie header (Node delivers them as an array, so no comma splitting)
  // staleSession: the response belongs to a session that has since been replaced, so its PHPSESSID is ignored
  private parseCookies(setCookie: string, staleSession: boolean = false): void {
    if (!setCookie) return;
    const [pair, ...attributes] = setCookie.split(';');
    const eq = pair.indexOf('=');
    if (eq <= 0) return;
    const name = pair.slice(0, eq).trim();
    if (staleSession && name === 'PHPSESSID') return;
    const value = pair.slice(eq + 1).trim();
    const expires = attributes.find(a => /^\s*expires=/i.test(a));
    const deleted = !value || value === 'deleted' ||
      attributes.some(a => /^\s*max-age=0\s*$/i.test(a)) ||
      (!!expires && Date.parse(expires.split('=').slice(1).join('=')) < Date.now());

    const previous = this.sessionCookies.get(name);
    if (deleted) this.sessionCookies.delete(name);
    else this.sessionCookies.set(name, value);
    const attr = (k: string) => attributes.find(a => a.trim().toLowerCase().startsWith(`${k}=`))?.split('=').slice(1).join('=').trim() ?? null;
    this.cookieAttrs.set(name, { domain: attr('domain'), path: attr('path') });
    if (name === 'deviceId') this.onDeviceCookie(deleted ? null : value, previous ?? null, attr('max-age'), expires ? expires.split('=').slice(1).join('=').trim() : null);
    else if (name === 'PHPSESSID' && !deleted && previous !== undefined && previous !== value && this.session && !this.resumePromise) this.persistSession('PHPSESSID rotated');

    if (this.debugConfig.logCookies) {
      // Names only: cookie values are session secrets
      console.log(`🍪 [COOKIES] ${deleted ? 'Removed' : 'Set'} ${name}; jar: ${Array.from(this.sessionCookies.keys()).join(', ')}`);
    }
  }

  // Final textual pass: mask CSRF tokens in URLs or (possibly escaped) JSON text
  private redact(text: string): string {
    return text.replace(CSRF_TEXT_PATTERN, '$1<redacted>');
  }

  // Structural redaction: walk objects/arrays at any depth and replace secret-keyed values.
  // Strings that are themselves JSON are parsed, redacted and re-serialised, so nesting/escaping cannot hide a secret.
  private redactValue(value: unknown, twoFactorContext: boolean = false, depth: number = 0): unknown {
    if (depth > 32) return '<redacted:too-deep>';
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if ((trimmed.startsWith('{') || trimmed.startsWith('[')) && trimmed.length > 1) {
        try {
          return JSON.stringify(this.redactValue(JSON.parse(trimmed), twoFactorContext, depth + 1));
        } catch {
          // not JSON: fall through to the textual pass
        }
      }
      return this.redact(value);
    }
    if (Array.isArray(value)) return value.map(v => this.redactValue(v, twoFactorContext, depth + 1));
    if (value && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      const inTwoFactor = twoFactorContext || (value as { method?: unknown }).method === 'submitTwoFactorCode';
      for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
        const secret = SECRET_KEY_PATTERN.test(key) || (inTwoFactor && key === 'code');
        out[key] = secret && v !== undefined && v !== null && typeof v !== 'boolean'
          ? `<redacted:len=${typeof v === 'string' ? v.length : JSON.stringify(v).length}>`
          : this.redactValue(v, inTwoFactor, depth + 1);
      }
      return out;
    }
    return value;
  }

  // Redact a raw HTTP body (JSON or not) and truncate it for logging
  private safeBody(body: string): string {
    return this.truncateForLogging(this.redactValue(body) as string);
  }

  // URL/path with the csrfToken query value masked
  private maskUrl(url: string): string {
    return url.replace(/([?&]csrfToken=)[^&]*/gi, '$1<redacted>');
  }

  // Serialise a log entry only after structural redaction, then apply the textual pass
  private safeStringify(entry: unknown, space?: number): string {
    return this.redact(JSON.stringify(this.redactValue(entry), null, space));
  }

  // Truncate body for logging if too large
  private truncateForLogging(data: string): string {
    const maxSize = this.debugConfig.maxBodyLogSize || 10000;
    if (data.length <= maxSize) return data;
    return `${data.substring(0, maxSize)}... [TRUNCATED - Original size: ${data.length} chars]`;
  }

  /**
   * Single HTTP logging helper honouring DebugConfig; callers never pass cookies, credentials or TOTP codes.
   * Per-RPC `request` / `response` lines are debug level (one pair per console call: a full inventory
   * sweep alone is hundreds); `session` events are info; `error` lines print at every level but `none`.
   */
  private logHttp(phase: HttpLogPhase, data: Record<string, unknown>): void {
    if (!httpPhaseLogged(this.logLevel, phase)) return;
    // Value-redacted too: a server echo of a known secret (password, TOTP, cookie, csrf) cannot reach the log
    const line = this.loginSafe(`[EDR-HTTP] ${phase} ${this.safeStringify(data)}`);
    if (phase === 'error') console.error(line);
    else console.log(line);
  }

  // Authenticated-aware request: on a session-expiry signal clears the session, and for CSRF requests
  // re-logs in once (shared login) and retries exactly once.
  private async makeRequest(
    path: string,
    data?: RPCRequest,
    includeCsrf: boolean = false,
    host?: string,
    expect?: readonly string[]
  ): Promise<RPCResponse> {
    const sessionAtSend = this.session;
    try {
      const response = await this.sendRequest(path, data, includeCsrf, host, expect);
      if (includeCsrf && this.session === sessionAtSend) this.touchPersistedSession();
      return response;
    } catch (error) {
      if (!sessionAtSend || !this.isSessionExpiredError(error)) throw error;
      this.logHttp('session', { event: 'expired', rpc: data ? `${data.action}.${data.method}` : path, reason: (error as Error).message });
      // Another caller may already have logged in again; only clear the session this request used
      if (this.session === sessionAtSend) this.clearSession('the console answered session expired');
      if (!includeCsrf) throw error;
      await this.ensureSession();
      return await this.sendRequest(path, data ? { ...data, tid: this.requestId++ } : data, includeCsrf, host, expect);
    }
  }

  // One raw HTTPS round trip. Throws RPCException on {type:"exception"}, SessionExpiredError on HTTP 401/403.
  /**
   * host: origin to send to instead of baseUrl (the SSO login front returned by getSsoDomain); same cookie jar.
   * expect: exception types the caller handles (isExpectedException): thrown as usual but logged at debug level
   * (`[EDR-HTTP] response … expected:true`), not as `[EDR-HTTP] error`, so they never reach the error log.
   */
  private sendRequest(path: string, data?: RPCRequest, includeCsrf: boolean = false, host?: string, expect?: readonly string[]): Promise<RPCResponse> {
    const started = Date.now();
    const sessionAtSend = this.session;
    const sidAtSend = this.sessionCookies.get('PHPSESSID') ?? null;
    const cookieNamesAtSend = Array.from(this.sessionCookies.keys());
    const cookiesSentDesc = describeCookiesSent(Array.from(this.sessionCookies.entries()));
    const csrfToken = includeCsrf ? this.session?.csrfToken : undefined;
    const requestPath = csrfToken ? `${path}${path.includes('?') ? '&' : '?'}csrfToken=${csrfToken}` : path;
    const method = data ? 'POST' : 'GET';
    const rpc = data ? `${data.action}.${data.method}` : path;
    const secretBody = !!data && SECRET_RPC_METHODS.has(data.method);
    const skipBodies = !!data && NO_BODY_LOG_RPC_METHODS.has(data.method);
    const loggedPath = this.maskUrl(requestPath);
    const postData = data ? JSON.stringify(data) : '';
    const origin = new URL(host ?? this.baseUrl);
    // The SSO login page uses jQuery-style requests (2fa_login HAR #52-#68): another Accept, no X-Requested-With
    const ssoHost = !!host && origin.origin !== new URL(this.baseUrl).origin;
    // Same headers the console sends on every RPC (HAR); no Accept-Encoding since we never decompress
    const headers: Record<string, string | number> = {
      'User-Agent': USER_AGENT,
      'Accept': ssoHost ? 'application/json, text/javascript, */*; q=0.01' : '*/*',
      'Accept-Language': 'en-US,en;q=0.5',
      'Content-Type': 'application/json',
      ...(!ssoHost && { 'X-Requested-With': 'XMLHttpRequest' }),
      'Origin': origin.origin,
      'Referer': `${origin.origin}/`,
      'Cookie': this.getCookieString(),
      'Connection': 'keep-alive',
      ...(data && { 'Content-Length': Buffer.byteLength(postData) })
    };
    const loggedHeaders = { ...headers, Cookie: '[redacted]' };
    const loggedBody = secretBody || skipBodies ? '[not logged]' : this.safeBody(postData);

    this.logHttp('request', {
      tid: data?.tid, method, path: loggedPath, rpc,
      ...(this.debugConfig.logHeaders && { headers: loggedHeaders }),
      ...(this.debugConfig.logBodies && data && { body: loggedBody })
    });

    return new Promise((resolve, reject) => {
      const req = https.request({
        hostname: origin.hostname,
        port: origin.port || 443,
        path: requestPath,
        method,
        agent: this.httpsAgent,
        headers
      }, (res) => {
        // A late reply to a request sent before a re-login must not overwrite the new PHPSESSID
        const staleSession = this.session !== sessionAtSend;
        (res.headers['set-cookie'] || []).forEach(cookie => this.parseCookies(cookie, staleSession));
        const sidCookie = (res.headers['set-cookie'] || []).map(c => /^\s*PHPSESSID=([^;]*)/.exec(c)?.[1]).find(v => v !== undefined);
        this.lastRoundTrip = {
          rpc, status: res.statusCode ?? null, sidSent: fp8(sidAtSend), sidSet: sidCookie === undefined ? null : fp8(sidCookie) || 'deleted', cookiesSent: cookieNamesAtSend, host: origin.host,
          tid: data?.tid, cookiesSentDesc, setCookieDesc: (res.headers['set-cookie'] || []).map(describeSetCookie), headersDesc: describeHeaders(res.headers ?? {}), envelope: null
        };
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('error', reject);
        res.on('end', () => {
          // Decode once so multi-byte UTF-8 sequences split across chunks stay intact
          const body = Buffer.concat(chunks).toString('utf8');
          const status = res.statusCode || 0;
          if (this.lastRoundTrip && this.lastRoundTrip.rpc === rpc) {
            // Raw-answer evidence for the login trace: an EMPTY 200 body parses as {} (result undefined)
            let bodyKeys: string[] | null = null;
            try { const j = JSON.parse(body); bodyKeys = j && typeof j === 'object' && !Array.isArray(j) ? Object.keys(j).slice(0, 15) : null; } catch { bodyKeys = null; }
            Object.assign(this.lastRoundTrip, {
              contentType: (res.headers['content-type'] as string | undefined) ?? null,
              bytes: Buffer.byteLength(body),
              bodyKeys,
              bodyExcerpt: body ? this.safeBody(body).slice(0, 300) : '<empty body>',
              body600: body ? this.safeBody(body).slice(0, 600) : '<empty body>',
              ms: Date.now() - started
            });
          }
          const responseHeaders = { ...res.headers, 'set-cookie': res.headers['set-cookie'] ? '[redacted]' : undefined };
          this.logHttp('response', {
            tid: data?.tid, rpc, status, bytes: body.length,
            ...(this.debugConfig.logTiming && { ms: Date.now() - started }),
            ...(this.debugConfig.logHeaders && { headers: responseHeaders }),
            ...(this.debugConfig.logBodies && !skipBodies && { body: this.safeBody(body) })
          });
          if (this.debugConfig.harStyleLogging) {
            const har: HARRequestResponse = {
              timestamp: new Date(started).toISOString(),
              requestId: data?.tid ?? 0,
              method,
              url: `${this.baseUrl}${loggedPath}`,
              requestHeaders: loggedHeaders as Record<string, string>,
              requestBody: this.debugConfig.logBodies ? loggedBody : undefined,
              requestSize: Buffer.byteLength(postData),
              responseStatus: status,
              responseStatusText: res.statusMessage || '',
              responseHeaders: responseHeaders as Record<string, string>,
              responseBody: skipBodies ? '[not logged]' : this.safeBody(body),
              responseSize: body.length,
              timings: { total: Date.now() - started },
              sessionContext: {
                hasPhpSessionId: !!this.extractPhpSessionId(),
                hasCsrfToken: !!this.session?.csrfToken,
                hasDeviceId: !!this.extractDeviceId(),
                authenticated: !!this.session
              }
            };
            console.log('🌐 [HAR-STYLE]', this.safeStringify(har, 2));
          }

          if (status === 401 || status === 403) {
            reject(new SessionExpiredError(`HTTP ${status} from ${rpc}`));
            return;
          }
          let parsed: unknown;
          try {
            parsed = body ? JSON.parse(body) : {};
          } catch {
            this.logHttp('error', { rpc, status, error: 'Non-JSON response', ...(!skipBodies && { preview: body.substring(0, 200) }) });
            reject(new ConsoleResponseError(rpc, status));
            return;
          }
          const nested = (parsed as { result?: unknown } | null)?.result as { code?: unknown; exceptionType?: unknown; message?: unknown } | null | undefined;
          if (nested && typeof nested === 'object' && typeof nested.exceptionType === 'string' && typeof nested.code === 'number') {
            // The SSO login front (getSsoDomain host) wraps exceptions INSIDE result (2fa_login HAR #68)
            const exception = new RPCException({ type: 'exception', code: nested.code, exceptionType: nested.exceptionType, message: typeof nested.message === 'string' ? nested.message : '' } as RPCExceptionResponse, rpc);
            if (this.lastRoundTrip?.rpc === rpc) this.lastRoundTrip.envelope = 'result';
            const expected = isExpectedException(exception.exceptionType, expect);
            this.logHttp(expected ? 'response' : 'error', { rpc, code: exception.code, exceptionType: exception.exceptionType, message: exception.rpcMessage, envelope: 'result', ...(expected && { expected: true }) });
            reject(exception);
            return;
          }
          if (isRPCExceptionResponse(parsed)) {
            const exception = new RPCException(parsed, rpc);
            if (this.lastRoundTrip?.rpc === rpc) this.lastRoundTrip.envelope = 'top-level';
            // An exception the caller marked as expected (e.g. 2FA pending on authenticate) is not an error
            const expected = isExpectedException(exception.exceptionType, expect);
            this.logHttp(expected ? 'response' : 'error', { rpc, code: exception.code, exceptionType: exception.exceptionType, message: exception.rpcMessage, ...(expected && { expected: true }) });
            reject(exception);
            return;
          }
          resolve(parsed as RPCResponse);
        });
      });

      req.on('error', (error) => {
        this.logHttp('error', { rpc, method, path: loggedPath, error: error.message, code: (error as NodeJS.ErrnoException).code, ms: Date.now() - started });
        reject(error);
      });
      // A host that accepts the TCP connection but never answers (or hangs up) must not stall callers for minutes
      // Hard wall-clock limit for the whole request. A socket-level timeout does not fire while a TCP connect
      // is being silently dropped (live 2026-11-05: the SSO front's 443 never answered and the login hung for
      // 30 s+), so use a plain timer and destroy the request when it fires.
      const limitMs = Number(process.env.RPC_TIMEOUT_MS) || 15000;
      const killer = setTimeout(() => {
        const e = new Error(`request to ${origin.host} timed out after ${limitMs} ms (${rpc})`) as NodeJS.ErrnoException;
        e.code = 'ETIMEDOUT';
        if (typeof req.destroy === 'function') req.destroy(e); else reject(e);
      }, limitMs);
      killer.unref?.();
      req.once('close', () => clearTimeout(killer));
      req.once('error', () => clearTimeout(killer));

      req.end(postData || undefined);
    });
  }

  private createRpcRequest(action: string, method: string, data: any = {}): RPCRequest {
    return {
      action,
      method,
      data,
      type: 'rpc',
      tid: this.requestId++
    };
  }

  // RSA PKCS#1 v1.5 + base64 wrapped at 64 chars with trailing newline, byte-for-byte like the console (HAR login)
  private encryptCredentials(publicKeyPem: string, plaintext: string): string {
    const publicKey = crypto.createPublicKey(publicKeyPem);
    const encrypted = crypto.publicEncrypt(
      {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_PADDING
      },
      // The console's RSA library (pidCrypt; SSO page js/app.js and console app/lib.js in the 2fa_login HAR) does
      // `encrypt = c => encryptRaw(encodeBase64(c, true))`: the UTF-8 text is base64-encoded BEFORE the PKCS#1 v1.5
      // encryption. Encrypting the raw text decrypts to garbage server-side (console host: empty answer; SSO host:
      // AuthenticationFailed, seen live 2026-11-16).
      Buffer.from(Buffer.from(plaintext, 'utf8').toString('base64'), 'latin1')
    );
    return `${(encrypted.toString('base64').match(/.{1,64}/g) || []).join('\n')}\n`;
  }

  // Production-Ready TOTP Implementation
  generateTOTP(secret: string): string {
    const epoch = Math.floor(Date.now() / 1000);
    const timeStep = Math.floor(epoch / 30);
    
    // Convert base32 to buffer
    const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const cleanSecret = secret.replace(/[^A-Z2-7]/gi, '').toUpperCase();
    
    let bits = '';
    for (let i = 0; i < cleanSecret.length; i++) {
      const val = base32Alphabet.indexOf(cleanSecret[i]);
      if (val === -1) continue;
      bits += val.toString(2).padStart(5, '0');
    }
    
    const bytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      const byte = bits.slice(i, i + 8);
      if (byte.length === 8) {
        bytes.push(parseInt(byte, 2));
      }
    }
    
    // Create time buffer (big-endian 64-bit)
    const timeBuffer = Buffer.alloc(8);
    timeBuffer.writeUInt32BE(0, 0);
    timeBuffer.writeUInt32BE(timeStep, 4);
    
    // HMAC-SHA1
    const hmac = crypto.createHmac('sha1', Buffer.from(bytes));
    hmac.update(timeBuffer);
    const digest = hmac.digest();
    
    // Dynamic truncation
    const offset = digest[digest.length - 1] & 0xf;
    const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1000000;
    
    return code.toString().padStart(6, '0');
  }

  // Auto-generate TOTP from configured MFA seed
  generateCurrentTOTP(): string {
    if (!this.config.mfaSeed) {
      throw new Error('MFA seed not configured in environment variables');
    }
    return this.generateTOTP(this.config.mfaSeed);
  }

  // HAR-Validated: Dynamically discover WebSocket URL from getProductInfo.microservicesUrl
  async discoverWebSocketUrl(): Promise<string> {
    try {
      const response = await this.makeRequest(SYSTEM_PATH, this.createRpcRequest('SecurityManager', 'getProductInfo'));
      const microservicesUrl = response.result?.microservicesUrl;
      if (typeof microservicesUrl !== 'string' || !microservicesUrl) {
        throw new Error('No microservicesUrl found in getProductInfo response');
      }
      // Keep as HTTPS - Socket.IO upgrades to WSS internally for the websocket transport
      const websocketUrl = microservicesUrl.replace(/\/$/, '');
      if (this.session) this.session.discoveredWsUrl = websocketUrl;
      console.log('🔍 [DISCOVERY] WebSocket base URL:', websocketUrl);
      return websocketUrl;
    } catch (error) {
      if (this.config.wsUrl) {
        console.log('🔄 [DISCOVERY] Using fallback WebSocket URL from config:', this.config.wsUrl);
        return this.config.wsUrl;
      }
      throw new Error(`Failed to discover WebSocket URL: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  // Get WebSocket URL (discovered or configured)
  getWebSocketUrl(): string {
    // Return discovered URL if available
    if (this.session?.discoveredWsUrl) {
      return this.session.discoveredWsUrl;
    }

    // Fall back to configured URL
    if (this.config.wsUrl) {
      return this.config.wsUrl;
    }

    throw new Error('No WebSocket URL available - call discoverWebSocketUrl() first or provide wsUrl in config');
  }

  // HAR: result is a PEM RSA public key string that changes per session (no hash field)
  async getAuthenticationKey(host?: string): Promise<string> {
    const response = await this.sendRequest(SYSTEM_PATH,
      this.createRpcRequest('SecurityManager', 'getAuthenticationKey'), false, host
    );
    this.onKeyFetched?.(response);
    if (typeof response.result !== 'string' || !response.result.includes('BEGIN PUBLIC KEY')) {
      throw new Error('Failed to get authentication key: no PEM public key received');
    }
    return response.result;
  }

  private usePlaintextLogin(): boolean {
    return this.config.plaintextLogin ?? process.env.BITDEFENDER_PLAINTEXT_LOGIN === 'true';
  }

  // Exactly the 6 parameters the console sends (all 14 HAR logins)
  // zone: the availability zone the SSO page adds when the username has more than one (`c&&(M.zone=c)`)
  private async buildLoginPayload(mode: 'encrypted' | 'plaintext', host?: string, zone?: AvailabilityZone): Promise<Record<string, unknown>> {
    if (mode === 'plaintext') {
      // The payload the validated test scripts logged in with (research/test-remote-access-complete-flow-v8-validated.sh):
      // plaintext credentials plus a locally generated 40-hex `hash` the console tolerates.
      const hash = crypto.createHash('sha256').update(`${this.config.username}${this.config.password}${Date.now()}`).digest('hex').slice(0, 40);
      return {
        userName: this.config.username,
        password: this.config.password,
        isPasswordHashed: false,
        captchaAnswer: '',
        isPasswordEncrypted: false,
        isUsernameEncrypted: false,
        hash,
        ...(zone && { zone })
      };
    }
    const publicKey = await this.getAuthenticationKey(host);
    if (this.loginTrace) this.loginTrace.keyFingerprint = fp8(publicKey);
    return {
      userName: this.encryptCredentials(publicKey, this.config.username),
      password: this.encryptCredentials(publicKey, this.config.password),
      isPasswordHashed: false,
      captchaAnswer: '',
      isPasswordEncrypted: true,
      isUsernameEncrypted: true,
      ...(zone && { zone })
    };
  }

  private rememberProfile(user: AuthenticatedUser): void {
    this.sessionProfile = {
      userName: user.userName,
      sessionTimeout: typeof user.profile?.sessionTimeout === 'number' ? user.profile.sessionTimeout : undefined,
      companyId: typeof user.company?.id === 'string' ? user.company.id : undefined,
      companyName: typeof user.company?.name === 'string' ? user.company.name : undefined
    };
  }

  // Forces a fresh login. Concurrent callers share the same in-flight login.
  async authenticate(): Promise<SessionData> {
    // A forced login (POST /api/authenticate) during the boot resume check waits for it instead of racing the jar
    if (this.resumePromise && !this.loginPromise) await this.resumePromise.catch(() => undefined);
    if (this.loginBlock && !this.loginPromise) throw new LoginBlockedError(this.loginBlock.since, this.loginBlock.reason, this.loginBlock.kind);
    if (!this.loginPromise) {
      this.loginPromise = this.performLogin().finally(() => {
        this.loginPromise = null;
      });
    }
    return this.loginPromise;
  }

  /** Which console settings are missing (empty = fully configured). */
  missingConfig(): string[] {
    const c = this.config;
    const missing: string[] = [];
    if (!c.baseUrl) missing.push('BITDEFENDER_BASE_URL');
    if (!c.username) missing.push('BITDEFENDER_USERNAME');
    if (!c.password) missing.push('BITDEFENDER_PASSWORD');
    if (!c.mfaSeed) missing.push('BITDEFENDER_MFA_SEED');
    return missing;
  }

  isConfigured(): boolean {
    return this.missingConfig().length === 0;
  }

  // Ensure a usable session exists, logging in (once, shared) if needed
  async ensureSession(): Promise<void> {
    // A boot resume check is running: its answer decides whether a login is needed at all
    if (this.resumePromise) await this.resumePromise.catch(() => undefined);
    if (this.isAuthenticated()) return;
    const missing = this.missingConfig();
    if (missing.length > 0) throw new ConsoleNotConfiguredError(missing);
    if (this.loginBlock) throw new LoginBlockedError(this.loginBlock.since, this.loginBlock.reason, this.loginBlock.kind);
    await this.authenticate();
  }

  /** Why automatic logins are blocked (null = not blocked). */
  getLoginBlock(): { since: Date; reason: string; kind: LoginBlockKind } | null {
    return this.loginBlock;
  }

  /**
   * Hold every automatic login (ensureSession, authenticate) until resetLoginBlock(): the cross-restart rejected-login
   * guard skipped the boot login, so a console request must not send the login the guard just held back.
   */
  holdLogins(reason: string): void {
    this.loginBlock = { since: new Date(), reason, kind: 'restart-guard' };
  }

  /** Operator action after fixing the credentials: allow automatic logins again. */
  resetLoginBlock(): void {
    this.loginBlock = null;
    this.lastAuthError = null;
  }

  /** Label the next login in the summary box ('boot', 'retry from /setup/'); default 'automatic'. */
  labelNextLogin(label: string): void {
    this.nextLoginLabel = label;
  }

  /** Called after every login (restart counter); the returned lines are appended to the summary box. */
  setLoginOutcomeHook(hook: LoginOutcomeHook | null): void {
    this.loginOutcomeHook = hook;
  }

  /** Last guard of every verbose login line: every known secret VALUE is masked wherever it appears. */
  private loginSafe(line: string): string {
    const pw = this.config.password;
    const r = new Redactor([
      pw, pw ? Buffer.from(pw, 'utf8').toString('base64') : null, process.env.BITDEFENDER_PASSWORD ?? null,
      this.config.mfaSeed, this.session?.csrfToken ?? null, ...this.loginSecrets
    ]);
    r.addCookies(this.getSessionCookies());
    return r.redactString(line);
  }

  private runLoginOutcomeHook(outcome: { ok: boolean; rejected: boolean; trigger: string; message: string | null }): string[] {
    if (!this.loginOutcomeHook) return [];
    try {
      return this.loginOutcomeHook(outcome) || [];
    } catch (e) {
      console.warn('⚠️ [AUTH] login outcome hook failed:', e instanceof Error ? e.message : String(e));
      return [];
    }
  }

  // HAR login, replayed exactly (browse_to_network_open_shell… #47-#62, one cookie jar, tid +1 per RPC):
  //   getProductInfo → getLoginFormCaptcha → getUserInfo (live session? done) → getAuthenticationKey →
  //   authenticate → [code 9: getLoginFormCaptcha → submitTwoFactorCode] → getUserInfo (with csrfToken)
  // The console answers authenticate with a silent result:null when the captcha state created by
  // getLoginFormCaptcha is missing, so the captcha calls are not optional.
  //
  // Login log (LOGIN_LOG, default verbose, printed at LOG_LEVEL=info): one `[AUTH] step i/n` line per RPC, the
  // authenticate payload SHAPE, redacted bodies of failed answers and a summary box. Shapes and fingerprints only.
  private async performLogin(): Promise<SessionData> {
    const trace: LoginTrace = { mode: this.usePlaintextLogin() ? 'plaintext' : 'encrypted', attempts: [], keyFingerprint: null, sessionCookieCarried: null, steps: [] };
    this.loginTrace = trace;
    const startedAt = Date.now();
    const label = this.nextLoginLabel ?? 'automatic';
    this.nextLoginLabel = null;
    this.loginSecrets = [];
    const verbose = loginLogVerbose() && httpPhaseLogged(this.logLevel, 'session');
    const verboseFailure = loginLogVerbose() && httpPhaseLogged(this.logLevel, 'error');
    // A normal login: productInfo, ssoDomain, captcha, getUserInfo, [key], authenticate, captcha, 2FA, getUserInfo
    // (SSO host: + getProductInfo and getAvailabilityZones there, set once getSsoDomain answered)
    let expectedSteps = this.usePlaintextLogin() ? 8 : 9;
    const say = (line: string, level: 'log' | 'warn' | 'error' = 'log'): void => { console[level](this.loginSafe(line)); };
    let keyFetch: { fp: string | null; bits: number | null; host: string | null; sidAfter: string | null } | null = null;
    let lastEnvelope: 'top-level' | 'result' = 'top-level';
    let sidBeforeAuth: string | null | undefined;

    const describeResult = (method: string, r: unknown, error: unknown, rt: RoundTrip | null): string => {
      if (error instanceof RPCException) {
        return `exception ${error.exceptionType ?? '?'} code ${error.code ?? '?'} message ${JSON.stringify(error.rpcMessage.slice(0, 200))} (${rt?.envelope ?? 'top-level'} envelope)${error.isTwoFactorPending ? ' → 2FA pending (password accepted)' : ''}`;
      }
      if (error) {
        const e = error as NodeJS.ErrnoException;
        return `error ${(e?.message ?? String(error)).slice(0, 200)}${e?.code ? ` (${e.code})` : ''}`;
      }
      if (r === undefined) return `result undefined (no "result" in the answer; body keys {${rt?.bodyKeys?.join(', ') ?? '-'}})`;
      if (r === null) return method === 'getLoginFormCaptcha' ? 'result null → no captcha required' : method === 'getUserInfo' ? 'result null → logged out' : 'result null';
      if (method === 'getLoginFormCaptcha') return `result ${Array.isArray(r) ? 'array' : typeof r} → ${r === false || r === '' ? 'no captcha required' : 'CAPTCHA REQUIRED'}`;
      if (method === 'getAuthenticationKey' && typeof r === 'string') return `result string (PEM ${r.length} chars, ${keyBits(r) ?? '?'}-bit, fp sha256:${fp8(r)})`;
      if (typeof r === 'string') return method === 'getSsoDomain' ? `result string ${JSON.stringify(this.safeBody(r).slice(0, 120))}` : `result string (${r.length} chars)`;
      if (Array.isArray(r)) return `result array (${r.length} items)`;
      if (typeof r === 'object') {
        const keys = Object.keys(r as object);
        const extra = method === 'getSsoDomain' ? ` ${this.safeBody(JSON.stringify(r)).slice(0, 120)}` : 'csrfToken' in (r as object) ? ' (csrfToken present)' : '';
        return `result object {${keys.slice(0, 15).join(', ')}${keys.length > 15 ? `, +${keys.length - 15} more` : ''}}${extra}`;
      }
      return `result ${typeof r} ${String(r).slice(0, 40)}`;
    };

    const stepLine = (method: string, outcome: { result?: unknown } | null, error: unknown, hostHint: string | null, ms: number | null): void => {
      const rt = this.lastRoundTrip && this.lastRoundTrip.rpc === `SecurityManager.${method}` ? this.lastRoundTrip : null;
      const r = outcome?.result;
      const parts = [`[AUTH] step ${trace.steps.length}/${expectedSteps} SecurityManager.${method} → ${rt?.host ?? hostHint ?? '?'}`];
      if (rt) parts.push(...(rt.tid !== undefined ? [`tid ${rt.tid}`] : []), `HTTP ${rt.status ?? '?'}`, `${rt.bytes ?? '?'} B`, `${rt.ms ?? ms ?? '?'} ms`);
      else parts.push('no HTTP answer', `${ms ?? '?'} ms`);
      parts.push(describeResult(method, r, error, rt));
      if (rt) {
        parts.push(`cookies sent: ${rt.cookiesSentDesc ?? '?'}`);
        if (rt.setCookieDesc?.length) parts.push(`set-cookie: ${rt.setCookieDesc.join(', ')}`);
        parts.push(`headers: ${rt.headersDesc ?? '?'}`);
      }
      const benign = !error || (error instanceof RPCException && error.isTwoFactorPending);
      say(parts.join(' · '), benign ? 'log' : 'warn');
      // Bodies of the answers that decide a failure (never of session-bearing user objects or the PEM)
      const isObj = !!r && typeof r === 'object' && !Array.isArray(r);
      const showBody = error instanceof RPCException || method === 'getLoginFormCaptcha'
        || (!error && !isObj && (method === 'authenticate' || method === 'getUserInfo' || method === 'submitTwoFactorCode'));
      if (showBody && rt) say(`[AUTH]   ↳ body (${rt.bytes ?? '?'} B, redacted, 600 chars max): ${rt.body600 ?? '-'}`);
      if (method === 'authenticate' && keyFetch) {
        const same = !!rt?.sidSent && rt.sidSent === keyFetch.sidAfter;
        say(`[AUTH]   ↳ PHPSESSID sent with authenticate: ${rt?.sidSent ? `fp ${rt.sidSent}` : 'none'} ${same ? '= the one in the jar after the key fetch' : `≠ the one in the jar after the key fetch (fp ${keyFetch.sidAfter ?? 'none'})`}`);
      }
    };

    const record = (method: string, outcome: { result?: unknown } | null, error?: unknown, hostHint: string | null = null, ms: number | null = null) => {
      const rt = this.lastRoundTrip;
      const r = outcome?.result;
      if (r && typeof r === 'object' && typeof (r as { csrfToken?: unknown }).csrfToken === 'string') this.loginSecrets.push((r as { csrfToken: string }).csrfToken);
      if (error instanceof RPCException) lastEnvelope = rt?.envelope ?? 'top-level';
      const type: LoginTraceStep['resultType'] = error ? (error instanceof RPCException ? 'exception' : 'error')
        : r === null ? 'null' : Array.isArray(r) ? 'array' : (typeof r as LoginTraceStep['resultType']);
      let excerpt: string | null = null;
      if (!error) {
        // Session-bearing answers (user object with csrfToken, ids) keep only their keys
        const sessionBearing = method === 'getUserInfo' || method === 'submitTwoFactorCode' || (method === 'authenticate' && !!r && typeof r === 'object');
        try { excerpt = r === undefined || sessionBearing ? (r === null ? 'null' : null) : this.safeBody(JSON.stringify(r)).slice(0, 300); } catch { excerpt = null; }
      } else excerpt = (error instanceof Error ? error.message : String(error)).slice(0, 300);
      trace.steps.push({
        rpc: `SecurityManager.${method}`,
        httpStatus: rt?.status ?? null,
        sessionIdSent: rt?.sidSent ?? null,
        sessionIdSet: rt?.sidSet ?? null,
        resultType: type,
        resultKeys: r && typeof r === 'object' && !Array.isArray(r) ? Object.keys(r).slice(0, 15) : null,
        resultExcerpt: method === 'getAuthenticationKey' ? (typeof r === 'string' ? `<PEM len=${r.length}>` : excerpt) : excerpt,
        host: rt?.host ?? null,
        cookiesSent: rt?.cookiesSent ?? null,
        contentType: rt?.contentType ?? null,
        bytes: rt?.bytes ?? null,
        bodyKeys: rt?.bodyKeys ?? null,
        // Session-bearing bodies (user object) keep keys only; everything else is already redacted
        bodyExcerpt: (method === 'getUserInfo' || method === 'submitTwoFactorCode' || method === 'authenticate') && r && typeof r === 'object' ? null : (rt?.bodyExcerpt ?? null),
      });
      // Carried = the PHPSESSID sent with authenticate is the one the previous reply left in the jar (key fetch in
      // encrypted mode, captcha/getUserInfo in plaintext mode)
      if (method === 'authenticate') trace.sessionCookieCarried = sidBeforeAuth === undefined ? null : Boolean(rt?.sidSent) && rt?.sidSent === sidBeforeAuth;
      if (verbose) {
        try { stepLine(method, outcome, error, hostHint, ms); } catch { /* logging never breaks the login */ }
      }
    };
    this.onKeyFetched = res => {
      const pem = typeof res?.result === 'string' ? res.result : null;
      keyFetch = { fp: fp8(pem), bits: pem ? keyBits(pem) : null, host: this.lastRoundTrip?.host ?? null, sidAfter: fp8(this.sessionCookies.get('PHPSESSID')) };
      record('getAuthenticationKey', res);
    };
    /** expect: exception types this step handles (2FA pending on authenticate / the getUserInfo probe): logged at debug only. */
    const call = async (method: string, data: Record<string, unknown> = {}, includeCsrf = false, host?: string, expect?: readonly string[]) => {
      this.lastRoundTrip = null;
      if (method === 'authenticate') sidBeforeAuth = fp8(this.sessionCookies.get('PHPSESSID'));
      const t0 = Date.now();
      const hostHint = (() => { try { return new URL(host ?? this.baseUrl).host; } catch { return null; } })();
      try {
        const res = await this.sendRequest(SYSTEM_PATH, this.createRpcRequest('SecurityManager', method, data), includeCsrf, host, expect);
        record(method, res, undefined, hostHint, Date.now() - t0);
        return res;
      } catch (error) {
        record(method, null, error, hostHint, Date.now() - t0);
        throw error;
      }
    };
    // The authenticate payload SHAPE (keys, flags, lengths, fingerprints): never a value or the ciphertext
    const describePayload = (payload: Record<string, unknown>, mode: 'encrypted' | 'plaintext', host?: string): void => {
      const to = (() => { try { return new URL(host ?? this.baseUrl).host; } catch { return '?'; } })();
      say(`[AUTH] authenticate payload (${mode}) → ${to}: ${describePayloadFlags(payload)}`);
      if (mode === 'encrypted') {
        say(`[AUTH]   userName field: RSA ciphertext ${describeCiphertext(payload.userName)} · input ${describeEncryptionInput(this.config.username)}`);
        say(`[AUTH]   password field: RSA ciphertext ${describeCiphertext(payload.password)} · input ${describeEncryptionInput(this.config.password)}`);
      } else {
        say('[AUTH]   userName / password fields: plaintext strings (values never logged)');
      }
      say(`[AUTH]   username: ${describeUsername(this.config.username)}`);
      say(`[AUTH]   password: ${describePassword(this.config.password)}`);
      if (mode === 'encrypted') {
        const sidNow = fp8(this.sessionCookies.get('PHPSESSID'));
        say(`[AUTH]   key: ${keyFetch?.bits ?? '?'}-bit RSA, fp sha256:${keyFetch?.fp ?? '?'}, issued by ${keyFetch?.host ?? '?'} · PHPSESSID in the jar now: ${sidNow ? `fp ${sidNow}` : 'none'} ${sidNow === keyFetch?.sidAfter ? '= the one after the key fetch' : `≠ the one after the key fetch (fp ${keyFetch?.sidAfter ?? 'none'})`}`);
      }
    };
    const hostDesc = (): string => {
      const h = trace.loginHost ?? this.baseUrl;
      const why = trace.ssoHostError ? `console host; the SSO host was unreachable: ${trace.ssoHostError}`
        : trace.ssoDomain && h !== this.baseUrl ? 'SSO domain from getSsoDomain' : `console host; getSsoDomain named ${trace.ssoDomain ?? 'none'}`;
      return `${h} (${why})`;
    };

    this.clearSession('a new login starts');
    // Browser identity cookie `lang` like every captured login; deviceId is issued by the console after 2FA.
    if (!this.sessionCookies.has('lang')) this.sessionCookies.set('lang', 'en_US');
    // No synthetic deviceId: the console issues one after 2FA (rememberDevice) and the WebSocket service may bind
    // the session to the id it issued (live run 2026-11-05: WS authenticate ack missing with a random deviceId).
    // A STORED one is a console-issued id from before a restart: the browser sends it as a cookie from the first
    // login RPC on (login_search_incidents HAR #23-#49: lang + deviceId, authenticate answers the user, no 2FA step).
    const sentStoredDevice = !!this.storedDeviceId && this.extractDeviceId() === this.storedDeviceId;
    if (sentStoredDevice) console.log(`🔐 [AUTH] stored device id found (issued ${this.storedDeviceIssuedAt ?? 'unknown'}, fp ${fp8(this.storedDeviceId)}): sending it with the login`);
    console.log('🔐 [AUTH] Logging in', { baseUrl: this.baseUrl, rememberedDevice: !!this.extractDeviceId(), ...(sentStoredDevice && { deviceFromDataVolume: true }) });
    if (verbose) say(`[AUTH] login (${label}) as ${this.config.username} · ${this.usePlaintextLogin() ? 'plaintext only (BITDEFENDER_PLAINTEXT_LOGIN)' : 'encrypted first, plaintext fallback on an empty answer'} · LOGIN_LOG=quiet for one-liners`);
    try {
      // Non-fatal like before (the old flow never called it); it only supplies microservicesUrl
      const productInfo = await call('getProductInfo').catch((error: unknown) => {
        console.warn(this.loginSafe(`⚠️ [AUTH] getProductInfo failed, continuing login: ${error instanceof Error ? error.message : String(error)}`));
        return null;
      });
      const microservicesUrl = productInfo?.result?.microservicesUrl;

      // The console delegates the password step to its SSO domain (2fa_login HAR #25, #47-#68): the browser
      // loads https://<ssoDomain>/ and runs captcha → getUserInfo → getAuthenticationKey → authenticate THERE,
      // then finishes 2FA back on the console host. A login posted straight to the console host is ignored
      // (HTTP 200, empty body).
      const baseHost = new URL(this.baseUrl).host;
      const ssoErr: { message: string | null } = { message: null };
      const sso = await call('getSsoDomain').catch((e: unknown) => { ssoErr.message = e instanceof Error ? e.message : String(e); return null; });
      // Live console answers {domain:'gravity…', subdomain:null}; the 2025 capture had a plain string
      const ssoRaw = sso?.result as unknown;
      const ssoValue = typeof ssoRaw === 'string' ? ssoRaw : (ssoRaw && typeof ssoRaw === 'object' && typeof (ssoRaw as { domain?: unknown }).domain === 'string') ? (ssoRaw as { domain: string }).domain : '';
      const ssoDomain = ssoValue.trim() ? ssoValue.trim().toLowerCase() : null;
      trace.ssoDomain = ssoDomain;
      trace.ssoDomainRaw = ssoErr.message ? `error: ${ssoErr.message.slice(0, 120)}` : sso === null ? 'null' : `${typeof sso.result}: ${this.safeBody(JSON.stringify(sso.result ?? null)).slice(0, 120)}`;
      const loginHost0 = ssoDomain && ssoDomain !== baseHost.toLowerCase() && !ssoDomain.includes('/') ? `https://${ssoDomain}` : undefined;
      let loginHost: string | undefined = loginHost0;
      trace.loginHost = loginHost ?? this.baseUrl;
      if (loginHost) console.log(`🔐 [AUTH] SSO domain ${ssoDomain}: password step goes to ${loginHost}, 2FA to ${baseHost}`);
      if (loginHost) expectedSteps += 2;
      const isNetworkError = (e: unknown): boolean => !(e instanceof RPCException) && !(e instanceof CaptchaRequiredError) && e instanceof Error && /socket hang up|ECONNRESET|ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ETIMEDOUT|timed out|EPROTO|certificate|TLS/i.test(e.message);

      // The login form asks for a captcha first; result null = none required.
      const captcha = async (host?: string): Promise<void> => {
        const res = await call('getLoginFormCaptcha', {}, false, host);
        const r = res?.result;
        if (r !== null && r !== undefined && r !== false && r !== '') {
          throw new CaptchaRequiredError();
        }
      };
      // SecurityManager.getAvailabilityZones {email} on the SSO host (HAR #64): the page asks it before it shows the
      // password field. null = not a zone list / RPC refused (logged, login continues); network errors propagate.
      const availabilityZones = async (host: string): Promise<AvailabilityZone[] | null> => {
        try {
          const res = await call('getAvailabilityZones', { email: this.config.username }, false, host);
          const r = res?.result;
          if (!Array.isArray(r)) {
            console.warn(`⚠️ [AUTH] getAvailabilityZones answered ${r === null ? 'null' : typeof r}, not a zone list; continuing to the captcha`);
            return null;
          }
          const list = r.filter((z): z is AvailabilityZone => !!z && typeof z === 'object');
          if (verbose) {
            const urlHost = (u: unknown): string => { try { return new URL(String(u)).host; } catch { return String(u ?? '-').slice(0, 60); } };
            say(`[AUTH]   ↳ zones: ${list.length}${list.map((z, i) => ` · #${i + 1} type ${z.type ?? '?'} ${JSON.stringify(String(z.name ?? '').slice(0, 80))} url ${urlHost(z.url)} failedLoginAttemptsExceeded=${String(z.failedLoginAttemptsExceeded)}`).join('')}`);
          }
          return list;
        } catch (e) {
          if (isNetworkError(e)) throw e;
          console.warn(this.loginSafe(`⚠️ [AUTH] getAvailabilityZones failed (${e instanceof Error ? e.message : String(e)}); continuing to the captcha`));
          return null;
        }
      };
      // The zone decides whether authenticate is sent at all, and whether it carries `zone` (only with several zones)
      const pickZone = (list: AvailabilityZone[]): AvailabilityZone | undefined => {
        const hostOf = (u: unknown): string | null => { try { return new URL(String(u)).host.toLowerCase(); } catch { return null; } };
        const label = (z: AvailabilityZone): string => JSON.stringify(String(z.name ?? '?').slice(0, 80));
        if (list.length === 0) throw new LoginZoneError('the SSO host knows no zone for this username (BITDEFENDER_USERNAME must be the exact login email); authenticate not sent');
        const match = list.find(z => hostOf(z.url) === baseHost.toLowerCase());
        const selected = list.length === 1 ? list[0] : match;
        if (!selected) throw new LoginZoneError(`the SSO host lists ${list.length} zones for this username and none is the console host ${baseHost}: ${list.map(label).join(', ')}; authenticate not sent`);
        if (selected.failedLoginAttemptsExceeded === true) throw new AccountLockedError(typeof selected.name === 'string' ? selected.name : null);
        if (selected.type === 4 || selected.type === 5) throw new LoginZoneError(`zone ${label(selected)} is a SAML identity-provider hand-off (type ${selected.type}): this account logs in through its IdP, which bdhelper cannot do; use a GravityZone-native account. authenticate not sent`);
        return list.length > 1 ? selected : undefined;
      };
      // Pre-login on the login host; if the SSO host hangs up / is unreachable from here (live 2026-11-05:
      // "socket hang up" from the container while a browser gets through), do the whole step on the console host.
      let pre: RPCResponse | null = null;
      let zone: AvailabilityZone | undefined;
      try {
        if (loginHost) {
          // The browser's order on the SSO host (2fa_login HAR #52, #54, #64, #66; js/app.js Y() → S(x)):
          // getProductInfo → getUserInfo → getAvailabilityZones {email} → getLoginFormCaptcha → key → authenticate
          await call('getProductInfo', {}, false, loginHost).catch((e: unknown) => { if (isNetworkError(e)) throw e; return null; });
          pre = await call('getUserInfo', {}, false, loginHost);
          const live = pre?.result && typeof pre.result === 'object' && (pre.result as AuthenticatedUser).csrfToken;
          if (!live) {
            const zones = await availabilityZones(loginHost);
            if (zones) zone = pickZone(zones);
            await captcha(loginHost);
          }
        } else {
          await captcha();
          pre = await call('getUserInfo');
        }
      } catch (e) {
        if (!loginHost || !isNetworkError(e)) throw e;
        const why = e instanceof Error ? e.message : String(e);
        console.warn(this.loginSafe(`⚠️ [AUTH] SSO host ${loginHost} unreachable (${why}); doing the password step on ${baseHost} instead`));
        trace.ssoHostError = why.slice(0, 160);
        loginHost = undefined;
        zone = undefined;
        trace.loginHost = this.baseUrl;
        await captcha();
        pre = await call('getUserInfo');
      }
      let user: AuthenticatedUser | null = pre?.result && typeof pre.result === 'object' && (pre.result as AuthenticatedUser).csrfToken
        ? (pre.result as AuthenticatedUser)
        : null;
      if (user) {
        console.log('🔐 [AUTH] Session already live (getUserInfo returned the user), no login needed');
      } else {
        const submitTotp = async (): Promise<void> => {
          console.log('🔐 [AUTH] Credentials accepted, submitting 2FA code');
          await captcha();
          const code = this.generateCurrentTOTP();
          this.loginSecrets.push(code);
          user = (await call('submitTwoFactorCode', { code, rememberDevice: true })).result ?? null;
        };
        // One attempt = authenticate (+ 2FA) and, when it answers without a session, a getUserInfo probe:
        // HAR login.har #43-#49 shows the 2FA-pending state (code 9) can surface only on that probe.
        const attempt = async (mode: 'encrypted' | 'plaintext'): Promise<void> => {
          trace.mode = mode;
          trace.attempts!.push(mode);
          if (mode === 'plaintext') console.warn('⚠️ [AUTH] Sending plaintext credentials (the form this console accepts; encrypted login answered empty)');
          try {
            const payload = await this.buildLoginPayload(mode, loginHost, zone);
            if (verbose) {
              try { describePayload(payload, mode, loginHost); } catch { /* logging never breaks the login */ }
            }
            user = (await call('authenticate', payload, false, loginHost, [TWO_FACTOR_PENDING_EXCEPTION])).result ?? null;
            if (user?.csrfToken) console.log('🔐 [AUTH] Credentials accepted, 2FA skipped (remembered device)');
          } catch (error) {
            if (!(error instanceof RPCException && error.isTwoFactorPending)) throw error;
            await submitTotp();
          }
          if (!user?.csrfToken) {
            console.log('🔐 [AUTH] authenticate returned no session; probing getUserInfo for the 2FA state');
            try {
              if (loginHost) await captcha();
              const probe = await call('getUserInfo', {}, false, undefined, [TWO_FACTOR_PENDING_EXCEPTION]);
              const u = probe?.result && typeof probe.result === 'object' ? (probe.result as AuthenticatedUser) : null;
              user = u?.csrfToken ? u : user;
            } catch (error) {
              if (!(error instanceof RPCException && error.isTwoFactorPending)) throw error;
              await submitTotp();
            }
          }
        };
        // Auto mode: the browser's encrypted form first; this console answers it with an EMPTY body and stays
        // logged out, while the plaintext form (the one the validated scripts used) gets the 2FA challenge.
        const modes: Array<'encrypted' | 'plaintext'> = this.usePlaintextLogin() ? ['plaintext'] : ['encrypted', 'plaintext'];
        for (const mode of modes) {
          await attempt(mode);
          // `user` is assigned inside closures; re-widen it so TS does not narrow it to null here
          user = user as AuthenticatedUser | null;
          if (user?.csrfToken) break;
          console.warn(`⚠️ [AUTH] ${mode} login answered without a session${mode === 'encrypted' ? ', retrying with plaintext credentials' : ''}`);
        }
      }

      user = user as AuthenticatedUser | null;
      if (!user?.csrfToken) {
        const describe = (st: LoginTraceStep | undefined): string => st
          ? `${st.rpc} result: ${st.resultType}${st.resultKeys?.length ? ` {${st.resultKeys.join(', ')}}` : ''}${st.resultType === 'undefined' ? ` (HTTP ${st.httpStatus ?? '?'}, ${st.bytes ?? '?'} B${st.bodyKeys?.length ? ` body {${st.bodyKeys.join(', ')}}` : ''})` : ''}`
          : 'authenticate not reached';
        const auth = [...trace.steps].reverse().find(st => st.rpc.endsWith('.authenticate'));
        const last = trace.steps[trace.steps.length - 1];
        const probe = last && last !== auth ? `; then ${describe(last)}` : '';
        throw new Error(`Login response did not contain a csrfToken (${describe(auth)}${probe}; HTTP ${auth?.httpStatus ?? last?.httpStatus ?? '?'}; PHPSESSID carried: ${trace.sessionCookieCarried === null ? 'unknown' : trace.sessionCookieCarried ? 'yes' : 'NO'}; key sha256:${trace.keyFingerprint ?? '?'}; ${trace.mode} credentials)`);
      }

      const session: SessionData = {
        phpsessid: this.extractPhpSessionId(),
        deviceId: this.extractDeviceId(),
        csrfToken: user.csrfToken,
        ...(typeof microservicesUrl === 'string' && { discoveredWsUrl: microservicesUrl.replace(/\/$/, '') })
      };
      this.session = session;
      this.lastAuthAt = new Date();
      this.lastAuthError = null;
      this.sessionVia = 'login';
      this.resumedAt = null;
      this.rememberProfile(user);

      // Verify the token the way the console does (getUserInfo with csrfToken)
      const userInfo = await call('getUserInfo', {}, true);
      if (!userInfo.result || typeof userInfo.result !== 'object') {
        throw new Error('getUserInfo returned no user after login');
      }
      this.rememberProfile(userInfo.result);
      // On the data volume for the next boot (resume instead of a login); deviceId is saved when the console sets it
      this.persistSession('login');
      console.log('✅ [AUTH] Logged in', {
        user: this.sessionProfile?.userName,
        sessionTimeoutMinutes: this.sessionProfile?.sessionTimeout,
        deviceRemembered: !!session.deviceId,
        ...(sentStoredDevice && { deviceFromDataVolume: this.extractDeviceId() === this.storedDeviceId })
      });
      const extra = this.runLoginOutcomeHook({ ok: true, rejected: false, trigger: label, message: null });
      if (verbose) {
        const u = userInfo.result as AuthenticatedUser;
        const roleRaw = u.role ?? u.roleName ?? u.userRole ?? u.profile?.role;
        const role = roleRaw === undefined || roleRaw === null ? 'n/a' : typeof roleRaw === 'object' ? this.safeBody(JSON.stringify(roleRaw)).slice(0, 60) : String(roleRaw).slice(0, 60);
        [
          `✅ [AUTH] LOGIN OK (${label}) after ${trace.steps.length} steps, ${Date.now() - startedAt} ms`,
          `   user: ${this.sessionProfile?.userName ?? '?'} · role: ${role} · session timeout: ${this.sessionProfile?.sessionTimeout ?? '?'} min · device remembered: ${session.deviceId ? 'yes' : 'no'}`,
          `   host: ${hostDesc()} · mode: ${trace.mode} · attempts: ${trace.attempts?.join(', ') || 'none (session already live)'}`,
          `   cookies in the jar: ${describeJar(Array.from(this.sessionCookies.keys()), this.getCookieAttributes())}`,
          ...extra.map(l => `   ${l}`)
        ].forEach(l => say(l));
      }
      return session;
    } catch (error) {
      this.session = null;
      this.sessionProfile = null;
      const message = error instanceof Error ? error.message : String(error);
      this.lastAuthError = { at: new Date(), message };
      const rejected = isCredentialRejection(error);
      const locked = error instanceof AccountLockedError;
      // A login that failed while carrying the stored device id: drop it so the following login / boot is clean
      // (no extra attempt here: the next login simply takes whatever deviceId the console issues). A pure network
      // failure says nothing about the id and keeps it.
      const networkOnly = !(error instanceof RPCException) && /socket hang up|ECONNRESET|ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ETIMEDOUT|timed out|EPROTO|certificate|TLS/i.test(message);
      if (sentStoredDevice && !networkOnly && this.storedDeviceId && this.extractDeviceId() === this.storedDeviceId) {
        this.sessionCookies.delete('deviceId');
        this.cookieAttrs.delete('deviceId');
        this.storedDeviceId = null;
        this.notifyPersistence(p => p.deviceDropped('the login carrying it failed'));
      }
      // One structured error log record (trigger, rejected, locked) instead of the console line alone
      errorLog.quiet(() => console.error(this.loginSafe(`❌ [AUTH] Login failed: ${message}`)));
      errorLog.record({
        source: 'login', severity: 'error', kind: locked ? 'locked' : rejected ? 'rejected' : error instanceof Error ? error.constructor.name : 'error',
        message: this.loginSafe(`Console login failed: ${message}`), stack: error instanceof Error ? this.loginSafe(error.stack ?? '') || null : null,
        context: { trigger: label, rejected, locked, steps: trace.steps.length, mode: trace.mode ?? null, durationMs: Date.now() - startedAt },
      });
      if (rejected || locked) {
        // One rejection is enough: the console locks the account after a few, so stop every automatic retry.
        // A locked account (getAvailabilityZones flag) blocks too, but is not a rejection for the restart counter.
        this.loginBlock = { since: new Date(), reason: message, kind: locked ? 'locked' : 'rejected' };
        console.error(`⛔ [AUTH] ${locked ? 'Account locked (failed login attempts exceeded)' : 'Credentials rejected by the console'}: automatic logins are now BLOCKED until an operator resets them (lockout protection)`);
      }
      const extra = this.runLoginOutcomeHook({ ok: false, rejected, trigger: label, message });
      if (verboseFailure) {
        try {
          const rpcErr = error instanceof RPCException ? error : null;
          const answer = rpcErr
            ? `exception ${rpcErr.exceptionType ?? '?'} code ${rpcErr.code ?? '?'} message ${JSON.stringify(rpcErr.rpcMessage.slice(0, 200))} (${lastEnvelope} envelope) from ${rpcErr.rpc ?? '?'}`
            : message.slice(0, 400);
          const network = !rpcErr && /socket hang up|ECONNRESET|ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ETIMEDOUT|timed out|EPROTO|certificate|TLS/i.test(message);
          const meaning = meaningOf(message, { rejection: rejected, captcha: error instanceof CaptchaRequiredError, network, twoFactorStep: /submitTwoFactorCode/.test(rpcErr?.rpc ?? ''), locked, zone: error instanceof LoginZoneError });
          const breaker = locked
            ? 'automatic logins BLOCKED (account locked; authenticate was NOT sent, not counted as a rejection). Next automatic attempt: none until "Retry login & start jobs" on /setup/ or a restart.'
            : rejected
            ? `automatic logins BLOCKED (credentials rejection; one is enough). Next automatic attempt: none until "Retry login & start jobs" on /setup/ or a restart.${this.loginOutcomeHook ? '' : ' EVERY RESTART SENDS ONE LOGIN.'}`
            : 'not tripped (not a credentials rejection): the next console request or "Retry login & start jobs" on /setup/ tries again; after a failed boot login the scheduled work stays off until then.';
          [
            `⛔ [AUTH] LOGIN FAILED (${label}) after ${trace.steps.length} steps, ${Date.now() - startedAt} ms`,
            `   host: ${hostDesc()} · mode: ${trace.mode} · attempts: ${trace.attempts?.join(', ') || 'none (failed before authenticate)'}`,
            `   answer: ${answer}`,
            `   meaning: ${meaning}`,
            `   breaker: ${breaker}`,
            ...extra.map(l => `   ${l}`)
          ].forEach(l => say(l, 'error'));
        } catch { /* logging never hides the login error */ }
      }
      // What kind of failure this was, for callers mapping it to an HTTP answer (route-errors.ts)
      const info: LoginFailureInfo = {
        rejected, locked,
        twoFactor: error instanceof RPCException && /submitTwoFactorCode/.test(error.rpc ?? ''),
        captcha: error instanceof CaptchaRequiredError,
        zone: error instanceof LoginZoneError
      };
      // Keep typed console exceptions (code/exceptionType) and the zone verdicts for callers
      const thrown = error instanceof RPCException || error instanceof AccountLockedError || error instanceof LoginZoneError
        ? error
        : new ConsoleLoginError(`Authentication failed: ${message}`, error);
      try { Object.defineProperty(thrown, 'loginFailure', { value: info, enumerable: false, configurable: true }); } catch { /* frozen error: unmarked */ }
      throw thrown;
    } finally {
      this.onKeyFetched = null;
    }
  }

  // Ask the console whether our session is live: result:null = none, code 9 = pending2fa, user object = ok
  async probeSession(): Promise<SessionProbeState> {
    const probedSession = this.session;
    let state: SessionProbeState;
    try {
      // 2FA pending is one of the probe's answers (state pending2fa), not an error
      const response = await this.sendRequest(SYSTEM_PATH, this.createRpcRequest('SecurityManager', 'getUserInfo'), true, undefined, [TWO_FACTOR_PENDING_EXCEPTION]);
      state = response.result && typeof response.result === 'object' ? 'ok' : 'none';
      if (state === 'ok') this.rememberProfile(response.result);
    } catch (error) {
      if (error instanceof RPCException && error.isTwoFactorPending) state = 'pending2fa';
      else if (this.isSessionExpiredError(error)) state = 'none';
      else throw error;
    }
    if (state !== 'ok' && probedSession && this.session === probedSession) {
      this.logHttp('session', { event: 'expired', reason: `getUserInfo probe: ${state}` });
      this.clearSession(`getUserInfo probe: ${state}`);
    }
    return state;
  }

  /** When the last successful login completed (null = never in this process). */
  getLastAuthAt(): Date | null {
    return this.lastAuthAt;
  }

  /** Shapes and fingerprints of the last login's RPCs (diagnostics; never values). */
  getLoginTrace(): LoginTrace | null {
    return this.loginTrace;
  }

  /** The last failed login in this process (cleared by the next successful one). */
  getLastAuthError(): { at: Date; message: string } | null {
    return this.lastAuthError;
  }

  getSessionProfile(): SessionProfile | null {
    return this.sessionProfile;
  }

  /** @deprecated Use generateCurrentTOTP(); kept because the shell code and orchestrator still call it. */
  generateFreshTOTP(): string {
    return this.generateCurrentTOTP();
  }

  async makeAuthenticatedRequest(
    service: string,
    action: string,
    method: string,
    data: any = {}
  ): Promise<RPCResponse> {
    await this.ensureSession();
    const request = this.createRpcRequest(action, method, data);
    return await this.makeRequest(`/webservice/${service}/system`, request, true);
  }

  async makeModelRequest(
    service: string,
    action: string,
    method: string,
    data: any = {},
    expect?: readonly string[]
  ): Promise<RPCResponse> {
    await this.ensureSession();
    const request = this.createRpcRequest(action, method, data);
    return await this.makeRequest(`/webservice/${service}/model`, request, true, undefined, expect);
  }

  /**
   * makeModelRequest that never logs in (the MCP endpoint's incident reads): no session = ConsoleSessionUnavailableError,
   * a session the console rejects is dropped and the error thrown (no re-login + retry as makeRequest does).
   */
  async makeModelRequestNoLogin(service: string, action: string, method: string, data: any = {}): Promise<RPCResponse> {
    return this.modelCall(service, action, method, data, { noLogin: true });
  }

  isAuthenticated(): boolean {
    // A stored session under its resume check does not count until the console confirmed it
    return this.session !== null && this.resumePromise === null;
  }

  // HAR-Validated: ID mapping (accepts Protected Entity ID or Endpoint ID) → endpoint ID.
  // 1) ProtectedEntities.getEntityInfo {protectedEntityId} (browse_to_the_device #131)
  // 2) ProtectedEntities.getProtectedEntityDetailsByEndpointId {endpointId} (A15-48 #183)
  // Throws when the endpoint reports no remote access capability.
  // For hostname / online-state lookups use DeviceResolver (src/server/device-resolver.ts).
  async getEndpointIdFromProtectedEntity(id: string): Promise<string> {
    if (!this.session) {
      throw new Error('Not authenticated. Call authenticate() first.');
    }

    // Attempt 1: treat input as Protected Entity ID
    let entity: any = null;
    try {
      const response = await this.makeModelRequest('CCORE', 'ProtectedEntities', 'getEntityInfo', { protectedEntityId: id });
      entity = response?.result?.protectedEntity ?? null;
    } catch {
      // Not a protected entity id (or lookup failed): try the endpoint-id path below
      if (this.debugConfig.logLevel === 'trace') {
        console.log('🔎 [ID-RESOLVE] Protected entity lookup failed; trying endpointId path');
      }
    }

    const endpointIdFromEntity = entity?.specifics?.endpointId;
    if (endpointIdFromEntity) {
      // Outside the try so the capability error reaches the caller
      if (entity.specifics.hasRemoteAccess === false) {
        throw new Error('This endpoint does not support remote access');
      }
      return endpointIdFromEntity;
    }

    // Attempt 2: treat input as Endpoint ID and validate via details call
    let details: EndpointDetails;
    try {
      details = await this.getEndpointDetails(id);
    } catch {
      throw new Error('No endpoint ID found for this protected entity');
    }
    if (details.features?.remoteAccess === false) {
      throw new Error('This endpoint does not support remote access');
    }
    return details.endpointId || id;
  }

  // HAR: SecurityManager.isIdpRequestAuthorized returns a bare boolean, and `false`
  // in every capture, including sessions that then work. Informational only.
  async checkRemoteAccess(endpointId: string): Promise<RemoteSessionAuth> {
    if (!this.session?.csrfToken) {
      throw new Error('Not authenticated. Call authenticate() first.');
    }

    const request = this.createRpcRequest('SecurityManager', 'isIdpRequestAuthorized', {
      resourceId: endpointId,
      fromLocation: 1
    });

    const response = await this.makeRequest('/webservice/CCORE/system', request, true);

    return {
      resourceId: endpointId,
      fromLocation: 1,
      authorized: response.result === true
    };
  }

  async getEndpointDetails(endpointId: string): Promise<EndpointDetails> {
    if (!this.session?.csrfToken) {
      throw new Error('Not authenticated. Call authenticate() first.');
    }

    const request = this.createRpcRequest('ProtectedEntities', 'getProtectedEntityDetailsByEndpointId', {
      endpointId: endpointId
    });

    const response = await this.makeRequest('/webservice/CCORE/model', request, true);
    
    if (response.result) {
      return response.result;
    }
    
    throw new Error('Failed to get endpoint details');
  }



  // ---------------------------------------------------------------------------
  // Remote-access file storage (HAR-validated, remote_session #118/#120/#122/#124)
  //
  // The remote shell itself (Socket.IO session, keystrokes, output capture) lives
  // only in src/orchestrator/remote-session-orchestrator.ts. These helpers are the
  // plain HTTP calls the console UI makes around a shell session; they live here
  // because they need the session cookies and the HTTPS agent.
  // ---------------------------------------------------------------------------

  // Low-level HTTPS request to the console that carries ALL session cookies
  // (lang, deviceId, PHPSESSID). Resolves with the raw response stream so large
  // bodies (ZIP downloads) are not buffered here.
  private consoleHttpRequest(
    method: 'GET' | 'POST',
    path: string,
    body?: Buffer,
    headers: Record<string, string | number> = {}
  ): Promise<import('http').IncomingMessage> {
    const target = new URL(this.baseUrl);
    return new Promise((resolve, reject) => {
      const req = https.request({
        hostname: target.hostname,
        port: target.port || 443,
        path,
        method,
        agent: this.httpsAgent,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0',
          'Accept': '*/*',
          'Origin': this.baseUrl,
          'Referer': `${this.baseUrl}/`,
          'Cookie': this.getCookieString(),
          ...(body ? { 'Content-Length': body.length } : {}),
          ...headers
        }
      }, resolve);
      req.on('error', reject);
      // Never put the query string (csrfToken) into errors or logs.
      const pathname = path.split('?')[0];
      req.setTimeout(120000, () => req.destroy(new Error(`Console request timeout: ${method} ${pathname}`)));
      if (body) req.write(body);
      req.end();
    });
  }

  private async readBody(res: import('http').IncomingMessage, maxBytes: number = 10 * 1024 * 1024): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of res) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        res.destroy();
        throw new Error(`Response body exceeds ${maxBytes} bytes`);
      }
      chunks.push(buf);
    }
    return Buffer.concat(chunks);
  }

  // HAR #118: Company.getCompanyCentralizedStorageLimit {companyId, profile:"remoteAccess"}
  // on CCORE/model. Returns the byte limit (HAR: 2684354560) or null if unknown.
  async getCentralizedStorageLimit(companyId?: string, profile: string = 'remoteAccess'): Promise<number | null> {
    const data: Record<string, string> = { profile };
    if (companyId) data.companyId = companyId;
    const response = await this.makeModelRequest('CCORE', 'Company', 'getCompanyCentralizedStorageLimit', data);
    return typeof response.result === 'number' ? response.result : null;
  }

  // HAR #122: RemoteShellActivity.prepareDownloadingProcess on CloudEndpoints/model.
  // `streamId` is the SERVER-composed id from the stream-start ack ("<socket.id>-<uuid>").
  // The HAR response is `result: null`; the storage id then arrives on the WebSocket in the
  // remoteAccessUploadFinished stream frame (files[0].id). Sent directly (not via makeRequest) because makeRequest treats
  // `result: null` as an expired session and would wipe the session.
  async prepareRemoteDownload(streamId: string, path: string, password: string = ''): Promise<unknown> {
    if (!this.session?.csrfToken) {
      throw new Error('Not authenticated. Call authenticate() first.');
    }
    const rpc = this.createRpcRequest('RemoteShellActivity', 'prepareDownloadingProcess', { streamId, path, password });
    const body = Buffer.from(JSON.stringify(rpc), 'utf8');
    const res = await this.consoleHttpRequest(
      'POST',
      `/webservice/CloudEndpoints/model?csrfToken=${this.session.csrfToken}`,
      body,
      { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }
    );
    const text = (await this.readBody(res)).toString('utf8');
    if ((res.statusCode || 0) >= 400) {
      throw new Error(`prepareDownloadingProcess failed: HTTP ${res.statusCode}`);
    }
    let parsed: { result?: unknown; error?: unknown; message?: unknown } = {};
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error('prepareDownloadingProcess returned a non-JSON response');
    }
    if (parsed.error) {
      throw new Error(`prepareDownloadingProcess error: ${typeof parsed.error === 'string' ? parsed.error : JSON.stringify(parsed.error)}`);
    }
    return parsed.result ?? null;
  }

  // HAR #124: GET /storage/remoteAccess/<id> with all session cookies -> ZIP
  // (application/octet-stream, entry = path without drive letter). Returns the open
  // response stream; the caller consumes or pipes it.
  async openRemoteAccessDownload(storageId: string): Promise<import('http').IncomingMessage> {
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(storageId)) {
      throw new Error('Invalid remote-access storage id');
    }
    const res = await this.consoleHttpRequest('GET', `/storage/remoteAccess/${storageId}`, undefined, {
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
    });
    if ((res.statusCode || 0) !== 200) {
      res.resume();
      throw new Error(`Remote-access storage download failed: HTTP ${res.statusCode}`);
    }
    return res;
  }

  // HAR #120: POST /storage/remoteAccess, multipart with ONE file part whose `name` equals the
  // filename (name="X"; filename="X"), no CSRF. Response: {success, files:[{name, success, id, url, filename}]}.
  /**
   * POST /storage/remoteAccess. With `metadata` ({streamId: <server stream id>, path: <endpoint folder>}) the
   * console pushes the file to the endpoint of that remote-shell stream (console v15670 uploadFiles); the
   * endpoint answers on the stream with remoteAccessDownloadFinished.
   */
  async uploadToRemoteAccessStorage(file: Buffer, fileName: string, metadata?: { streamId: string; path: string }): Promise<import('../types/index.js').RemoteAccessStorageUpload> {
    if (!this.isAuthenticated()) {
      throw new Error('Authentication required for file upload');
    }
    // Header-safe filename: the route already rejects path separators; also strip
    // quotes and control characters so the Content-Disposition cannot be broken.
    // eslint-disable-next-line no-control-regex
    const safeName = fileName.replace(/["\\/\r\n\u0000-\u001f]/g, '_');
    const boundary = `---------------------------${crypto.randomBytes(12).toString('hex')}`;
    const head = Buffer.from(
      `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="${safeName}"; filename="${safeName}"\r\n` +
      'Content-Type: application/octet-stream\r\n\r\n',
      'utf8'
    );
    const meta = metadata
      ? Buffer.from(`\r\n--${boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n\r\n${JSON.stringify(metadata)}`, 'utf8')
      : Buffer.alloc(0);
    const tail = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
    const body = Buffer.concat([head, file, meta, tail]);

    const res = await this.consoleHttpRequest('POST', '/storage/remoteAccess', body, {
      'Content-Type': `multipart/form-data; boundary=${boundary}`
    });
    const text = (await this.readBody(res)).toString('utf8');
    if ((res.statusCode || 0) >= 400) {
      throw new Error(`Console storage upload failed: HTTP ${res.statusCode}`);
    }
    let parsed: { success?: boolean; files?: Array<{ id?: string; url?: string; name?: string; filename?: string; success?: boolean }> };
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error('Console storage upload returned a non-JSON response');
    }
    const entry = parsed.files?.[0];
    if (!parsed.success || !entry || entry.success === false || !entry.id) {
      throw new Error('Console storage upload was not accepted');
    }
    return {
      success: true,
      fileId: entry.id,
      url: entry.url || `/storage/remoteAccess/${entry.id}`,
      name: entry.name || entry.filename || safeName
    };
  }

  getSessionInfo(): { csrfToken: string | null; sessionId: string | undefined; deviceId: string } {
    return {
      csrfToken: this.session?.csrfToken || null,
      sessionId: this.sessionCookies.get('PHPSESSID'),
      deviceId: this.session?.deviceId || ''
    };
  }

  // Session expiry comes only from structured signals: HTTP 401/403 (SessionExpiredError) or an RPC exception
  // whose code/exceptionType/message indicates auth or CSRF trouble. result:null is a normal success, never expiry.
  private isSessionExpiredError(error: unknown): boolean {
    return error instanceof SessionExpiredError || (error instanceof RPCException && error.isSessionError);
  }

  // Drop the server session (PHPSESSID + csrfToken) but keep the long-lived browser identity cookies
  // (deviceId lets the next login skip 2FA for skip2FAPeriod days; lang is the UI language)
  private clearSession(reason: string = 'session ended'): void {
    const had = this.session !== null;
    this.session = null;
    this.sessionProfile = null;
    this.sessionCookies.delete('PHPSESSID');
    this.sessionVia = 'login';
    this.resumedAt = null;
    // The stored copy is as dead as this one: the next boot must not try it
    if (had) this.notifyPersistence(p => p.sessionCleared(reason));
  }

  // ---- Session material kept across restarts (src/server/console-session-store.ts) ----

  /** Report the console-issued deviceId and the live session to `p` (null = memory only, the old behaviour). */
  setSessionPersistence(p: ConsoleSessionPersistence | null): void {
    this.persistence = p;
  }

  private notifyPersistence(fn: (p: ConsoleSessionPersistence) => void): void {
    if (!this.persistence) return;
    try {
      fn(this.persistence);
    } catch (e) {
      console.error(this.loginSafe(`❌ [AUTH] console session persistence failed: ${e instanceof Error ? e.message : String(e)}`));
    }
  }

  /**
   * Put a deviceId the console issued before a restart into the jar, exactly where a freshly issued one sits (one jar
   * for the console and the SSO host, as the Domain=.<parent> cookie reaches both). Only ever a console-issued value:
   * a synthetic one broke the WebSocket authenticate once (2026-11-05).
   */
  adoptStoredDevice(id: string, issuedAt: string | null, attrs: { domain: string | null; path: string | null } | null = null): void {
    if (!id || this.sessionCookies.get('deviceId') === id) return;
    this.sessionCookies.set('deviceId', id);
    if (attrs) this.cookieAttrs.set('deviceId', attrs);
    this.storedDeviceId = id;
    this.storedDeviceIssuedAt = issuedAt;
  }

  private storedDeviceIssuedAt: string | null = null;

  private onDeviceCookie(value: string | null, previous: string | null, maxAge: string | null, expires: string | null): void {
    if (value === null) {
      if (previous !== null) {
        if (previous === this.storedDeviceId) this.storedDeviceId = null;
        this.notifyPersistence(p => p.deviceDropped('the console deleted the deviceId cookie'));
      }
      return;
    }
    if (value === previous) return;
    if (this.storedDeviceId && value !== this.storedDeviceId) this.storedDeviceId = null; // the console issued another
    const seconds = maxAge !== null ? Number(maxAge) : NaN;
    const expiresAt = Number.isFinite(seconds) && seconds > 0 ? new Date(Date.now() + seconds * 1000) : expires && Number.isFinite(Date.parse(expires)) ? new Date(expires) : null;
    this.notifyPersistence(p => p.deviceIssued(value, expiresAt));
  }

  /** The live session for the data volume: cookies without deviceId (stored on its own), csrfToken, timeout. */
  private persistSession(_why: string): void {
    if (!this.persistence || !this.session?.csrfToken || !this.sessionCookies.get('PHPSESSID')) return;
    const cookies = Object.fromEntries(Array.from(this.sessionCookies.entries()).filter(([k]) => k !== 'deviceId'));
    const cookieAttrs = Object.fromEntries(Array.from(this.cookieAttrs.entries()).filter(([k]) => k in cookies));
    const snapshot: PersistedConsoleSession = {
      cookies, cookieAttrs,
      csrfToken: this.session.csrfToken,
      loginAt: (this.lastAuthAt ?? new Date()).toISOString(),
      sessionTimeoutMinutes: typeof this.sessionProfile?.sessionTimeout === 'number' ? this.sessionProfile.sessionTimeout : null,
      loginMode: this.sessionVia === 'resumed' ? this.resumedLoginMode : this.loginTrace?.mode ?? null,
      ...(this.session.discoveredWsUrl && { discoveredWsUrl: this.session.discoveredWsUrl })
    };
    this.lastPersistAt = Date.now();
    this.notifyPersistence(p => p.sessionSaved(snapshot));
  }

  private resumedLoginMode: string | null = null;

  /** Throttled save after successful console calls, so the stored session's age follows the console's idle timer. */
  private touchPersistedSession(): void {
    if (this.persistence && this.session && Date.now() - this.lastPersistAt > 60_000) this.persistSession('activity');
  }

  /** Save the live session now (graceful shutdown: the session must survive the restart; there is no logout). */
  persistSessionNow(): void {
    if (this.session && !this.resumePromise) this.persistSession('shutdown');
  }

  /**
   * Try to continue a session stored before a restart: ONE getUserInfo (with its csrfToken) carrying the stored
   * cookies. The user → the session is adopted (no login, no 2FA, no "new device" event); null / 2FA pending / 401 /
   * any error → the stored cookies are dropped and the caller logs in. Never a login attempt: the login outcome hook
   * (restart guard) is not called and the login breaker is not touched.
   */
  async resumeSession(stored: PersistedConsoleSession): Promise<ResumeResult> {
    if (this.session) return { ok: true, loginAt: (this.lastAuthAt ?? new Date()).toISOString() };
    if (this.loginPromise) return { ok: false, reason: 'a login is already running', network: false };
    if (this.resumePromise) return this.resumePromise;
    this.resumePromise = this.performResume(stored).finally(() => { this.resumePromise = null; });
    return this.resumePromise;
  }

  private async performResume(stored: PersistedConsoleSession): Promise<ResumeResult> {
    const injected = Object.keys(stored.cookies).filter(k => k !== 'deviceId' && k !== 'lang');
    for (const [k, v] of Object.entries(stored.cookies)) if (k !== 'deviceId') this.sessionCookies.set(k, v);
    for (const [k, a] of Object.entries(stored.cookieAttrs ?? {})) if (k in stored.cookies) this.cookieAttrs.set(k, a);
    this.session = {
      phpsessid: stored.cookies.PHPSESSID ?? '',
      deviceId: this.extractDeviceId(),
      csrfToken: stored.csrfToken,
      ...(stored.discoveredWsUrl && { discoveredWsUrl: stored.discoveredWsUrl })
    };
    const candidate = this.session;
    const fail = (reason: string, network: boolean): ResumeResult => {
      if (this.session === candidate) {
        this.session = null;
        this.sessionProfile = null;
        for (const k of injected) this.sessionCookies.delete(k);
      }
      return { ok: false, reason, network };
    };
    let user: AuthenticatedUser | null = null;
    try {
      // 2FA pending is one of the resume check's answers (resume fails, a login follows), not an error
      const res = await this.sendRequest(SYSTEM_PATH, this.createRpcRequest('SecurityManager', 'getUserInfo'), true, undefined, [TWO_FACTOR_PENDING_EXCEPTION]);
      user = res?.result && typeof res.result === 'object' ? (res.result as AuthenticatedUser) : null;
      if (!user) return fail('getUserInfo answered logged out', false);
    } catch (error) {
      if (error instanceof RPCException && error.isTwoFactorPending) return fail('getUserInfo answered 2FA pending', false);
      if (this.isSessionExpiredError(error)) return fail(`session expired (${error instanceof Error ? error.message : String(error)})`, false);
      if (error instanceof RPCException) return fail(`getUserInfo answered ${error.exceptionType ?? 'an exception'} code ${error.code ?? '?'}`, false);
      return fail(`getUserInfo failed: ${error instanceof Error ? error.message : String(error)}`, true);
    }
    if (this.session !== candidate) return { ok: false, reason: 'the session changed during the check', network: false };
    if (typeof user.csrfToken === 'string' && user.csrfToken && user.csrfToken !== candidate.csrfToken) candidate.csrfToken = user.csrfToken;
    candidate.phpsessid = this.extractPhpSessionId();
    candidate.deviceId = this.extractDeviceId();
    this.rememberProfile(user);
    if (this.sessionProfile && this.sessionProfile.sessionTimeout === undefined && typeof stored.sessionTimeoutMinutes === 'number') this.sessionProfile.sessionTimeout = stored.sessionTimeoutMinutes;
    const loginAt = Number.isFinite(Date.parse(stored.loginAt)) ? new Date(stored.loginAt) : new Date();
    this.lastAuthAt = loginAt;
    this.lastAuthError = null;
    this.sessionVia = 'resumed';
    this.resumedAt = new Date();
    this.resumedLoginMode = stored.loginMode;
    this.persistSession('resumed');
    return { ok: true, loginAt: loginAt.toISOString() };
  }

  /** How the live session came to be, for the status surfaces (null = no session). */
  getSessionOrigin(): SessionOrigin | null {
    if (!this.session || this.resumePromise) return null;
    const device = this.extractDeviceId();
    return {
      via: this.sessionVia,
      loginAt: this.lastAuthAt ? this.lastAuthAt.toISOString() : null,
      resumedAt: this.resumedAt ? this.resumedAt.toISOString() : null,
      deviceRemembered: !!device,
      deviceStored: !!device && device === this.storedDeviceId
    };
  }

  /** A device id is in the jar (console-issued, in this process or adopted from the data volume). */
  hasDeviceId(): boolean {
    return !!this.extractDeviceId();
  }

  // Get current session cookies for WebSocket authentication
  /** Set-Cookie attributes per cookie name (domain/path), never values. */
  getCookieAttributes(): Record<string, { domain: string | null; path: string | null }> {
    return Object.fromEntries(this.cookieAttrs.entries());
  }

  getSessionCookies(): Record<string, string> {
    const cookies: Record<string, string> = {};
    this.sessionCookies.forEach((value, key) => {
      cookies[key] = value;
    });
    return cookies;
  }

  // Get base URL for WebSocket authentication
  getBaseUrl(): string {
    return this.baseUrl;
  }

  /** Drop the session and cookie jar and close pooled sockets (throwaway clients, e.g. /setup validation). */
  dispose(): void {
    this.clearSession();
    this.sessionCookies.clear();
    this.httpsAgent.destroy();
  }

  // =====================================================================
  // HAR-Validated: Quarantine & Tasks (all on CloudEndpoints/model)
  // retrieve_file_check_task_download_file #141-#197, quarantine #27-#195
  // =====================================================================

  // Console date format used by every filter in the HARs: "YYYY-MM-DDTHH:mm:ss"
  private static consoleDate(d: Date, endOfDay: boolean): string {
    const day = d.toISOString().slice(0, 10);
    return `${day}T${endOfDay ? '23:59:59' : '00:00:00'}`;
  }

  private static dateWindow(days: number): { min: string; max: string } {
    const now = Date.now();
    // max = end of tomorrow (UTC) so records stamped in a console timezone ahead of UTC are included
    return {
      min: EDRClient.consoleDate(new Date(now - days * 86400000), false),
      max: EDRClient.consoleDate(new Date(now + 86400000), true)
    };
  }

  // Calls CloudEndpoints/model and throws on {type:"exception"} (the auth layer may already throw RPCException)
  private async cloudEndpointsCall(action: string, method: string, data: any, opts: ConsoleCallOptions = {}): Promise<any> {
    const response: any = await this.modelCall('CloudEndpoints', action, method, data, opts);
    if (response && response.type === 'exception') {
      const err: any = new Error(response.message || `${action}.${method} failed`);
      err.name = 'RPCException';
      err.rpcException = true;
      err.exceptionType = response.exceptionType;
      throw err;
    }
    return response?.result ?? null;
  }

  // QuarantineEndpoints.readRecords (UI always sends a date window; default 30 days like the console)
  /** opts.noLogin: never log in for it (the quarantine lane): no session = ConsoleSessionUnavailableError. */
  async listQuarantine(filters: QuarantineFilter = {}, opts: ConsoleCallOptions = {}): Promise<QuarantineListResult> {
    const win = EDRClient.dateWindow(30);
    const filter: Array<{ property: string; value: string }> = [
      { property: 'quarantinedDate[min]', value: filters.quarantinedDateMin || win.min },
      { property: 'quarantinedDate[max]', value: filters.quarantinedDateMax || win.max }
    ];
    if (filters.filePath) {
      filter.push({ property: 'source.filePath', value: filters.filePath });
    }

    const result = await this.cloudEndpointsCall('QuarantineEndpoints', 'readRecords', {
      page: filters.page || 1,
      limit: filters.limit || 100,
      filter,
      sort: filters.sort || 'quarantinedDate',
      dir: filters.dir || 'DESC'
    }, opts);
    if (!result) {
      throw new Error('Failed to fetch quarantine data');
    }
    return {
      data: Array.isArray(result.data) ? result.data : [],
      total: typeof result.total === 'number' ? result.total : undefined
    };
  }

  /**
   * Find full quarantine records by _id. The HARs show no _id filter, so this pages through
   * the date window (100 records per call, newest first) until all ids are found.
   * Cost: up to `maxPages` readRecords calls (default 20 → 2,000 records / 30 days).
   */
  async findQuarantineRecords(
    ids: string[],
    opts: { days?: number; maxPages?: number } = {}
  ): Promise<Map<string, QuarantineRawRecord>> {
    const wanted = new Set(ids);
    const found = new Map<string, QuarantineRawRecord>();
    if (wanted.size === 0) return found;

    const win = EDRClient.dateWindow(opts.days ?? 30);
    const maxPages = opts.maxPages ?? 20;
    const limit = 100;
    for (let page = 1; page <= maxPages && found.size < wanted.size; page++) {
      const { data } = await this.listQuarantine({
        page,
        limit,
        quarantinedDateMin: win.min,
        quarantinedDateMax: win.max
      });
      for (const rec of data) {
        if (rec && wanted.has(rec._id)) found.set(rec._id, rec);
      }
      if (data.length < limit) break;
    }
    return found;
  }

  // QuarantineEndpoints.validateRetrieveAction {endpointId} → null = allowed; RPCException = denied
  async validateQuarantineRetrieval(endpointId: string): Promise<QuarantineFileValidationResponse> {
    await this.cloudEndpointsCall('QuarantineEndpoints', 'validateRetrieveAction', { endpointId });
    return null;
  }

  /**
   * QuarantineEndpoints.retrieveQuarantineFile with FULL record objects (as read from readRecords).
   * archiveName must not end with ".zip" (the server appends it). Returns only {success:true};
   * progress is visible on the record: actionStatus 0 → 5 → 7 + archiveSpecifics.
   */
  async retrieveQuarantineFile(
    records: QuarantineRawRecord[],
    archiveName: string,
    archivePassword: string
  ): Promise<QuarantineRetrievalResponse> {
    const name = archiveName.replace(/\.zip$/i, '');
    const result = await this.cloudEndpointsCall('QuarantineEndpoints', 'retrieveQuarantineFile', {
      records,
      archiveName: name,
      archivePassword
    });
    return { success: result?.success === true };
  }

  // QuarantineFiles.validateRetrievedFile {fileId} → null = OK (must precede the storage download)
  async validateRetrievedFile(fileId: string): Promise<QuarantineFileValidationResponse> {
    await this.cloudEndpointsCall('QuarantineFiles', 'validateRetrievedFile', { fileId });
    return null;
  }

  /**
   * GET /storage/quarantine/<fileId> with all session cookies (lang, deviceId, PHPSESSID), as the
   * browser does (#197). Resolves with the raw response stream; caller must consume or destroy it.
   */
  async openQuarantineArchive(fileId: string): Promise<IncomingMessage> {
    if (!/^[A-Za-z0-9_-]+$/.test(fileId)) {
      throw new Error('Invalid fileId');
    }
    const url = new URL(`${this.baseUrl}/storage/quarantine/${encodeURIComponent(fileId)}`);
    return new Promise((resolve, reject) => {
      const req = https.request(
        url,
        {
          method: 'GET',
          agent: this.httpsAgent,
          headers: {
            'Cookie': this.getCookieString(),
            'Referer': `${this.baseUrl}/`,
            'Accept': '*/*',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0'
          },
          timeout: 120000
        },
        (res) => resolve(res)
      );
      req.on('timeout', () => req.destroy(new Error('Quarantine archive download timed out')));
      req.on('error', reject);
      req.end();
    });
  }

  // =====================================================================
  // HAR-Validated: console user activity (Accounts > User Activity) and the remote-shell session logs
  // (audit_logs_download capture): Logs.readRecords on CloudEndpoints/model, RemoteShellAudit.fileExists on
  // CCORE/model, POST /webservice/Download/model/RemoteShellAudit/downloadLog (form body streamId).
  // =====================================================================

  /**
   * One model RPC. noLogin: never log in for it (the background lane: the service account locks after a few
   * failed logins): no session = ConsoleSessionUnavailableError; a session the console rejects is dropped (as
   * makeRequest does) and the error thrown, so the next foreground request logs in through the shared handling.
   */
  private async modelCall(service: string, action: string, method: string, data: unknown, opts: ConsoleCallOptions = {}): Promise<RPCResponse> {
    if (!opts.noLogin) return this.makeModelRequest(service, action, method, data, opts.expectExceptions);
    const session = this.session;
    if (!session) throw new ConsoleSessionUnavailableError();
    try {
      return await this.sendRequest(`/webservice/${service}/model`, this.createRpcRequest(action, method, data), true, undefined, opts.expectExceptions);
    } catch (error) {
      if (this.isSessionExpiredError(error) && this.session === session) {
        this.logHttp('session', { event: 'expired', rpc: `${action}.${method}`, reason: (error as Error).message });
        this.clearSession();
      }
      throw error;
    }
  }

  /** The companyId Logs.readRecords needs (getUserInfo result.company.id; asked once per session when unknown). */
  private async activityCompanyId(opts: ConsoleCallOptions): Promise<string> {
    return (await this.consoleCompany(opts, false)).id;
  }

  /**
   * The signed-in user's company (getUserInfo result.company: id and name), as the historical search
   * (EdrStandardEvents filter.companyId) and Live Search (targetFilters.companyId / companyName) send it. Asked once
   * per session when unknown; `needName` also asks when only the id is known (a resumed session).
   */
  async consoleCompany(opts: ConsoleCallOptions = {}, needName = true): Promise<{ id: string; name: string | null }> {
    if (!opts.noLogin) await this.ensureSession();
    if (!this.session) throw new ConsoleSessionUnavailableError();
    const known = this.sessionProfile;
    if (known?.companyId && (!needName || known.companyName !== undefined)) return { id: known.companyId, name: known.companyName ?? null };
    const session = this.session;
    let r: RPCResponse;
    try {
      r = await this.sendRequest(SYSTEM_PATH, this.createRpcRequest('SecurityManager', 'getUserInfo'), true);
    } catch (error) {
      if (this.isSessionExpiredError(error) && this.session === session) this.clearSession();
      throw error;
    }
    if (r.result && typeof r.result === 'object') this.rememberProfile(r.result as AuthenticatedUser);
    const id = this.sessionProfile?.companyId;
    if (!id) throw new Error('getUserInfo returned no company id');
    // Asked once: a user record without a company name stays null (not asked again on every call)
    if (this.sessionProfile && this.sessionProfile.companyName === undefined) this.sessionProfile.companyName = null;
    return { id, name: this.sessionProfile?.companyName ?? null };
  }

  /**
   * Logs.readRecords: the console's user activity for one created window (HAR: data {companyId, filter:[{property,
   * value}], limit, page, sort, dir}; created[min]/[max] carry an offset; rows' `created` has none). A result set
   * the console finds too large answers Exceptions\LogsQueryResultExceedsLimitException (thrown as RPCException,
   * see isLogsLimitExceeded): narrow the window.
   */
  async listActivity(f: ActivityFilter, opts: ConsoleCallOptions = {}): Promise<ActivityListResult> {
    const companyId = await this.activityCompanyId(opts);
    const filter: Array<{ property: string; value: string | number }> = [
      ...(f.extra ?? []),
      { property: 'created[min]', value: f.createdMin },
      { property: 'created[max]', value: f.createdMax }
    ];
    const response: any = await this.modelCall('CloudEndpoints', 'Logs', 'readRecords', {
      companyId, filter, limit: f.limit || 100, page: f.page || 1, sort: 'created', dir: f.dir || 'ASC'
    }, opts);
    const result = response?.result;
    if (!result || typeof result !== 'object') throw new Error('Logs.readRecords returned no result');
    return { data: Array.isArray(result.data) ? result.data : [], total: typeof result.total === 'number' ? result.total : undefined };
  }

  /** RemoteShellAudit.fileExists {streamId} → whether the console has the session log of that remote-shell stream. */
  async remoteShellAuditExists(streamId: string, opts: ConsoleCallOptions = {}): Promise<boolean> {
    if (!STREAM_ID_RE.test(streamId)) throw new Error('Invalid remote-shell stream id');
    const response: any = await this.modelCall('CCORE', 'RemoteShellAudit', 'fileExists', { streamId }, opts);
    return response?.result === true;
  }

  /**
   * POST /webservice/Download/model/RemoteShellAudit/downloadLog?csrfToken=… with the form body streamId=<id>, as
   * the console's hidden iframe does: answers application/zip (one .txt entry, the terminal transcript). Resolves
   * with the open response (status 200, not an HTML page); the caller consumes or destroys it.
   */
  async openRemoteShellAuditLog(streamId: string, opts: ConsoleCallOptions = {}): Promise<IncomingMessage> {
    if (!STREAM_ID_RE.test(streamId)) throw new Error('Invalid remote-shell stream id');
    if (!opts.noLogin) await this.ensureSession();
    const csrf = this.session?.csrfToken;
    if (!csrf) throw new ConsoleSessionUnavailableError();
    const body = Buffer.from(`streamId=${encodeURIComponent(streamId)}`, 'utf8');
    const res = await this.consoleHttpRequest('POST', `/webservice/Download/model/RemoteShellAudit/downloadLog?csrfToken=${csrf}`, body, {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
    });
    const status = res.statusCode || 0;
    const ctype = String(res.headers['content-type'] || '');
    if (status !== 200 || /text\/html|json|javascript/i.test(ctype)) {
      res.resume();
      if (status === 401 || status === 403) {
        if (this.session?.csrfToken === csrf) this.clearSession();
        throw new SessionExpiredError(`HTTP ${status} from RemoteShellAudit/downloadLog`);
      }
      throw new Error(`RemoteShellAudit/downloadLog answered HTTP ${status}${ctype ? ` (${ctype.split(';')[0]})` : ''} instead of a ZIP`);
    }
    return res;
  }

  // =====================================================================
  // HAR-Validated: GravityZone tags, READ ONLY (tags_add_download + search_tags captures). GzTags.readRecords on
  // CloudEndpoints/model {extraParams:{companyId:[id]}, limit, page} answers every tag type in one list ({data, total});
  // getRecordsCount / getMaxAllowedCompanyTagsForCompany on CCORE/model answer a number. The companyId is the
  // session user's company (getUserInfo, asked once per session), as for Logs.readRecords.
  // =====================================================================

  /** GzTags.readRecords: one page (1-based) of the company's tags, all types (0 = custom, 1 = automatic). */
  async listTags(page: number = 1, limit: number = 100, opts: ConsoleCallOptions = {}): Promise<GzTagListResult> {
    const companyId = await this.activityCompanyId(opts);
    const response: any = await this.modelCall('CloudEndpoints', 'GzTags', 'readRecords', {
      limit, page, extraParams: { companyId: [companyId] }
    }, opts);
    const result = response?.result;
    if (!result || typeof result !== 'object' || !Array.isArray(result.data)) throw new Error('GzTags.readRecords returned no tag list');
    return { data: result.data, total: typeof result.total === 'number' ? result.total : undefined };
  }

  /** GzTags.getRecordsCount {parameters:{extraParams:{companyId:[id]}}}: the number of tags (all types). */
  async countTags(opts: ConsoleCallOptions = {}): Promise<number> {
    const companyId = await this.activityCompanyId(opts);
    const response: any = await this.modelCall('CCORE', 'GzTags', 'getRecordsCount', { parameters: { extraParams: { companyId: [companyId] } } }, opts);
    const n = response?.result;
    if (typeof n !== 'number' || !Number.isFinite(n)) throw new Error('GzTags.getRecordsCount returned no number');
    return n;
  }

  /** GzTags.getMaxAllowedCompanyTagsForCompany {parameters:{extraParams:{companyId}}}: the company's tag limit. */
  async maxAllowedTags(opts: ConsoleCallOptions = {}): Promise<number> {
    const companyId = await this.activityCompanyId(opts);
    const response: any = await this.modelCall('CCORE', 'GzTags', 'getMaxAllowedCompanyTagsForCompany', { parameters: { extraParams: { companyId } } }, opts);
    const n = response?.result;
    if (typeof n !== 'number' || !Number.isFinite(n)) throw new Error('GzTags.getMaxAllowedCompanyTagsForCompany returned no number');
    return n;
  }

  // =====================================================================
  // HAR-Validated: GravityZone tag WRITES (tags_add_download, tags_manager_unassign_tag, delete_tags_manager captures).
  // ProtectedEntitiesEPS.assignTags / unassignTags on CEPS/model; GzTags.updateRecords / removeRecords / getTagById /
  // checkIfTagNameIsUnique on CloudEndpoints/model. Every write answered {success:true} in the captures; anything else
  // (no success flag, success false, an exception) is thrown as TagWriteRejectedError / RPCException. The assign /
  // unassign payload is re-checked here (src/tags/payload.ts: custom tags only, managed endpoints only, one company)
  // before anything is sent. Callers pass noLogin (the tag operation lane and the tag routes never log in).
  // =====================================================================

  /** One tag write; {success:true} required. */
  private async tagWrite(service: string, action: string, method: string, data: unknown, opts: ConsoleCallOptions): Promise<void> {
    const response: any = await this.modelCall(service, action, method, data, opts);
    if (response?.type === 'exception') throw new RPCException(response, `${action}.${method}`);
    if (response?.result?.success !== true) throw new TagWriteRejectedError(`${action}.${method}`, response?.result);
  }

  /** ProtectedEntitiesEPS.assignTags (adds the tags; newTags are created and added in the same call). */
  async assignTags(payload: AssignTagsPayload, opts: ConsoleCallOptions = {}): Promise<void> {
    assertWritablePayload(payload, 'assignTags');
    await this.tagWrite('CEPS', 'ProtectedEntitiesEPS', 'assignTags', payload, opts);
  }

  /** ProtectedEntitiesEPS.unassignTags. */
  async unassignTags(payload: UnassignTagsPayload, opts: ConsoleCallOptions = {}): Promise<void> {
    assertWritablePayload(payload, 'unassignTags');
    await this.tagWrite('CEPS', 'ProtectedEntitiesEPS', 'unassignTags', payload, opts);
  }

  /**
   * GzTags.updateRecords {records:[{_id, name, description, type:0}]} (rename / description). Custom tags only, checked
   * HERE on a fresh GzTags.getTagById read (whatever the caller checked): not custom / unknown type → refused before sending.
   */
  async updateTag(tag: { _id: string; name: string; description: string | null }, opts: ConsoleCallOptions = {}): Promise<void> {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(tag._id)) throw new TagPayloadGuardError('a tag without a valid id');
    const name = checkTagName(tag.name);
    const description = tag.description ?? '';
    if (description.length > TAG_DESCRIPTION_MAX) throw new TagPayloadGuardError(`a description longer than ${TAG_DESCRIPTION_MAX} characters`);
    assertCustomTag(await this.getTagById(tag._id, opts), tag._id);
    await this.tagWrite('CloudEndpoints', 'GzTags', 'updateRecords', { records: [{ _id: tag._id, name, description, type: CUSTOM_TAG_TYPE }] }, opts);
  }

  /** GzTags.removeRecords {records:[{_id}]}. Custom only, checked here on a fresh getTagById read; the caller checks no host carries it. */
  async removeTag(tagId: string, opts: ConsoleCallOptions = {}): Promise<void> {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(tagId)) throw new TagPayloadGuardError('a tag without a valid id');
    assertCustomTag(await this.getTagById(tagId, opts), tagId);
    await this.tagWrite('CloudEndpoints', 'GzTags', 'removeRecords', { records: [{ _id: tagId }] }, opts);
  }

  /** GzTags.checkIfTagNameIsUnique {tagName, companyId, tagId|null}: true = unique ({success:true}). */
  async checkTagNameUnique(tagName: string, tagId: string | null, opts: ConsoleCallOptions = {}): Promise<boolean> {
    const companyId = await this.activityCompanyId(opts);
    const response: any = await this.modelCall('CloudEndpoints', 'GzTags', 'checkIfTagNameIsUnique', { tagName, companyId, tagId }, opts);
    return response?.result?.success === true;
  }

  /** GzTags.getTagById {tagId}: the tag (personal fields such as ownerFullName / lastEditedByFullName dropped), null when absent. */
  async getTagById(tagId: string, opts: ConsoleCallOptions = {}): Promise<GzTagRecord | null> {
    const response: any = await this.modelCall('CloudEndpoints', 'GzTags', 'getTagById', { tagId }, opts);
    const r = response?.result;
    if (!r || r.success !== true || !r.data || typeof r.data !== 'object' || typeof r.data._id !== 'string') return null;
    const { ownerFullName: _o, lastEditedByFullName: _l, ownerId: _oi, lastEditedById: _li, ...rest } = r.data;
    return rest as GzTagRecord;
  }

  private tagRootId: string | null = null;

  /**
   * ProtectedEntitiesEPS.readRecordsNirvana (CEPS) under the company root with an explicit filter (the Network view's
   * request: name filter = prefix match, gzTags filter = by tag id). For the tag lane's fresh reads: honours noLogin.
   */
  async readEntitiesForTags(filter: Array<{ property: string; value: unknown }>, page: number = 1, limit: number = 100, opts: ConsoleCallOptions = {}): Promise<{ data: any[]; total: number }> {
    if (!this.tagRootId) {
      const root: any = await this.modelCall('CCORE', 'ProtectedEntitiesEPS', 'getRoot', {}, opts);
      const id = root?.result?._id;
      if (typeof id !== 'string' || !id) throw new Error('ProtectedEntitiesEPS.getRoot returned no root node id');
      this.tagRootId = id;
    }
    const response: any = await this.modelCall('CEPS', 'ProtectedEntitiesEPS', 'readRecordsNirvana', {
      page, limit, viewType: 10, nodeId: this.tagRootId,
      additionalFilters: { depth: 1, type: ['computers', 'virtualMachines'], managedNetworkV2: 1, unmanagedNetworkV2: 1, roleNetworkV2: ['endpoint'] },
      filter, paginationType: 0,
    }, opts);
    const result = response?.result;
    if (!result || !Array.isArray(result.data)) throw new Error('ProtectedEntitiesEPS.readRecordsNirvana returned no list');
    return { data: result.data, total: Number(result.total) || 0 };
  }

  // Tasks.readRecords filtered by startDate window (HAR #182: 7-day window, sort startDate DESC)
  async listTasks(filters: TaskFilter = {}): Promise<TaskListResponse> {
    const win = EDRClient.dateWindow(7);
    const result = await this.cloudEndpointsCall('Tasks', 'readRecords', {
      page: filters.page || 1,
      limit: filters.limit || 100,
      filter: [
        { property: 'startDate[min]', value: filters.startDate?.min || win.min },
        { property: 'startDate[max]', value: filters.startDate?.max || win.max }
      ],
      sort: filters.sort || 'startDate',
      dir: filters.dir || 'DESC'
    });
    if (!result) {
      throw new Error('Failed to fetch task data');
    }
    return {
      data: Array.isArray(result.data) ? result.data : [],
      total: typeof result.total === 'number' ? result.total : undefined
    };
  }

  /**
   * Find one task by _id. No id filter exists in the HARs, so this pages through the startDate
   * window. Cost: up to `maxPages` readRecords calls (default 10 → 1,000 tasks / 30 days).
   */
  async findTask(taskId: string, opts: { days?: number; maxPages?: number } = {}): Promise<TaskRecord | null> {
    const win = EDRClient.dateWindow(opts.days ?? 30);
    const maxPages = opts.maxPages ?? 10;
    const limit = 100;
    for (let page = 1; page <= maxPages; page++) {
      const { data } = await this.listTasks({ page, limit, startDate: { min: win.min, max: win.max } });
      const hit = data.find(t => t && t._id === taskId);
      if (hit) return hit;
      if (data.length < limit) break;
    }
    return null;
  }

  // Tasks.readSubTasks {internalId: <task _id>, sort: "companies.name"} (HAR #186)
  async listTaskSubTasks(taskId: string, filters: Pick<TaskFilter, 'page' | 'limit'> = {}): Promise<TaskListResponse> {
    const result = await this.cloudEndpointsCall('Tasks', 'readSubTasks', {
      page: filters.page || 1,
      limit: filters.limit || 100,
      filter: [],
      sort: 'companies.name',
      dir: 'DESC',
      internalId: taskId
    });
    if (!result) {
      throw new Error('Failed to fetch subtask data');
    }
    return {
      data: Array.isArray(result.data) ? result.data : [],
      total: typeof result.total === 'number' ? result.total : undefined
    };
  }
}

// Types used only by the quarantine/tasks region above (kept out of the shared import block)
type QuarantineFilter = import('../types/index.js').QuarantineFilter;
type QuarantineListResult = import('../types/index.js').QuarantineListResult;
type QuarantineRawRecord = import('../types/index.js').QuarantineRawRecord;
type TaskRecord = import('../types/index.js').TaskRecord;
type IncomingMessage = import('http').IncomingMessage;

export default EDRClient;
