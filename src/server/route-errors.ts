/**
 * Small error helpers shared by the device and incident routes.
 *
 * - HttpError carries the HTTP status a route should answer with.
 * - isRpcError recognises a GravityZone RPC failure (the client throws an
 *   RPCException with code/exceptionType/message on `{type:"exception"}`
 *   responses). Routes map those to 502 so an upstream failure is never
 *   reported as "no data". An RPCException thrown by a LOGIN is not an RPC
 *   failure of the request: it is mapped by consoleFailureResponse.
 * - consoleFailureResponse maps console login / transport failures to 502/503
 *   with a body that says what happened and what the operator should do.
 */
import { ConsoleNotConfiguredError } from '../client/edr-client.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';

export class HttpError extends Error {
  readonly status: number;
  readonly details?: Record<string, unknown>;

  constructor(status: number, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.details = details;
  }
}

export interface RpcErrorLike {
  message: string;
  code?: unknown;
  exceptionType?: string;
}

/** The error a failed console login threw (or wrapped): it carries the client's `loginFailure` verdict. */
function isLoginFailure(error: unknown): boolean {
  return errorChain(error).some(e => e.loginFailure !== undefined || e.name === 'ConsoleLoginError');
}

export function isRpcError(error: unknown): error is RpcErrorLike {
  if (!error || typeof error !== 'object') return false;
  const e = error as Record<string, unknown>;
  if (isLoginFailure(error)) return false;
  return e.name === 'RPCException' || typeof e.exceptionType === 'string';
}

export interface ErrorResponse {
  status: number;
  body: Record<string, unknown>;
  /** Extra response headers (Retry-After). */
  headers?: Record<string, string>;
}

/** Seconds a client should wait before retrying while the console is unreachable. */
export const CONSOLE_RETRY_AFTER_S = 30;

/** Node / undici transport error codes: the console could not be reached or did not answer. */
const NETWORK_CODES = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'EHOSTDOWN', 'ENETUNREACH', 'ENETDOWN',
  'ETIMEDOUT', 'ESOCKETTIMEDOUT', 'EPIPE', 'ECONNABORTED', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_SOCKET'
]);
/** TLS handshake / certificate verification codes. */
const TLS_CODE = /^(CERT_|UNABLE_TO_(GET|VERIFY)|DEPTH_ZERO_SELF_SIGNED_CERT$|SELF_SIGNED_CERT_IN_CHAIN$|ERR_TLS_|ERR_SSL_|EPROTO$)/;

type ErrorObject = Record<string, unknown> & { name?: unknown; message?: unknown; code?: unknown };

/** The error and its `cause` chain (at most 6 deep). */
function errorChain(error: unknown): ErrorObject[] {
  const out: ErrorObject[] = [];
  let e: unknown = error;
  while (e && typeof e === 'object' && out.length < 6 && !out.includes(e as ErrorObject)) {
    out.push(e as ErrorObject);
    e = (e as { cause?: unknown }).cause;
  }
  return out;
}

const textOf = (e: ErrorObject | undefined): string => (e && typeof e.message === 'string' ? e.message : '');
const safe = (s: string): string => new Redactor(environmentSecrets()).redactString(s).slice(0, 600);

interface LoginFailureInfo { rejected?: boolean; twoFactor?: boolean; locked?: boolean; captcha?: boolean; zone?: boolean }

const RETRY_ON_SETUP = 'have an administrator retry the login (one login is sent)';

/**
 * Console login and transport failures → 502/503 (null when the error is none of them):
 *  - LoginBlockedError (breaker after a rejection / locked account, or the boot login held back by the rejected-login
 *    guard): 503, no login was sent; an administrator must retry the login.
 *  - transport error codes (ECONNREFUSED, ENOTFOUND, ETIMEDOUT...): 503 console_unreachable + Retry-After.
 *  - TLS verification codes: 502 console_tls_failed.
 *  - a failed login (the client's loginFailure verdict): 502 login_rejected / login_2fa_rejected / account_locked /
 *    login_captcha / login_zone / login_failed.
 *  - ConsoleResponseError (non-JSON answer): 502 console_bad_response; SessionExpiredError after the re-login: 502.
 * Types, names and error codes only; the message text is never parsed. Messages are redacted.
 */
export function consoleFailureResponse(error: unknown): ErrorResponse | null {
  const chain = errorChain(error);
  if (chain.length === 0) return null;
  const timestamp = new Date().toISOString();
  const named = (n: string): ErrorObject | undefined => chain.find(e => e.name === n);

  const blocked = named('LoginBlockedError');
  if (blocked) {
    const held = blocked.kind === 'restart-guard';
    return {
      status: 503,
      body: {
        error: held ? 'Console login held back by the rejected-login guard' : blocked.kind === 'locked' ? 'Console login blocked: the account is locked' : 'Console login blocked after a rejected login',
        message: safe(textOf(blocked)),
        code: held ? 'login_held_back' : 'login_blocked',
        hint: held
          ? `The last logins were rejected, so no login is sent automatically (the account locks after a few). Fix BITDEFENDER_USERNAME / BITDEFENDER_PASSWORD / BITDEFENDER_MFA_SEED, then ${RETRY_ON_SETUP}.`
          : blocked.kind === 'locked'
          ? `Unlock the account in GravityZone, then ${RETRY_ON_SETUP}.`
          : `The console rejected the credentials; automatic logins stop so the account does not lock. Fix the credentials, then ${RETRY_ON_SETUP}.`,
        timestamp
      }
    };
  }

  const login = isLoginFailure(error);
  const carrier = chain.find(e => e.loginFailure !== undefined) ?? chain.find(e => e.name === 'ConsoleLoginError');
  const message = safe(textOf(carrier ?? chain[chain.length > 1 && chain[0].name === 'Error' ? 1 : 0]));
  const codeOf = (e: ErrorObject): string => (typeof e.code === 'string' ? e.code : '');

  const network = chain.find(e => NETWORK_CODES.has(codeOf(e)));
  if (network) {
    return {
      status: 503,
      body: {
        error: 'Console unreachable',
        message: login ? `The console login could not reach the console (${codeOf(network)}): ${message}` : safe(textOf(network)),
        code: 'console_unreachable',
        errno: codeOf(network),
        hint: `Check BITDEFENDER_BASE_URL, DNS and the network path to the console; retry in ${CONSOLE_RETRY_AFTER_S} s.`,
        timestamp
      },
      headers: { 'Retry-After': String(CONSOLE_RETRY_AFTER_S) }
    };
  }

  const tls = chain.find(e => TLS_CODE.test(codeOf(e)));
  if (tls) {
    return {
      status: 502,
      body: {
        error: 'Console TLS verification failed',
        message: safe(textOf(tls)),
        code: 'console_tls_failed',
        errno: codeOf(tls),
        hint: 'The console certificate did not verify: install its CA (NODE_EXTRA_CA_CERTS) or check BITDEFENDER_BASE_URL.',
        timestamp
      }
    };
  }

  if (login) {
    const info = (carrier?.loginFailure ?? {}) as LoginFailureInfo;
    const [title, code, hint] = info.locked
      ? ['Console account locked', 'account_locked', `The console reports failed login attempts exceeded for this account: unlock it in GravityZone, then ${RETRY_ON_SETUP}.`]
      : info.rejected && info.twoFactor
      ? ['Console rejected the 2FA code', 'login_2fa_rejected', `Check BITDEFENDER_MFA_SEED and the server clock (TOTP); automatic logins are blocked until you ${RETRY_ON_SETUP}.`]
      : info.rejected
      ? ['Console rejected the login', 'login_rejected', `Check BITDEFENDER_USERNAME and BITDEFENDER_PASSWORD; automatic logins are blocked until you ${RETRY_ON_SETUP}.`]
      : info.captcha
      ? ['Console asks for a captcha', 'login_captcha', 'The console wants a captcha (usually after failed logins): log in once in a browser or wait for it to clear, then retry.']
      : info.zone
      ? ['Console login zone not usable', 'login_zone', 'BITDEFENDER_USERNAME must be the exact GravityZone-native login email of an account in this console.']
      : info.twoFactor
      ? ['Console 2FA step failed', 'login_2fa_failed', 'The console did not accept the 2FA step; check BITDEFENDER_MFA_SEED and the [AUTH] lines in the log.']
      : ['Console login failed', 'login_failed', 'The console answered the login in an unexpected way; the [AUTH] lines in the service log show the login trace. The next request tries again.'];
    const rpc = named('RPCException');
    return {
      status: 502,
      body: {
        error: title,
        message,
        code,
        ...(rpc && typeof rpc.exceptionType === 'string' ? { exceptionType: rpc.exceptionType } : {}),
        ...(rpc && typeof rpc.code === 'number' ? { rpcCode: rpc.code } : {}),
        hint,
        timestamp
      }
    };
  }

  const bad = named('ConsoleResponseError');
  if (bad) {
    return {
      status: 502,
      body: {
        error: 'Console answered an unreadable response',
        message: safe(textOf(bad)),
        code: 'console_bad_response',
        hint: 'The console (or a proxy in front of it) answered something that is not JSON; check BITDEFENDER_BASE_URL and the console status.',
        timestamp
      }
    };
  }

  const expired = named('SessionExpiredError');
  if (expired) {
    return {
      status: 502,
      body: {
        error: 'Console refused the session',
        message: safe(textOf(expired)),
        code: 'console_session_rejected',
        hint: 'The console answered 401/403 for a request with a fresh session; check the account role and scope, then retry.',
        timestamp
      }
    };
  }
  return null;
}

/** Map an error to {status, body, headers?}. Unknown errors are 500. */
export function errorToResponse(error: unknown, fallbackMessage: string): ErrorResponse {
  const timestamp = new Date().toISOString();
  const known = knownErrorResponse(error);
  if (known) return known;
  if (isRpcError(error)) {
    return {
      status: 502,
      body: {
        error: 'GravityZone RPC failed',
        message: error.message,
        exceptionType: error.exceptionType,
        code: error.code,
        timestamp
      }
    };
  }
  return {
    status: 500,
    body: { error: error instanceof Error ? error.message : fallbackMessage, timestamp }
  };
}

/**
 * The client-side mistakes and console failures every route answers the same way (null otherwise):
 * console not configured (503), HttpError (its status), QueueValidationError (400) and consoleFailureResponse.
 * RPC exceptions are left to the caller (some routes give them their own meaning).
 */
export function knownErrorResponse(error: unknown): ErrorResponse | null {
  const timestamp = new Date().toISOString();
  const chain = errorChain(error);
  const notConfigured = chain.find(e => e instanceof ConsoleNotConfiguredError || e.name === 'ConsoleNotConfiguredError') as (ErrorObject & { missing?: unknown }) | undefined;
  if (notConfigured) {
    return { status: 503, body: { error: textOf(notConfigured), missing: notConfigured.missing, timestamp } };
  }
  const http = chain.find(e => e instanceof HttpError) as HttpError | undefined;
  if (http) return { status: http.status, body: { error: http.message, ...(http.details || {}), timestamp } };
  const invalid = chain.find(e => e.name === 'QueueValidationError');
  if (invalid) return { status: 400, body: { error: textOf(invalid), code: 'validation_failed', timestamp } };
  return consoleFailureResponse(error);
}
