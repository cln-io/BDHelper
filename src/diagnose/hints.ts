/** Human hints for network / TLS / login failures (shared by the connectivity runner and its tests). */
import type { RpcTrace } from '../diagnostics/transport.js';

type Obj = Record<string, unknown>;
export const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

const TLS_SELF_SIGNED = new Set(['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN']);
const TLS_UNKNOWN_CA = new Set(['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_ISSUER_CERT', 'CERT_UNTRUSTED']);
export const CA_FIX = 'Mount the CA certificate (PEM) and point NODE_EXTRA_CA_CERTS at it (the Swarm stack does this with a CA bundle secret, e.g. ca_certificates); only as a last resort tick "accept invalid TLS" (BITDEFENDER_TLS_INSECURE=true).';

/** Explain a network/TLS error code from Node's net/tls/https modules. */
export function networkHint(code: string | undefined, message: string): string {
  if (code && TLS_SELF_SIGNED.has(code)) return `TLS: the console presents a self-signed certificate (${code}). ${CA_FIX}`;
  if (code && TLS_UNKNOWN_CA.has(code)) return `TLS: the certificate is issued by a CA Node does not trust (${code}), typically an internal/corporate CA. ${CA_FIX}`;
  if (code === 'CERT_HAS_EXPIRED') return 'TLS: the console certificate has expired. Renew it (BITDEFENDER_TLS_INSECURE=true only as a temporary workaround).';
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'TLS: the certificate does not cover this hostname. Use the exact console hostname from the certificate (no IP address / alias).';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'DNS: the hostname does not resolve from the server. Check the spelling and the container DNS.';
  if (code === 'ECONNREFUSED') return 'Connection refused: nothing listens on that host/port (wrong port, or a firewall rejects it).';
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return 'No route to the host: routing or firewall between the container and the console.';
  if (code === 'ECONNRESET' || code === 'EPIPE') return 'The connection was reset: a proxy or firewall in between may block it (the console must be reachable directly, see NO_PROXY).';
  if (code === 'ETIMEDOUT' || /timed? ?out/i.test(message)) return 'Timed out: the host does not answer from the server (a firewall silently dropping packets looks exactly like this).';
  if (code === 'EPROTO' || /wrong version number|ssl3_get_record/i.test(message)) return 'TLS handshake failed: is this an https port? (http-only listener or TLS-intercepting proxy)';
  return `Network error before any HTTP answer${code ? ` (${code})` : ''}. Check the URL, DNS, firewall and TLS trust.`;
}

export function rpcFailHint(t: RpcTrace, what: string): string {
  const c = t.classification;
  if (c.kind === 'transport_error') return `${what}: ${networkHint(undefined, c.message ?? '')}`;
  if (c.kind === 'http_error') return `${what}: HTTP ${t.response?.status}. Is the base URL the console itself (not a portal/proxy page)?`;
  if (c.kind === 'non_json') return `${what}: the answer is not JSON (an HTML page?). The base URL is probably not a GravityZone console, or a proxy/login page sits in front of it.`;
  if (c.kind === 'exception') return `${what}: the console raised ${c.exceptionType ?? 'an exception'} (code ${String(c.code)})${c.message ? `: ${c.message}` : ''}`;
  return `${what}: unexpected answer shape.`;
}

export type LoginFailureReason = 'two_factor_error' | 'totp_rejected' | 'credentials_rejected' | 'captcha' | 'locked' | 'post_login_failed' | 'no_csrf_token' | 'network' | 'login_error';

/** Classify a login failure: which RPC raised, and what that means for the admin. */
export function loginFailure(e: unknown, twoFactorRequested: boolean, clockSkewS: number | null | undefined): { reason: LoginFailureReason; hint: string; detail: Obj } {
  const x = e as { rpc?: unknown; code?: unknown; exceptionType?: unknown; rpcMessage?: unknown };
  const rpc = typeof x?.rpc === 'string' ? x.rpc : null;
  const detail: Obj = {
    error: errMsg(e),
    rpc,
    rpcCode: typeof x?.code === 'number' || typeof x?.code === 'string' ? x.code : null,
    exceptionType: typeof x?.exceptionType === 'string' ? x.exceptionType : null,
    consoleMessage: typeof x?.rpcMessage === 'string' && x.rpcMessage ? x.rpcMessage : null,
  };
  const skew = typeof clockSkewS === 'number' && Math.abs(clockSkewS) > 20 ? ` The server clock is ${clockSkewS} s off the console's: fix NTP first.` : '';
  const consoleText = String(detail.consoleMessage ?? detail.exceptionType ?? '');
  if (rpc?.endsWith('.submitTwoFactorCode') && /captcha|lock|block|disabled|suspend|expired|session/i.test(consoleText)) {
    return {
      reason: 'two_factor_error',
      detail,
      hint: `Username and password were accepted, but the 2FA step failed for another reason than the code (${consoleText}). Resolve that in GravityZone and retry.`,
    };
  }
  if (rpc?.endsWith('.submitTwoFactorCode')) {
    return {
      reason: 'totp_rejected',
      detail,
      hint: `Username and password were accepted, but the console rejected the 2FA step${consoleText ? ` (${consoleText})` : ''}, most likely the code generated from the MFA seed. Compare the code in "MFA seed check" with the authenticator app: if they differ, the seed is wrong (re-enrol 2FA for the service account and copy the new seed).${skew}`,
    };
  }
  if (rpc?.endsWith('.authenticate')) {
    if (/captcha/i.test(consoleText)) {
      return { reason: 'captcha', detail, hint: 'The console demands a captcha (too many failed logins). Wait for it to clear, or log in once in a browser, then retry.' };
    }
    if (/lock|block|disabled|suspend/i.test(consoleText)) {
      return { reason: 'locked', detail, hint: 'The console reports the account as locked/disabled. Unlock it in GravityZone (Accounts) and retry.' };
    }
    return {
      reason: 'credentials_rejected',
      detail,
      hint: 'The console rejected the username/password. Check both, and the "password is already base64" toggle (if ticked, the field must hold base64 of the password; BITDEFENDER_PASSWORD always holds base64). Repeated failures can trigger a captcha or lockout.',
    };
  }
  if (/captcha required/i.test(errMsg(e))) {
    return { reason: 'captcha', detail, hint: 'The console demands a captcha before the login (getLoginFormCaptcha returned a challenge; too many failed logins?). Log in once in a browser, or wait for it to clear, then retry.' };
  }
  if (rpc?.endsWith('.getUserInfo')) {
    return { reason: 'post_login_failed', detail, hint: 'Login succeeded but the session check (getUserInfo with the csrfToken) failed: the session was not usable.' };
  }
  if (/csrfToken/i.test(errMsg(e))) {
    return {
      reason: 'no_csrf_token',
      detail,
      hint: twoFactorRequested
        ? `The 2FA step returned no session (no csrfToken): most likely the TOTP from the seed was not accepted. Compare the code in "MFA seed check" with the authenticator app.${skew}`
        : 'The console accepted the login but returned no csrfToken: unexpected answer shape, see error.',
    };
  }
  const code = (x as NodeJS.ErrnoException)?.code;
  if (typeof code === 'string' && code) return { reason: 'network', detail, hint: networkHint(code, errMsg(e)) };
  return { reason: 'login_error', detail, hint: 'Login failed before the console answered with a clear verdict; see the detail.' };
}

/** Short human text per login failure reason (the auth row's detail). */
export const LOGIN_REASON_TEXT: Record<LoginFailureReason, string> = {
  two_factor_error: 'password accepted, 2FA step failed (not the code)',
  totp_rejected: 'password accepted, TOTP code rejected',
  credentials_rejected: 'username or password rejected',
  captcha: 'captcha required (too many failed logins?)',
  locked: 'account locked or disabled',
  post_login_failed: 'logged in, but the session check failed',
  no_csrf_token: 'login returned no session (no csrfToken)',
  network: 'network error during login',
  login_error: 'login failed',
};
