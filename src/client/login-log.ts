/**
 * Verbose, SAFE console login logging (always on at LOG_LEVEL=info; LOGIN_LOG=quiet returns to the one-liners).
 *
 * Everything here describes SHAPES: lengths, flags, key names and 8-hex sha256 fingerprints. Credential values,
 * cookie values, TOTP codes, csrf tokens, key material and ciphertext are never part of the output; the client
 * additionally passes every line through a value-based Redactor (src/diagnostics/redact.ts) as a last guard.
 */
import crypto from 'crypto';
import type { IncomingHttpHeaders } from 'http';

/** First 8 hex of sha256(value): enough to compare two runs, useless to replay a session. */
export function fp8(v: string | null | undefined): string | null {
  return v ? crypto.createHash('sha256').update(v).digest('hex').slice(0, 8) : null;
}

/** LOGIN_LOG=quiet → the old one-line login log; anything else (default) → verbose. */
export function loginLogVerbose(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.LOGIN_LOG ?? '').trim().toLowerCase() !== 'quiet';
}

const yn = (b: boolean): string => (b ? 'yes' : 'no');
/** Cookies whose value is not a secret (printed by name only, no fingerprint needed). */
const PLAIN_COOKIES = new Set(['lang']);
const safeName = (n: string): string => n.replace(/[^\w.\-]/g, '?').slice(0, 40);

/** `lang, PHPSESSID(fp 1a2b3c4d)` for the cookies sent with a request. */
export function describeCookiesSent(pairs: Array<[string, string]>): string {
  if (!pairs.length) return 'none';
  return pairs.map(([n, v]) => (PLAIN_COOKIES.has(n) ? safeName(n) : `${safeName(n)}(fp ${fp8(v) ?? 'empty'})`)).join(', ');
}

/** One Set-Cookie header → `PHPSESSID(fp 1a2b3c4d; Domain=.x; Path=/; Secure; HttpOnly; SameSite=Lax)`. */
export function describeSetCookie(raw: string): string {
  const [pair, ...attrs] = raw.split(';');
  const eq = pair.indexOf('=');
  if (eq <= 0) return '<malformed>';
  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  const deleted = !value || value === 'deleted' || attrs.some(a => /^\s*max-age=0\s*$/i.test(a));
  const parts: string[] = [deleted ? 'deleted' : `fp ${fp8(value)}`];
  for (const a of attrs) {
    const i = a.indexOf('=');
    const key = (i < 0 ? a : a.slice(0, i)).trim().toLowerCase();
    const v = i < 0 ? '' : a.slice(i + 1).trim().slice(0, 60);
    if (key === 'domain') parts.push(`Domain=${v}`);
    else if (key === 'path') parts.push(`Path=${v}`);
    else if (key === 'samesite') parts.push(`SameSite=${v}`);
    else if (key === 'max-age') parts.push(`Max-Age=${v}`);
    else if (key === 'expires') parts.push(`Expires=${v}`);
    else if (key === 'secure') parts.push('Secure');
    else if (key === 'httponly') parts.push('HttpOnly');
  }
  return `${safeName(name)}(${parts.join('; ')})`;
}

/** x-* headers whose VALUE is printed (well-known, value-safe); every other x-* header: length + fingerprint only. */
const PLAIN_X_HEADERS = new Set(['x-frame-options', 'x-content-type-options', 'x-xss-protection', 'x-powered-by', 'x-ua-compatible', 'x-robots-tag']);

/** content-type, server, date, retry-after, www-authenticate, location and every x-* header (secret-looking ones fingerprinted). */
export function describeHeaders(h: IncomingHttpHeaders): string {
  const out: string[] = [];
  for (const [name, raw] of Object.entries(h)) {
    const n = name.toLowerCase();
    if (!['content-type', 'server', 'date', 'retry-after', 'www-authenticate', 'location'].includes(n) && !n.startsWith('x-')) continue;
    const value = Array.isArray(raw) ? raw.join(', ') : String(raw ?? '');
    if (n.startsWith('x-') && !PLAIN_X_HEADERS.has(n)) out.push(`${safeName(n)}=(${value.length} chars, fp ${fp8(value) ?? 'empty'})`);
    // location: origin + path only (a query string may carry a token)
    else if (n === 'location') out.push(`location=${value.replace(/[?#].*$/, value.includes('?') ? '?<query not logged>' : '').slice(0, 100)}`);
    else out.push(`${safeName(n)}=${value.slice(0, 100)}`);
  }
  return out.join(', ') || 'none of interest';
}

/** RSA key: bit length (never the key itself). */
export function keyBits(pem: string): number | null {
  try {
    return crypto.createPublicKey(pem).asymmetricKeyDetails?.modulusLength ?? null;
  } catch {
    return null;
  }
}

/** Shape of an RSA ciphertext field: lengths and line layout, never the text. */
export function describeCiphertext(ct: unknown): string {
  if (typeof ct !== 'string') return `not a string (${typeof ct})`;
  const lines = ct.split('\n').filter(l => l.length > 0);
  const first = lines[0]?.length ?? 0;
  const last = lines[lines.length - 1]?.length ?? 0;
  const bytes = Buffer.from(ct.replace(/\s+/g, ''), 'base64').length;
  return `${ct.length} chars, ${lines.length} lines of ${first}${last !== first ? ` (last ${last})` : ''}, trailing newline ${yn(ct.endsWith('\n'))}, base64 → ${bytes} B`;
}

// eslint-disable-next-line no-control-regex
const NON_ASCII = /[^\x00-\x7f]/;

/** What went into the RSA encryption: base64(utf8(text)), lengths only. */
export function describeEncryptionInput(text: string): string {
  const utf8 = Buffer.byteLength(text, 'utf8');
  return `base64(utf8) of ${[...text].length} chars (${utf8} B utf8) → ${Buffer.from(text, 'utf8').toString('base64').length} chars`;
}

export function describeUsername(u: string): string {
  return `${[...u].length} chars, contains '@' ${yn(u.includes('@'))}, leading/trailing whitespace ${yn(u !== u.trim())}, non-ASCII ${yn(NON_ASCII.test(u))}`;
}

/**
 * The configured password (lengths/flags) and, when it came from BITDEFENDER_PASSWORD, whether that base64 decoded
 * cleanly. A classic mistake is `echo 'pw' | base64` (no -n): the decoded password then ends with a newline.
 */
export function describePassword(pw: string, env: NodeJS.ProcessEnv = process.env): string {
  const base = `${[...pw].length} chars, leading/trailing whitespace ${yn(pw !== pw.trim())}, trailing newline ${yn(/[\r\n]$/.test(pw))}, non-ASCII ${yn(NON_ASCII.test(pw))}`;
  const raw = env.BITDEFENDER_PASSWORD;
  if (!raw) return `${base} · BITDEFENDER_PASSWORD unset (password supplied directly)`;
  const compact = raw.replace(/\s+/g, '');
  const decodedBuf = Buffer.from(raw, 'base64');
  const decoded = decodedBuf.toString('utf8');
  const validB64 = /^[A-Za-z0-9+/]*={0,2}$/.test(compact) && compact.length % 4 === 0;
  const roundTrip = decodedBuf.toString('base64').replace(/=+$/, '') === compact.replace(/=+$/, '');
  const validUtf8 = !decoded.includes('�');
  const clean = validB64 && roundTrip && validUtf8;
  return `${base} · BITDEFENDER_PASSWORD: ${raw.length} chars of base64, whitespace/newline in the base64 ${yn(raw !== compact)}, decodes cleanly ${yn(clean)}${validUtf8 ? '' : ' (decoded text is not valid UTF-8)'}, decoded text has leading/trailing whitespace ${yn(decoded !== decoded.trim())}, trailing newline ${yn(/[\r\n]$/.test(decoded))}, equals the configured password ${yn(decoded === pw)}`;
}

/** One line describing an authenticate payload: key order and flags, values never. */
export function describePayloadFlags(payload: Record<string, unknown>): string {
  const flag = (k: string): string => `${k}=${payload[k] === undefined ? '<absent>' : JSON.stringify(typeof payload[k] === 'boolean' ? payload[k] : typeof payload[k])}`;
  const captcha = payload.captchaAnswer;
  return `keys ${Object.keys(payload).join(', ')} · ${flag('isPasswordEncrypted')} ${flag('isUsernameEncrypted')} ${flag('isPasswordHashed')} · captchaAnswer ${captcha === '' ? 'empty' : captcha === undefined ? '<absent>' : `NOT empty (${String(captcha).length} chars)`}${typeof payload.hash === 'string' ? ` · hash ${payload.hash.length} hex` : ''}${payload.zone && typeof payload.zone === 'object' ? ` · zone {${Object.keys(payload.zone).join(', ')}} name ${JSON.stringify(String((payload.zone as { name?: unknown }).name ?? '').slice(0, 80))}` : ''}`;
}

/** Human reading of a failed login, for the summary box. */
export function meaningOf(message: string, opts: { rejection: boolean; captcha: boolean; network: boolean; twoFactorStep: boolean; locked?: boolean; zone?: boolean }): string {
  if (opts.locked) return 'getAvailabilityZones reports failed login attempts exceeded: the account is LOCKED. Unlock it in GravityZone (or wait for the lock to expire), then "Retry login & start jobs" on /setup/.';
  if (opts.zone) return 'the SSO host has no usable login zone for this username; see "answer". Nothing was sent to authenticate.';
  if (opts.captcha) return 'the console asks for a captcha (usually after several failed logins). Log in once in a browser with the same account, or wait for it to clear.';
  if (opts.rejection && opts.twoFactorStep) return 'the TOTP code was rejected: check BITDEFENDER_MFA_SEED and the container clock (TOTP is time-based).';
  if (opts.rejection) return 'the console rejected the username/password OR the account is locked/throttled; identical answers. Check a manual browser login with the same account.';
  if (opts.network) return 'the login host could not be reached from this container (DNS, firewall, TLS or a host that never answers); see the "SSO login host" row on /setup/.';
  if (/result: undefined/.test(message)) return 'the console ignored the password step (HTTP 200 without a result): seen when the login goes to the console host while it must go to the SSO domain.';
  if (/result: null/.test(message)) return 'authenticate answered null: no session and no 2FA challenge (the console did not accept the payload, or the captcha state is missing).';
  return 'see the step lines above for the last answer.';
}

/** `PHPSESSID(Domain=.x; Path=/)` for each cookie in the jar (names and attributes, values never). */
export function describeJar(names: string[], attrs: Record<string, { domain: string | null; path: string | null }>): string {
  if (!names.length) return 'empty';
  return names.map(n => {
    const a = attrs[n];
    const bits = [a?.domain ? `Domain=${a.domain}` : 'host-only', ...(a?.path ? [`Path=${a.path}`] : [])];
    return `${safeName(n)}(${bits.join('; ')})`;
  }).join(', ');
}
