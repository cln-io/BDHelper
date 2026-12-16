/**
 * Secret redaction for diagnostics output.
 *
 * Two layers:
 *  1. Key-based: any object property whose name looks like a secret is replaced
 *     with `<redacted:len=N>` (N = length of the original string form).
 *  2. Value-based: every registered secret string (cookie values, csrfToken,
 *     generated TOTP codes, MFA seed, password) is replaced wherever it appears
 *     inside any string (URLs, cookie headers, error messages, WS frames...).
 *
 * The redactor never mutates its input; it returns a deep copy.
 */

export function redactedMarker(value: unknown): string {
  const len = value === null || value === undefined ? 0 : String(value).length;
  return `<redacted:len=${len}>`;
}

/** Property names whose value is always secret (case-insensitive, exact match). */
const SECRET_KEYS = new Set(
  [
    'password',
    'passwd',
    'csrftoken',
    'csrf',
    'x-csrf-token',
    'authcode',
    'mfaseed',
    'seed',
    'totp',
    'cookie',
    'set-cookie',
    'phpsessid',
    'deviceid',
    'secret',
    'token',
    'accesstoken',
    'sessionid',
    'archivepassword',
    'twofacode',
  ].map((k) => k.toLowerCase())
);

/** `code` is only secret when it looks like a TOTP (6-8 digit string); exception `code: 9` stays. */
function isSecretKey(key: string, value: unknown): boolean {
  const k = key.toLowerCase();
  if (SECRET_KEYS.has(k)) return true;
  if (k === 'code' && typeof value === 'string' && /^\d{6,8}$/.test(value)) return true;
  return false;
}

/** Redact `csrfToken=...` style query params and `Cookie:` style `name=value` pairs in free text. */
function redactPatterns(s: string): string {
  return s
    .replace(/([?&](?:csrfToken|csrf|token|authCode)=)(?!<redacted)([^&\s"']+)/gi, (_m, p: string, v: string) => `${p}${redactedMarker(v)}`)
    .replace(/\b(PHPSESSID|deviceId)=(?!<redacted)([^;\s"']+)/g, (_m, p: string, v: string) => `${p}=${redactedMarker(v)}`);
}

const NON_SECRET_COOKIES = new Set(['lang', 'shouldRefreshAllPortlets']);

export class Redactor {
  private secrets: string[] = [];

  constructor(initial: Array<string | null | undefined> = []) {
    for (const s of initial) this.addSecret(s);
  }

  /** Register a secret value. Values shorter than 4 chars are ignored (too collision-prone). */
  addSecret(value: string | null | undefined): void {
    if (typeof value !== 'string') return;
    const v = value.trim();
    if (v.length < 4) return;
    if (!this.secrets.includes(v)) {
      this.secrets.push(v);
      // Longest first so a secret containing another secret is replaced whole.
      this.secrets.sort((a, b) => b.length - a.length);
    }
  }

  /** Register cookie values as secrets, except cookies that are known not to be secret (lang=en_US...). */
  addCookies(cookies: Record<string, string>): void {
    for (const [name, value] of Object.entries(cookies)) if (!NON_SECRET_COOKIES.has(name)) this.addSecret(value);
  }

  get secretCount(): number {
    return this.secrets.length;
  }

  redactString(s: string): string {
    let out = s;
    for (const secret of this.secrets) {
      if (out.includes(secret)) out = out.split(secret).join(redactedMarker(secret));
    }
    return redactPatterns(out);
  }

  /** Deep-copy `value`, redacting secret keys and any registered secret substrings. */
  redact<T>(value: T): T {
    return this.walk(value, new WeakSet()) as T;
  }

  private walk(value: unknown, seen: WeakSet<object>): unknown {
    if (typeof value === 'string') return this.redactString(value);
    if (value === null || typeof value !== 'object') return value;
    if (seen.has(value as object)) return '<circular>';
    seen.add(value as object);
    if (Array.isArray(value)) return value.map((v) => this.walk(v, seen));
    if (Buffer.isBuffer(value)) return `<buffer:len=${value.length}>`;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isSecretKey(k, v)) {
        out[k] = v === null || v === undefined || v === '' ? v : redactedMarker(typeof v === 'object' ? JSON.stringify(v) : v);
      } else {
        out[k] = this.walk(v, seen);
      }
    }
    return out;
  }
}

/** Decode a base64 env value if it round-trips cleanly (the project stores the password base64-encoded). */
export function maybeBase64Decode(value: string | undefined): string | undefined {
  if (!value) return undefined;
  try {
    const decoded = Buffer.from(value, 'base64').toString('utf8');
    if (decoded && Buffer.from(decoded, 'utf8').toString('base64').replace(/=+$/, '') === value.replace(/=+$/, '')) {
      return decoded;
    }
  } catch {
    /* not base64 */
  }
  return undefined;
}

/**
 * Secrets the process learns at run time outside the client's own state: the console session and device id read
 * from (or written to) the data volume (src/server/console-session-store.ts). Part of environmentSecrets(), so every
 * redactor built from it (logs, error log, diagnose, verify report, route errors) masks them; listeners (the log ring)
 * hear about each new one.
 */
const RUNTIME_SECRETS: string[] = [];
const RUNTIME_LISTENERS = new Set<(value: string) => void>();

export function registerRuntimeSecret(value: string | null | undefined): void {
  if (typeof value !== 'string') return;
  const v = value.trim();
  if (v.length < 4 || RUNTIME_SECRETS.includes(v)) return;
  RUNTIME_SECRETS.push(v);
  // No eviction: an evicted value (the device id of the current file) would stop being masked. Growth is bounded by
  // the console's cookie rotations (a handful per day). Values under 4 characters are skipped like Redactor.addSecret.
  for (const l of RUNTIME_LISTENERS) {
    try { l(v); } catch { /* a listener never breaks the registration */ }
  }
}

export function runtimeSecrets(): string[] {
  return RUNTIME_SECRETS.slice();
}

/** Called for every secret registered from now on; returns the unsubscribe function. */
export function onRuntimeSecret(listener: (value: string) => void): () => void {
  RUNTIME_LISTENERS.add(listener);
  return () => { RUNTIME_LISTENERS.delete(listener); };
}

/** Secrets that are known from the environment, independent of the client (plus the runtime ones above). */
export function environmentSecrets(env: NodeJS.ProcessEnv = process.env): string[] {
  const out: string[] = [...RUNTIME_SECRETS];
  const pw = env.BITDEFENDER_PASSWORD;
  if (pw) {
    out.push(pw);
    const dec = maybeBase64Decode(pw);
    if (dec) out.push(dec);
  }
  if (env.BITDEFENDER_MFA_SEED) out.push(env.BITDEFENDER_MFA_SEED);
  return out;
}
