/**
 * Console session material kept on the data volume across restarts (console-session.json next to the queue
 * database, like login-rejects.json):
 *
 *   { "version": 1, "consoleHash": "…", "accountHash": "…",
 *     "device":  { "id": "…", "issuedAt": "…", "expiresAt": "…" | null } | null,
 *     "session": { "cookies": {…}, "csrfToken": "…", "loginAt": "…", "savedAt": "…", "sessionTimeoutMinutes": 1440, … } | null }
 *
 * device  = the deviceId cookie the console issued after 2FA (rememberDevice). Sent with the next login, so the
 *           console recognises the device instead of logging a "new device" login (captures: authenticate then
 *           answers the user directly, no 2FA step). Ignored past CONSOLE_DEVICE_ID_MAX_AGE_DAYS or the cookie's
 *           own expiry.
 * session = the console session (PHPSESSID and the other cookies, csrfToken). On boot one getUserInfo with it
 *           decides: the user → session adopted, no login sent; anything else → discarded, normal login.
 *           Ignored once older than the console's session timeout (capped at SESSION_RESUME_CAP_MINUTES)
 *           counted from the last time it was saved (login, cookie rotation, activity, shutdown).
 *
 * Both are live credentials for the service account: mode 0600, atomic write (temp file + rename), values never
 * logged (fingerprints only) and registered with the redactor the moment they are read or written. Another console
 * or account (hashes of the base URL / user name, never the name itself) makes the file be ignored.
 * CONSOLE_SESSION_PERSIST=false: memory only (the file is removed). QUEUE_DB_PATH=:memory:, NODE_ENV=test without an
 * explicit QUEUE_DB_PATH, or an unwritable directory: memory only, as the restart guard does.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { databasePath, isMemoryPath } from './data-dir.js';
import { registerRuntimeSecret } from '../diagnostics/redact.js';

export const CONSOLE_SESSION_FILE = 'console-session.json';
/** A stored session is never resumed after this long without a save, whatever timeout the console reported. */
export const SESSION_RESUME_CAP_MINUTES = 24 * 60;
/** Used when the console did not report a session timeout. */
export const SESSION_TIMEOUT_FALLBACK_MINUTES = 60;
export const DEVICE_ID_MAX_AGE_DEFAULT_DAYS = 365;

export interface StoredDevice {
  id: string;
  issuedAt: string;
  /** Cookie expiry the console sent (Max-Age / Expires); null = not given. */
  expiresAt: string | null;
}

export interface StoredSession {
  /** Session cookies by name (PHPSESSID, GZ_AUTH_DOMAIN, lang, …); deviceId lives in `device`. */
  cookies: Record<string, string>;
  /** Domain / path the console set them with (for the jar description only). */
  cookieAttrs?: Record<string, { domain: string | null; path: string | null }>;
  csrfToken: string;
  loginAt: string;
  savedAt: string;
  sessionTimeoutMinutes: number | null;
  loginMode: string | null;
  discoveredWsUrl?: string;
}

interface FileShape {
  version: 1;
  consoleHash: string;
  accountHash: string;
  device: StoredDevice | null;
  session: StoredSession | null;
}

export interface ConsoleIdentity {
  baseUrl: string;
  username: string;
}

/** CONSOLE_SESSION_PERSIST: default true; false/0/no/off = memory only. */
export function sessionPersistEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env.CONSOLE_SESSION_PERSIST ?? '').trim().toLowerCase();
  return !['false', '0', 'no', 'off'].includes(raw);
}

/** CONSOLE_DEVICE_ID_MAX_AGE_DAYS: default 365, 0 = only the cookie's own expiry, invalid → default. */
export function deviceIdMaxAgeDays(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.CONSOLE_DEVICE_ID_MAX_AGE_DAYS ?? '').trim();
  if (raw === '') return DEVICE_ID_MAX_AGE_DEFAULT_DAYS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : DEVICE_ID_MAX_AGE_DEFAULT_DAYS;
}

/** Where the file goes: next to QUEUE_DB_PATH; null = memory only. */
export function consoleSessionFilePath(env: NodeJS.ProcessEnv = process.env): string | null {
  const explicitQueue = (env.QUEUE_DB_PATH ?? '').trim() !== '';
  if (env.NODE_ENV === 'test' && !explicitQueue) return null;
  const db = databasePath('QUEUE_DB_PATH', env);
  if (db === '' || isMemoryPath(db)) return null;
  return path.join(path.dirname(db), CONSOLE_SESSION_FILE);
}

const sha = (s: string): string => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
/** Short fingerprint for log lines (`fp 1a2b3c4d`), never the value. */
export const fpOf = (s: string | null | undefined): string => (s ? sha(s).slice(0, 8) : 'none');

function normalizeBaseUrl(u: string): string {
  return (u || '').trim().replace(/\/+$/, '').toLowerCase();
}

function identityHashes(id: ConsoleIdentity): { consoleHash: string; accountHash: string } {
  const base = normalizeBaseUrl(id.baseUrl);
  return { consoleHash: sha(`console\n${base}`), accountHash: sha(`account\n${base}\n${(id.username || '').trim().toLowerCase()}`) };
}

const NON_SECRET_COOKIES = new Set(['lang', 'shouldRefreshAllPortlets']);

/** Every stored value that grants access goes to the redactor (logs, error log, diagnose, verify report). */
function registerSecrets(device: StoredDevice | null, session: StoredSession | null): void {
  if (device?.id) registerRuntimeSecret(device.id);
  if (session) {
    registerRuntimeSecret(session.csrfToken);
    for (const [name, value] of Object.entries(session.cookies)) if (!NON_SECRET_COOKIES.has(name)) registerRuntimeSecret(value);
  }
}

function ageText(ms: number): string {
  const m = Math.max(0, Math.round(ms / 60000));
  if (m < 60) return `${m} min`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h` : `${Math.round(h / 24)} days`;
}

export type SessionLoad = { ok: true; session: StoredSession; ageMs: number } | { ok: false; reason: string | null };

export class ConsoleSessionStore {
  readonly filePath: string | null;
  readonly enabled: boolean;
  private readonly hashes: { consoleHash: string; accountHash: string };
  private readonly deviceMaxAgeDays: number;
  private readonly now: () => number;
  /** False after a failed write: memory only from then on. */
  private writable = true;
  private memory: FileShape;
  private lastProblem: string | null = null;

  constructor(filePath: string | null, identity: ConsoleIdentity, opts: { enabled?: boolean; deviceMaxAgeDays?: number; now?: () => number } = {}) {
    this.enabled = opts.enabled ?? true;
    this.filePath = this.enabled ? filePath : null;
    this.hashes = identityHashes(identity);
    this.deviceMaxAgeDays = opts.deviceMaxAgeDays ?? DEVICE_ID_MAX_AGE_DEFAULT_DAYS;
    this.now = opts.now ?? Date.now;
    this.memory = { version: 1, ...this.hashes, device: null, session: null };
    if (!this.enabled && filePath) {
      try {
        fs.unlinkSync(filePath);
        console.log(`🔐 [AUTH] CONSOLE_SESSION_PERSIST=false: stored console session / device id removed (${CONSOLE_SESSION_FILE}); kept in memory only`);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== 'ENOENT') console.error(`❌ [AUTH] CONSOLE_SESSION_PERSIST=false but ${filePath} could not be removed: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }

  static fromEnv(identity: ConsoleIdentity, env: NodeJS.ProcessEnv = process.env, now?: () => number): ConsoleSessionStore {
    return new ConsoleSessionStore(consoleSessionFilePath(env), identity, { enabled: sessionPersistEnabled(env), deviceMaxAgeDays: deviceIdMaxAgeDays(env), now });
  }

  get persisted(): boolean {
    return this.filePath !== null && this.writable;
  }

  /** present / absent / off (switch) / memory (no file path): for the verify report, never the content. */
  fileState(): 'present' | 'absent' | 'off' | 'memory' {
    if (!this.enabled) return 'off';
    if (!this.filePath) return 'memory';
    try { fs.statSync(this.filePath); return 'present'; } catch { return 'absent'; }
  }

  private read(): FileShape {
    if (!this.persisted) return this.memory;
    let raw: string;
    try {
      raw = fs.readFileSync(this.filePath!, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { version: 1, ...this.hashes, device: null, session: null };
      this.problem(`unreadable (${e instanceof Error ? e.message : String(e)}), using memory only`);
      return this.memory;
    }
    try {
      const j = JSON.parse(raw) as Partial<FileShape>;
      if (j.consoleHash !== this.hashes.consoleHash || j.accountHash !== this.hashes.accountHash) {
        this.problem(`belongs to another ${j.consoleHash !== this.hashes.consoleHash ? 'console' : 'account'}: ignored (overwritten by the next login)`);
        return { version: 1, ...this.hashes, device: null, session: null };
      }
      const device = j.device && typeof j.device.id === 'string' && j.device.id && typeof j.device.issuedAt === 'string'
        ? { id: j.device.id, issuedAt: j.device.issuedAt, expiresAt: typeof j.device.expiresAt === 'string' ? j.device.expiresAt : null }
        : null;
      const s = j.session;
      const session = s && typeof s.csrfToken === 'string' && s.csrfToken && s.cookies && typeof s.cookies === 'object' && typeof s.cookies.PHPSESSID === 'string' && typeof s.savedAt === 'string' && typeof s.loginAt === 'string'
        ? {
            cookies: Object.fromEntries(Object.entries(s.cookies).filter((e): e is [string, string] => typeof e[1] === 'string' && e[0] !== 'deviceId')),
            ...(s.cookieAttrs && typeof s.cookieAttrs === 'object' ? { cookieAttrs: s.cookieAttrs } : {}),
            csrfToken: s.csrfToken, loginAt: s.loginAt, savedAt: s.savedAt,
            sessionTimeoutMinutes: typeof s.sessionTimeoutMinutes === 'number' && s.sessionTimeoutMinutes > 0 ? s.sessionTimeoutMinutes : null,
            loginMode: typeof s.loginMode === 'string' ? s.loginMode : null,
            ...(typeof s.discoveredWsUrl === 'string' ? { discoveredWsUrl: s.discoveredWsUrl } : {}),
          }
        : null;
      // Secrets the moment they are loaded: nothing printed from here on can carry them
      registerSecrets(device, session);
      return { version: 1, ...this.hashes, device, session };
    } catch (e) {
      this.problem(`not valid JSON (${e instanceof Error ? e.message : String(e)}): ignored`);
      return { version: 1, ...this.hashes, device: null, session: null };
    }
  }

  private problem(text: string): void {
    if (text === this.lastProblem) return;
    this.lastProblem = text;
    console.warn(`⚠️ [AUTH] stored console session ${CONSOLE_SESSION_FILE} ${text}`);
  }

  private write(next: FileShape): void {
    registerSecrets(next.device, next.session);
    this.memory = next;
    if (!this.persisted) return;
    const file = this.filePath!;
    if (!next.device && !next.session) {
      try { fs.unlinkSync(file); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') console.error(`❌ [AUTH] ${CONSOLE_SESSION_FILE} could not be removed: ${e instanceof Error ? e.message : String(e)}`); }
      return;
    }
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      fs.writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
      fs.chmodSync(tmp, 0o600); // umask-proof
      fs.renameSync(tmp, file);
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch { /* never created */ }
      this.writable = false;
      console.error(`❌ [AUTH] ${CONSOLE_SESSION_FILE} not writable, keeping the console session and device id in memory only (a restart logs in again as a new device): ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** The stored deviceId when it belongs to this console + account and is not too old; logs the decision. */
  loadDevice(): StoredDevice | null {
    if (!this.enabled) return null;
    const d = this.read().device;
    if (!d) return null;
    const now = this.now();
    const issued = Date.parse(d.issuedAt);
    const expires = d.expiresAt ? Date.parse(d.expiresAt) : NaN;
    let why: string | null = null;
    if (!Number.isFinite(issued)) why = 'no valid issue date';
    else if (Number.isFinite(expires) && expires <= now) why = `cookie expired ${d.expiresAt}`;
    else if (this.deviceMaxAgeDays > 0 && now - issued > this.deviceMaxAgeDays * 86_400_000) why = `issued ${ageText(now - issued)} ago, over CONSOLE_DEVICE_ID_MAX_AGE_DAYS=${this.deviceMaxAgeDays}`;
    if (why) {
      console.log(`🔐 [AUTH] stored device id ignored (${why}, fp ${fpOf(d.id)}): the next login gets a new one`);
      this.dropDevice(null);
      return null;
    }
    return d;
  }

  /** The console issued (or re-issued) a deviceId. */
  saveDevice(id: string, expiresAt: Date | null): void {
    if (!this.enabled || !id) return;
    const cur = this.read();
    if (cur.device?.id === id && !expiresAt) return;
    const replaced = cur.device && cur.device.id !== id ? ` (replaces fp ${fpOf(cur.device.id)})` : '';
    this.write({ ...cur, device: { id, issuedAt: cur.device?.id === id ? cur.device.issuedAt : new Date(this.now()).toISOString(), expiresAt: expiresAt && Number.isFinite(expiresAt.getTime()) ? expiresAt.toISOString() : null } });
    if (cur.device?.id !== id) console.log(`🔐 [AUTH] device id stored (fp ${fpOf(id)}${replaced}${this.persisted ? `, ${CONSOLE_SESSION_FILE} on the data volume` : ', memory only'}): the next login is sent as this known device`);
  }

  /** Forget the device id (reason logged when given). */
  dropDevice(reason: string | null): void {
    const cur = this.read();
    if (!cur.device) return;
    if (reason) console.warn(`⚠️ [AUTH] stored device id dropped (${reason}, fp ${fpOf(cur.device.id)}): the next login starts without one`);
    this.write({ ...cur, device: null });
  }

  /** The stored session when still inside its timeout; logs why one is ignored. */
  loadSession(): SessionLoad {
    if (!this.enabled) return { ok: false, reason: null };
    const s = this.read().session;
    if (!s) return { ok: false, reason: null };
    const now = this.now();
    const saved = Date.parse(s.savedAt);
    const limitMin = Math.min(s.sessionTimeoutMinutes ?? SESSION_TIMEOUT_FALLBACK_MINUTES, SESSION_RESUME_CAP_MINUTES);
    if (!Number.isFinite(saved) || now - saved > limitMin * 60_000) {
      const reason = Number.isFinite(saved) ? `last saved ${ageText(now - saved)} ago, past the ${limitMin} min session timeout` : 'no valid save date';
      this.dropSession(null);
      return { ok: false, reason };
    }
    return { ok: true, session: s, ageMs: Math.max(0, now - Date.parse(s.loginAt)) };
  }

  saveSession(s: Omit<StoredSession, 'savedAt'>): void {
    if (!this.enabled || !s.csrfToken || !s.cookies.PHPSESSID) return;
    const cur = this.read();
    const cookies = Object.fromEntries(Object.entries(s.cookies).filter(([k]) => k !== 'deviceId'));
    this.write({ ...cur, session: { ...s, cookies, savedAt: new Date(this.now()).toISOString() } });
  }

  dropSession(reason: string | null): void {
    const cur = this.read();
    if (!cur.session) return;
    if (reason) console.log(`🔐 [AUTH] stored console session discarded (${reason})`);
    this.write({ ...cur, session: null });
  }

  /** Has a device id on record (for the status surfaces). */
  hasDevice(): boolean {
    return !!this.read().device;
  }
}
