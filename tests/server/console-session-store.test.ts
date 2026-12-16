/**
 * console-session.json (src/server/console-session-store.ts): round trip, mode 0600, another console / account
 * ignored, max ages, atomic write, unwritable directory, the switch, and redaction of every stored value.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  ConsoleSessionStore, CONSOLE_SESSION_FILE, consoleSessionFilePath, sessionPersistEnabled, deviceIdMaxAgeDays, SESSION_RESUME_CAP_MINUTES
} from '../../src/server/console-session-store.js';
import { Redactor, environmentSecrets } from '../../src/diagnostics/redact.js';
import { processSecrets, logRing } from '../../src/diagnose/log-ring.js';
import { redactForLog } from '../../src/server/log-safe.js';
import { buildVerifyReport, formatVerifyText, type VerifySources } from '../../src/dashboard/verify.js';

const ID = { baseUrl: 'https://gz.example.test/', username: 'svc@example.test' };
const DEVICE = 'device-aaaa1111bbbb2222cccc';
const SID = 'sid-dddd3333eeee4444ffff';
const CSRF = 'csrf-0123456789abcdef0123456789abcdef';
const AUTH_DOMAIN = 'authdomain-5555gggg';
const session = (over: Record<string, unknown> = {}) => ({
  cookies: { PHPSESSID: SID, lang: 'en_US', GZ_AUTH_DOMAIN: AUTH_DOMAIN, deviceId: DEVICE },
  csrfToken: CSRF, loginAt: '2026-11-18T08:00:00.000Z', sessionTimeoutMinutes: 1440, loginMode: 'encrypted', ...over
});

let dir: string;
let out: string[];
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-session-'));
  out = [];
  const cap = (...a: unknown[]) => { out.push(a.map(String).join(' ')); };
  jest.spyOn(console, 'log').mockImplementation(cap);
  jest.spyOn(console, 'warn').mockImplementation(cap);
  jest.spyOn(console, 'error').mockImplementation(cap);
});
afterEach(() => {
  jest.restoreAllMocks();
  try { fs.chmodSync(dir, 0o700); } catch { /* gone */ }
  fs.rmSync(dir, { recursive: true, force: true });
});

const file = () => path.join(dir, CONSOLE_SESSION_FILE);
const at = (iso: string) => () => Date.parse(iso);

describe('ConsoleSessionStore', () => {
  it('round trip: device + session, mode 0600, deviceId kept out of the session cookies, hashes instead of names', () => {
    const s = new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T09:00:00Z') });
    s.saveDevice(DEVICE, new Date('2031-01-01T00:00:00Z'));
    s.saveSession(session());
    expect(fs.statSync(file()).mode & 0o777).toBe(0o600);
    const raw = fs.readFileSync(file(), 'utf8');
    expect(raw).not.toContain('svc@example.test');
    expect(raw).not.toContain('gz.example.test/');
    const again = new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T10:00:00Z') });
    expect(again.loadDevice()).toEqual({ id: DEVICE, issuedAt: '2026-11-18T09:00:00.000Z', expiresAt: '2031-01-01T00:00:00.000Z' });
    const l = again.loadSession();
    expect(l.ok).toBe(true);
    if (!l.ok) return;
    expect(l.session.cookies).toEqual({ PHPSESSID: SID, lang: 'en_US', GZ_AUTH_DOMAIN: AUTH_DOMAIN });
    expect(l.session).toMatchObject({ csrfToken: CSRF, savedAt: '2026-11-18T09:00:00.000Z', sessionTimeoutMinutes: 1440, loginMode: 'encrypted' });
    expect(l.ageMs).toBe(2 * 3600_000);
    expect(out.join('\n')).toMatch(/\[AUTH\] device id stored \(fp [0-9a-f]{8}, console-session\.json on the data volume\)/);
    for (const v of [DEVICE, SID, CSRF]) expect(out.join('\n')).not.toContain(v);
  });

  it('a file of another console or another account is ignored', () => {
    new ConsoleSessionStore(file(), ID).saveDevice(DEVICE, null);
    expect(new ConsoleSessionStore(file(), { ...ID, username: 'other@example.test' }).loadDevice()).toBeNull();
    expect(new ConsoleSessionStore(file(), { ...ID, baseUrl: 'https://other.example.test' }).loadDevice()).toBeNull();
    // trailing slash / case of the URL and user name do not matter
    expect(new ConsoleSessionStore(file(), { baseUrl: 'https://GZ.example.test', username: ' SVC@example.test ' }).loadDevice()?.id).toBe(DEVICE);
    expect(out.join('\n')).toMatch(/belongs to another account: ignored/);
    expect(out.join('\n')).toMatch(/belongs to another console: ignored/);
  });

  it('device max age (CONSOLE_DEVICE_ID_MAX_AGE_DAYS) and the cookie expiry', () => {
    new ConsoleSessionStore(file(), ID, { now: at('2026-01-01T00:00:00Z') }).saveDevice(DEVICE, null);
    expect(new ConsoleSessionStore(file(), ID, { deviceMaxAgeDays: 400, now: at('2026-11-18T00:00:00Z') }).loadDevice()?.id).toBe(DEVICE);
    expect(new ConsoleSessionStore(file(), ID, { deviceMaxAgeDays: 30, now: at('2026-11-18T00:00:00Z') }).loadDevice()).toBeNull();
    expect(out.join('\n')).toMatch(/stored device id ignored \(issued \d+ days ago, over CONSOLE_DEVICE_ID_MAX_AGE_DAYS=30/);
    // dropped from the file
    expect(new ConsoleSessionStore(file(), ID, { deviceMaxAgeDays: 0 }).loadDevice()).toBeNull();
    new ConsoleSessionStore(file(), ID, { now: at('2026-11-01T00:00:00Z') }).saveDevice(DEVICE, new Date('2026-11-10T00:00:00Z'));
    expect(new ConsoleSessionStore(file(), ID, { deviceMaxAgeDays: 0, now: at('2026-11-18T00:00:00Z') }).loadDevice()).toBeNull();
    expect(out.join('\n')).toMatch(/cookie expired/);
  });

  it('session max age = the reported timeout from the last save, capped at 24 h; 60 min when none was reported', () => {
    new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T08:00:00Z') }).saveSession(session({ sessionTimeoutMinutes: 30 }));
    expect(new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T08:29:00Z') }).loadSession().ok).toBe(true);
    const late = new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T08:31:00Z') }).loadSession();
    expect(late).toEqual({ ok: false, reason: 'last saved 31 min ago, past the 30 min session timeout' });
    expect(fs.existsSync(file())).toBe(false); // nothing left: the file is removed

    new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T08:00:00Z') }).saveSession(session({ sessionTimeoutMinutes: 100000 }));
    expect(new ConsoleSessionStore(file(), ID, { now: at('2026-11-19T07:59:00Z') }).loadSession().ok).toBe(true);
    expect(new ConsoleSessionStore(file(), ID, { now: at('2026-11-19T08:01:00Z') }).loadSession()).toMatchObject({ ok: false, reason: expect.stringContaining(`past the ${SESSION_RESUME_CAP_MINUTES} min`) });

    new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T08:00:00Z') }).saveSession(session({ sessionTimeoutMinutes: null }));
    expect(new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T09:01:00Z') }).loadSession()).toMatchObject({ ok: false, reason: expect.stringContaining('60 min') });
  });

  it('dropping the session keeps the device (and the other way round)', () => {
    const s = new ConsoleSessionStore(file(), ID);
    s.saveDevice(DEVICE, null);
    s.saveSession(session());
    s.dropSession('test');
    expect(s.loadSession().ok).toBe(false);
    expect(s.loadDevice()?.id).toBe(DEVICE);
    s.saveSession(session());
    s.dropDevice('the login carrying it failed');
    expect(s.loadDevice()).toBeNull();
    expect(s.loadSession().ok).toBe(true);
    expect(out.join('\n')).toMatch(/⚠️ \[AUTH\] stored device id dropped \(the login carrying it failed, fp [0-9a-f]{8}\)/);
  });

  it('atomic write: a temp file renamed over the target, nothing left behind', () => {
    const rename = jest.spyOn(fs, 'renameSync');
    const s = new ConsoleSessionStore(file(), ID);
    s.saveDevice(DEVICE, null);
    expect(rename).toHaveBeenCalledTimes(1);
    const [from, to] = rename.mock.calls[0] as [string, string];
    expect(to).toBe(file());
    expect(path.dirname(from)).toBe(dir);
    expect(fs.readdirSync(dir)).toEqual([CONSOLE_SESSION_FILE]);
    // a write that fails half way leaves the previous file intact
    jest.spyOn(fs, 'renameSync').mockImplementationOnce(() => { throw new Error('EIO'); });
    s.saveSession(session());
    expect(fs.readdirSync(dir)).toEqual([CONSOLE_SESSION_FILE]);
    expect(JSON.parse(fs.readFileSync(file(), 'utf8')).session).toBeNull();
    expect(out.join('\n')).toMatch(/❌ \[AUTH\] console-session\.json not writable, keeping the console session and device id in memory only/);
  });

  it('unwritable directory: memory only for this process, one error line', () => {
    if (process.getuid?.() === 0) return; // root writes anyway
    fs.chmodSync(dir, 0o500);
    const s = new ConsoleSessionStore(file(), ID);
    s.saveDevice(DEVICE, null);
    s.saveSession(session());
    expect(fs.existsSync(file())).toBe(false);
    expect(s.persisted).toBe(false);
    expect(s.loadDevice()?.id).toBe(DEVICE);
    expect(s.loadSession().ok).toBe(true);
    expect(out.filter(l => /not writable/.test(l))).toHaveLength(1);
  });

  it('CONSOLE_SESSION_PERSIST=false removes the file and keeps nothing', () => {
    new ConsoleSessionStore(file(), ID).saveDevice(DEVICE, null);
    expect(fs.existsSync(file())).toBe(true);
    const off = ConsoleSessionStore.fromEnv(ID, { CONSOLE_SESSION_PERSIST: 'false', QUEUE_DB_PATH: path.join(dir, 'queue.db') });
    expect(fs.existsSync(file())).toBe(false);
    expect(off.enabled).toBe(false);
    off.saveDevice(DEVICE, null);
    expect(off.loadDevice()).toBeNull();
    expect(fs.existsSync(file())).toBe(false);
    expect(off.fileState()).toBe('off');
    expect(out.join('\n')).toMatch(/CONSOLE_SESSION_PERSIST=false: stored console session \/ device id removed/);
  });

  it('variables and the file location', () => {
    expect(sessionPersistEnabled({})).toBe(true);
    expect(sessionPersistEnabled({ CONSOLE_SESSION_PERSIST: 'off' })).toBe(false);
    expect(deviceIdMaxAgeDays({})).toBe(365);
    expect(deviceIdMaxAgeDays({ CONSOLE_DEVICE_ID_MAX_AGE_DAYS: '0' })).toBe(0);
    expect(deviceIdMaxAgeDays({ CONSOLE_DEVICE_ID_MAX_AGE_DAYS: 'x' })).toBe(365);
    expect(consoleSessionFilePath({ DATA_DIR: '/app/data' })).toBe('/app/data/console-session.json');
    expect(consoleSessionFilePath({ QUEUE_DB_PATH: '/v/q.db' })).toBe('/v/console-session.json');
    expect(consoleSessionFilePath({ QUEUE_DB_PATH: ':memory:' })).toBeNull();
    expect(consoleSessionFilePath({ NODE_ENV: 'test' })).toBeNull();
  });

  it('stored values are secrets the moment they are loaded: redactors, log ring, redactForLog', () => {
    const DEV2 = 'loaded-device-77778888';
    const SID2 = 'loaded-sid-9999aaaa0000';
    const CSRF2 = 'loaded-csrf-bbbbccccddddeeee';
    const AUTH2 = 'loaded-auth-ffff1111';
    // written by "another process": raw JSON on disk, never through this module's save
    const s = new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T09:00:00Z') });
    s.saveDevice('placeholder-device-x', null);
    const j = JSON.parse(fs.readFileSync(file(), 'utf8'));
    j.device.id = DEV2;
    j.session = { cookies: { PHPSESSID: SID2, GZ_AUTH_DOMAIN: AUTH2, lang: 'en_US' }, csrfToken: CSRF2, loginAt: '2026-11-18T08:00:00Z', savedAt: '2026-11-18T08:59:00Z', sessionTimeoutMinutes: 1440, loginMode: 'encrypted' };
    fs.writeFileSync(file(), JSON.stringify(j));
    const line = `boom ${DEV2} ${SID2} ${CSRF2} ${AUTH2}`;
    expect(new Redactor(environmentSecrets()).redactString(line)).toContain(DEV2); // not yet loaded
    const fresh = new ConsoleSessionStore(file(), ID, { now: at('2026-11-18T09:00:00Z') });
    expect(fresh.loadSession().ok).toBe(true);
    for (const r of [new Redactor(environmentSecrets()).redactString(line), new Redactor(processSecrets()).redactString(line), redactForLog(line)]) {
      for (const v of [DEV2, SID2, CSRF2, AUTH2]) expect(r).not.toContain(v);
      expect(r).toContain('boom');
    }
    logRing.clear();
    logRing.push('error', [line]);
    const ringText = logRing.lines().map(l => l.msg).join('\n');
    for (const v of [DEV2, SID2, CSRF2, AUTH2]) expect(ringText).not.toContain(v);
    // fileState never shows content
    expect(fresh.fileState()).toBe('present');
  });
});

describe('verification report', () => {
  it('shows the file as present / absent / off only, and resumed vs logged in with the stored device', async () => {
    const NOW = Date.parse('2026-11-18T10:00:00Z');
    const env = { NODE_ENV: 'production', DATA_DIR: dir, QUEUE_DB_PATH: path.join(dir, 'queue.db') };
    const sources = (bootVia: 'login' | 'resumed'): VerifySources => ({
      now: () => NOW, startedAt: new Date(NOW - 3600_000), env,
      console: {
        baseUrl: 'https://console.invalid', isConfigured: () => true, loginBlock: () => null, lastAuthAt: () => new Date(NOW - 7200_000),
        bootLogin: () => ({ at: new Date(NOW - 3500_000).toISOString(), ok: true, error: null, trigger: 'boot', backgroundStarted: true, via: bootVia, deviceRemembered: true, deviceStored: true }),
      },
    });
    const byId = (r: { checks: Array<{ id: string; facts: Record<string, unknown>; summary: string }> }, id: string) => r.checks.find(c => c.id === id)!;
    let r = await buildVerifyReport(sources('login'));
    expect(byId(r, 'data').facts.consoleSessionFile).toBe('absent');
    expect(byId(r, 'console').facts).toMatchObject({ sessionOrigin: 'logged in', deviceRemembered: 'yes (stored)' });
    const s = new ConsoleSessionStore(file(), ID);
    s.saveDevice(DEVICE, null);
    s.saveSession(session());
    r = await buildVerifyReport(sources('resumed'));
    expect(byId(r, 'data').facts.consoleSessionFile).toBe('present');
    expect(byId(r, 'console').summary).toMatch(/console session resumed from the data volume \(no login sent\)/);
    const all = JSON.stringify(r) + formatVerifyText(r);
    for (const v of [DEVICE, SID, CSRF, AUTH_DOMAIN]) expect(all).not.toContain(v);
    r = await buildVerifyReport({ ...sources('login'), env: { ...env, CONSOLE_SESSION_PERSIST: 'false' } });
    expect(byId(r, 'data').facts.consoleSessionFile).toBe('off');
  });
});
