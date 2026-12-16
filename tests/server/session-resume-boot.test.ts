/**
 * Boot with a stored console session (EDRAPIServer.loginAndStartBackgroundWork): resume first (not a login, never
 * counted by the restart guard), the normal login otherwise; the operator retry drops the stored session and logs in;
 * a graceful stop saves the session and sends no logout. The EDR client is mocked: nothing leaves the process.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { EDRAPIServer } from '../../src/server/api-server.js';
import { LoginRejectCounter } from '../../src/server/login-reject-counter.js';
import { ConsoleSessionStore, CONSOLE_SESSION_FILE } from '../../src/server/console-session-store.js';

jest.mock('swagger-jsdoc');
jest.mock('../../src/server/swagger-config.js');
jest.mock('../../src/client/edr-client.js');

const ID = { baseUrl: 'https://test.example.com', username: 'test-user' };
const SESSION = { cookies: { PHPSESSID: 'sid-1234567890abcdef', lang: 'en_US' }, csrfToken: 'csrf-abcdef0123456789', loginAt: new Date(Date.now() - 90 * 60_000).toISOString(), sessionTimeoutMinutes: 1440, loginMode: 'encrypted' };

let server: EDRAPIServer;
let dir: string;
let store: ConsoleSessionStore;
let client: Record<string, jest.Mock>;
let counter: LoginRejectCounter;
let out: string[];
let stopped = false;

beforeEach(() => {
  process.env.NODE_ENV = 'test';
  process.env.BITDEFENDER_BASE_URL = ID.baseUrl;
  process.env.BITDEFENDER_USERNAME = ID.username;
  process.env.BITDEFENDER_PASSWORD = 'dGVzdC1wYXNzd29yZA==';
  process.env.BITDEFENDER_MFA_SEED = 'JBSWY3DPEHPK3PXP';
  out = [];
  stopped = false;
  const cap = (...a: unknown[]) => { out.push(a.map(String).join(' ')); };
  jest.spyOn(console, 'log').mockImplementation(cap);
  jest.spyOn(console, 'warn').mockImplementation(cap);
  jest.spyOn(console, 'error').mockImplementation(cap);
  server = new EDRAPIServer();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-boot-'));
  store = new ConsoleSessionStore(path.join(dir, CONSOLE_SESSION_FILE), ID);
  (server as any).consoleSession = store;
  counter = new LoginRejectCounter(null);
  (server as any).loginRejects = counter;
  // no websocket probe, no workers: only the login decision is under test
  (server as any).remoteShell = { check: jest.fn(async () => undefined), start: jest.fn(), stop: jest.fn(), pauseReason: () => null };
  (server as any).backgroundStarted = true;
  client = (server as any).edrClient;
  let authed = false;
  client.isAuthenticated.mockImplementation(() => authed);
  client.resumeSession.mockImplementation(async () => { authed = true; return { ok: true, loginAt: SESSION.loginAt }; });
  client.ensureSession.mockImplementation(async () => { if (!authed) { await client.authenticate(); authed = true; } });
  client.authenticate.mockResolvedValue({ csrfToken: 'x', phpsessid: 'y', deviceId: '' });
});

afterEach(async () => {
  if (!stopped) await (server as any).stop();
  jest.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
  for (const k of ['NODE_ENV', 'BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED']) delete process.env[k];
});

describe('boot with a stored console session', () => {
  it('resume succeeds: no login request at all, boot gate open, one info line', async () => {
    store.saveDevice('dev-1234567890abcdef', null);
    store.saveSession(SESSION);
    const r = await (server as any).loginAndStartBackgroundWork('boot');
    expect(r).toEqual({ ok: true, error: null });
    expect(client.adoptStoredDevice).toHaveBeenCalledWith('dev-1234567890abcdef', expect.any(String));
    expect(client.resumeSession).toHaveBeenCalledTimes(1);
    expect(client.resumeSession.mock.calls[0][0]).toMatchObject({ csrfToken: SESSION.csrfToken, cookies: SESSION.cookies });
    expect(client.authenticate).not.toHaveBeenCalled();
    expect(client.labelNextLogin).not.toHaveBeenCalled();
    expect((server as any).remoteShell.check).toHaveBeenCalledTimes(1);
    expect(out.join('\n')).toMatch(/\[AUTH\] console session resumed from the data volume \(logged in 90 min ago, no login sent\)/);
    expect(counter.read().count).toBe(0);
  });

  it('resume rejected: stored session discarded, exactly one login', async () => {
    store.saveSession(SESSION);
    client.resumeSession.mockResolvedValue({ ok: false, reason: 'getUserInfo answered logged out', network: false });
    const r = await (server as any).loginAndStartBackgroundWork('boot');
    expect(r.ok).toBe(true);
    expect(client.authenticate).toHaveBeenCalledTimes(1);
    expect(client.labelNextLogin).toHaveBeenCalledWith('boot');
    expect(store.loadSession().ok).toBe(false);
    expect(out.join('\n')).toMatch(/🔐 \[AUTH\] stored session no longer valid \(getUserInfo answered logged out\): logging in/);
    expect(counter.read().count).toBe(0);
  });

  it('resume network error: warn line, normal login path, no rejection counted', async () => {
    store.saveSession(SESSION);
    client.resumeSession.mockResolvedValue({ ok: false, reason: 'getUserInfo failed: connect ECONNREFUSED', network: true });
    await (server as any).loginAndStartBackgroundWork('boot');
    expect(client.authenticate).toHaveBeenCalledTimes(1);
    expect(out.join('\n')).toMatch(/⚠️ \[AUTH\] stored session no longer valid \(getUserInfo failed: connect ECONNREFUSED\): logging in/);
    expect(counter.read().count).toBe(0);
  });

  it('no stored session: no resume check, the login as before', async () => {
    await (server as any).loginAndStartBackgroundWork('boot');
    expect(client.resumeSession).not.toHaveBeenCalled();
    expect(client.authenticate).toHaveBeenCalledTimes(1);
  });

  it('restart guard engaged: nothing is sent, not even the resume check', async () => {
    store.saveSession(SESSION);
    for (let i = 0; i < (server as any).maxLoginRejects; i++) counter.recordRejection();
    const r = await (server as any).loginAndStartBackgroundWork('boot');
    expect(r.ok).toBe(false);
    expect(client.resumeSession).not.toHaveBeenCalled();
    expect(client.authenticate).not.toHaveBeenCalled();
    counter.reset();
  });

  it('operator retry: the stored session is dropped first and one real login is sent', async () => {
    store.saveSession(SESSION);
    await (server as any).loginAndStartBackgroundWork('reset');
    expect(client.resumeSession).not.toHaveBeenCalled();
    expect(client.authenticate).toHaveBeenCalledTimes(1);
    expect(client.labelNextLogin).toHaveBeenCalledWith('retry from /setup/');
    expect(store.loadSession().ok).toBe(false);
    expect(out.join('\n')).toMatch(/stored console session discarded \(operator retry: a real login is sent\)/);
  });

  it('getBootLogin carries resumed vs logged in and the stored device', async () => {
    store.saveSession(SESSION);
    client.getSessionOrigin.mockReturnValue({ via: 'resumed', loginAt: SESSION.loginAt, resumedAt: new Date().toISOString(), deviceRemembered: true, deviceStored: true });
    await (server as any).loginAndStartBackgroundWork('boot');
    expect(server.getBootLogin()).toMatchObject({ ok: true, via: 'resumed', deviceRemembered: true, deviceStored: true });
  });

  it('graceful stop: the session is saved, no logout or login is sent', async () => {
    store.saveSession(SESSION);
    await (server as any).loginAndStartBackgroundWork('boot');
    stopped = true;
    await (server as any).stop();
    expect(client.persistSessionNow).toHaveBeenCalled();
    expect(client.authenticate).not.toHaveBeenCalled();
    expect(out.join('\n')).toMatch(/\[SHUTDOWN\] console session kept for the next start \(no logout sent\)/);
  });
});
