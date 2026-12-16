/**
 * Console session material across restarts, client side: the stored deviceId goes out as a cookie from the first
 * login RPC on (2FA requested and 2FA skipped), a stored session is resumed with ONE getUserInfo (no authenticate at
 * all), a rejected / unreachable resume falls back to exactly one normal login, and the persistence hooks see what
 * the console issued. Against the mocked console only (https.request spy); no host is contacted.
 */
import https from 'https';
import crypto from 'crypto';
import { EventEmitter } from 'events';
import { EDRClient, type ConsoleSessionPersistence, type PersistedConsoleSession } from '../../src/client/edr-client.js';

const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
const USERNAME = 'svc@example.test';
const PASSWORD = 'Pw-Secret-#1984';
const MFA_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DP';
const SID_CONSOLE = 'consolesid0000aaaa1111bbbb';
const SID_SSO = 'ssosid9999cccc2222dddd';
const SID_STORED = 'storedsid5555ffff6666aaaa';
const STORED_DEVICE = 'stored-device-1234abcd5678ef';
const NEW_DEVICE = 'new-device-9999eeee8888dd';
const CSRF = 'c0ffee1234567890abcdef1234567890abcdef12';
const STORED_CSRF = 'feedface1234567890abcdef1234567890abcdef';
const ZONE = { metadataUrl: '', type: 0, name: 'Zone 1', url: 'https://gz.example.test/', failedLoginAttemptsExceeded: false };
const TWO_FA = { result: { message: '', code: 9, parents: [], exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation', where: '' } };

type Answer = { result?: unknown; exception?: Record<string, unknown>; setCookie?: string[]; status?: number; networkError?: string };
type Script = (method: string, host: string, data: Record<string, unknown>, path: string) => Answer;
interface Sent { method: string; host: string; path: string; cookie: string; data: Record<string, unknown> }

function fakeConsole(script: Script): Sent[] {
  const sent: Sent[] = [];
  jest.spyOn(https, 'request').mockImplementation(((opts: { headers: Record<string, string>; hostname: string; path: string }, cb: (res: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
    let body = '';
    req.write = (c: string) => { body += c; };
    req.setTimeout = () => undefined;
    req.destroy = () => undefined;
    req.end = (c?: string) => {
      if (c) body += c;
      const rpc = JSON.parse(body || '{}') as { method: string; data: Record<string, unknown> };
      sent.push({ method: rpc.method, host: opts.hostname, path: opts.path, cookie: String(opts.headers.Cookie ?? ''), data: rpc.data });
      const a = script(rpc.method, opts.hostname, rpc.data, opts.path);
      if (a.networkError) {
        setImmediate(() => req.emit('error', Object.assign(new Error(a.networkError), { code: 'ECONNREFUSED' })));
        return;
      }
      const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
      Object.assign(res, { statusCode: a.status ?? 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': a.setCookie ?? [] } });
      cb(res);
      const payload = a.exception ? { type: 'exception', tid: 1, message: '', ...a.exception } : { type: 'rpc', tid: 1, result: a.result ?? null };
      res.emit('data', Buffer.from(JSON.stringify(payload)));
      res.emit('end');
    };
    return req;
  }) as unknown as typeof https.request);
  return sent;
}

/** The SSO flow; `remembered` = the console answers authenticate with the user (2FA skipped). */
function ssoScript(over: { remembered?: boolean; authenticate?: Answer; submit?: Answer } = {}): Script {
  return (method, host, data) => {
    const sso = host === 'sso.example.test';
    switch (method) {
      case 'getProductInfo': return { result: { microservicesUrl: 'https://wbs.example.test/' }, setCookie: sso ? [] : [`PHPSESSID=${SID_CONSOLE}; path=/; secure; HttpOnly`] };
      case 'getSsoDomain': return { result: { domain: 'sso.example.test', subdomain: null } };
      case 'getUserInfo':
        if (sso) return { result: null, setCookie: [`PHPSESSID=${SID_SSO}; path=/; domain=.example.test; secure; HttpOnly`] };
        return { result: { userName: USERNAME, csrfToken: CSRF, profile: { sessionTimeout: 1440 } } };
      case 'getAvailabilityZones': return { result: [ZONE] };
      case 'getLoginFormCaptcha': return { result: null };
      case 'getAuthenticationKey': return { result: PEM };
      case 'authenticate': return over.authenticate ?? (over.remembered ? { result: { userName: USERNAME, csrfToken: CSRF, profile: { sessionTimeout: 1440 } } } : TWO_FA);
      case 'submitTwoFactorCode': return over.submit ?? { result: { userName: USERNAME, csrfToken: CSRF, code: data.code }, setCookie: [`deviceId=${NEW_DEVICE}; expires=Tue, 23 Jul 2030 09:46:29 GMT; Max-Age=157680000; path=/; domain=.example.test; secure; HttpOnly`] };
      default: return { result: null };
    }
  };
}

function recorder(): ConsoleSessionPersistence & { calls: Array<[string, unknown]> } {
  const calls: Array<[string, unknown]> = [];
  return {
    calls,
    deviceIssued: (id, expiresAt) => { calls.push(['deviceIssued', { id, expiresAt }]); },
    deviceDropped: reason => { calls.push(['deviceDropped', reason]); },
    sessionSaved: s => { calls.push(['sessionSaved', s]); },
    sessionCleared: reason => { calls.push(['sessionCleared', reason]); },
  };
}

const STORED: PersistedConsoleSession = {
  cookies: { PHPSESSID: SID_STORED, lang: 'en_US', GZ_AUTH_DOMAIN: 'gz.example.test' },
  csrfToken: STORED_CSRF,
  loginAt: new Date(Date.now() - 3 * 3600_000).toISOString(),
  sessionTimeoutMinutes: 1440,
  loginMode: 'encrypted',
  discoveredWsUrl: 'https://wbs.example.test',
};

let out: string[] = [];
const savedEnv = { ...process.env };
beforeEach(() => {
  out = [];
  const capture = (...a: unknown[]) => { out.push(a.map(x => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); };
  jest.spyOn(console, 'log').mockImplementation(capture);
  jest.spyOn(console, 'warn').mockImplementation(capture);
  jest.spyOn(console, 'error').mockImplementation(capture);
  process.env.BITDEFENDER_PASSWORD = Buffer.from(PASSWORD, 'utf8').toString('base64');
  process.env.BITDEFENDER_MFA_SEED = MFA_SEED;
});
afterEach(() => {
  jest.restoreAllMocks();
  process.env = { ...savedEnv };
});

const config = { baseUrl: 'https://gz.example.test', username: USERNAME, password: PASSWORD, mfaSeed: MFA_SEED, debug: { logLevel: 'info' as const } };
const hasCookie = (s: Sent, name: string, value: string): boolean => s.cookie.split('; ').includes(`${name}=${value}`);

describe('stored deviceId on the login', () => {
  it('2FA still requested: the stored id is sent as a cookie on every login RPC (both hosts), TOTP submitted, the new id reported', async () => {
    const sent = fakeConsole(ssoScript());
    const c = new EDRClient(config);
    const p = recorder();
    c.setSessionPersistence(p);
    c.adoptStoredDevice(STORED_DEVICE, '2026-11-01T10:00:00.000Z');
    await c.authenticate();
    const loginRpcs = sent.filter(s => s.method !== 'getUserInfo' || s.host === 'sso.example.test' || !s.path.includes('csrfToken'));
    // Up to submitTwoFactorCode (which issues the new one) every request carried the stored id, on the SSO host too
    const beforeIssue = loginRpcs.slice(0, loginRpcs.findIndex(s => s.method === 'submitTwoFactorCode') + 1);
    expect(beforeIssue.length).toBeGreaterThan(5);
    for (const s of beforeIssue) expect(hasCookie(s, 'deviceId', STORED_DEVICE)).toBe(true);
    expect(beforeIssue.some(s => s.host === 'sso.example.test')).toBe(true);
    expect(sent.filter(s => s.method === 'authenticate')).toHaveLength(1);
    expect(sent.filter(s => s.method === 'submitTwoFactorCode')).toHaveLength(1);
    const text = out.join('\n');
    expect(text).toMatch(/\[AUTH\] stored device id found \(issued 2026-11-01T10:00:00\.000Z, fp [0-9a-f]{8}\): sending it with the login/);
    const issued = p.calls.find(([k]) => k === 'deviceIssued')![1] as { id: string; expiresAt: Date };
    expect(issued.id).toBe(NEW_DEVICE);
    expect(issued.expiresAt.getTime()).toBeGreaterThan(Date.now() + 4 * 365 * 86_400_000);
    const saved = p.calls.filter(([k]) => k === 'sessionSaved').map(([, v]) => v as PersistedConsoleSession);
    expect(saved.length).toBeGreaterThan(0);
    expect(saved[saved.length - 1]).toMatchObject({ csrfToken: CSRF, sessionTimeoutMinutes: 1440, loginMode: 'encrypted' });
    expect(saved[saved.length - 1].cookies).not.toHaveProperty('deviceId');
    expect(c.getSessionOrigin()).toMatchObject({ via: 'login', deviceRemembered: true, deviceStored: false });
    for (const v of [STORED_DEVICE, NEW_DEVICE, CSRF, SID_CONSOLE, SID_SSO]) expect(text).not.toContain(v);
  });

  it('2FA skipped (remembered device): authenticate answers the user, no TOTP is generated or sent', async () => {
    const sent = fakeConsole(ssoScript({ remembered: true }));
    const c = new EDRClient(config);
    const totp = jest.spyOn(c, 'generateCurrentTOTP');
    c.setSessionPersistence(recorder());
    c.adoptStoredDevice(STORED_DEVICE, '2026-11-01T10:00:00.000Z');
    await c.authenticate();
    expect(sent.map(s => s.method)).not.toContain('submitTwoFactorCode');
    expect(totp).not.toHaveBeenCalled();
    expect(sent.filter(s => s.method === 'authenticate')).toHaveLength(1);
    expect(hasCookie(sent.find(s => s.method === 'authenticate')!, 'deviceId', STORED_DEVICE)).toBe(true);
    expect(out.join('\n')).toMatch(/2FA skipped \(remembered device\)/);
    expect(c.isAuthenticated()).toBe(true);
    expect(c.getSessionOrigin()).toMatchObject({ via: 'login', deviceRemembered: true, deviceStored: true });
  });

  it('a login that fails while carrying the stored id: one attempt only, the id is dropped (jar + store)', async () => {
    const sent = fakeConsole(ssoScript({ authenticate: { exception: { code: 0, exceptionType: 'Exceptions\\AuthenticationFailed', message: '' } } }));
    const c = new EDRClient(config);
    const p = recorder();
    c.setSessionPersistence(p);
    c.adoptStoredDevice(STORED_DEVICE, '2026-11-01T10:00:00.000Z');
    await expect(c.authenticate()).rejects.toThrow(/AuthenticationFailed/);
    expect(sent.filter(s => s.method === 'authenticate')).toHaveLength(1);
    expect(p.calls).toContainEqual(['deviceDropped', 'the login carrying it failed']);
    expect(c.hasDeviceId()).toBe(false);
  });

  it('a network failure during the login keeps the stored id (it says nothing about the device)', async () => {
    fakeConsole((m, h, d, path) => (m === 'getUserInfo' || m === 'getLoginFormCaptcha' ? { networkError: 'connect ECONNREFUSED' } : ssoScript()(m, h, d, path)));
    const c = new EDRClient(config);
    const p = recorder();
    c.setSessionPersistence(p);
    c.adoptStoredDevice(STORED_DEVICE, null);
    await expect(c.authenticate()).rejects.toThrow();
    expect(p.calls.find(([k]) => k === 'deviceDropped')).toBeUndefined();
    expect(c.hasDeviceId()).toBe(true);
  });

  it('PHPSESSID rotated by the console on a later call: the new cookies are saved', async () => {
    let rotate = false;
    fakeConsole((m, h, d, path) => (rotate && m === 'getUserInfo' && h !== 'sso.example.test'
      ? { result: { userName: USERNAME, csrfToken: CSRF }, setCookie: ['PHPSESSID=rotated0000111122223333; path=/; secure'] }
      : ssoScript({ remembered: true })(m, h, d, path)));
    const c = new EDRClient(config);
    const p = recorder();
    c.setSessionPersistence(p);
    await c.authenticate();
    rotate = true;
    p.calls.length = 0;
    await c.probeSession();
    const saved = p.calls.filter(([k]) => k === 'sessionSaved').map(([, v]) => v as PersistedConsoleSession);
    expect(saved.at(-1)?.cookies.PHPSESSID).toBe('rotated0000111122223333');
  });
});

describe('resumeSession (boot)', () => {
  it('the console answers the user: session adopted with ONE getUserInfo, no authenticate, no TOTP, no login hook', async () => {
    const sent = fakeConsole((m) => (m === 'getUserInfo' ? { result: { userName: USERNAME, csrfToken: STORED_CSRF, profile: { sessionTimeout: 1440 } } } : { result: null }));
    const c = new EDRClient(config);
    const hook = jest.fn(() => []);
    c.setLoginOutcomeHook(hook);
    const totp = jest.spyOn(c, 'generateCurrentTOTP');
    c.setSessionPersistence(recorder());
    c.adoptStoredDevice(STORED_DEVICE, '2026-11-01T10:00:00.000Z');
    const r = await c.resumeSession(STORED);
    expect(r).toEqual({ ok: true, loginAt: STORED.loginAt });
    expect(sent.map(s => s.method)).toEqual(['getUserInfo']);
    expect(sent[0].path).toContain(`csrfToken=${STORED_CSRF}`);
    expect(hasCookie(sent[0], 'PHPSESSID', SID_STORED)).toBe(true);
    expect(hasCookie(sent[0], 'deviceId', STORED_DEVICE)).toBe(true);
    expect(hasCookie(sent[0], 'GZ_AUTH_DOMAIN', 'gz.example.test')).toBe(true);
    expect(c.isAuthenticated()).toBe(true);
    expect(c.getSessionInfo()).toMatchObject({ csrfToken: STORED_CSRF, sessionId: SID_STORED, deviceId: STORED_DEVICE });
    expect(c.getLastAuthAt()?.toISOString()).toBe(STORED.loginAt);
    expect(c.getSessionOrigin()).toMatchObject({ via: 'resumed', deviceRemembered: true, deviceStored: true });
    // ensureSession now sends nothing
    await c.ensureSession();
    expect(sent).toHaveLength(1);
    expect(hook).not.toHaveBeenCalled();
    expect(totp).not.toHaveBeenCalled();
    expect(c.getWebSocketUrl()).toBe('https://wbs.example.test');
  });

  it('logged out (result null): stored cookies dropped, then exactly one normal login', async () => {
    let resumed = false;
    const sent = fakeConsole((m, h, d, path) => {
      if (!resumed && m === 'getUserInfo') { resumed = true; return { result: null }; }
      return ssoScript()(m, h, d, path);
    });
    const c = new EDRClient(config);
    const hook = jest.fn(() => []);
    c.setLoginOutcomeHook(hook);
    c.setSessionPersistence(recorder());
    const r = await c.resumeSession(STORED);
    expect(r).toEqual({ ok: false, reason: 'getUserInfo answered logged out', network: false });
    expect(c.isAuthenticated()).toBe(false);
    expect(c.getSessionCookies()).not.toHaveProperty('GZ_AUTH_DOMAIN');
    expect(c.getSessionCookies()).not.toHaveProperty('PHPSESSID');
    expect(hook).not.toHaveBeenCalled();
    await c.ensureSession();
    expect(sent.filter(s => s.method === 'authenticate')).toHaveLength(1);
    expect(hook).toHaveBeenCalledTimes(1);
    // the login did not carry the dead stored session cookie
    expect(sent.filter(s => s.method !== 'getUserInfo' || sent.indexOf(s) > 0).every(s => !hasCookie(s, 'PHPSESSID', SID_STORED))).toBe(true);
  });

  it('HTTP 401 and 2FA pending also count as "not valid", never as a rejection', async () => {
    for (const answer of [{ status: 401 }, { exception: { code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' } }] as Answer[]) {
      jest.restoreAllMocks();
      jest.spyOn(console, 'log').mockImplementation(() => undefined);
      jest.spyOn(console, 'error').mockImplementation(() => undefined);
      fakeConsole(() => answer);
      const c = new EDRClient(config);
      const hook = jest.fn(() => []);
      c.setLoginOutcomeHook(hook);
      const r = await c.resumeSession(STORED);
      expect(r.ok).toBe(false);
      expect(hook).not.toHaveBeenCalled();
      expect(c.getLoginBlock()).toBeNull();
    }
  });

  it('network error: reported as such, no login sent by the check, the login block untouched', async () => {
    const sent = fakeConsole(() => ({ networkError: 'connect ECONNREFUSED 10.0.0.1:443' }));
    const c = new EDRClient(config);
    const hook = jest.fn(() => []);
    c.setLoginOutcomeHook(hook);
    const r = await c.resumeSession(STORED);
    expect(r).toMatchObject({ ok: false, network: true });
    expect(sent.map(s => s.method)).toEqual(['getUserInfo']);
    expect(hook).not.toHaveBeenCalled();
    expect(c.getLoginBlock()).toBeNull();
    expect(c.isAuthenticated()).toBe(false);
  });

  it('a caller asking for the session during the check waits for it instead of logging in next to it', async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>(r => { release = r; });
    const sent: Sent[] = fakeConsole(() => ({ result: { userName: USERNAME, csrfToken: STORED_CSRF } }));
    const realRequest = (https.request as unknown as jest.Mock).getMockImplementation()!;
    (https.request as unknown as jest.Mock).mockImplementation((opts: unknown, cb: (res: unknown) => void) => {
      const req = realRequest(opts, cb) as { end: (c?: string) => void };
      const end = req.end.bind(req);
      req.end = (c?: string) => { void gate.then(() => end(c)); };
      return req;
    });
    const c = new EDRClient(config);
    const resume = c.resumeSession(STORED);
    expect(c.isAuthenticated()).toBe(false);
    const waiting = c.ensureSession();
    release();
    await Promise.all([resume, waiting]);
    expect(sent.map(s => s.method)).toEqual(['getUserInfo']);
    expect(c.isAuthenticated()).toBe(true);
  });
});
