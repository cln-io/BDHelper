/**
 * Verbose login log (LOGIN_LOG): a full fake login, success and AuthenticationFailed, with the console output
 * captured. Asserts the step lines / payload shape / summary box are there and that NO secret value is printed.
 * Also: the SSO-host order with getAvailabilityZones, the zone verdicts, and the cross-restart rejection counter.
 */
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import https from 'https';
import { EventEmitter } from 'events';
import { EDRClient, AccountLockedError, LoginZoneError } from '../../src/client/edr-client.js';
import { describePassword, describeCiphertext, describeSetCookie } from '../../src/client/login-log.js';
import { LoginRejectCounter, maxConsecutiveRejects, bootLoginSkipped, LOGIN_REJECTS_FILE } from '../../src/server/login-reject-counter.js';

const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();

const USERNAME = 'svc@example.test';
const PASSWORD = 'Pw-Secret-#1984';
const PASSWORD_B64 = Buffer.from(PASSWORD, 'utf8').toString('base64');
const MFA_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DP';
const SID_CONSOLE = 'consolesid0000aaaa1111bbbb';
const SID_SSO = 'ssosid9999cccc2222dddd';
const DEVICE_ID = 'device-secret-7777eeee';
const CSRF = 'c0ffee1234567890abcdef1234567890abcdef12';
const ZONE = { metadataUrl: '', type: 0, name: 'GravityZone Private Cloud Deployment 1', url: 'https://gz.example.test/', failedLoginAttemptsExceeded: false };

type Answer = { result?: unknown; exception?: Record<string, unknown>; setCookie?: string[] };
type Script = (method: string, host: string, data: Record<string, unknown>) => Answer;
interface Sent { method: string; host: string; headers: Record<string, string>; data: Record<string, unknown> }

function fakeConsole(script: Script): Sent[] {
  const sent: Sent[] = [];
  jest.spyOn(https, 'request').mockImplementation(((opts: { headers: Record<string, string>; hostname: string }, cb: (res: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
    let body = '';
    req.write = (c: string) => { body += c; };
    req.setTimeout = () => undefined;
    req.destroy = () => undefined;
    req.end = (c?: string) => {
      if (c) body += c;
      const rpc = JSON.parse(body || '{}') as { method: string; data: Record<string, unknown> };
      sent.push({ method: rpc.method, host: opts.hostname, headers: opts.headers, data: rpc.data });
      const a = script(rpc.method, opts.hostname, rpc.data);
      const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
      Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', server: 'nginx', date: 'Mon, 16 Nov 2026 12:56:00 GMT', 'x-frame-options': 'SAMEORIGIN', 'set-cookie': a.setCookie ?? [] } });
      cb(res);
      const payload = a.exception ? { type: 'exception', tid: 1, message: '', ...a.exception } : { type: 'rpc', tid: 1, result: a.result ?? null };
      res.emit('data', Buffer.from(JSON.stringify(payload)));
      res.emit('end');
    };
    return req;
  }) as unknown as typeof https.request);
  return sent;
}

/** The live SSO flow (2fa_login HAR): console host → SSO host for the password step → console host for 2FA. */
function ssoScript(over: { authenticate?: Answer; zones?: unknown } = {}): Script {
  let consoleUserInfo = 0;
  return (method, host, data) => {
    const sso = host === 'sso.example.test';
    switch (method) {
      case 'getProductInfo': return { result: { microservicesUrl: 'https://wbs.example.test/' }, setCookie: sso ? [] : [`PHPSESSID=${SID_CONSOLE}; path=/; secure; HttpOnly`] };
      case 'getSsoDomain': return { result: { domain: 'sso.example.test', subdomain: null } };
      case 'getUserInfo':
        if (sso) return { result: null, setCookie: [`PHPSESSID=${SID_SSO}; path=/; domain=.example.test; secure; HttpOnly; SameSite=Lax`] };
        consoleUserInfo += 1;
        return { result: { userName: USERNAME, role: 1, csrfToken: CSRF, profile: { sessionTimeout: 1440 } } };
      case 'getAvailabilityZones': return { result: over.zones ?? [ZONE] };
      case 'getLoginFormCaptcha': return { result: null };
      case 'getAuthenticationKey': return { result: PEM };
      case 'authenticate': return over.authenticate ?? { result: { message: '', code: 9, parents: [], exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation', where: '' } };
      case 'submitTwoFactorCode': return { result: { userName: USERNAME, csrfToken: CSRF, code: data.code }, setCookie: [`deviceId=${DEVICE_ID}; path=/; domain=.example.test; secure`] };
      default: return { result: null };
    }
  };
}

let out: string[] = [];
const savedEnv = { ...process.env };
beforeEach(() => {
  out = [];
  const capture = (...a: unknown[]) => { out.push(a.map(x => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); };
  jest.spyOn(console, 'log').mockImplementation(capture);
  jest.spyOn(console, 'warn').mockImplementation(capture);
  jest.spyOn(console, 'error').mockImplementation(capture);
  process.env.BITDEFENDER_PASSWORD = PASSWORD_B64;
  process.env.BITDEFENDER_MFA_SEED = MFA_SEED;
  delete process.env.LOGIN_LOG;
});
afterEach(() => {
  jest.restoreAllMocks();
  process.env = { ...savedEnv };
});

const config = { baseUrl: 'https://gz.example.test', username: USERNAME, password: PASSWORD, mfaSeed: MFA_SEED, debug: { logLevel: 'info' as const } };

function spyTotp(c: EDRClient): string[] {
  const codes: string[] = [];
  const original = c.generateCurrentTOTP.bind(c);
  c.generateCurrentTOTP = () => { const code = original(); codes.push(code); return code; };
  return codes;
}

function assertNoSecrets(text: string, totps: string[]): void {
  for (const secret of [PASSWORD, PASSWORD_B64, MFA_SEED, SID_CONSOLE, SID_SSO, DEVICE_ID, CSRF, ...totps]) {
    expect(text).not.toContain(secret);
  }
  expect(text).not.toMatch(/BEGIN PUBLIC KEY/);
  // no RSA ciphertext line (64 base64 chars) anywhere
  expect(text).not.toMatch(/[A-Za-z0-9+/]{64}/);
}

describe('verbose login log', () => {
  it('successful SSO login: browser order on the SSO host, step lines, payload shape, ✅ box, no secret value', async () => {
    const sent = fakeConsole(ssoScript());
    const c = new EDRClient(config);
    const totps = spyTotp(c);
    const hook = jest.fn(() => ['restart guard: test line']);
    c.setLoginOutcomeHook(hook);
    c.labelNextLogin('boot');
    await c.authenticate();
    const text = out.join('\n');
    // eslint-disable-next-line no-console
    if (process.env.SHOW_LOGIN_LOG) process.stdout.write(`\n--- success ---\n${text}\n`);

    expect(sent.filter(s => s.host === 'sso.example.test').map(s => s.method)).toEqual(
      ['getProductInfo', 'getUserInfo', 'getAvailabilityZones', 'getLoginFormCaptcha', 'getAuthenticationKey', 'authenticate']);
    expect(sent.find(s => s.method === 'getAvailabilityZones')!.data).toEqual({ email: USERNAME });
    const ssoAuth = sent.find(s => s.method === 'authenticate')!;
    expect(ssoAuth.headers['X-Requested-With']).toBeUndefined();
    expect(ssoAuth.headers.Accept).toBe('application/json, text/javascript, */*; q=0.01');
    expect(ssoAuth.data).not.toHaveProperty('zone');                  // single zone: the browser sends none
    expect(sent.find(s => s.method === 'submitTwoFactorCode')!.headers['X-Requested-With']).toBe('XMLHttpRequest');

    expect(text).toMatch(/\[AUTH\] step 1\/9 SecurityManager\.getProductInfo → gz\.example\.test · tid \d+ · HTTP 200 · \d+ B · \d+ ms · result object \{microservicesUrl\}/);
    expect(text).toMatch(/step \d+\/11 SecurityManager\.getAuthenticationKey → sso\.example\.test .* result string \(PEM \d+ chars, 2048-bit, fp sha256:[0-9a-f]{8}\) · cookies sent: lang, PHPSESSID\(fp [0-9a-f]{8}\)/);
    expect(text).toMatch(/set-cookie: PHPSESSID\(fp [0-9a-f]{8}; Path=\/; Domain=\.example\.test; Secure; HttpOnly; SameSite=Lax\)/);
    expect(text).toMatch(/headers: content-type=text\/javascript, server=nginx, date=Mon, 16 Nov 2026 12:56:00 GMT, x-frame-options=SAMEORIGIN/);
    expect(text).toMatch(/getLoginFormCaptcha → sso\.example\.test .*result null → no captcha required/);
    expect(text).toMatch(/zones: 1 · #1 type 0 "GravityZone Private Cloud Deployment 1" url gz\.example\.test failedLoginAttemptsExceeded=false/);
    expect(text).toMatch(/authenticate payload \(encrypted\) → sso\.example\.test: keys userName, password, isPasswordHashed, captchaAnswer, isPasswordEncrypted, isUsernameEncrypted · isPasswordEncrypted=true isUsernameEncrypted=true isPasswordHashed=false · captchaAnswer empty/);
    expect(text).toMatch(/userName field: RSA ciphertext 350 chars, 6 lines of 64 \(last 24\), trailing newline yes, base64 → 256 B · input base64\(utf8\) of 16 chars \(16 B utf8\) → 24 chars/);
    expect(text).toMatch(/username: 16 chars, contains '@' yes, leading\/trailing whitespace no, non-ASCII no/);
    expect(text).toMatch(/password: 15 chars, leading\/trailing whitespace no, trailing newline no, non-ASCII no · BITDEFENDER_PASSWORD: 20 chars of base64, .*decodes cleanly yes.*equals the configured password yes/);
    expect(text).toMatch(/key: 2048-bit RSA, fp sha256:[0-9a-f]{8}, issued by sso\.example\.test · PHPSESSID in the jar now: fp [0-9a-f]{8} = the one after the key fetch/);
    expect(text).toMatch(/authenticate → sso\.example\.test .*exception Exceptions\\WaitingForTwoFactorAuthenticationConfirmation code 9 .*\(result envelope\) → 2FA pending/);
    expect(text).toMatch(/PHPSESSID sent with authenticate: fp [0-9a-f]{8} = the one in the jar after the key fetch/);
    expect(text).toMatch(/✅ \[AUTH\] LOGIN OK \(boot\) after 11 steps, \d+ ms/);
    expect(text).toMatch(/user: svc@example\.test · role: 1 · session timeout: 1440 min · device remembered: yes/);
    expect(text).toMatch(/host: https:\/\/sso\.example\.test \(SSO domain from getSsoDomain\) · mode: encrypted · attempts: encrypted/);
    expect(text).toMatch(/cookies in the jar: lang\(host-only\), PHPSESSID\(Domain=\.example\.test; Path=\/\), deviceId\(Domain=\.example\.test; Path=\/\)/);
    expect(text).toMatch(/ {3}restart guard: test line/);
    expect(hook).toHaveBeenCalledWith({ ok: true, rejected: false, trigger: 'boot', message: null });

    expect(totps.length).toBe(1);
    assertNoSecrets(text, totps);
  });

  it('AuthenticationFailed (top-level envelope) on the SSO host: body, ⛔ box with meaning and breaker, no secret value', async () => {
    fakeConsole(ssoScript({ authenticate: { exception: { code: 0, exceptionType: 'Exceptions\\AuthenticationFailed', message: '' } } }));
    const c = new EDRClient(config);
    const totps = spyTotp(c);
    const hook = jest.fn(() => ['rejected logins: 1 consecutive since 2026-11-16T12:56:00.000Z', 'restart guard: 1/3']);
    c.setLoginOutcomeHook(hook);
    c.labelNextLogin('boot');
    await expect(c.authenticate()).rejects.toThrow(/AuthenticationFailed/);
    const text = out.join('\n');
    // eslint-disable-next-line no-console
    if (process.env.SHOW_LOGIN_LOG) process.stdout.write(`\n--- failure ---\n${text}\n`);

    expect(text).toMatch(/step 8\/11 SecurityManager\.authenticate → sso\.example\.test · tid \d+ · HTTP 200 · \d+ B · \d+ ms · exception Exceptions\\AuthenticationFailed code 0 message "" \(top-level envelope\)/);
    expect(text).toMatch(/↳ body \(\d+ B, redacted, 600 chars max\): \{"type":"exception","tid":1,"message":"","code":0,"exceptionType":"Exceptions\\\\AuthenticationFailed"\}/);
    expect(text).toMatch(/⛔ \[AUTH\] LOGIN FAILED \(boot\) after 8 steps, \d+ ms/);
    expect(text).toMatch(/ {3}host: https:\/\/sso\.example\.test \(SSO domain from getSsoDomain\) · mode: encrypted · attempts: encrypted/);
    expect(text).toMatch(/ {3}answer: exception Exceptions\\AuthenticationFailed code 0 message "" \(top-level envelope\) from SecurityManager\.authenticate/);
    expect(text).toMatch(/ {3}meaning: the console rejected the username\/password OR the account is locked\/throttled; identical answers/);
    expect(text).toMatch(/ {3}breaker: automatic logins BLOCKED/);
    expect(text).toMatch(/ {3}restart guard: 1\/3/);
    expect(hook).toHaveBeenCalledWith(expect.objectContaining({ ok: false, rejected: true, trigger: 'boot' }));
    expect(c.getLoginBlock()).not.toBeNull();
    expect(totps).toEqual([]);
    assertNoSecrets(text, totps);
  });

  it('LOGIN_LOG=quiet: the old one-liners only', async () => {
    process.env.LOGIN_LOG = 'quiet';
    fakeConsole(ssoScript());
    const c = new EDRClient(config);
    await c.authenticate();
    const text = out.join('\n');
    expect(text).not.toMatch(/\[AUTH\] step /);
    expect(text).not.toMatch(/LOGIN OK/);
    expect(text).toMatch(/✅ \[AUTH\] Logged in/);
  });
});

describe('getAvailabilityZones verdicts (SSO host)', () => {
  it('failedLoginAttemptsExceeded: no authenticate, AccountLockedError, breaker engaged, not counted as a rejection', async () => {
    const sent = fakeConsole(ssoScript({ zones: [{ ...ZONE, failedLoginAttemptsExceeded: true }] }));
    const c = new EDRClient(config);
    const hook = jest.fn(() => []);
    c.setLoginOutcomeHook(hook);
    await expect(c.authenticate()).rejects.toBeInstanceOf(AccountLockedError);
    expect(sent.map(s => s.method)).not.toContain('authenticate');
    expect(sent.map(s => s.method)).not.toContain('getAuthenticationKey');
    expect(c.getLoginBlock()?.reason).toMatch(/failed login attempts exceeded/);
    expect(hook).toHaveBeenCalledWith(expect.objectContaining({ ok: false, rejected: false }));
    expect(out.join('\n')).toMatch(/meaning: getAvailabilityZones reports failed login attempts exceeded: the account is LOCKED/);
  });

  it('empty zone list: no authenticate, LoginZoneError naming BITDEFENDER_USERNAME, no breaker', async () => {
    const sent = fakeConsole(ssoScript({ zones: [] }));
    const c = new EDRClient(config);
    await expect(c.authenticate()).rejects.toThrow(LoginZoneError);
    await expect(c.authenticate()).rejects.toThrow(/BITDEFENDER_USERNAME must be the exact login email/);
    expect(sent.map(s => s.method)).not.toContain('authenticate');
    expect(c.getLoginBlock()).toBeNull();
  });

  it('several zones: the console host one is sent as `zone`; none matching = no authenticate', async () => {
    const other = { ...ZONE, name: 'Other', url: 'https://other.example.test/' };
    let sent = fakeConsole(ssoScript({ zones: [other, ZONE] }));
    await new EDRClient(config).authenticate();
    expect(sent.find(s => s.method === 'authenticate')!.data.zone).toEqual(ZONE);
    jest.restoreAllMocks();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    sent = fakeConsole(ssoScript({ zones: [other, { ...other, name: 'Third' }] }));
    await expect(new EDRClient(config).authenticate()).rejects.toThrow(/2 zones .* none is the console host gz\.example\.test: "Other", "Third"/);
    expect(sent.map(s => s.method)).not.toContain('authenticate');
  });

  it('SAML zone (type 4) fails without authenticate; an RPC exception from getAvailabilityZones does not block the login', async () => {
    let sent = fakeConsole(ssoScript({ zones: [{ ...ZONE, type: 4 }] }));
    await expect(new EDRClient(config).authenticate()).rejects.toThrow(/SAML identity-provider hand-off \(type 4\)/);
    expect(sent.map(s => s.method)).not.toContain('authenticate');
    jest.restoreAllMocks();
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const base = ssoScript();
    sent = fakeConsole((m, h, d) => (m === 'getAvailabilityZones' ? { exception: { code: 3, exceptionType: 'Exceptions\\MethodNotFound' } } : base(m, h, d)));
    await new EDRClient(config).authenticate();
    expect(sent.filter(s => s.host === 'sso.example.test').map(s => s.method)).toEqual(
      ['getProductInfo', 'getUserInfo', 'getAvailabilityZones', 'getLoginFormCaptcha', 'getAuthenticationKey', 'authenticate']);
  });
});

describe('login-log helpers', () => {
  it('flags a base64 password made with `echo` (trailing newline), lengths only', () => {
    const pw = 'hunter2-secret\n';
    const line = describePassword(pw, { BITDEFENDER_PASSWORD: Buffer.from(pw).toString('base64') });
    expect(line).toMatch(/trailing newline yes/);
    expect(line).toMatch(/decoded text has leading\/trailing whitespace yes, trailing newline yes/);
    expect(line).not.toContain('hunter2');
    expect(describePassword('x', { BITDEFENDER_PASSWORD: 'not base64!!' })).toMatch(/decodes cleanly no/);
  });

  it('describes ciphertext and Set-Cookie without values', () => {
    expect(describeCiphertext('A'.repeat(64) + '\n' + 'B'.repeat(20) + '\n')).toMatch(/^86 chars, 2 lines of 64 \(last 20\), trailing newline yes/);
    const d = describeSetCookie('PHPSESSID=topsecretvalue; Path=/; Domain=.x.test; Secure; HttpOnly; SameSite=None');
    expect(d).toMatch(/^PHPSESSID\(fp [0-9a-f]{8}; Path=\/; Domain=\.x\.test; Secure; HttpOnly; SameSite=None\)$/);
    expect(d).not.toContain('topsecretvalue');
  });
});

describe('LoginRejectCounter (across restarts)', () => {
  it('counts, persists next to the queue DB, resets, and gates the boot login at the limit', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-rejects-'));
    const env = { QUEUE_DB_PATH: path.join(dir, 'queue.db') };
    const a = LoginRejectCounter.fromEnv(env);
    expect(a.filePath).toBe(path.join(dir, LOGIN_REJECTS_FILE));
    expect(a.read().count).toBe(0);
    a.recordRejection(new Date('2026-11-16T12:56:00Z'));
    a.recordRejection(new Date('2026-11-16T13:00:00Z'));
    // a "restart": a fresh instance reads the file
    const b = LoginRejectCounter.fromEnv(env);
    const s = b.recordRejection(new Date('2026-11-16T13:05:00Z'));
    expect(s).toMatchObject({ count: 3, firstAt: '2026-11-16T12:56:00.000Z', lastAt: '2026-11-16T13:05:00.000Z' });
    expect(bootLoginSkipped(b.read(), 3)).toBe(true);
    expect(bootLoginSkipped(b.read(), 0)).toBe(false);
    // deleting the file is an override
    fs.unlinkSync(b.filePath!);
    expect(b.read().count).toBe(0);
    b.recordRejection();
    b.reset();
    expect(fs.existsSync(b.filePath!)).toBe(false);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it(':memory: and unwritable directories count in memory only, silently', () => {
    const mem = LoginRejectCounter.fromEnv({ QUEUE_DB_PATH: ':memory:' });
    expect(mem.filePath).toBeNull();
    mem.recordRejection();
    expect(mem.read().count).toBe(1);
    const bad = new LoginRejectCounter('/nonexistent-dir-bdh/login-rejects.json');
    expect(() => bad.recordRejection()).not.toThrow();
    expect(bad.persisted).toBe(false);
    expect(bad.read().count).toBe(1);
  });

  it('an unwritable or unreadable counter file is a console warning (once per problem), not silent', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-rejects-'));
    try {
      new LoginRejectCounter('/nonexistent-dir-bdh/login-rejects.json').recordRejection();
      expect(warn.mock.calls.map(c => String(c[0]))[0]).toMatch(/^⚠️ \[AUTH\] Rejected-login counter .* not writable, counting in memory only/);
      // a directory where the file should be: read fails with EISDIR, reset with EISDIR/EPERM
      const p = path.join(dir, 'login-rejects.json');
      fs.mkdirSync(p);
      const c = new LoginRejectCounter(p);
      c.read();
      c.read();
      c.reset();
      const lines = warn.mock.calls.map(x => String(x[0]));
      expect(lines.filter(l => l.includes('unreadable, using the in-memory count'))).toHaveLength(1);
      expect(lines.some(l => l.includes('could not be reset'))).toBe(true);
    } finally {
      warn.mockRestore();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('LOGIN_MAX_CONSECUTIVE_REJECTS: default 3, 0 = off, junk = 3', () => {
    expect(maxConsecutiveRejects({})).toBe(3);
    expect(maxConsecutiveRejects({ LOGIN_MAX_CONSECUTIVE_REJECTS: '0' })).toBe(0);
    expect(maxConsecutiveRejects({ LOGIN_MAX_CONSECUTIVE_REJECTS: '5' })).toBe(5);
    expect(maxConsecutiveRejects({ LOGIN_MAX_CONSECUTIVE_REJECTS: 'x' })).toBe(3);
  });
});
