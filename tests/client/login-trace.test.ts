/** EDRClient login trace: authenticate result shape, PHPSESSID carry, key fingerprint, mode. */
import crypto from 'crypto';
import https from 'https';
import { EventEmitter } from 'events';
import { EDRClient } from '../../src/client/edr-client.js';

const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();

/** Scripted console: method → [result, set-cookie[]]; records the Cookie header per method. */
const NETWORK_ERROR = Symbol('network-error');
function scriptedConsole(script: Record<string, [unknown, string[]]>) {
  const cookiesSent: Record<string, string> = {};
  const hostsSent: Record<string, string[]> = {};
  jest.spyOn(https, 'request').mockImplementation(((opts: { headers: Record<string, string>; hostname: string }, cb: (res: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
    let body = '';
    req.write = (c: string) => { body += c; };
    req.setTimeout = () => undefined;
    req.destroy = () => undefined;
    req.end = (c?: string) => {
      if (c) body += c;
      const method = (JSON.parse(body || '{}') as { method: string }).method;
      cookiesSent[method] = opts.headers.Cookie;
      (hostsSent[method] ||= []).push(opts.hostname);
      const hit = typeof script[method] === 'function' ? (script[method] as unknown as (host: string) => [unknown, string[]])(opts.hostname) : script[method];
      const [result, setCookie] = hit ?? [null, []];
      if (result === NETWORK_ERROR) {            // the host hangs up (SSO front unreachable from the container)
        setTimeout(() => req.emit('error', Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })), 0);
        return;
      }
      const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
      Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': setCookie } });
      cb(res);
      const payload = result && typeof result === 'object' && (result as { __exception?: unknown }).__exception
        ? { type: 'exception', tid: 1, message: '', ...(result as { __exception: Record<string, unknown> }).__exception }
        : { type: 'rpc', tid: 1, result };
      res.emit('data', Buffer.from(JSON.stringify(payload)));
      res.emit('end');
    };
    return req;
  }) as unknown as typeof https.request);
  (cookiesSent as unknown as { __hosts: Record<string, string[]> }).__hosts = hostsSent;
  return cookiesSent;
}

beforeEach(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => jest.restoreAllMocks());

const config = { baseUrl: 'https://gz.example.test', username: 'svc', password: 'pw-secret-1', mfaSeed: 'JBSWY3DPEHPK3PXP', debug: { logLevel: 'none' as const } };

describe('login trace', () => {
  it('authenticate result:null → error names the shape, carry and key fingerprint', async () => {
    const sent = scriptedConsole({
      getProductInfo: [{ microservicesUrl: 'https://wbs.example.test/' }, ['PHPSESSID=s1; path=/']],
      getAuthenticationKey: [PEM, ['PHPSESSID=s2; path=/']],
      authenticate: [null, []],
    });
    const c = new EDRClient(config);
    await expect(c.authenticate()).rejects.toThrow(/did not contain a csrfToken \(SecurityManager\.authenticate result: null; then SecurityManager\.getUserInfo result: null; HTTP 200; PHPSESSID carried: yes; key sha256:[0-9a-f]{8}; plaintext credentials\)/);
    expect(sent.authenticate).toContain('PHPSESSID=s2');
    const t = c.getLoginTrace()!;
    expect(t).toMatchObject({ mode: 'plaintext', attempts: ['encrypted', 'plaintext'], sessionCookieCarried: true });
    expect(t.keyFingerprint).toBe(crypto.createHash('sha256').update(PEM).digest('hex').slice(0, 8));
    expect(t.steps.map(s => `${s.rpc}:${s.resultType}`)).toEqual([
      'SecurityManager.getProductInfo:object', 'SecurityManager.getSsoDomain:null', 'SecurityManager.getLoginFormCaptcha:null', 'SecurityManager.getUserInfo:null',
      'SecurityManager.getAuthenticationKey:string', 'SecurityManager.authenticate:null', 'SecurityManager.getUserInfo:null',
      'SecurityManager.authenticate:null', 'SecurityManager.getUserInfo:null',
    ]);
    expect(t.steps[4].resultExcerpt).toMatch(/^<PEM len=/);
    expect(sent.getLoginFormCaptcha).toContain('PHPSESSID=s1');
    expect(JSON.stringify(t)).not.toContain('pw-secret-1');
    expect(c.getLastAuthError()?.message).toMatch(/result: null/);
  });

  it('records plaintext mode and an unexpected object shape', async () => {
    scriptedConsole({
      getProductInfo: [{}, ['PHPSESSID=s1']],
      getAuthenticationKey: [PEM, []],
      authenticate: [{ userName: 'svc', loginStatus: 3 }, []],
    });
    const c = new EDRClient({ ...config, plaintextLogin: true });
    await expect(c.authenticate()).rejects.toThrow(/authenticate result: object \{userName, loginStatus\}; then SecurityManager\.getUserInfo result: null.*plaintext credentials/);
    expect(c.getLoginTrace()).toMatchObject({ mode: 'plaintext', sessionCookieCarried: true });
  });

  it('flags a missing session cookie on authenticate', async () => {
    scriptedConsole({ getProductInfo: [{}, []], getAuthenticationKey: [PEM, []], authenticate: [null, []] });
    const c = new EDRClient(config);
    await expect(c.authenticate()).rejects.toThrow(/PHPSESSID carried: NO/);
    expect(c.getLoginTrace()?.sessionCookieCarried).toBe(false);
  });

  it('does the password step on the getSsoDomain host and finishes 2FA on the console host (2fa_login HAR)', async () => {
    const seen: string[] = [];
    const sent = scriptedConsole({
      getProductInfo: [{ microservicesUrl: 'https://wbs.example.test/' }, ['PHPSESSID=s1; path=/; domain=.example.test']],
      getSsoDomain: [{ domain: 'sso.example.test', subdomain: null }, []],   // live answer shape; a plain string is accepted too
      getAuthenticationKey: [PEM, []],
      // SSO login front wraps the 2FA-pending exception INSIDE result
      authenticate: [{ message: '', code: 9, parents: [], exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation', where: '' }, []],
      submitTwoFactorCode: [{ userName: 'svc', csrfToken: 'c'.repeat(40), profile: { sessionTimeout: 1440 } }, []],
      // 1st: pre-login probe on the SSO host (logged out); 2nd: the csrf-bearing check on the console host after 2FA
      getUserInfo: ((host: string) => { seen.push(host); return seen.length <= 1 ? [null, []] : [{ userName: 'svc', csrfToken: 'c'.repeat(40) }, []]; }) as unknown as [unknown, string[]],
    });
    const c = new EDRClient(config);
    const session = await c.authenticate();
    expect(session.csrfToken).toBe('c'.repeat(40));
    const hosts = (sent as unknown as { __hosts: Record<string, string[]> }).__hosts;
    expect(hosts.getAuthenticationKey).toEqual(['sso.example.test']);
    expect(hosts.authenticate).toEqual(['sso.example.test']);
    expect(hosts.submitTwoFactorCode).toEqual(['gz.example.test']);
    expect(seen).toEqual(['sso.example.test', 'gz.example.test']);
    expect(c.getLoginTrace()).toMatchObject({ ssoDomain: 'sso.example.test', loginHost: 'https://sso.example.test', mode: 'encrypted' });
  });

  it('falls back to the console host when the SSO login host hangs up (socket hang up)', async () => {
    let consoleUserInfo = 0;
    const sent = scriptedConsole({
      getProductInfo: [{ microservicesUrl: 'https://wbs.example.test/' }, ['PHPSESSID=s1; path=/']],
      getSsoDomain: [{ domain: 'sso.example.test', subdomain: null }, []],
      getLoginFormCaptcha: ((host: string) => host === 'sso.example.test' ? [NETWORK_ERROR, []] : [null, []]) as unknown as [unknown, string[]],
      getAuthenticationKey: [PEM, []],
      authenticate: [{ __exception: { code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' } }, []],
      submitTwoFactorCode: [{ userName: 'svc', csrfToken: 'c'.repeat(40) }, []],
      // console host: 1st getUserInfo (pre-login probe) = logged out, later ones = the user after 2FA
      getUserInfo: ((host: string) => { if (host === 'sso.example.test') return [NETWORK_ERROR, []]; consoleUserInfo += 1; return consoleUserInfo === 1 ? [null, []] : [{ userName: 'svc', csrfToken: 'c'.repeat(40) }, []]; }) as unknown as [unknown, string[]],
    });
    const c = new EDRClient(config);
    const session = await c.authenticate();
    expect(session.csrfToken).toBe('c'.repeat(40));
    const hosts = (sent as unknown as { __hosts: Record<string, string[]> }).__hosts;
    expect(hosts.authenticate).toEqual(['gz.example.test']);
    expect(c.getLoginTrace()).toMatchObject({ ssoDomain: 'sso.example.test', loginHost: 'https://gz.example.test' });
    expect(c.getLoginTrace()?.ssoHostError).toMatch(/socket hang up/);
  });

  it('blocks automatic logins after a credentials rejection until reset (lockout protection)', async () => {
    scriptedConsole({
      getProductInfo: [{}, ['PHPSESSID=s1']],
      getAuthenticationKey: [PEM, []],
      authenticate: [{ __exception: { code: 1, exceptionType: 'Exceptions\\AuthenticationFailed' } }, []],
    });
    const c = new EDRClient(config);
    await expect(c.authenticate()).rejects.toThrow(/AuthenticationFailed/);
    expect(c.getLoginBlock()?.reason).toMatch(/AuthenticationFailed/);
    // no console round trip any more: the block short-circuits
    const calls = (https.request as unknown as jest.Mock).mock.calls.length;
    await expect(c.ensureSession()).rejects.toThrow(/Automatic login is blocked/);
    expect((https.request as unknown as jest.Mock).mock.calls.length).toBe(calls);
    c.resetLoginBlock();
    expect(c.getLoginBlock()).toBeNull();
  });

  it('gives up on a console request whose connection never answers (RPC_TIMEOUT_MS) and falls back to the console host', async () => {
    process.env.RPC_TIMEOUT_MS = '60';
    try {
      // the SSO host accepts nothing: the fake request never calls back and never errors (dropped packets)
      jest.spyOn(https, 'request').mockImplementation(((opts: { hostname: string; headers: Record<string, string> }, cb: (res: unknown) => void) => {
        const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
        let body = '';
        req.write = (c: string) => { body += c; };
        req.setTimeout = () => undefined;
        req.destroy = (err?: Error) => { setTimeout(() => req.emit('error', err ?? new Error('destroyed')), 0); };
        req.end = (c?: string) => {
          if (c) body += c;
          const method = (JSON.parse(body || '{}') as { method: string }).method;
          if (opts.hostname === 'sso.example.test') return;          // never answers
          const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
          Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': [] } });
          const result = method === 'getProductInfo' ? {} : method === 'getSsoDomain' ? { domain: 'sso.example.test' } : method === 'getAuthenticationKey' ? PEM
            : method === 'authenticate' ? null : method === 'getUserInfo' ? { userName: 'svc', csrfToken: 'c'.repeat(40) } : null;
          cb(res);
          res.emit('data', Buffer.from(JSON.stringify(method === 'authenticate' ? { type: 'exception', tid: 1, message: '', code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' } : { type: 'rpc', tid: 1, result })));
          res.emit('end');
        };
        return req;
      }) as unknown as typeof https.request);
      const c = new EDRClient(config);
      const t0 = Date.now();
      const session = await c.authenticate();
      expect(Date.now() - t0).toBeLessThan(5000);
      expect(session.csrfToken).toBe('c'.repeat(40));
      expect(c.getLoginTrace()?.ssoHostError).toMatch(/timed out after 60 ms/);
      expect(c.getLoginTrace()?.loginHost).toBe('https://gz.example.test');
    } finally {
      delete process.env.RPC_TIMEOUT_MS;
    }
  });
});
