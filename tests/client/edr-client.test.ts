/**
 * Basic tests for EDR Client
 */

import crypto from 'crypto';
import https from 'https';
import { EventEmitter } from 'events';
import { EDRClient, RPCException, httpPhaseLogged } from '../../src/client/edr-client.js';
import type { BitdefenderConfig } from '../../src/types/index.js';

describe('EDRClient', () => {
  let client: EDRClient;
  let mockConfig: BitdefenderConfig;

  beforeEach(() => {
    mockConfig = {
      baseUrl: 'https://test.example.com',
      username: 'test-user',
      password: 'test-password',
      mfaSeed: 'JBSWY3DPEHPK3PXP'
    };

    client = new EDRClient(mockConfig);
  });

  describe('Constructor', () => {
    it('should initialize with provided config', () => {
      expect(client).toBeInstanceOf(EDRClient);
    });

    it('should set base URL correctly', () => {
      expect((client as any).baseUrl).toBe('https://test.example.com');
    });
  });

  describe('TOTP Generation', () => {
    it('should generate 6-digit TOTP code', () => {
      const totp = (client as any).generateTOTP('JBSWY3DPEHPK3PXP');
      expect(totp).toMatch(/^\d{6}$/);
    });

    it('should generate different codes for different secrets', () => {
      const totp1 = (client as any).generateTOTP('JBSWY3DPEHPK3PXP');
      const totp2 = (client as any).generateTOTP('JBSWY3DPEHPK3PXQ');
      expect(totp1).not.toBe(totp2);
    });
  });

  describe('Current TOTP Generation', () => {
    it('should generate current TOTP from config', () => {
      const totp = (client as any).generateCurrentTOTP();
      expect(totp).toMatch(/^\d{6}$/);
    });

    it('should throw error if MFA seed not configured', () => {
      const configWithoutMFA = {
        baseUrl: 'https://test.example.com',
        username: 'test-user',
        password: 'test-password',
        mfaSeed: ''
      };
      const clientWithoutMFA = new EDRClient(configWithoutMFA);
      expect(() => (clientWithoutMFA as any).generateCurrentTOTP()).toThrow();
    });
  });

  describe('RPC Request Creation', () => {
    it('should create properly formatted RPC request', () => {
      const request = (client as any).createRpcRequest('SecurityManager', 'authenticate', { test: 'data' });
      expect(request.action).toBe('SecurityManager');
      expect(request.method).toBe('authenticate');
      expect(request.data).toEqual({ test: 'data' });
      expect(request.type).toBe('rpc');
      expect(request.tid).toBeGreaterThan(0);
    });

    it('should increment transaction ID for each request', () => {
      const request1 = (client as any).createRpcRequest('SecurityManager', 'test1');
      const request2 = (client as any).createRpcRequest('SecurityManager', 'test2');
      expect(request2.tid).toBe(request1.tid + 1);
    });
  });

  describe('Login flow (HAR-validated)', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const user = { userName: 'test-user', csrfToken: 'a'.repeat(40), profile: { sessionTimeout: 1440 } };
    const ok = (result: unknown) => Promise.resolve({ type: 'rpc', tid: 1, action: 'SecurityManager', method: 'x', result });
    const twoFactorPending = () => Promise.reject(new RPCException({
      type: 'exception', tid: 1, message: '', code: 9,
      exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation'
    }));

    function stubSend(c: EDRClient, authenticateReply: () => Promise<unknown>) {
      const calls: { method: string; data: any; includeCsrf: boolean }[] = [];
      jest.spyOn(c as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req, includeCsrf] = args as [string, any, boolean];
        calls.push({ method: req.method, data: req.data, includeCsrf });
        switch (req.method) {
          case 'getProductInfo': return ok({ microservicesUrl: 'https://ws.example.com/' });
          case 'getAuthenticationKey': return ok(publicKeyPem);
          case 'authenticate': return authenticateReply();
          case 'submitTwoFactorCode': return ok(user);
          // Logged out (no csrfToken on the request) the console answers null, like the HAR
          case 'getUserInfo': return ok(includeCsrf ? user : null);
          default: return ok(null);
        }
      });
      return calls;
    }

    it('replays the browser sequence exactly, tid +1 per RPC (HAR #47-#62)', async () => {
      const tids: number[] = [];
      const calls: string[] = [];
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req, includeCsrf] = args as [string, any, boolean];
        calls.push(`${req.method}${includeCsrf ? '+csrf' : ''}`);
        tids.push(req.tid);
        switch (req.method) {
          case 'getProductInfo': return ok({ microservicesUrl: 'https://ws.example.com/' });
          case 'getAuthenticationKey': return ok(publicKeyPem);
          case 'authenticate': return twoFactorPending();
          case 'submitTwoFactorCode': return ok(user);
          case 'getUserInfo': return ok(includeCsrf ? user : null);
          default: return ok(null);
        }
      });
      await client.authenticate();
      expect(calls).toEqual([
        'getProductInfo', 'getSsoDomain', 'getLoginFormCaptcha', 'getUserInfo', 'getAuthenticationKey', 'authenticate',
        'getLoginFormCaptcha', 'submitTwoFactorCode', 'getUserInfo+csrf',
      ]);
      expect(tids.slice(1).every((t, i) => t === tids[i] + 1)).toBe(true);
      expect(client.getLoginTrace()?.steps.map(s => s.rpc.replace('SecurityManager.', ''))).toEqual([
        'getProductInfo', 'getSsoDomain', 'getLoginFormCaptcha', 'getUserInfo', 'getAuthenticationKey', 'authenticate',
        'getLoginFormCaptcha', 'submitTwoFactorCode', 'getUserInfo',
      ]);
    });

    it('uses a session that is still live instead of logging in again', async () => {
      const calls: string[] = [];
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req] = args as [string, any, boolean];
        calls.push(req.method);
        return req.method === 'getUserInfo' ? ok(user) : ok(null);
      });
      const session = await client.authenticate();
      expect(session.csrfToken).toBe(user.csrfToken);
      expect(calls).toEqual(['getProductInfo', 'getSsoDomain', 'getLoginFormCaptcha', 'getUserInfo', 'getUserInfo']);
    });

    it('fails with a clear captcha error when getLoginFormCaptcha returns a challenge', async () => {
      jest.spyOn(console, 'error').mockImplementation(() => undefined);
      const calls: string[] = [];
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req] = args as [string, any, boolean];
        calls.push(req.method);
        return req.method === 'getLoginFormCaptcha' ? ok({ image: 'data:image/png;base64,AAAA' }) : ok(null);
      });
      await expect(client.authenticate()).rejects.toThrow(/Captcha required: getLoginFormCaptcha returned a challenge \(too many failed logins\?\)/);
      expect(calls).not.toContain('authenticate');
    });

    it('sends exactly the 6 encrypted authenticate parameters and no hash', async () => {
      const calls = stubSend(client, twoFactorPending);
      await client.authenticate();
      const auth = calls.find(c => c.method === 'authenticate')!;
      expect(Object.keys(auth.data).sort()).toEqual(
        ['captchaAnswer', 'isPasswordEncrypted', 'isPasswordHashed', 'isUsernameEncrypted', 'password', 'userName']
      );
      expect(auth.data).toMatchObject({ isPasswordHashed: false, captchaAnswer: '', isPasswordEncrypted: true, isUsernameEncrypted: true });
      // Node refuses PKCS#1 v1.5 private decryption, so decrypt raw and check/strip the v1.5 block (00 02 PS 00 M)
      const decrypt = (b64: string) => {
        const block = crypto.privateDecrypt(
          { key: privateKey, padding: crypto.constants.RSA_NO_PADDING }, Buffer.from(b64, 'base64')
        );
        expect([block[0], block[1]]).toEqual([0, 2]);
        return block.subarray(block.indexOf(0, 2) + 1).toString('utf8');
      };
      // The console's RSA library base64-encodes the UTF-8 text BEFORE encrypting (verified by running the captured
      // SSO-page encrypt() against a throwaway key): the decrypted block is base64, not the raw text.
      expect(decrypt(auth.data.password)).toBe(Buffer.from('test-password').toString('base64'));
      expect(decrypt(auth.data.userName)).toBe(Buffer.from('test-user').toString('base64'));
      expect(auth.data.password.split('\n').every((l: string) => l.length <= 64)).toBe(true);
    });

    it('submits TOTP only when authenticate answers with code 9', async () => {
      const calls = stubSend(client, twoFactorPending);
      const session = await client.authenticate();
      const twoFA = calls.find(c => c.method === 'submitTwoFactorCode')!;
      expect(twoFA.data).toEqual({ code: expect.stringMatching(/^\d{6}$/), rememberDevice: true });
      expect(session.csrfToken).toBe(user.csrfToken);
      expect(client.getSessionProfile()).toEqual({ userName: 'test-user', sessionTimeout: 1440 });
      expect(client.getWebSocketUrl()).toBe('https://ws.example.com');
    });

    it('skips 2FA when authenticate returns the user directly (remembered device)', async () => {
      const calls = stubSend(client, () => ok(user));
      await client.authenticate();
      expect(calls.some(c => c.method === 'submitTwoFactorCode')).toBe(false);
      expect(client.isAuthenticated()).toBe(true);
    });

    it('handles an EMPTY authenticate answer: probes getUserInfo, submits TOTP on code 9 (HAR login #43-#49)', async () => {
      const calls: string[] = [];
      let userInfoCalls = 0;
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req, includeCsrf] = args as [string, any, boolean];
        calls.push(`${req.method}${includeCsrf ? '+csrf' : ''}`);
        switch (req.method) {
          case 'getProductInfo': return ok({ microservicesUrl: 'https://ws.example.com/' });
          case 'getAuthenticationKey': return ok(publicKeyPem);
          case 'authenticate': return Promise.resolve({} as any);           // empty 200 body parses as {}
          case 'submitTwoFactorCode': return ok(user);
          case 'getUserInfo':
            if (includeCsrf) return ok(user);
            userInfoCalls += 1;
            return userInfoCalls === 1 ? ok(null) : twoFactorPending();      // logged out, then 2FA pending after the password step
          default: return ok(null);
        }
      });
      const session = await client.authenticate();
      expect(session.csrfToken).toBe(user.csrfToken);
      expect(calls).toEqual([
        'getProductInfo', 'getSsoDomain', 'getLoginFormCaptcha', 'getUserInfo', 'getAuthenticationKey', 'authenticate',
        'getUserInfo', 'getLoginFormCaptcha', 'submitTwoFactorCode', 'getUserInfo+csrf',
      ]);
    });

    it('fails with the raw answer shape when authenticate is empty and getUserInfo stays null', async () => {
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req] = args as [string, any, boolean];
        switch (req.method) {
          case 'getAuthenticationKey': return ok(publicKeyPem);
          case 'authenticate': return Promise.resolve({} as any);
          default: return ok(null);
        }
      });
      await expect(client.authenticate()).rejects.toThrow(/authenticate result: undefined \(HTTP [^)]*\); then SecurityManager\.getUserInfo result: null.*plaintext credentials/);
    });

    it('falls back to plaintext credentials when the encrypted login answers empty and the probe stays null', async () => {
      const calls: string[] = [];
      const modes: boolean[] = [];
      jest.spyOn(client as any, 'sendRequest').mockImplementation((...args: unknown[]) => {
        const [, req, includeCsrf] = args as [string, any, boolean];
        calls.push(`${req.method}${includeCsrf ? '+csrf' : ''}`);
        switch (req.method) {
          case 'getProductInfo': return ok({ microservicesUrl: 'https://ws.example.com/' });
          case 'getAuthenticationKey': return ok(publicKeyPem);
          case 'authenticate':
            modes.push(req.data.isPasswordEncrypted);
            return req.data.isPasswordEncrypted ? Promise.resolve({} as any) : twoFactorPending();
          case 'submitTwoFactorCode': return ok(user);
          case 'getUserInfo':
            if (includeCsrf) return ok(user);
            return ok(null);
          default: return ok(null);
        }
      });
      const session = await client.authenticate();
      expect(session.csrfToken).toBe(user.csrfToken);
      expect(modes).toEqual([true, false]);
      expect(client.getLoginTrace()).toMatchObject({ mode: 'plaintext', attempts: ['encrypted', 'plaintext'] });
      expect(calls.filter(c => c === 'submitTwoFactorCode')).toHaveLength(1);
    });

    it('supports the BITDEFENDER_PLAINTEXT_LOGIN escape hatch', async () => {
      const plain = new EDRClient({ ...mockConfig, plaintextLogin: true });
      const calls = stubSend(plain, () => ok(user));
      await plain.authenticate();
      const auth = calls.find(c => c.method === 'authenticate')!;
      expect(auth.data).toMatchObject({ userName: 'test-user', password: 'test-password', isPasswordEncrypted: false, isUsernameEncrypted: false });
      expect(auth.data.hash).toMatch(/^[0-9a-f]{40}$/);
    });

    it('shares one in-flight login between concurrent ensureSession callers', async () => {
      const calls = stubSend(client, twoFactorPending);
      await Promise.all([client.ensureSession(), client.ensureSession(), client.ensureSession()]);
      expect(calls.filter(c => c.method === 'authenticate')).toHaveLength(1);
      expect(calls.filter(c => c.method === 'submitTwoFactorCode')).toHaveLength(1);
    });
  });

  describe('Log redaction', () => {
    const secret = 'abcdef0123456789abcdef0123456789abcdef01';

    function captureLogs(): { text: () => string } {
      const lines: string[] = [];
      const sink = (...args: unknown[]) => { lines.push(args.map(a => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')); };
      jest.spyOn(console, 'log').mockImplementation(sink);
      jest.spyOn(console, 'error').mockImplementation(sink);
      jest.spyOn(console, 'warn').mockImplementation(sink);
      return { text: () => lines.join('\n') };
    }

    function stubHttps(body: string, setCookie: string[]) {
      jest.spyOn(https, 'request').mockImplementation(((_opts: unknown, cb: (res: unknown) => void) => {
        const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
        Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': setCookie } });
        const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
        req.end = () => { cb(res); res.emit('data', Buffer.from(body)); res.emit('end'); };
        return req;
      }) as unknown as typeof https.request);
    }

    afterEach(() => jest.restoreAllMocks());

    it('never logs nested/escaped csrfTokens or Set-Cookie values', async () => {
      const logs = captureLogs();
      const verbose = new EDRClient({
        ...mockConfig,
        debug: { logLevel: 'trace', logBodies: true, logHeaders: true, harStyleLogging: true, logCookies: true }
      });
      (verbose as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: secret };
      const nested = JSON.stringify({ inner: JSON.stringify({ csrfToken: secret }) }); // -> {\"csrfToken\":\"...\"}
      const body = JSON.stringify({ type: 'rpc', tid: 1, action: 'X', method: 'y', result: { payload: nested, text: `\\"csrfToken\\":\\"${secret}\\"` } });
      stubHttps(body, [`PHPSESSID=${secret}; path=/; secure`, `deviceId=${secret}; Max-Age=157680000`]);

      await (verbose as any).sendRequest('/webservice/CCORE/model', (verbose as any).createRpcRequest('X', 'y', { password: secret }), true);

      const out = logs.text();
      expect(out.length).toBeGreaterThan(0);
      expect(out).not.toContain(secret);
      expect(out).not.toMatch(/PHPSESSID=|deviceId=/);
    });

    it('logs only status and size for auth RPC response bodies', async () => {
      const logs = captureLogs();
      const verbose = new EDRClient({ ...mockConfig, debug: { logLevel: 'trace', logBodies: true, harStyleLogging: true } });
      stubHttps(JSON.stringify({ type: 'rpc', tid: 1, action: 'SecurityManager', method: 'getUserInfo', result: { userName: 'someone@example.com' } }), []);

      await (verbose as any).sendRequest('/webservice/CCORE/system', (verbose as any).createRpcRequest('SecurityManager', 'getUserInfo'));

      expect(logs.text()).not.toContain('someone@example.com');
    });

    it('per-RPC request/response lines are debug level; info keeps session events and errors', async () => {
      expect(['none', 'error', 'info', 'debug', 'trace'].map(l => [l, httpPhaseLogged(l as any, 'request'), httpPhaseLogged(l as any, 'session'), httpPhaseLogged(l as any, 'error')]))
        .toEqual([['none', false, false, false], ['error', false, false, true], ['info', false, true, true], ['debug', true, true, true], ['trace', true, true, true]]);
      expect(httpPhaseLogged(undefined, 'response')).toBe(false); // unset = info
      expect(httpPhaseLogged('verbose' as any, 'session')).toBe(true); // unknown = info

      const rpc = JSON.stringify({ type: 'rpc', tid: 1, action: 'ProtectedEntitiesEPS', method: 'readRecordsNirvana', result: { data: [], total: 0 } });
      for (const [level, expected] of [['info', false], [undefined, false], ['debug', true]] as const) {
        jest.restoreAllMocks();
        const logs = captureLogs();
        stubHttps(rpc, []);
        const c = new EDRClient({ ...mockConfig, ...(level ? { debug: { logLevel: level } } : {}) });
        await (c as any).sendRequest('/webservice/CEPS/model', (c as any).createRpcRequest('ProtectedEntitiesEPS', 'readRecordsNirvana', {}));
        expect(logs.text().includes('[EDR-HTTP] request')).toBe(expected);
        expect(logs.text().includes('[EDR-HTTP] response')).toBe(expected);
      }

      jest.restoreAllMocks();
      const logs = captureLogs();
      stubHttps('not json', []);
      const c = new EDRClient({ ...mockConfig, debug: { logLevel: 'info' } });
      await expect((c as any).sendRequest('/webservice/CEPS/model', (c as any).createRpcRequest('X', 'y', {}))).rejects.toThrow('Non-JSON');
      expect(logs.text()).toContain('[EDR-HTTP] error');
      expect(logs.text()).not.toContain('[EDR-HTTP] request');
    });
  });

  describe('Session expiry handling', () => {
    const csrfException = () => new RPCException({ type: 'exception', tid: 1, message: 'Invalid CSRF token', code: 1 });

    beforeEach(() => {
      (client as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'old' };
    });

    it('treats result:null as a normal success', async () => {
      jest.spyOn(client as any, 'sendRequest').mockResolvedValue({ type: 'rpc', tid: 1, action: 'A', method: 'm', result: null });
      const res = await client.makeModelRequest('CCORE', 'QuarantineEndpoints', 'validateRetrieveAction', {});
      expect(res.result).toBeNull();
      expect(client.isAuthenticated()).toBe(true);
    });

    it('re-logs in and retries exactly once on a session exception', async () => {
      const send = jest.spyOn(client as any, 'sendRequest')
        .mockRejectedValueOnce(csrfException())
        .mockResolvedValueOnce({ type: 'rpc', tid: 2, action: 'A', method: 'm', result: { ok: true } });
      const login = jest.spyOn(client as any, 'performLogin').mockImplementation(async () => {
        (client as any).session = { phpsessid: 'p2', deviceId: 'd', csrfToken: 'new' };
        return (client as any).session;
      });
      const res = await client.makeModelRequest('CCORE', 'Tasks', 'readRecords', {});
      expect(res.result).toEqual({ ok: true });
      expect(login).toHaveBeenCalledTimes(1);
      expect(send).toHaveBeenCalledTimes(2);
    });

    it('does not retry on non-session exceptions', async () => {
      jest.spyOn(client as any, 'sendRequest').mockRejectedValue(
        new RPCException({ type: 'exception', tid: 1, message: 'Bad filter', code: 3, exceptionType: 'Exceptions\\InvalidArgument' })
      );
      const login = jest.spyOn(client as any, 'performLogin');
      await expect(client.makeModelRequest('CCORE', 'Tasks', 'readRecords', {})).rejects.toBeInstanceOf(RPCException);
      expect(login).not.toHaveBeenCalled();
      expect(client.isAuthenticated()).toBe(true);
    });

    it('keeps deviceId and lang cookies when the session is cleared', () => {
      const jar: Map<string, string> = (client as any).sessionCookies;
      jar.set('PHPSESSID', 'x');
      jar.set('deviceId', 'f'.repeat(64));
      (client as any).clearSession();
      expect(jar.has('PHPSESSID')).toBe(false);
      expect(jar.get('deviceId')).toBe('f'.repeat(64));
      expect(jar.get('lang')).toBe('en_US');
      expect(client.isAuthenticated()).toBe(false);
    });

    it('probeSession reports the three getUserInfo states', async () => {
      const send = jest.spyOn(client as any, 'sendRequest');
      send.mockResolvedValueOnce({ type: 'rpc', tid: 1, action: 'SecurityManager', method: 'getUserInfo', result: { userName: 'u' } });
      await expect(client.probeSession()).resolves.toBe('ok');
      send.mockRejectedValueOnce(new RPCException({ type: 'exception', tid: 1, message: '', code: 9 }));
      await expect(client.probeSession()).resolves.toBe('pending2fa');
      expect(client.isAuthenticated()).toBe(false);
      send.mockResolvedValueOnce({ type: 'rpc', tid: 1, action: 'SecurityManager', method: 'getUserInfo', result: null });
      await expect(client.probeSession()).resolves.toBe('none');
    });
  });
});