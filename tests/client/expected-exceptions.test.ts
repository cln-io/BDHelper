/**
 * Expected console exceptions (per call, not a global mute): an exception type the caller marks as expected and
 * handles is logged at debug level only (no `[EDR-HTTP] error`, so nothing reaches console.error and the error
 * log); any other exception of the same RPC is still an error.
 *   - authenticate / the getUserInfo probe: WaitingForTwoFactorAuthenticationConfirmation (2FA pending)
 *   - Logs.readRecords from the activity reader: LogsQueryResultExceedsLimitException (the window is halved)
 */
import crypto from 'crypto';
import https from 'https';
import { EventEmitter } from 'events';
import { EDRClient, LOGS_LIMIT_EXCEPTION, isExpectedException } from '../../src/client/edr-client.js';
import { readActivityRange } from '../../src/dashboard/activity.js';

const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
const USERNAME = 'svc@example.test';
const PASSWORD = 'Pw-Secret-#1984';
const MFA_SEED = 'JBSWY3DPEHPK3PXPJBSWY3DP';
const CSRF = 'c0ffee1234567890abcdef1234567890abcdef12';
const TWO_FA = { code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' };

type Answer = { result?: unknown; exception?: Record<string, unknown>; nested?: Record<string, unknown> };
type Script = (method: string, host: string, data: Record<string, unknown>) => Answer;

function fakeConsole(script: Script): void {
  jest.spyOn(https, 'request').mockImplementation(((opts: { hostname: string }, cb: (res: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
    let body = '';
    req.write = (c: string) => { body += c; };
    req.setTimeout = () => undefined;
    req.destroy = () => undefined;
    req.end = (c?: string) => {
      if (c) body += c;
      const rpc = JSON.parse(body || '{}') as { method: string; data: Record<string, unknown> };
      const a = script(rpc.method, opts.hostname, rpc.data);
      const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
      Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': [] } });
      cb(res);
      const payload = a.exception ? { type: 'exception', tid: 1, message: '', ...a.exception }
        : a.nested ? { type: 'rpc', tid: 1, result: { message: '', parents: [], where: '', ...a.nested } }
          : { type: 'rpc', tid: 1, result: a.result ?? null };
      res.emit('data', Buffer.from(JSON.stringify(payload)));
      res.emit('end');
    };
    return req;
  }) as unknown as typeof https.request);
}

/** SSO login (2FA pending in the result envelope, as the live SSO front answers), then Logs.readRecords. */
function script(over: { authenticate?: Answer; readRecords?: Answer } = {}): Script {
  return (method, host) => {
    const sso = host === 'sso.example.test';
    switch (method) {
      case 'getProductInfo': return { result: {} };
      case 'getSsoDomain': return { result: { domain: 'sso.example.test', subdomain: null } };
      case 'getUserInfo': return sso ? { result: null } : { result: { userName: USERNAME, csrfToken: CSRF, company: { id: 'a'.repeat(24) } } };
      case 'getAvailabilityZones': return { result: [{ metadataUrl: '', type: 0, name: 'Zone 1', url: 'https://gz.example.test/', failedLoginAttemptsExceeded: false }] };
      case 'getLoginFormCaptcha': return { result: null };
      case 'getAuthenticationKey': return { result: PEM };
      case 'authenticate': return over.authenticate ?? { nested: TWO_FA };
      case 'submitTwoFactorCode': return { result: { userName: USERNAME, csrfToken: CSRF } };
      case 'readRecords': return over.readRecords ?? { result: { data: [], total: 0 } };
      default: return { result: null };
    }
  };
}

let errors: string[] = [];
let logs: string[] = [];
const savedEnv = { ...process.env };
const text = (a: unknown[]) => a.map(x => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ');
beforeEach(() => {
  errors = [];
  logs = [];
  jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(text(a)); });
  jest.spyOn(console, 'warn').mockImplementation((...a: unknown[]) => { logs.push(text(a)); });
  jest.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(text(a)); });
  process.env.BITDEFENDER_PASSWORD = Buffer.from(PASSWORD).toString('base64');
  process.env.BITDEFENDER_MFA_SEED = MFA_SEED;
  delete process.env.LOGIN_LOG;
});
afterEach(() => {
  jest.restoreAllMocks();
  process.env = { ...savedEnv };
});

const config = (level: 'info' | 'debug' = 'info') => ({ baseUrl: 'https://gz.example.test', username: USERNAME, password: PASSWORD, mfaSeed: MFA_SEED, debug: { logLevel: level } });
const httpErrors = () => errors.filter(l => l.includes('[EDR-HTTP] error'));

describe('isExpectedException', () => {
  it('matches the exact type name with or without the namespace, never a substring', () => {
    expect(isExpectedException('Exceptions\\LogsQueryResultExceedsLimitException', [LOGS_LIMIT_EXCEPTION])).toBe(true);
    expect(isExpectedException('LogsQueryResultExceedsLimitException', [LOGS_LIMIT_EXCEPTION])).toBe(true);
    expect(isExpectedException('Exceptions\\LogsQueryResultExceedsLimitExceptionX', [LOGS_LIMIT_EXCEPTION])).toBe(false);
    expect(isExpectedException('Exceptions\\InvalidParameter', [LOGS_LIMIT_EXCEPTION])).toBe(false);
    expect(isExpectedException('Exceptions\\LogsQueryResultExceedsLimitException', undefined)).toBe(false);
    expect(isExpectedException(undefined, [LOGS_LIMIT_EXCEPTION])).toBe(false);
  });
});

describe('2FA pending on authenticate', () => {
  it('is not logged as an error (result envelope of the SSO front), the login completes', async () => {
    fakeConsole(script());
    const c = new EDRClient(config());
    await c.authenticate();
    expect(c.isAuthenticated()).toBe(true);
    expect(httpErrors()).toEqual([]);
  });

  it('is not logged as an error in the top-level envelope either', async () => {
    fakeConsole(script({ authenticate: { exception: TWO_FA } }));
    const c = new EDRClient(config());
    await c.authenticate();
    expect(httpErrors()).toEqual([]);
  });

  it('shows up at debug level as an expected response', async () => {
    fakeConsole(script());
    const c = new EDRClient(config('debug'));
    await c.authenticate();
    expect(httpErrors()).toEqual([]);
    expect(logs.some(l => l.includes('[EDR-HTTP] response') && l.includes('WaitingForTwoFactorAuthenticationConfirmation') && l.includes('"expected":true'))).toBe(true);
  });

  it('another exception of authenticate is still an error', async () => {
    fakeConsole(script({ authenticate: { nested: { code: 7, exceptionType: 'Exceptions\\AuthenticationFailed' } } }));
    const c = new EDRClient(config());
    await expect(c.authenticate()).rejects.toThrow();
    expect(httpErrors().some(l => l.includes('SecurityManager.authenticate') && l.includes('AuthenticationFailed'))).toBe(true);
  });
});

describe('LogsQueryResultExceedsLimitException on Logs.readRecords', () => {
  const tooLarge = { exception: { code: 0, exceptionType: `Exceptions\\${LOGS_LIMIT_EXCEPTION}`, message: 'Query result exceeds maximum limit' } };

  async function loggedIn(over: { readRecords?: Answer }): Promise<EDRClient> {
    fakeConsole(script(over));
    const c = new EDRClient(config());
    await c.authenticate();
    errors = [];
    return c;
  }

  it('is quiet when the caller marks it as expected (the activity reader)', async () => {
    const c = await loggedIn({ readRecords: tooLarge });
    await expect(c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true, expectExceptions: [LOGS_LIMIT_EXCEPTION] })).rejects.toMatchObject({ exceptionType: `Exceptions\\${LOGS_LIMIT_EXCEPTION}` });
    expect(httpErrors()).toEqual([]);
  });

  it('is an error for a caller that did not mark it', async () => {
    const c = await loggedIn({ readRecords: tooLarge });
    await expect(c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true })).rejects.toThrow();
    expect(httpErrors().some(l => l.includes('Logs.readRecords') && l.includes(LOGS_LIMIT_EXCEPTION))).toBe(true);
  });

  it('another exception of the same RPC stays an error even when the limit one is expected', async () => {
    const c = await loggedIn({ readRecords: { exception: { code: 3, exceptionType: 'Exceptions\\InvalidParameter', message: 'bad filter' } } });
    await expect(c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true, expectExceptions: [LOGS_LIMIT_EXCEPTION] })).rejects.toThrow();
    expect(httpErrors().some(l => l.includes('Logs.readRecords') && l.includes('InvalidParameter'))).toBe(true);
  });

  it('the activity reader marks it on every readRecords call', async () => {
    const seen: unknown[] = [];
    await readActivityRange({
      listActivity: async (_f, opts) => { seen.push(opts); return { data: [], total: 0 }; },
    }, Date.parse('2026-11-01T00:00:00Z'), Date.parse('2026-11-02T00:00:00Z'), { zone: null, maxPages: 5, pageSize: 100 });
    expect(seen.length).toBeGreaterThan(0);
    for (const o of seen) expect(o).toEqual({ expectExceptions: [LOGS_LIMIT_EXCEPTION] });
  });
});
