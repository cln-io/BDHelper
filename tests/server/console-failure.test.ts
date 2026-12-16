/**
 * Console login / transport failures → 502/503 with a body that says what happened and what to do
 * (route-errors.ts consoleFailureResponse), from errors the real EDRClient throws against a scripted console,
 * plus the [http] line of such an answer (cause in the text, no secret).
 */
import crypto from 'crypto';
import https from 'https';
import { EventEmitter } from 'events';
import express from 'express';
import request from 'supertest';
import { EDRClient, ConsoleResponseError, LoginBlockedError } from '../../src/client/edr-client.js';
import { RPCException, SessionExpiredError } from '../../src/types/index.js';
import { consoleFailureResponse, errorToResponse, isRpcError, knownErrorResponse, CONSOLE_RETRY_AFTER_S } from '../../src/server/route-errors.js';
import { HttpError, route, sendKnownError } from '../../src/server/http.js';
import { errorResponseLogger } from '../../src/server/error-log.js';
import { QueueValidationError } from '../../src/queue/job-queue.js';

const PEM = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
const NETWORK = Symbol('network');

/** Scripted console: RPC method → result | {__exception} | NETWORK (ECONNREFUSED); counts the round trips. */
function scriptedConsole(script: Record<string, unknown>): { calls: () => number } {
  let calls = 0;
  jest.spyOn(https, 'request').mockImplementation(((_opts: unknown, cb: (res: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & Record<string, unknown>;
    let body = '';
    req.write = (c: string) => { body += c; };
    req.setTimeout = () => undefined;
    req.destroy = () => undefined;
    req.end = (c?: string) => {
      calls++;
      if (c) body += c;
      const method = (JSON.parse(body || '{}') as { method: string }).method;
      const result = method in script ? script[method] : null;
      if (result === NETWORK) {
        setTimeout(() => req.emit('error', Object.assign(new Error('connect ECONNREFUSED 10.0.0.1:443'), { code: 'ECONNREFUSED' })), 0);
        return;
      }
      const res = new EventEmitter() as EventEmitter & Record<string, unknown>;
      Object.assign(res, { statusCode: 200, statusMessage: 'OK', headers: { 'content-type': 'text/javascript', 'set-cookie': ['PHPSESSID=s1; path=/'] } });
      cb(res);
      const payload = result && typeof result === 'object' && (result as { __exception?: unknown }).__exception
        ? { type: 'exception', tid: 1, message: '', ...(result as { __exception: Record<string, unknown> }).__exception }
        : { type: 'rpc', tid: 1, result };
      res.emit('data', Buffer.from(JSON.stringify(payload)));
      res.emit('end');
    };
    return req;
  }) as unknown as typeof https.request);
  return { calls: () => calls };
}

const config = { baseUrl: 'https://gz.example.test', username: 'svc', password: 'pw-secret-1', mfaSeed: 'JBSWY3DPEHPK3PXP', debug: { logLevel: 'none' as const } };

async function failure(p: Promise<unknown>): Promise<unknown> {
  try { await p; } catch (e) { return e; }
  throw new Error('expected a rejection');
}
/** What ServerContext.ensureAuthenticated throws: the client error as `cause`. */
const wrapped = (e: unknown): Error => new Error(`EDR Authentication failed: ${(e as Error).message}`, { cause: e });

beforeEach(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => jest.restoreAllMocks());

describe('console login failures from the real client', () => {
  it('credentials rejected → 502 login_rejected (also through the ensureAuthenticated wrapper); the next request is 503 login_blocked without a login', async () => {
    const con = scriptedConsole({
      getProductInfo: {},
      getAuthenticationKey: PEM,
      authenticate: { __exception: { code: 1, exceptionType: 'Exceptions\\AuthenticationFailed' } },
    });
    const c = new EDRClient(config);
    const err = await failure(c.ensureSession());
    for (const e of [err, wrapped(err)]) {
      const r = consoleFailureResponse(e)!;
      expect(r.status).toBe(502);
      expect(r.body).toMatchObject({ error: 'Console rejected the login', code: 'login_rejected', exceptionType: 'Exceptions\\AuthenticationFailed', rpcCode: 1 });
      expect(r.body.hint).toMatch(/BITDEFENDER_PASSWORD.*administrator retry the login/);
    }
    // A login's RPCException is not an RPC failure of the request (resolver lookups must not treat it as "not found")
    expect(isRpcError(err)).toBe(false);
    expect(errorToResponse(err, 'x').status).toBe(502);

    const sent = con.calls();
    const blocked = await failure(c.ensureSession());
    expect(con.calls()).toBe(sent); // no login sent
    const r = errorToResponse(wrapped(blocked), 'Failed to fetch devices');
    expect(r.status).toBe(503);
    expect(r.body).toMatchObject({ error: 'Console login blocked after a rejected login', code: 'login_blocked' });
    expect(r.headers).toBeUndefined();
  });

  it('2FA code rejected → 502 login_2fa_rejected', async () => {
    scriptedConsole({
      getProductInfo: {},
      getAuthenticationKey: PEM,
      authenticate: { __exception: { code: 9, exceptionType: 'Exceptions\\WaitingForTwoFactorAuthenticationConfirmation' } },
      submitTwoFactorCode: { __exception: { code: 3, exceptionType: 'Exceptions\\InvalidTwoFactorCode' } },
    });
    const err = await failure(new EDRClient(config).ensureSession());
    const r = consoleFailureResponse(wrapped(err))!;
    expect(r.status).toBe(502);
    expect(r.body).toMatchObject({ code: 'login_2fa_rejected', error: 'Console rejected the 2FA code' });
    expect(r.body.hint).toMatch(/BITDEFENDER_MFA_SEED/);
  });

  it('console unreachable during the login → 503 console_unreachable with Retry-After; not a credentials block', async () => {
    scriptedConsole({ getProductInfo: NETWORK, getLoginFormCaptcha: NETWORK, getUserInfo: NETWORK, getAuthenticationKey: NETWORK, getSsoDomain: NETWORK });
    const c = new EDRClient(config);
    const err = await failure(c.ensureSession());
    expect((err as Error).name).toBe('ConsoleLoginError');
    const r = consoleFailureResponse(wrapped(err))!;
    expect(r.status).toBe(503);
    expect(r.headers).toEqual({ 'Retry-After': String(CONSOLE_RETRY_AFTER_S) });
    expect(r.body).toMatchObject({ error: 'Console unreachable', code: 'console_unreachable', errno: 'ECONNREFUSED' });
    expect(c.getLoginBlock()).toBeNull();
  });

  it('login answered with a session-less result → 502 login_failed', async () => {
    scriptedConsole({ getProductInfo: {}, getAuthenticationKey: PEM, authenticate: null, getUserInfo: null });
    const err = await failure(new EDRClient(config).ensureSession());
    const r = consoleFailureResponse(err)!;
    expect(r.status).toBe(502);
    expect(r.body.code).toBe('login_failed');
  });

  it('holdLogins (rejected-login guard tripped at boot) → 503 login_held_back and nothing is sent to the console', async () => {
    const con = scriptedConsole({});
    const c = new EDRClient(config);
    c.holdLogins('Boot login skipped: 3 consecutive rejected logins');
    const viaEnsure = await failure(c.ensureSession());
    const viaAuth = await failure(c.authenticate());
    expect(con.calls()).toBe(0);
    for (const e of [viaEnsure, viaAuth, wrapped(viaEnsure)]) {
      const r = consoleFailureResponse(e)!;
      expect(r.status).toBe(503);
      expect(r.body).toMatchObject({ code: 'login_held_back', error: 'Console login held back by the rejected-login guard' });
      expect(r.body.message).toMatch(/Boot login skipped/);
    }
    expect(c.getLoginBlock()).toMatchObject({ kind: 'restart-guard' });
    c.resetLoginBlock();
    expect(c.getLoginBlock()).toBeNull();
  });
});

describe('other console failures', () => {
  it('non-JSON answer, 401 after the re-login, transport and TLS codes; unknown errors stay unclassified', () => {
    expect(consoleFailureResponse(new ConsoleResponseError('EPS.getX', 502))).toMatchObject({ status: 502, body: { code: 'console_bad_response' } });
    expect(consoleFailureResponse(new SessionExpiredError('HTTP 401 from EPS.getX'))).toMatchObject({ status: 502, body: { code: 'console_session_rejected' } });
    const timeout = Object.assign(new Error('request to gz timed out after 15000 ms (EPS.getX)'), { code: 'ETIMEDOUT' });
    expect(consoleFailureResponse(timeout)).toMatchObject({ status: 503, body: { code: 'console_unreachable', errno: 'ETIMEDOUT' }, headers: { 'Retry-After': '30' } });
    const tls = Object.assign(new Error('self-signed certificate'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
    expect(consoleFailureResponse(tls)).toMatchObject({ status: 502, body: { code: 'console_tls_failed' } });
    expect(consoleFailureResponse(new Error('boom'))).toBeNull();
    expect(consoleFailureResponse(Object.assign(new Error('x'), { code: 'ENOENT' }))).toBeNull();
    // a request's own RPC exception keeps its 502 "GravityZone RPC failed"
    const rpc = new RPCException({ type: 'exception', code: 5, exceptionType: 'Exceptions\\MethodParameterException', message: 'bad' } as never, 'EPS.getX');
    expect(consoleFailureResponse(rpc)).toBeNull();
    expect(errorToResponse(rpc, 'x')).toMatchObject({ status: 502, body: { error: 'GravityZone RPC failed' } });
  });

  it('knownErrorResponse: queue validation 400, HttpError, and nothing for an unknown error', () => {
    expect(knownErrorResponse(new QueueValidationError('fileName is a reserved device name'))).toMatchObject({ status: 400, body: { error: 'fileName is a reserved device name', code: 'validation_failed' } });
    expect(knownErrorResponse(new HttpError(404, 'Device "x" not found'))).toMatchObject({ status: 404 });
    expect(knownErrorResponse(new LoginBlockedError(new Date(), 'rejected', 'locked'))).toMatchObject({ status: 503, body: { error: 'Console login blocked: the account is locked' } });
    expect(knownErrorResponse(new Error('boom'))).toBeNull();
  });
});

describe('answers and [http] lines', () => {
  const saved = process.env.BITDEFENDER_PASSWORD;
  beforeAll(() => { process.env.BITDEFENDER_PASSWORD = 'pw-secret-1'; });
  afterAll(() => { if (saved === undefined) delete process.env.BITDEFENDER_PASSWORD; else process.env.BITDEFENDER_PASSWORD = saved; });

  function app(err: () => unknown) {
    const lines: string[] = [];
    const a = express();
    a.use(errorResponseLogger({ warn: l => lines.push(l), error: l => lines.push(l) }));
    a.get('/route', route('Failed to do x', async () => { throw err(); }));
    a.get('/hand', (_req, res) => { if (!sendKnownError(res, err())) res.status(500).json({ error: 'x' }); });
    return { a, lines };
  }

  it('route() and sendKnownError send status, Retry-After and the body; the line carries the cause, never the secret', async () => {
    const unreachable = () => wrapped(new Error('Authentication failed: connect ECONNREFUSED (pw-secret-1)', { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) }));
    const { a, lines } = app(unreachable);
    for (const p of ['/route', '/hand']) {
      const res = await request(a).get(p);
      expect(res.status).toBe(503);
      expect(res.headers['retry-after']).toBe('30');
      expect(res.body).toMatchObject({ error: 'Console unreachable', code: 'console_unreachable', timestamp: expect.any(String) });
    }
    expect(lines).toHaveLength(2);
    for (const l of lines) {
      expect(l).toMatch(/^\[http\] 503 GET \/(route|hand): Console unreachable: .*\(console_unreachable\) \| hint: Check BITDEFENDER_BASE_URL/);
      expect(l).not.toContain('pw-secret-1');
    }
  });

  it('a rejected login answers 502 and logs login_rejected; the body message is redacted too', async () => {
    const rpc = new RPCException({ type: 'exception', code: 1, exceptionType: 'Exceptions\\AuthenticationFailed', message: 'bad password pw-secret-1' } as never, 'SecurityManager.authenticate');
    Object.defineProperty(rpc, 'loginFailure', { value: { rejected: true, twoFactor: false, locked: false, captcha: false, zone: false } });
    const { a, lines } = app(() => wrapped(rpc));
    const res = await request(a).get('/route');
    expect(res.status).toBe(502);
    expect(res.body.code).toBe('login_rejected');
    expect(JSON.stringify(res.body)).not.toContain('pw-secret-1');
    expect(lines[0]).toMatch(/^\[http\] 502 GET \/route: Console rejected the login: .*\(login_rejected\)/);
    expect(lines[0]).not.toContain('pw-secret-1');
  });
});
