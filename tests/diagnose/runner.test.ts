/**
 * The connectivity chain with fake network primitives, a scripted console transport and a mock
 * throwaway client: step order, skip-after-fail, verdicts, TLS warn-vs-fail, not_configured, redaction.
 */
import { runConnectivity, legacyView, DIAG_CHAIN } from '../../src/diagnose/runner.js';
import { planFromEnv, planFromInput, type ConsoleInput } from '../../src/diagnose/plan.js';
import { loginFailure, networkHint } from '../../src/diagnose/hints.js';
import type { DiagDeps } from '../../src/diagnose/runner.js';
import type { DiagReport, DiagStep } from '../../src/diagnose/types.js';
import { RPCException } from '../../src/types/index.js';
import { consoleTransport, CSRF, GOOD_PEER, mockFactory, MockClient, netDeps, PASSWORD, SEED, SESS } from '../setup/helpers.js';

const input = (over: Partial<ConsoleInput> = {}): ConsoleInput => ({
  baseUrl: 'https://console.example.test', username: 'svc@example.test', password: PASSWORD, mfaSeed: SEED, tlsInsecure: false, wsProbe: false, ...over,
});

function deps(over: Partial<DiagDeps> = {}, created: MockClient[] = [], script: Parameters<typeof mockFactory>[0] = 'ok_2fa'): Partial<DiagDeps> {
  return netDeps({ transport: consoleTransport(), clientFactory: mockFactory(script, created), ...over });
}

const step = (r: DiagReport, key: string): DiagStep => {
  const s = r.steps.find(x => x.key === key);
  if (!s) throw new Error(`no step ${key}`);
  return s;
};

function noSecrets(json: string): void {
  for (const secret of [PASSWORD, Buffer.from(PASSWORD).toString('base64'), SEED, CSRF, SESS, '123456']) expect(json).not.toContain(secret);
}

beforeAll(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterAll(() => jest.restoreAllMocks());

describe('runConnectivity', () => {
  it('walks config → dns → tcp → tls → http → sso → auth → probe → ws in order, healthy, and disposes the throwaway client', async () => {
    const created: MockClient[] = [];
    const streamed: DiagStep[] = [];
    const planned: string[] = [];
    const r = await runConnectivity(planFromInput(input()), { deps: deps({}, created), onStep: s => streamed.push(s), onPlan: p => planned.push(...p.steps.map(s => s.key)) });
    expect(planned).toEqual([...DIAG_CHAIN]);
    expect(r.steps.map(s => s.key)).toEqual([...DIAG_CHAIN]);
    expect(streamed.map(s => s.key)).toEqual([...DIAG_CHAIN]);
    expect(r.steps.map(s => s.status)).toEqual(['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'skipped']);
    expect(step(r, 'ws').skippedBecause).toMatch(/disabled/);
    expect(r.verdict).toBe('healthy');
    expect(r.headline).toMatch(/^healthy · reached console\.example\.test:443 direct · logged in · 42 endpoints · /);
    expect(step(r, 'auth').evidence).toMatchObject({ twoFactorRequested: true, credentialsAccepted: true, totpAccepted: true, company: 'ACME Corp' });
    expect(step(r, 'probe').evidence).toMatchObject({ total: 42 });
    expect(step(r, 'tls').evidence).toMatchObject({ subject: 'console.example.test', issuer: 'Example CA', altNames: 2, authorized: true });
    expect(created).toHaveLength(1);
    expect(created[0].disposed).toBe(true);
    for (const s of r.steps) for (const v of Object.values(s.evidence ?? {})) expect(['string', 'number', 'boolean']).toContain(v === null ? 'string' : typeof v);
    noSecrets(JSON.stringify(r));
  });

  it('dns failure skips tcp/tls/http/auth/probe/ws with skippedBecause, verdict failed', async () => {
    const err = Object.assign(new Error('getaddrinfo ENOTFOUND console.example.test'), { code: 'ENOTFOUND' });
    const created: MockClient[] = [];
    const r = await runConnectivity(planFromInput(input({ wsProbe: true })), { deps: deps({ lookup: async () => { throw err; } }, created) });
    expect(step(r, 'dns').status).toBe('fail');
    expect(step(r, 'dns').hint).toMatch(/DNS/);
    for (const k of ['tcp', 'tls', 'http', 'sso', 'auth', 'probe', 'ws']) {
      expect(step(r, k)).toMatchObject({ status: 'skipped', skippedBecause: 'DNS failed' });
    }
    expect(r.verdict).toBe('failed');
    expect(r.likelyCause?.step).toBe('dns');
    expect(r.headline).toMatch(/could not reach console\.example\.test:443/);
    expect(created).toHaveLength(0);
  });

  it('tcp refused skips the rest', async () => {
    const err = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
    const r = await runConnectivity(planFromInput(input()), { deps: deps({ tcpConnect: async () => { throw err; } }) });
    expect(step(r, 'tcp')).toMatchObject({ status: 'fail' });
    expect(step(r, 'tcp').hint).toMatch(/refused/i);
    expect(step(r, 'tls').skippedBecause).toBe('TCP connect failed');
  });

  it('untrusted TLS chain: fail with a NODE_EXTRA_CA_CERTS hint, warn (and continue) in insecure mode', async () => {
    const bad = async () => ({ ...GOOD_PEER, authorized: false, authorizationError: 'SELF_SIGNED_CERT_IN_CHAIN' });
    const strict = await runConnectivity(planFromInput(input()), { deps: deps({ tlsProbe: bad }) });
    expect(step(strict, 'tls').status).toBe('fail');
    expect(step(strict, 'tls').hint).toMatch(/NODE_EXTRA_CA_CERTS/);
    expect(step(strict, 'http').skippedBecause).toBe('TLS failed');
    const insecure = await runConnectivity(planFromInput(input({ tlsInsecure: true })), { deps: deps({ tlsProbe: bad }) });
    expect(step(insecure, 'tls').status).toBe('warn');
    expect(step(insecure, 'tls').detail).toMatch(/BITDEFENDER_TLS_INSECURE/);
    expect(step(insecure, 'auth').status).toBe('ok');
    expect(insecure.verdict).toBe('degraded');
  });

  it('expiring certificate is a warn', async () => {
    const soon = async () => ({ ...GOOD_PEER, validTo: new Date(Date.now() + 3 * 86_400_000).toUTCString() });
    const r = await runConnectivity(planFromInput(input()), { deps: deps({ tlsProbe: soon }) });
    expect(step(r, 'tls').status).toBe('warn');
    expect(r.verdict).toBe('degraded');
  });

  it('bad password: auth fails as credentials_rejected, probe and ws are skipped', async () => {
    const r = await runConnectivity(planFromInput(input({ wsProbe: true })), { deps: deps({}, [], 'bad_password') });
    expect(step(r, 'auth')).toMatchObject({ status: 'fail', evidence: expect.objectContaining({ reason: 'credentials_rejected', credentialsAccepted: false }) });
    expect(step(r, 'auth').detail).toMatch(/username or password rejected/);
    expect(step(r, 'probe').skippedBecause).toBe('login failed');
    expect(step(r, 'ws').skippedBecause).toBe('login failed');
    expect(r.likelyCause?.step).toBe('auth');
  });

  it('TOTP rejected: totp_rejected with the seed hint, the code never appears', async () => {
    const r = await runConnectivity(planFromInput(input()), { deps: deps({}, [], 'bad_totp') });
    expect(step(r, 'auth').evidence).toMatchObject({ reason: 'totp_rejected', credentialsAccepted: true, totpAccepted: false, twoFactorRequested: true });
    expect(step(r, 'auth').hint).toMatch(/seed/);
    noSecrets(JSON.stringify(r));
  });

  it('authenticate result:null: shape, carry, fingerprint and mode in the evidence, the null-result hint', async () => {
    const created: MockClient[] = [];
    const r = await runConnectivity(planFromInput(input()), { deps: deps({}, created, 'null_result') });
    const a = step(r, 'auth');
    expect(a.status).toBe('fail');
    expect(a.detail).toMatch(/authenticate returned result:null.*encrypted credentials, PHPSESSID carried: yes/);
    expect(a.evidence).toMatchObject({ reason: 'no_csrf_token', loginMode: 'encrypted', resultType: 'null', authenticateHttpStatus: 200, sessionCookieCarried: true, keyFingerprint: 'sha256:abcd1234' });
    expect(a.hint).toMatch(/Try the plaintext toggle once.*PKCS#1 v1\.5/);
    expect(a.excerpt).toMatch(/SecurityManager\.authenticate → HTTP 200 · PHPSESSID sent 11111111 · result null/);
    const plain = await runConnectivity(planFromInput(input({ plaintextLogin: true })), { deps: deps({}, created, 'null_result') });
    expect(created[1].config.plaintextLogin).toBe(true);
    expect(step(plain, 'auth').evidence).toMatchObject({ loginMode: 'plaintext' });
    expect(step(plain, 'config').evidence).toMatchObject({ BITDEFENDER_PLAINTEXT_LOGIN: 'set (form)' });
  });

  it('times out a hanging login within the step budget', async () => {
    const r = await runConnectivity(planFromInput(input()), { deps: deps({}, [], 'hang'), stepTimeouts: { auth: 50 } });
    expect(step(r, 'auth').status).toBe('fail');
    expect(step(r, 'auth').detail).toMatch(/timed out after 50 ms/);
    expect(step(r, 'auth').evidence).toMatchObject({ timedOut: true });
  });

  it('a timed-out login preflight never creates a late, undisposed throwaway client', async () => {
    const created: MockClient[] = [];
    const slow = consoleTransport();
    const transport: DiagDeps['transport'] = async req => {
      if (req.method === 'POST') await new Promise(res => setTimeout(res, 80));
      return slow(req);
    };
    const r = await runConnectivity(planFromInput(input()), { deps: deps({ transport }, created), stepTimeouts: { auth: 20 } });
    expect(step(r, 'auth').detail).toMatch(/timed out/);
    await new Promise(res => setTimeout(res, 250));
    expect(created.filter(c => !c.disposed)).toHaveLength(0);
  });

  it('an aborted run skips the remaining steps', async () => {
    const ctl = new AbortController();
    const r = await runConnectivity(planFromInput(input()), {
      signal: ctl.signal,
      deps: deps({ tcpConnect: async () => { ctl.abort(new Error('client went away')); await new Promise(res => setTimeout(res, 5)); } }),
    });
    expect(step(r, 'tcp').status).toBe('fail');
    expect(step(r, 'tls').skippedBecause).toBe('aborted');
  });

  it('unconfigured running config: not_configured, the config step names the missing keys, the rest is skipped', async () => {
    const plan = planFromEnv({ BITDEFENDER_BASE_URL: 'https://console.example.test' }, {}, new Set());
    const r = await runConnectivity(plan, { deps: deps() });
    expect(r.verdict).toBe('not_configured');
    expect(step(r, 'config')).toMatchObject({ status: 'fail' });
    expect(step(r, 'config').detail).toBe('not configured: set BITDEFENDER_USERNAME, BITDEFENDER_PASSWORD, BITDEFENDER_MFA_SEED');
    expect(step(r, 'config').evidence).toMatchObject({ BITDEFENDER_BASE_URL: 'set (env)', BITDEFENDER_PASSWORD: 'unset (default)' });
    expect(r.steps.filter(s => s.key !== 'config').every(s => s.status === 'skipped' && s.skippedBecause === 'not configured')).toBe(true);
    expect(r.headline).toMatch(/^not configured · set BITDEFENDER_USERNAME/);
  });

  it('warns on the config step when the console host would go through the proxy', async () => {
    const env = { HTTPS_PROXY: 'http://user:pw@proxy.example:8080', NO_PROXY: 'localhost' };
    const r = await runConnectivity(planFromInput(input()), { deps: deps({ env }) });
    expect(step(r, 'config').status).toBe('warn');
    expect(step(r, 'config').hint).toMatch(/NO_PROXY/);
    expect(r.target).toMatchObject({ proxyMode: 'proxy', proxy: 'http://proxy.example:8080' });
    expect(JSON.stringify(r)).not.toContain('user:pw');
    const ok = await runConnectivity(planFromInput(input()), { deps: deps({ env: { ...env, NO_PROXY: '.example.test' } }) });
    expect(step(ok, 'config').status).toBe('ok');
    expect(ok.target.proxyMode).toBe('bypassed');
  });

  it('runs the state hook after the chain and reports it; a throwing builder is { unavailable }', async () => {
    const states: unknown[] = [];
    const r = await runConnectivity(planFromInput(input()), { deps: deps(), state: async () => { throw new Error(`boom ${PASSWORD}`); }, onState: s => states.push(s) });
    expect(r.state).toEqual({ unavailable: expect.stringMatching(/^boom <redacted/) });
    expect(states).toHaveLength(1);
  });

  it('legacy view keeps {summary, stages} for the validate alias', async () => {
    const r = await runConnectivity(planFromInput(input()), { deps: deps() });
    const v = legacyView(r);
    expect(v.summary).toMatchObject({ ok: true, fail: 0 });
    expect(v.stages.map(s => s.id)).toEqual([...DIAG_CHAIN]);
  });
});

describe('hints', () => {
  it('explains self-signed and unknown-CA certificates, DNS', () => {
    expect(networkHint('DEPTH_ZERO_SELF_SIGNED_CERT', '')).toMatch(/self-signed.*NODE_EXTRA_CA_CERTS.*BITDEFENDER_TLS_INSECURE/);
    expect(networkHint('UNABLE_TO_GET_ISSUER_CERT_LOCALLY', '')).toMatch(/CA Node does not trust/);
    expect(networkHint('ENOTFOUND', '')).toMatch(/DNS/);
  });

  it('does not blame the seed for a non-code 2FA failure; separates captcha and lock from a wrong password', () => {
    const lock = new RPCException({ type: 'exception', code: 5, message: 'Account locked' }, 'SecurityManager.submitTwoFactorCode');
    expect(loginFailure(lock, true, 0).reason).toBe('two_factor_error');
    const bad = new RPCException({ type: 'exception', code: 3, message: 'Invalid code' }, 'SecurityManager.submitTwoFactorCode');
    expect(loginFailure(bad, true, 0).reason).toBe('totp_rejected');
    const captcha = new RPCException({ type: 'exception', code: 1, message: 'Please solve the captcha' }, 'SecurityManager.authenticate');
    expect(loginFailure(captcha, false, 0)).toMatchObject({ reason: 'captcha', hint: expect.stringMatching(/captcha/) });
    const locked = new RPCException({ type: 'exception', code: 1, message: 'User is blocked' }, 'SecurityManager.authenticate');
    expect(loginFailure(locked, false, 0).reason).toBe('locked');
  });
});
