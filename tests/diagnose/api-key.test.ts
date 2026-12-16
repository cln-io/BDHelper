/**
 * The `api_key` connectivity step: reach (direct or via the proxy) + getApiKeyDetails,
 * 401 / 403 / Network API missing, proxy warnings, and its place in the connectivity chain
 * (appended whenever a key is configured, also while the console is not configured).
 */
import { runApiKeyStep, type ApiKeyDeps } from '../../src/diagnose/api-key.js';
import { apiKeyPlanFromBody, apiKeyPlanFromEnv, planFromEnv, type ApiKeyPlan } from '../../src/diagnose/plan.js';
import { runConnectivity } from '../../src/diagnose/runner.js';
import type { ApiHttpRequest, ApiHttpResponse, ApiTransport } from '../../src/inventory/public-api-client.js';
import { http, rpcOf, rpcOk } from '../inventory/public-api-fixtures.js';
import { GOOD_PEER, netDeps } from '../setup/helpers.js';

const KEY = 'gz-api-key-0123456789abcdef';

function plan(over: Partial<ApiKeyPlan> = {}): ApiKeyPlan {
  return {
    source: 'running',
    config: { baseUrl: 'https://console.corp.example', apiKey: KEY, tlsInsecure: false, timeoutMs: 2000 },
    problem: null,
    vars: [{ key: 'BITDEFENDER_API_KEY', set: true, source: 'file' }],
    warnings: [],
    consoleUrl: 'https://console.corp.example',
    ...over,
  };
}

function deps(answer: ApiHttpResponse | ((r: ApiHttpRequest) => ApiHttpResponse), over: Partial<ApiKeyDeps> = {}, seen: ApiHttpRequest[] = []): ApiKeyDeps {
  const transport: ApiTransport = async req => { seen.push(req); return typeof answer === 'function' ? answer(req) : answer; };
  return {
    lookup: async () => [{ address: '192.0.2.20', family: 4 }],
    tcpConnect: async () => undefined,
    tlsProbe: async () => ({ ...GOOD_PEER, subjectCN: 'console.corp.example' }),
    apiTransport: transport,
    env: {},
    now: () => Date.now(),
    ...over,
  };
}

describe('runApiKeyStep', () => {
  it('passes with the enabled APIs, scope names and timings as evidence', async () => {
    const seen: ApiHttpRequest[] = [];
    const s = await runApiKeyStep(plan(), deps(rpcOk({ enabledApis: ['network', 'general', 'incidents'], companyName: 'ACME', createdAt: '2026-01-01' }), {}, seen));
    expect(s).toMatchObject({ key: 'api_key', status: 'ok' });
    expect(s.detail).toMatch(/console\.corp\.example direct · key accepted · APIs: network, general, incidents/);
    expect(s.evidence).toMatchObject({ httpStatus: 200, enabledApis: 'network, general, incidents', networkApi: true, companyName: 'ACME', addresses: '192.0.2.20', tlsAuthorized: true, BITDEFENDER_API_KEY: 'set (file)' });
    expect(rpcOf(seen[0]).method).toBe('getApiKeyDetails');
    expect(seen[0].url).toBe('https://console.corp.example/api/v1.0/jsonrpc/general');
    expect(JSON.stringify(s)).not.toContain(KEY);
  });

  it('401 → key wrong', async () => {
    const s = await runApiKeyStep(plan(), deps(http(401)));
    expect(s).toMatchObject({ status: 'fail', evidence: { httpStatus: 401 } });
    expect(s.detail).toMatch(/key rejected \(HTTP 401\)/);
    expect(s.hint).toMatch(/wrong, revoked or expired/);
  });

  it('403 → API not enabled for the key', async () => {
    const s = await runApiKeyStep(plan(), deps(http(403)));
    expect(s).toMatchObject({ status: 'fail', evidence: { httpStatus: 403 } });
    expect(s.detail).toMatch(/API not enabled for the key/);
    expect(s.hint).toMatch(/enable the Network API/);
  });

  it('a key without the Network API fails (the index cannot list endpoints)', async () => {
    const s = await runApiKeyStep(plan(), deps(rpcOk({ enabledApis: ['general', 'incidents'] })));
    expect(s.status).toBe('fail');
    expect(s.detail).toMatch(/Network API is not enabled/);
  });

  it('proxy mode: TCP to the proxy, the call goes through the tunnel; a proxied console host warns', async () => {
    const tcp: Array<{ host: string; port: number }> = [];
    const seen: ApiHttpRequest[] = [];
    const env = { HTTPS_PROXY: 'http://proxy.example:8080', NO_PROXY: 'localhost' };
    const s = await runApiKeyStep(plan(), deps(rpcOk({ enabledApis: ['network', 'general'] }), {
      env, tcpConnect: async o => { tcp.push({ host: o.host, port: o.port }); },
      lookup: async () => { throw new Error('must not resolve the API host directly'); },
    }, seen));
    expect(tcp).toEqual([{ host: 'proxy.example', port: 8080 }]);
    expect(seen[0].proxy).toBe('http://proxy.example:8080');
    expect(s.status).toBe('warn');
    expect(s.detail).toMatch(/via http:\/\/proxy\.example:8080/);
    expect(s.hint).toMatch(/console host but is not in NO_PROXY/);
    expect(s.evidence).toMatchObject({ proxyMode: 'proxy' });
  });

  it('an unreachable proxy fails before any call', async () => {
    const seen: ApiHttpRequest[] = [];
    const s = await runApiKeyStep(plan(), deps(rpcOk({}), { env: { HTTPS_PROXY: 'http://proxy.example:8080' }, tcpConnect: async () => { const e = new Error('connect ECONNREFUSED') as NodeJS.ErrnoException; e.code = 'ECONNREFUSED'; throw e; } }, seen));
    expect(s.status).toBe('fail');
    expect(s.detail).toMatch(/proxy proxy\.example:8080 unreachable/);
    expect(seen).toHaveLength(0);
  });

  it('untrusted TLS fails unless verification is off (then warns)', async () => {
    const bad = { tlsProbe: async () => ({ ...GOOD_PEER, authorized: false, authorizationError: 'SELF_SIGNED_CERT_IN_CHAIN' }) };
    const f = await runApiKeyStep(plan(), deps(rpcOk({ enabledApis: ['network'] }), bad));
    expect(f.status).toBe('fail');
    expect(f.hint).toMatch(/NODE_EXTRA_CA_CERTS/);
    const w = await runApiKeyStep(plan({ config: { ...plan().config!, tlsInsecure: true } }), deps(rpcOk({ enabledApis: ['network'] }), bad));
    expect(w.status).toBe('warn');
  });

  it('a configured-but-unusable key fails with the problem, no network call', async () => {
    const seen: ApiHttpRequest[] = [];
    const s = await runApiKeyStep(plan({ config: null, problem: 'BITDEFENDER_API_URL is not set (nor BITDEFENDER_BASE_URL)' }), deps(rpcOk({}), {}, seen));
    expect(s).toMatchObject({ status: 'fail', detail: expect.stringMatching(/BITDEFENDER_API_URL is not set/) });
    expect(seen).toHaveLength(0);
  });
});

describe('api key plans', () => {
  it('no key → no step; a key → a running plan', () => {
    expect(apiKeyPlanFromEnv({}, new Set())).toBeNull();
    expect(apiKeyPlanFromEnv({ ENRICHER_BITDEFENDER_API_KEY: 'k', ENRICHER_BITDEFENDER_URL: 'https://c.example/api' }, new Set())).toMatchObject({ source: 'running', config: { baseUrl: 'https://c.example', apiKey: 'k' } });
    expect(apiKeyPlanFromEnv({ BITDEFENDER_API_KEY: 'k' }, new Set())).toMatchObject({ config: null, problem: expect.stringMatching(/not set/) });
  });

  it('form body: API URL defaults to the console URL', () => {
    expect(apiKeyPlanFromBody({ apiKey: 'k' }, 'https://console.example')).toMatchObject({ plan: { source: 'form', config: { baseUrl: 'https://console.example', apiKey: 'k' } } });
    expect(apiKeyPlanFromBody({ apiKey: '' }, null)).toMatchObject({ fields: { apiKey: expect.any(String), apiUrl: expect.any(String) } });
  });
});

describe('the connectivity chain', () => {
  it('appends api_key when a key is configured, even when the console is not configured', async () => {
    const env = { BITDEFENDER_API_KEY: KEY, BITDEFENDER_API_URL: 'https://api.example' };
    const p = planFromEnv(env, { wsProbe: false }, new Set());
    const planned: string[] = [];
    const report = await runConnectivity(p, {
      deps: { ...netDeps({ env }), apiTransport: async () => rpcOk({ enabledApis: ['network', 'general'] }) },
      onPlan: o => planned.push(...o.steps.map(s => s.key)),
    });
    expect(report.verdict).toBe('not_configured');
    expect(planned[planned.length - 1]).toBe('api_key');
    const step = report.steps.find(s => s.key === 'api_key');
    expect(step).toMatchObject({ status: 'ok' });
    expect(report.headline).toMatch(/API key ok/);
    expect(JSON.stringify(report)).not.toContain(KEY);
  });

  it('no key: the chain has no api_key step', async () => {
    const report = await runConnectivity(planFromEnv({}, { wsProbe: false }, new Set()), { deps: netDeps() });
    expect(report.steps.some(s => s.key === 'api_key')).toBe(false);
  });
});
