/**
 * GravityZone Public API client: configuration (our names + ENRICHER_* aliases, secret-file
 * paths), the JSON-RPC envelope and auth header, error mapping and the 429/5xx backoff,
 * and the per-host proxy decision.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  normalizeApiUrl, PublicApiClient, PublicApiError, publicApiHint, readPublicApiConfig, type ApiHttpRequest, type ApiHttpResponse, type PublicApiConfig,
} from '../../src/inventory/public-api-client.js';
import { processSecrets } from '../../src/diagnose/log-ring.js';
import { http, rpcError, rpcOf, rpcOk } from './public-api-fixtures.js';

const CFG: PublicApiConfig = { baseUrl: 'https://cloudgz.gravityzone.bitdefender.com', apiKey: 'k3y-0123456789abcdef', tlsInsecure: false, timeoutMs: 5000 };

function client(answers: Array<ApiHttpResponse | Error>, env: NodeJS.ProcessEnv = {}, seen: ApiHttpRequest[] = [], sleeps: number[] = []) {
  const c = new PublicApiClient(CFG, {
    env,
    minIntervalMs: 0,
    sleep: async ms => { sleeps.push(ms); },
    log: () => undefined,
    transport: async req => {
      seen.push(req);
      const a = answers.shift();
      if (!a) throw new Error('no scripted answer');
      if (a instanceof Error) throw a;
      return a;
    },
  });
  return { c, seen, sleeps };
}

describe('readPublicApiConfig', () => {
  it('reads BITDEFENDER_API_URL / BITDEFENDER_API_KEY and strips a trailing /api', () => {
    const r = readPublicApiConfig({ BITDEFENDER_API_URL: 'https://cloudgz.gravityzone.bitdefender.com/api/', BITDEFENDER_API_KEY: 'abc' });
    expect(r).toMatchObject({ configured: true, config: { baseUrl: 'https://cloudgz.gravityzone.bitdefender.com', apiKey: 'abc', tlsInsecure: false, timeoutMs: 30000 }, source: { url: 'BITDEFENDER_API_URL', apiKey: 'BITDEFENDER_API_KEY' } });
  });

  it('accepts the ENRICHER_* names as aliases, ours win', () => {
    const alias = readPublicApiConfig({ ENRICHER_BITDEFENDER_URL: 'https://console.example', ENRICHER_BITDEFENDER_API_KEY: 'bb', ENRICHER_BITDEFENDER_INSECURE_TLS: 'true' });
    expect(alias).toMatchObject({ configured: true, config: { baseUrl: 'https://console.example', apiKey: 'bb', tlsInsecure: true }, source: { url: 'ENRICHER_BITDEFENDER_URL', apiKey: 'ENRICHER_BITDEFENDER_API_KEY' } });
    const both = readPublicApiConfig({ BITDEFENDER_API_KEY: 'ours', ENRICHER_BITDEFENDER_API_KEY: 'theirs', BITDEFENDER_API_URL: 'https://a.example' });
    expect(both.configured && both.config.apiKey).toBe('ours');
  });

  it('falls back to BITDEFENDER_BASE_URL (with a warning) and reports what is missing', () => {
    const r = readPublicApiConfig({ BITDEFENDER_BASE_URL: 'https://console.example', BITDEFENDER_API_KEY: 'k' });
    expect(r.configured && r.config.baseUrl).toBe('https://console.example');
    expect(r.configured && r.warnings.join(' ')).toMatch(/BITDEFENDER_API_URL is unset/);
    expect(readPublicApiConfig({})).toMatchObject({ configured: false, reason: 'no_key' });
    expect(readPublicApiConfig({ BITDEFENDER_API_KEY: 'k' })).toMatchObject({ configured: false, reason: 'no_url' });
    expect(readPublicApiConfig({ BITDEFENDER_API_KEY: 'k', BITDEFENDER_API_URL: 'http://plain.example' })).toMatchObject({ configured: false, reason: 'invalid' });
  });

  it('reads a secret path under SECRETS_DIR, never a path elsewhere', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secrets-'));
    fs.writeFileSync(path.join(dir, 'bitdefender_api_key'), 'from-file-key\n');
    const env = { SECRETS_DIR: dir, BITDEFENDER_API_URL: 'https://a.example', ENRICHER_BITDEFENDER_API_KEY: path.join(dir, 'bitdefender_api_key') };
    const r = readPublicApiConfig(env);
    expect(r).toMatchObject({ configured: true, config: { apiKey: 'from-file-key' }, source: { apiKeyFromPath: true } });
    expect(processSecrets(env)).toContain('from-file-key');
    const missing = readPublicApiConfig({ ...env, ENRICHER_BITDEFENDER_API_KEY: path.join(dir, 'nope') });
    expect(missing).toMatchObject({ configured: false, reason: 'invalid' });
    // Outside the secrets dir the value is the key itself (not a file read)
    const outside = readPublicApiConfig({ SECRETS_DIR: dir, BITDEFENDER_API_URL: 'https://a.example', BITDEFENDER_API_KEY: '/etc/hostname' });
    expect(outside.configured && outside.config.apiKey).toBe('/etc/hostname');
  });

  it('normalizeApiUrl rejects paths and credentials', () => {
    expect(normalizeApiUrl('https://h.example/api/v1.0/jsonrpc')).toMatchObject({ ok: false });
    expect(normalizeApiUrl('https://u:p@h.example')).toMatchObject({ ok: false });
    expect(normalizeApiUrl('https://h.example:8443/')).toEqual({ ok: true, value: 'https://h.example:8443' });
  });
});

describe('PublicApiClient', () => {
  it('posts a JSON-RPC 2.0 envelope with Basic base64(key + ":") to /api/v1.0/jsonrpc/<area>', async () => {
    const { c, seen } = client([rpcOk({ enabledApis: ['network', 'general'] })]);
    await expect(c.getApiKeyDetails()).resolves.toEqual({ enabledApis: ['network', 'general'] });
    expect(seen[0].url).toBe('https://cloudgz.gravityzone.bitdefender.com/api/v1.0/jsonrpc/general');
    expect(seen[0].headers.Authorization).toBe(`Basic ${Buffer.from(`${CFG.apiKey}:`).toString('base64')}`);
    expect(rpcOf(seen[0])).toMatchObject({ jsonrpc: '2.0', method: 'getApiKeyDetails', params: {} });
    expect(typeof rpcOf(seen[0]).id).toBe('string');
  });

  it('sends the recursive computers filter, perPage capped at 100, and the details options', async () => {
    const { c, seen } = client([rpcOk({ items: [], total: 0 }), rpcOk({ items: [], total: 0 }), rpcOk({ id: 'x' })]);
    await c.getRecursiveComputers(2, 500);
    await c.getEndpointsList(1, 30, 'parent-1');
    await c.getManagedEndpointDetails('ep-1');
    expect(rpcOf(seen[0])).toMatchObject({ method: 'getNetworkInventoryItems', params: { page: 2, perPage: 100, filters: { type: { computers: true }, depth: { allItemsRecursively: true } } } });
    expect(rpcOf(seen[1])).toMatchObject({ method: 'getEndpointsList', params: { page: 1, perPage: 30, parentId: 'parent-1' } });
    expect(rpcOf(seen[2])).toMatchObject({ method: 'getManagedEndpointDetails', params: { endpointId: 'ep-1', options: { includeLastLoggedUsers: true, includeScanLogs: false } } });
    expect(seen[0].url).toMatch(/\/api\/v1\.0\/jsonrpc\/network$/);
  });

  it('maps 401 / 403 / JSON-RPC errors / non-JSON answers, and never retries 401', async () => {
    const { c, seen } = client([http(401), http(403), rpcError(-32602, 'Invalid params'), { status: 200, headers: {}, bodyText: '<html>SSO</html>' }]);
    const e401 = await c.getEndpointsList(1, 10).catch(e => e);
    expect(e401).toBeInstanceOf(PublicApiError);
    expect(e401).toMatchObject({ status: 401, credentialRejected: true });
    expect(publicApiHint(e401)).toMatch(/wrong, revoked/);
    const e403 = await c.getEndpointsList(1, 10).catch(e => e);
    expect(publicApiHint(e403)).toMatch(/not enabled/);
    const eRpc = await c.getEndpointsList(1, 10).catch(e => e);
    expect(eRpc).toMatchObject({ code: -32602, invalidParams: true });
    expect(eRpc.message).toMatch(/error -32602: Invalid params: invalid parameter/);
    const eHtml = await c.getEndpointsList(1, 10).catch(e => e);
    expect(eHtml.message).toMatch(/non-JSON/);
    expect(seen).toHaveLength(4);
  });

  it('retries 429 (Retry-After honoured) and 5xx with backoff, then succeeds', async () => {
    const { c, seen, sleeps } = client([http(429, { 'retry-after': '3' }), http(503), rpcOk({ items: [], total: 0 })]);
    await expect(c.getEndpointsList(1, 10)).resolves.toMatchObject({ total: 0 });
    expect(seen).toHaveLength(3);
    expect(sleeps).toEqual([3000, 2000]);
  });

  it('gives up after the retry budget on a persistent 429', async () => {
    const { c, seen } = client([http(429), http(429), http(429), http(429), http(429)]);
    await expect(c.getEndpointsList(1, 10)).rejects.toMatchObject({ status: 429 });
    expect(seen).toHaveLength(4);
  });

  it('spaces requests (≤ 10/s per key)', async () => {
    let now = 1000;
    const sleeps: number[] = [];
    const c = new PublicApiClient(CFG, { env: {}, now: () => now, sleep: async ms => { sleeps.push(ms); now += ms; }, transport: async () => rpcOk({}) });
    await c.getApiKeyDetails();
    await c.getApiKeyDetails();
    await c.getApiKeyDetails();
    expect(sleeps).toEqual([100, 100]);
  });

  it('tunnels through the proxy unless NO_PROXY exempts the API host', async () => {
    const proxied = client([rpcOk({})], { HTTPS_PROXY: 'http://proxy.example:8080', NO_PROXY: '.corp.example' });
    await proxied.c.getApiKeyDetails();
    expect(proxied.seen[0].proxy).toBe('http://proxy.example:8080');
    const c2 = new PublicApiClient({ ...CFG, baseUrl: 'https://console.corp.example' }, { env: { HTTPS_PROXY: 'http://proxy.example:8080', NO_PROXY: '.corp.example' }, minIntervalMs: 0, transport: async req => { expect(req.proxy).toBeNull(); return rpcOk({}); } });
    await c2.getApiKeyDetails();
  });

  it('a transport error is transient (retried) and keeps its message', async () => {
    const { c, seen } = client([new Error('ECONNRESET'), rpcOk({ ok: 1 })]);
    // getApiKeyDetails is a single attempt (it is the diagnosis call)
    await expect(c.getApiKeyDetails()).rejects.toMatchObject({ status: 0, transient: true, message: expect.stringMatching(/ECONNRESET/) });
    expect(seen).toHaveLength(1);
    const r = client([new Error('ECONNRESET'), rpcOk({ total: 0, items: [] })]);
    await expect(r.c.getEndpointsList(1, 1)).resolves.toMatchObject({ total: 0 });
    expect(r.seen).toHaveLength(2);
  });
});
