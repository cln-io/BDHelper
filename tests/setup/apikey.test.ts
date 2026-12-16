/**
 * /setup: POST /setup/api/apikey (the api_key step alone: running settings or typed values)
 * and the Public API rows of GET /setup/api/current (set/unset/length, never the key).
 */
import express from 'express';
import request from 'supertest';
import { createSetupApiRouter, type SetupApiOptions } from '../../src/setup/routes.js';
import type { ApiHttpRequest, ApiHttpResponse } from '../../src/inventory/public-api-client.js';
import { http, rpcOf, rpcOk } from '../inventory/public-api-fixtures.js';
import { consoleTransport, mockFactory, netDeps, PASSWORD, SEED } from './helpers.js';

const KEY = 'gz-public-api-key-abcdef0123456789';

const BASE_ENV: NodeJS.ProcessEnv = {
  BITDEFENDER_BASE_URL: 'https://console.example.test',
  BITDEFENDER_USERNAME: 'svc-user',
  BITDEFENDER_PASSWORD: Buffer.from(PASSWORD).toString('base64'),
  BITDEFENDER_MFA_SEED: SEED,
};

function appWith(env: NodeJS.ProcessEnv, answer: (r: ApiHttpRequest) => ApiHttpResponse, seen: ApiHttpRequest[] = [], opts: SetupApiOptions = {}): express.Express {
  const app = express();
  app.use('/setup/api', createSetupApiRouter({
    env, clientFactory: mockFactory('ok_2fa'), transport: consoleTransport(),
    diagDeps: { ...netDeps({ env }), apiTransport: async req => { seen.push(req); return answer(req); } },
    rateLimit: { max: 100, windowMs: 60_000 },
    ...opts,
  }));
  return app;
}

beforeAll(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterAll(() => jest.restoreAllMocks());

describe('POST /setup/api/apikey', () => {
  it('tests the running BITDEFENDER_API_KEY with an empty body', async () => {
    const env = { ...BASE_ENV, BITDEFENDER_API_KEY: KEY };
    const seen: ApiHttpRequest[] = [];
    const res = await request(appWith(env, () => rpcOk({ enabledApis: ['network', 'general'] }), seen)).post('/setup/api/apikey').send({});
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ source: 'running', step: { key: 'api_key', status: 'warn' } });
    // warn: BITDEFENDER_API_URL unset, the console host is used
    expect(res.body.step.hint).toMatch(/BITDEFENDER_API_URL is unset/);
    expect(seen[0].url).toBe('https://console.example.test/api/v1.0/jsonrpc/general');
    expect(rpcOf(seen[0]).method).toBe('getApiKeyDetails');
    expect(res.text).not.toContain(KEY);
  });

  it('tests typed values and never echoes the key; 401 and 403 have their hints', async () => {
    const seen: ApiHttpRequest[] = [];
    let status = 401;
    const app = appWith(BASE_ENV, () => http(status), seen);
    const r401 = await request(app).post('/setup/api/apikey').send({ apiUrl: 'https://cloudgz.gravityzone.bitdefender.com/api', apiKey: KEY });
    expect(r401.status).toBe(200);
    expect(r401.body).toMatchObject({ source: 'form', step: { status: 'fail', evidence: { httpStatus: 401 } } });
    expect(r401.body.step.hint).toMatch(/wrong, revoked or expired/);
    expect(seen[0].url).toBe('https://cloudgz.gravityzone.bitdefender.com/api/v1.0/jsonrpc/general');
    expect(seen[0].headers.Authorization).toBe(`Basic ${Buffer.from(`${KEY}:`).toString('base64')}`);
    expect(r401.text).not.toContain(KEY);
    status = 403;
    const r403 = await request(app).post('/setup/api/apikey').send({ apiKey: KEY });
    expect(r403.body.step).toMatchObject({ status: 'fail', evidence: { httpStatus: 403 } });
    expect(r403.body.step.hint).toMatch(/enable the Network API/);
    expect(seen[1].url).toBe('https://console.example.test/api/v1.0/jsonrpc/general');
  });

  it('400 without a configured key and without a typed one; 400 on a bad URL', async () => {
    const app = appWith(BASE_ENV, () => rpcOk({}));
    const none = await request(app).post('/setup/api/apikey').send({});
    expect(none.status).toBe(400);
    expect(none.body.error).toMatch(/No Public API key is configured/);
    const bad = await request(app).post('/setup/api/apikey').send({ apiKey: KEY, apiUrl: 'http://insecure.example' });
    expect(bad.status).toBe(400);
    expect(bad.body.fields.apiUrl).toMatch(/https/);
  });

  it('POST /connectivity with apiKey adds the api_key step to the form chain', async () => {
    const app = appWith(BASE_ENV, () => rpcOk({ enabledApis: ['network', 'general'] }));
    const res = await request(app).post('/setup/api/connectivity?ws=false').send({
      baseUrl: 'https://console.example.test', username: 'svc@example.test', password: PASSWORD, mfaSeed: SEED, apiKey: KEY,
    });
    expect(res.status).toBe(200);
    expect(res.body.steps.map((s: { key: string }) => s.key)).toEqual(['config', 'dns', 'tcp', 'tls', 'http', 'sso', 'auth', 'probe', 'ws', 'api_key']);
    expect(res.body.steps[9]).toMatchObject({ status: 'warn', evidence: { BITDEFENDER_API_KEY: 'set (form)' } });
    expect(res.text).not.toContain(KEY);
  });
});

describe('GET /setup/api/current: Public API rows', () => {
  it('lists BITDEFENDER_API_URL / _KEY / INVENTORY_SOURCE and the ENRICHER_* aliases in use, never values', async () => {
    const env = { ...BASE_ENV, ENRICHER_BITDEFENDER_API_KEY: KEY, BITDEFENDER_API_URL: 'https://console.example.test' };
    const res = await request(appWith(env, () => rpcOk({}))).get('/setup/api/current');
    expect(res.status).toBe(200);
    const byName = Object.fromEntries((res.body.variables as Array<{ name: string }>).map(v => [v.name, v]));
    expect(byName.BITDEFENDER_API_KEY).toEqual({ name: 'BITDEFENDER_API_KEY', set: false, source: 'unset', length: 0 });
    expect(byName.ENRICHER_BITDEFENDER_API_KEY).toEqual({ name: 'ENRICHER_BITDEFENDER_API_KEY', set: true, source: 'env', length: KEY.length });
    expect(byName.BITDEFENDER_API_URL).toMatchObject({ set: true });
    expect(byName.INVENTORY_SOURCE).toMatchObject({ set: false });
    expect(res.body.publicApi).toMatchObject({ configured: true, host: 'console.example.test', keyVariable: 'ENRICHER_BITDEFENDER_API_KEY', keyLength: KEY.length, inventorySource: 'public-api', inventorySourceMode: 'auto' });
    expect(res.text).not.toContain(KEY);
  });
});
