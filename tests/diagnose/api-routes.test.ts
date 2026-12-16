/** GET /api/diagnose/connectivity and /state: token-gated, same runner and state builder as /setup. */
import express from 'express';
import request from 'supertest';
import { registerDiagnosticsRoutes } from '../../src/diagnostics/routes.js';
import { createDiagnoseService } from '../../src/diagnose/service.js';
import { consoleTransport, mockFactory, netDeps, PASSWORD, SEED } from '../setup/helpers.js';

const TOKEN = 'diag-token-0123456789';
const ENV = {
  BITDEFENDER_BASE_URL: 'https://console.example.test', BITDEFENDER_USERNAME: 'svc', BITDEFENDER_PASSWORD: Buffer.from(PASSWORD).toString('base64'), BITDEFENDER_MFA_SEED: SEED,
};

function app(env: NodeJS.ProcessEnv = ENV): express.Express {
  const a = express();
  const diagnose = createDiagnoseService({ env, deps: netDeps({ env, transport: consoleTransport(), clientFactory: mockFactory('ok_2fa') }), state: { console: { isConfigured: () => true } } });
  registerDiagnosticsRoutes(a, {}, { allowed: true, token: TOKEN, diagnose, rateLimit: { max: 100, windowMs: 60_000 } });
  return a;
}

beforeAll(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterAll(() => jest.restoreAllMocks());

describe('/api/diagnose connectivity + state', () => {
  it('requires the token', async () => {
    expect((await request(app()).get('/api/diagnose/connectivity')).status).toBe(403);
    expect((await request(app()).get('/api/diagnose/state')).status).toBe(403);
  });

  it('runs the chain and returns the report without secrets', async () => {
    const res = await request(app()).get('/api/diagnose/connectivity?ws=false').set('X-Diagnose-Token', TOKEN);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ verdict: 'healthy', source: 'running' });
    expect(res.text).not.toContain(PASSWORD);
    expect(res.text).not.toContain(SEED);
  });

  it('reports not_configured when credentials are missing', async () => {
    const res = await request(app({ BITDEFENDER_BASE_URL: 'https://console.example.test' })).get('/api/diagnose/connectivity').set('X-Diagnose-Token', TOKEN);
    expect(res.body.verdict).toBe('not_configured');
  });

  it('serves the state report', async () => {
    const res = await request(app()).get('/api/diagnose/state').set('X-Diagnose-Token', TOKEN);
    expect(res.status).toBe(200);
    expect(res.body.findings).toEqual(expect.any(Array));
  });
});
