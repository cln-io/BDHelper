/**
 * /setup wiring and API: admin gate, rate limit, body limit, no-store, redaction of the current config.
 */
import express from 'express';
import request from 'supertest';
import { registerSetup } from '../../src/setup/index.js';
import { createSetupApiRouter, type SetupApiOptions } from '../../src/setup/routes.js';
import { describeVariables } from '../../src/setup/current.js';
import { CSP } from '../../src/dashboard/index.js';
import { consoleTransport, CSRF, mockFactory, MockClient, netDeps, PASSWORD, SEED, SESS } from './helpers.js';

const ENV: NodeJS.ProcessEnv = {
  BITDEFENDER_BASE_URL: 'https://console.example.test',
  BITDEFENDER_USERNAME: 'svc-user',
  BITDEFENDER_PASSWORD: Buffer.from(PASSWORD).toString('base64'),
  BITDEFENDER_MFA_SEED: SEED,
  DIAGNOSE_TOKEN: 'diag-token-value-1234',
  DOWNLOAD_ARCHIVE_PASSWORD: 'infected',
  DASHBOARD_ADMIN_GROUP: 'edr-admins',
  DASHBOARD_CUSTOM_THING: 'xyz-custom',
};

function appWith(opts: SetupApiOptions = {}): express.Express {
  const app = express();
  app.use('/setup/api', createSetupApiRouter({ env: ENV, clientFactory: mockFactory('ok_2fa'), transport: consoleTransport(), diagDeps: netDeps({ env: ENV }), ...opts }));
  return app;
}

const body = { baseUrl: 'https://console.example.test', username: 'svc@example.test', password: PASSWORD, passwordIsBase64: false, mfaSeed: SEED };

let savedAdmin: string | undefined;
beforeAll(() => {
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  savedAdmin = process.env.DASHBOARD_ADMIN_GROUP;
  process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
});
afterAll(() => {
  if (savedAdmin === undefined) delete process.env.DASHBOARD_ADMIN_GROUP;
  else process.env.DASHBOARD_ADMIN_GROUP = savedAdmin;
  jest.restoreAllMocks();
});

describe('GET /setup/api/current', () => {
  it('lists variables with set/source/length and never their values', async () => {
    const app = appWith({ console: { probeSession: async () => 'ok', isAuthenticated: () => true } });
    const res = await request(app).get('/setup/api/current');
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const byName = Object.fromEntries((res.body.variables as Array<{ name: string }>).map(v => [v.name, v]));
    expect(byName.BITDEFENDER_PASSWORD).toEqual({ name: 'BITDEFENDER_PASSWORD', set: true, source: 'env', length: ENV.BITDEFENDER_PASSWORD!.length });
    expect(byName.BITDEFENDER_WS_URL).toEqual({ name: 'BITDEFENDER_WS_URL', set: false, source: 'unset', length: 0 });
    expect(byName.DASHBOARD_CUSTOM_THING).toMatchObject({ set: true, source: 'env' });
    expect(res.body.session).toMatchObject({ state: 'ok' });
    expect(res.body.baseUrlHost).toBe('console.example.test');
    for (const [k, v] of Object.entries(ENV)) {
      if (k === 'BITDEFENDER_BASE_URL' || k === 'DASHBOARD_ADMIN_GROUP') continue;
      expect(res.text).not.toContain(v as string);
    }
    expect(res.text).not.toContain(PASSWORD);
  });

  it('reports values filled from /run/secrets as source file', () => {
    const vars = describeVariables({ BITDEFENDER_MFA_SEED: SEED }, new Set(['BITDEFENDER_MFA_SEED']));
    expect(vars.find(v => v.name === 'BITDEFENDER_MFA_SEED')).toMatchObject({ set: true, source: 'file', length: SEED.length, redacted: `<len=${SEED.length}>` });
  });
});

describe('admin gate', () => {
  it('allows direct access (no Authentik headers) and admins, rejects other users', async () => {
    const app = appWith();
    expect((await request(app).get('/setup/api/current')).status).toBe(200);
    const admin = await request(app).get('/setup/api/current').set('X-Authentik-Username', 'alice').set('X-Authentik-Groups', 'staff|edr-admins');
    expect(admin.status).toBe(200);
    const user = await request(app).post('/setup/api/totp').set('X-Authentik-Username', 'bob').set('X-Authentik-Groups', 'staff').send({ seed: SEED });
    expect(user.status).toBe(403);
    expect(user.text).not.toContain('"code"');
    const v = await request(app).post('/setup/api/validate').set('X-Authentik-Username', 'bob').set('X-Authentik-Groups', 'staff').send(body);
    expect(v.status).toBe(403);
  });

  it('rejects cross-site requests', async () => {
    const res = await request(appWith()).post('/setup/api/totp').set('Sec-Fetch-Site', 'cross-site').send({ seed: SEED });
    expect(res.status).toBe(403);
  });
});

describe('POST /setup/api/validate', () => {
  it('runs the staged flow with a throwaway client and does not echo secrets', async () => {
    const created: MockClient[] = [];
    const app = appWith({ clientFactory: mockFactory('ok_2fa', created) });
    const res = await request(app).post('/setup/api/validate?ws=false').send(body);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body.summary.ok).toBe(true);
    expect(res.body.verdict).toBe('healthy');
    expect(res.body.steps.map((s: { key: string }) => s.key)).toEqual(['config', 'dns', 'tcp', 'tls', 'http', 'sso', 'auth', 'probe', 'ws']);
    expect(res.body.stages).toHaveLength(9);
    for (const s of res.body.stages) expect(Object.keys(s).sort()).toEqual(['expected', 'hint', 'id', 'ms', 'observed', 'status', 'title']);
    expect(res.text).not.toContain(PASSWORD);
    expect(res.text).not.toContain(SEED);
    expect(created[0].disposed).toBe(true);
  });

  it('decodes a base64 password and rejects invalid fields with per-field messages', async () => {
    const created: MockClient[] = [];
    const app = appWith({ clientFactory: mockFactory('ok_2fa', created) });
    const ok = await request(app).post('/setup/api/validate?ws=false').send({ ...body, password: Buffer.from(PASSWORD).toString('base64'), passwordIsBase64: true });
    expect(ok.status).toBe(200);
    expect(created[0].config.password).toBe(PASSWORD);
    const bad = await request(app).post('/setup/api/validate').send({ baseUrl: 'http://console.example.test/path', password: '%%%', passwordIsBase64: true, mfaSeed: 'abc' });
    expect(bad.status).toBe(400);
    expect(Object.keys(bad.body.fields).sort()).toEqual(['baseUrl', 'mfaSeed', 'password', 'username']);
    expect(bad.text).not.toContain('%%%');
  });

  it('rate-limits validation runs to 5 per minute per IP', async () => {
    const app = appWith({ clientFactory: mockFactory('bad_password') });
    for (let i = 0; i < 5; i++) expect((await request(app).post('/setup/api/validate?ws=false').send(body)).status).toBe(200);
    const sixth = await request(app).post('/setup/api/validate?ws=false').send(body);
    expect(sixth.status).toBe(429);
    expect(sixth.headers['retry-after']).toBeDefined();
    // validate-current shares the budget
    expect((await request(app).post('/setup/api/validate-current').send({})).status).toBe(429);
    // the seed check has its own, larger budget
    expect((await request(app).post('/setup/api/totp').send({ seed: SEED })).status).toBe(200);
  });

  it('rejects bodies over 8 KB without echoing them', async () => {
    const res = await request(appWith()).post('/setup/api/validate').send({ ...body, password: 'x'.repeat(9000) });
    expect(res.status).toBe(413);
    expect(res.text).not.toContain('xxxx');
  });
});

describe('POST /setup/api/validate-current', () => {
  it('validates with the process environment (password base64-decoded, values stay server-side)', async () => {
    const created: MockClient[] = [];
    const res = await request(appWith({ clientFactory: mockFactory('ok_2fa', created) })).post('/setup/api/validate-current?ws=false').send({});
    expect(res.status).toBe(200);
    expect(res.body.summary.ok).toBe(true);
    expect(res.body.warnings).toEqual([]);
    expect(created[0].config).toMatchObject({ baseUrl: 'https://console.example.test', username: 'svc-user', password: PASSWORD, mfaSeed: SEED });
    expect(res.text).not.toContain(PASSWORD);
    expect(res.text).not.toContain(ENV.BITDEFENDER_PASSWORD as string);
  });

  it('names missing variables', async () => {
    const res = await request(appWith({ env: { BITDEFENDER_BASE_URL: 'https://console.example.test' } })).post('/setup/api/validate-current').send({});
    expect(res.status).toBe(400);
    expect(res.body.missing).toEqual(['BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED']);
  });
});

describe('registerSetup', () => {
  it('serves the page with the dashboard CSP, admin-only nav assets and no inline script/style', async () => {
    const app = express();
    registerSetup(app, { env: ENV });
    const page = await request(app).get('/setup/');
    expect(page.status).toBe(200);
    expect(page.headers['content-security-policy']).toBe(CSP);
    expect(page.text).not.toMatch(/<script>/);
    expect(page.text).not.toMatch(/\sstyle=/);
    expect(page.text).not.toMatch(/\son[a-z]+=/);
    for (const id of ['password', 'mfaSeed']) expect(page.text).toMatch(new RegExp(`id="${id}"[^>]*autocomplete="off"`));
    for (const asset of ['/dashboard/theme.css', '/dashboard/components/edr-navbar.js', '/setup/setup.js', '/setup/setup.css']) expect(page.text).toContain(asset);
    expect((await request(app).get('/setup/setup.js')).status).toBe(200);
    const api = await request(app).get('/setup/api/current');
    expect(api.status).toBe(200);
    expect(api.headers['content-security-policy']).toBe(CSP);
  });
});

describe('connectivity, state and bundle', () => {
  const SECRETS = [PASSWORD, Buffer.from(PASSWORD).toString('base64'), SEED, CSRF, SESS, '123456', ENV.DIAGNOSE_TOKEN as string, 'infected'];
  const clean = (text: string) => { for (const s of SECRETS) expect(text).not.toContain(s); };

  it('GET /connectivity runs the chain with the running configuration (JSON)', async () => {
    const created: MockClient[] = [];
    const res = await request(appWith({ clientFactory: mockFactory('ok_2fa', created) })).get('/setup/api/connectivity?ws=false');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ source: 'running', verdict: 'healthy' });
    expect(res.body.state).toMatchObject({ findings: expect.any(Array) });
    expect(created[0].config).toMatchObject({ username: 'svc-user', password: PASSWORD });
    clean(res.text);
  });

  it('streams plan → step×9 → state → report over SSE', async () => {
    const res = await request(appWith()).get('/setup/api/connectivity?ws=false&stream=1').buffer(true).parse((r, cb) => {
      let data = '';
      r.on('data', (c: Buffer) => { data += c.toString(); });
      r.on('end', () => cb(null, data));
    });
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/event-stream/);
    const events = [...String(res.body).matchAll(/^event: (\w+)$/gm)].map(m => m[1]);
    expect(events).toEqual(['plan', ...Array(9).fill('step'), 'state', 'report']);
    const report = JSON.parse(/event: report\ndata: (.*)\n/.exec(String(res.body))![1]);
    expect(report.verdict).toBe('healthy');
    clean(String(res.body));
  });

  it('POST /connectivity uses the form values and validates fields', async () => {
    const created: MockClient[] = [];
    const app = appWith({ clientFactory: mockFactory('bad_totp', created) });
    const res = await request(app).post('/setup/api/connectivity?ws=false').send(body);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ source: 'form', verdict: 'failed', likelyCause: { step: 'auth' } });
    expect(created[0].config.username).toBe('svc@example.test');
    clean(res.text);
    const bad = await request(app).post('/setup/api/connectivity').send({ ...body, endpointId: 'not a host name!' });
    expect(bad.status).toBe(400);
    expect(Object.keys(bad.body.fields)).toEqual(['endpointId']);
  });

  it('passes the plaintext toggle through to the throwaway client', async () => {
    const created: MockClient[] = [];
    const res = await request(appWith({ clientFactory: mockFactory('ok_2fa', created) })).post('/setup/api/validate?ws=false').send({ ...body, plaintextLogin: true });
    expect(res.status).toBe(200);
    expect(created[0].config.plaintextLogin).toBe(true);
    expect(res.body.steps.find((s: { key: string }) => s.key === 'auth').evidence.loginMode).toBe('plaintext');
  });

  it('unconfigured: not_configured with the missing keys named', async () => {
    const res = await request(appWith({ env: { BITDEFENDER_BASE_URL: 'https://console.example.test' } })).get('/setup/api/connectivity');
    expect(res.status).toBe(200);
    expect(res.body.verdict).toBe('not_configured');
    expect(res.body.steps[0].detail).toBe('not configured: set BITDEFENDER_USERNAME, BITDEFENDER_PASSWORD, BITDEFENDER_MFA_SEED');
  });

  it('GET /state answers the state report', async () => {
    const res = await request(appWith()).get('/setup/api/state');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ headline: expect.any(String), severity: expect.any(String), findings: expect.any(Array), timeline: expect.any(Array) });
  });

  it('GET /bundle is fully redacted', async () => {
    const res = await request(appWith({
      bundle: {
        dashboardStatus: async () => ({ download: { archivePassword: 'infected' }, note: `token ${ENV.DIAGNOSE_TOKEN}` }),
        queueStats: async () => ({ files: { pendingJobs: 0 } }),
      },
    })).get('/setup/api/bundle?ws=false');
    expect(res.status).toBe(200);
    expect(Object.keys(res.body)).toEqual(expect.arrayContaining(['generatedAt', 'version', 'report', 'state', 'current', 'inventoryStatus', 'queueStats', 'dashboardStatus']));
    expect(res.body.report.verdict).toBe('healthy');
    expect(res.body.current.variables.length).toBeGreaterThan(5);
    clean(res.text);
    expect(res.text).not.toContain('Correct-Horse');
  });
});
