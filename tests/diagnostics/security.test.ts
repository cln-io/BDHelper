import cors from 'cors';
import express from 'express';
import request from 'supertest';
import { registerDiagnosticsRoutes } from '../../src/diagnostics/routes.js';
import type { DiagnosticsOptions } from '../../src/diagnostics/routes.js';
import { isReadOnlyRpc, isRefusedRpc, RateLimiter, tokenMatches } from '../../src/diagnostics/security.js';
import type { Transport } from '../../src/diagnostics/transport.js';

const TOKEN = 'tok-0123456789abcdef';
const transport: Transport = async () => ({ status: 200, headers: {}, bodyText: JSON.stringify({ type: 'rpc', tid: 1, result: { ok: true } }) });
const client = {
  getBaseUrl: () => 'https://console.example.test',
  getSessionCookies: () => ({ PHPSESSID: 'sessvalue123' }),
  getSessionInfo: () => ({ csrfToken: 'x'.repeat(40) }),
  isAuthenticated: () => true,
};
const rpcBody = { service: 'CCORE', kind: 'model', action: 'ProtectedEntitiesEPS', method: 'getRoot', data: {} };

function makeApp(opts: Partial<DiagnosticsOptions> = {}) {
  const app = express();
  // Reflective global CORS like the real server: must NOT leak onto /api/diagnose.
  app.use(cors({ origin: true, credentials: true }));
  app.use(express.json());
  registerDiagnosticsRoutes(app, client, { allowed: true, transport, token: TOKEN, rateLimit: { max: 1000, windowMs: 60000 }, ...opts });
  app.get('/api/other', (_req, res) => {
    res.json({ ok: true });
  });
  return app;
}

describe('diagnostics hardening', () => {
  const savedToken = process.env.DIAGNOSE_TOKEN;
  afterEach(() => {
    if (savedToken === undefined) delete process.env.DIAGNOSE_TOKEN;
    else process.env.DIAGNOSE_TOKEN = savedToken;
  });

  it('tokenMatches is exact', () => {
    expect(tokenMatches(TOKEN, TOKEN)).toBe(true);
    expect(tokenMatches(`${TOKEN}x`, TOKEN)).toBe(false);
    expect(tokenMatches(undefined, TOKEN)).toBe(false);
    expect(tokenMatches('', '')).toBe(false);
  });

  it('GET /, POST /rpc and /ws return 403 with a hint when DIAGNOSE_TOKEN is unset', async () => {
    delete process.env.DIAGNOSE_TOKEN;
    const app = makeApp({ token: undefined });
    for (const p of ['/api/diagnose/rpc', '/api/diagnose/ws']) {
      const res = await request(app).post(p).set('X-Diagnose-Token', 'anything').send(rpcBody);
      expect(res.status).toBe(403);
      expect(res.body.hint).toMatch(/DIAGNOSE_TOKEN/);
    }
  });

  it('rejects a missing or wrong token and accepts the right one', async () => {
    const app = makeApp();
    expect((await request(app).post('/api/diagnose/rpc').send(rpcBody)).status).toBe(403);
    expect((await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', 'wrong').send(rpcBody)).status).toBe(403);
    expect((await request(app).post('/api/diagnose/ws').set('X-Diagnose-Token', 'wrong').send({ authOnly: true })).status).toBe(403);
    const ok = await request(app).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send(rpcBody);
    expect(ok.status).toBe(200);
    expect(ok.body.success).toBe(true);
  });

  it('only GET /har-expectations needs no token', async () => {
    const app = makeApp({ token: undefined });
    expect((await request(app).get('/api/diagnose/har-expectations')).status).toBe(200);
    expect((await request(app).get('/api/diagnose?shell=true')).status).toBe(403);
  });

  it('restricts /rpc to the read-only allowlist unless write RPCs are enabled', async () => {
    expect(isReadOnlyRpc('QuarantineEndpoints', 'readRecords')).toBe(true);
    expect(isReadOnlyRpc('Anything', 'getIncidentsEntities')).toBe(true);
    expect(isReadOnlyRpc('SecurityManager', 'getUserInfo')).toBe(true);
    expect(isReadOnlyRpc('QuarantineEndpoints', 'retrieveQuarantineFile')).toBe(false);
    expect(isReadOnlyRpc('SecurityManager', 'getProductInfoX')).toBe(false);
    const write = { ...rpcBody, action: 'QuarantineEndpoints', method: 'retrieveQuarantineFile' };
    const denied = await request(makeApp({ allowWriteRpc: false })).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send(write);
    expect(denied.status).toBe(403);
    expect(denied.body.hint).toMatch(/DIAGNOSE_ALLOW_WRITE_RPC=true/);
    const allowed = await request(makeApp({ allowWriteRpc: true })).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN).send(write);
    expect(allowed.status).toBe(200);
  });

  it('allows the custom detection rule and alert reads, and refuses the rule writes even with write RPCs enabled', async () => {
    for (const [a, m] of [['DetectionRules', 'readRecords'], ['DetectionRules', 'getDetails'], ['DetectionRules', 'getQuery'],
      ['DetectionRules', 'getIncidentsGridFilterData'], ['EdrEvents', 'readRecordsByIncidentIds'], ['EdrEvents', 'getEventDetails']]) {
      expect(isReadOnlyRpc(a, m)).toBe(true);
    }
    for (const m of ['createRecords', 'updateRecords', 'removeRecords', 'startScan']) {
      expect(isReadOnlyRpc('DetectionRules', m)).toBe(false);
      expect(isRefusedRpc('DetectionRules', m)).toBe(true);
      const res = await request(makeApp({ allowWriteRpc: true })).post('/api/diagnose/rpc').set('X-Diagnose-Token', TOKEN)
        .send({ ...rpcBody, action: 'DetectionRules', method: m });
      expect(res.status).toBe(403);
      expect(res.body.error).toMatch(/refused/);
      expect(res.body.allowlist.refused).toContain(`DetectionRules.${m}`);
    }
  });

  it('never sends CORS headers on /api/diagnose, including preflight, while other routes keep global CORS', async () => {
    const app = makeApp();
    const origin = 'https://evil.example';
    const get = await request(app).get('/api/diagnose/har-expectations').set('Origin', origin);
    expect(get.status).toBe(200);
    expect(get.headers['access-control-allow-origin']).toBeUndefined();
    expect(get.headers['access-control-allow-credentials']).toBeUndefined();
    const pre = await request(app).options('/api/diagnose/rpc').set('Origin', origin).set('Access-Control-Request-Method', 'POST');
    expect(pre.headers['access-control-allow-origin']).toBeUndefined();
    expect(pre.headers['access-control-allow-methods']).toBeUndefined();
    const denied = await request(app).post('/api/diagnose/rpc').set('Origin', origin).send(rpcBody);
    expect(denied.headers['access-control-allow-origin']).toBeUndefined();
    const other = await request(app).get('/api/other').set('Origin', origin);
    expect(other.headers['access-control-allow-origin']).toBe(origin);
  });

  it('rate-limits /api/diagnose per IP with 429 + Retry-After', async () => {
    const app = makeApp({ rateLimit: { max: 3, windowMs: 60000 } });
    for (let i = 0; i < 3; i++) expect((await request(app).get('/api/diagnose/har-expectations')).status).toBe(200);
    const res = await request(app).get('/api/diagnose/har-expectations');
    expect(res.status).toBe(429);
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
    expect((await request(app).get('/api/other')).status).toBe(200);
  });

  it('RateLimiter frees slots after the window', () => {
    let now = 0;
    const rl = new RateLimiter(2, 1000, () => now);
    expect(rl.check('a')).toBe(0);
    expect(rl.check('a')).toBe(0);
    expect(rl.check('a')).toBeGreaterThan(0);
    expect(rl.check('b')).toBe(0);
    now = 1001;
    expect(rl.check('a')).toBe(0);
  });

  it('adds a TLS warning when BITDEFENDER_TLS_INSECURE mode is on', async () => {
    const res = await request(makeApp({ tlsVerify: false, stages: [] })).get('/api/diagnose').set('X-Diagnose-Token', TOKEN);
    expect(res.body.warnings).toEqual(['TLS verification disabled']);
    expect(res.body.env.tlsVerify).toBe(false);
    const safe = await request(makeApp({ tlsVerify: true, stages: [] })).get('/api/diagnose').set('X-Diagnose-Token', TOKEN);
    expect(safe.body.warnings).toBeUndefined();
  });
});
