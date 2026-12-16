import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server';

describe('boot without console credentials', () => {
  const saved: Record<string, string | undefined> = {};
  const KEYS = ['BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED'];
  let server: EDRAPIServer;
  let app: any;

  beforeAll(() => {
    for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
    process.env.NODE_ENV = 'test';
    server = new EDRAPIServer();
    app = (server as any).app;
  });
  afterAll(async () => {
    await server.stop();
    for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });

  it('constructs instead of throwing, and serves /health and /setup/', async () => {
    expect((await request(app).get('/health')).status).toBe(200);
    expect((await request(app).get('/setup/')).status).toBe(200);
    expect((await request(app).get('/dashboard/')).status).toBe(200);
  });

  it('answers console-backed API routes with 503 and no pointer to the setup page', async () => {
    const res = await request(app).get('/api/devices');
    expect(res.status).toBe(503);
    expect(res.body.setup).toBeUndefined();
    expect(JSON.stringify(res.body)).not.toContain('/setup');
    expect(res.body.missing).toEqual(KEYS);
  });

  it('reports the state in the setup and status APIs', async () => {
    const cur = await request(app).get('/setup/api/current');
    expect(cur.status).toBe(200);
    expect(cur.body.variables.filter((v: any) => KEYS.includes(v.name)).every((v: any) => v.set === false)).toBe(true);
    const st = await request(app).get('/dashboard/api/status');
    expect(st.status).toBe(200);
    expect(st.body.console.configured).toBe(false);
  });

  it('the connectivity chain says not_configured and names the missing keys; /api/diagnose/connectivity is not a 503', async () => {
    const res = await request(app).get('/setup/api/connectivity');
    expect(res.status).toBe(200);
    expect(res.body.verdict).toBe('not_configured');
    expect(res.body.steps[0]).toMatchObject({ key: 'config', status: 'fail' });
    for (const k of KEYS) expect(res.body.steps[0].detail).toContain(k);
    const st = await request(app).get('/setup/api/state');
    expect(st.body.likelyCause.code).toBe('console_not_configured');
    expect((await request(app).get('/api/diagnose/connectivity')).status).not.toBe(503);
  });
});
