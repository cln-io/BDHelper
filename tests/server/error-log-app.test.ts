/**
 * The [http] error line on the real app: every router's error path passes through it
 * (catch-all 404, body parser 400/413, the unconfigured 503, /setup and /dashboard
 * sendJsonQuiet answers), with the query string dropped, the download path fingerprinted
 * and no header-derived group names.
 */
import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server';

describe('[http] error lines on the app', () => {
  const saved: Record<string, string | undefined> = {};
  const KEYS = ['BITDEFENDER_BASE_URL', 'BITDEFENDER_USERNAME', 'BITDEFENDER_PASSWORD', 'BITDEFENDER_MFA_SEED', 'JSON_BODY_LIMIT', 'NODE_ENV'];
  let server: EDRAPIServer;
  let app: any;
  let lines: string[];
  let warnSpy: jest.SpyInstance;
  let errorSpy: jest.SpyInstance;

  beforeAll(() => {
    for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
    process.env.NODE_ENV = 'test';
    process.env.JSON_BODY_LIMIT = '1kb';
    server = new EDRAPIServer();
    app = (server as any).app;
  });
  afterAll(async () => {
    await server.stop();
    for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });
  beforeEach(() => {
    lines = [];
    const push = (...a: unknown[]): void => { lines.push(a.map(String).join(' ')); };
    warnSpy = jest.spyOn(console, 'warn').mockImplementation(push);
    errorSpy = jest.spyOn(console, 'error').mockImplementation(push);
  });
  afterEach(() => { warnSpy.mockRestore(); errorSpy.mockRestore(); });
  const http = (): string[] => lines.filter(l => l.startsWith('[http] '));

  it('catch-all 404 and the unconfigured 503 (with the missing variable names), query string dropped', async () => {
    await request(app).get('/no-such-route-a?token=abcdef123456');
    await request(app).get('/api/devices?apiKey=zzzz9999');
    expect(http()).toEqual([
      '[http] 404 GET /no-such-route-a: Route not found',
      expect.stringMatching(/^\[http\] 503 GET \/api\/devices: Console not configured: set BITDEFENDER_BASE_URL.* \[missing: BITDEFENDER_BASE_URL, BITDEFENDER_USERNAME, BITDEFENDER_PASSWORD, BITDEFENDER_MFA_SEED\]$/),
    ]);
    expect(lines.join('\n')).not.toMatch(/abcdef123456|zzzz9999/);
  });

  it('body parser errors: malformed JSON (400 with the parse error) and a body over the limit (413, JSON, no HTML)', async () => {
    await request(app).post('/api/queue/files').set('Content-Type', 'application/json').send('{"a":');
    const big = await request(app).post('/api/queue/files').set('Content-Type', 'application/json').send(JSON.stringify({ x: 'y'.repeat(4000) }));
    expect(big.status).toBe(413);
    expect(big.body.error).toBe('request entity too large');
    expect(big.text).not.toMatch(/<html|at .*\.js/i);
    const h = http();
    expect(h[0]).toMatch(/^\[http\] 400 POST \/api\/queue\/files: Invalid JSON in request body: .+ \| hint: /);
    expect(h[1]).toBe('[http] 413 POST /api/queue/files: PayloadTooLargeError: request entity too large (entity.too.large)');
  });

  it('the remote path of a download URL is fingerprinted', async () => {
    await request(app).get('/api/devices/abc/download/C:%5CUsers%5Cjdoe%5Csecret-plan.docx?x=1');
    const h = http();
    expect(h).toHaveLength(1);
    expect(h[0]).toMatch(/^\[http\] 503 GET \/api\/devices\/abc\/download\/<path \d+ chars, sha256:[0-9a-f]{12}>:/);
    expect(h[0]).not.toMatch(/secret-plan|jdoe/);
  });

  it('/setup and /dashboard answers written with sendJsonQuiet get their text, never the user\'s group names', async () => {
    await request(app).get('/setup/api/no-such-thing');
    await request(app).post('/setup/api/apikey')
      .set('X-Authentik-Username', 'bob').set('X-Authentik-Groups', 'topsecret-group-name')
      .set('Content-Type', 'application/json').send('{}');
    await request(app).get('/dashboard/api/no-such-thing').set('X-Authentik-Username', 'bob');
    const h = http();
    expect(h[0]).toBe('[http] 404 GET /setup/api/no-such-thing: Unknown setup route GET /no-such-thing');
    expect(h[1]).toMatch(/^\[http\] 403 POST \/setup\/api\/apikey by bob: Forbidden: /);
    expect(h[2]).toBe('[http] 404 GET /dashboard/api/no-such-thing by bob: Not found');
    expect(lines.join('\n')).not.toContain('topsecret-group-name');
  });
});
