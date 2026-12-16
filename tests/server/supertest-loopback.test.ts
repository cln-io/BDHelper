/** jest.setup.js binds supertest's auto-started server to 127.0.0.1 (macOS ephemeral-port clash with other local listeners). */
import express from 'express';
import request from 'supertest';

describe('supertest loopback binding (jest.setup.js)', () => {
  it('serves the app under test on 127.0.0.1 and fills the real port in before sending', async () => {
    let seen: { address?: string; port?: number } = {};
    const app = express().get('/ping', (req, res) => {
      seen = { address: req.socket.localAddress, port: req.socket.localPort };
      res.json({ host: 'app-under-test' });
    });
    const t = request(app).get('/ping');
    const res = await t.expect(200);
    expect(res.body).toEqual({ host: 'app-under-test' });
    expect(seen.address?.replace(/^::ffff:/, '')).toBe('127.0.0.1');
    expect(seen.port).toBeGreaterThan(0);
    expect((t as unknown as { url: string }).url).toContain(`127.0.0.1:${seen.port}`);
  });

  it('works when the request is sent after the server is already listening', async () => {
    const app = express().get('/late', (_req, res) => { res.send('ok'); });
    const t = request(app).get('/late');
    await new Promise(r => setTimeout(r, 20));
    await t.expect(200, 'ok');
  });
});
