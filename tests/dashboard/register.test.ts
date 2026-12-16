/**
 * registerDashboard wiring: static UI, security headers, API no-store.
 */
import express from 'express';
import request from 'supertest';
import { registerDashboard, CSP } from '../../src/dashboard/index.js';
import { resolveTheme } from '../../src/dashboard/theme.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';
import { writeActionSettings } from '../../src/mcp/config.js';

const port: FileQueuePort = {
  submit: async () => ({ jobId: 'j' }),
  get: async () => null,
  cancel: async () => false,
  content: async () => null,
};

describe('registerDashboard', () => {
  it.each([[false], [true]])('GET /me reports features.writeActions = %s from the write-action settings', async enabled => {
    const app = express();
    const handle = registerDashboard(app, {
      port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
      actions: { settings: writeActionSettings({ MCP_WRITE_ACTIONS_ENABLED: enabled ? 'true' : 'false' }) },
    });
    await handle.ready;
    try {
      const me = await request(app).get('/dashboard/api/me');
      expect(me.body.features).toEqual({ writeActions: enabled });
    } finally {
      await handle.stop();
    }
  });

  it('serves the UI with a strict CSP and the API with no-store', async () => {
    const app = express();
    const handle = registerDashboard(app, {
      port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
    });
    await handle.ready;
    const page = await request(app).get('/dashboard/');
    expect(page.status).toBe(200);
    expect(page.text).toContain('<script src="/dashboard/app.js" defer></script>');
    expect(page.text).not.toMatch(/<script>/);
    expect(page.text).not.toMatch(/\sstyle=/);
    for (const id of ['status-page', 'status-cards', 'status-active', 'status-recent', 'status-pause']) {
      expect(page.text).toContain(`id="${id}"`);
    }
    expect(page.headers['content-security-policy']).toBe(CSP);
    expect(CSP).toContain("default-src 'self'");
    expect(page.headers['x-content-type-options']).toBe('nosniff');

    const js = await request(app).get('/dashboard/app.js');
    expect(js.status).toBe(200);

    for (const [asset, type] of [
      ['vendor/bootstrap.css', /text\/css/],
      ['vendor/lucide-icons.css', /text\/css/],
      ['vendor/bootstrap.bundle.js', /javascript/],
      ['components/edr-navbar.js', /javascript/],
      ['vendor/fonts/fonts.css', /text\/css/],
      ['theme.css', /text\/css/],
    ] as const) {
      expect(page.text).toContain(asset);
      const res = await request(app).get(`/dashboard/${asset}`);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toMatch(type);
    }

    for (const [font, type] of [
      ['vendor/fonts/IBMPlexSans-Regular.woff2', 'font/woff2'],
      ['vendor/fonts/Montserrat-SemiBold.ttf', 'font/ttf'],
    ] as const) {
      const res = await request(app).get(`/dashboard/${font}`);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe(type);
      // Long-lived cache: a per-load revalidation made the navbar reflow on font swap
      expect(res.headers['cache-control']).toBe('public, max-age=2592000');
    }
    expect((await request(app).get('/dashboard/vendor/fonts/fonts.css')).headers['cache-control']).toBe('no-cache');
    expect(js.headers['cache-control']).toBe('no-cache');
    expect(page.text.indexOf('href="/dashboard/theme.css"')).toBeGreaterThan(page.text.indexOf('href="/dashboard/style.css"'));

    const me = await request(app).get('/dashboard/api/me');
    expect(me.status).toBe(200);
    expect(me.headers['cache-control']).toBe('no-store');
    const status = await request(app).get('/dashboard/api/status');
    expect(status.status).toBe(200);
    expect(status.body).toHaveProperty('queue');
    await handle.stop();
  });

  describe('view paths (History API deep links)', () => {
    const id = '3f1c2a9e-1b2c-4d5e-8f90-0123456789ab';
    let app: express.Application;
    let handle: ReturnType<typeof registerDashboard>;
    let index: string;
    beforeAll(async () => {
      app = express();
      handle = registerDashboard(app, {
        port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
      });
      await handle.ready;
      index = (await request(app).get('/dashboard/')).text;
    });
    afterAll(() => handle.stop());

    it.each([
      '/dashboard/status', '/dashboard/status/', '/dashboard/status/requests/' + id, '/dashboard/requests/' + id,
      '/dashboard/audit', '/dashboard/hosts', '/dashboard/hosts/PC-0042', '/dashboard/hosts/pc%201.corp.example',
      '/dashboard/hosts/srv-dc01.corp.example.com', '/dashboard/hosts/app.js',
    ])('%s answers the dashboard page with the same headers as /dashboard/', async (p) => {
      const res = await request(app).get(p);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toMatch(/^text\/html/);
      expect(res.text).toBe(index);
      expect(res.headers['content-security-policy']).toBe(CSP);
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('DENY');
      expect(res.headers['referrer-policy']).toBe('no-referrer');
      expect(res.headers['cache-control']).toBe('no-cache');
    });

    it.each([
      '/dashboard/nope', '/dashboard/requests', '/dashboard/requests/', '/dashboard/requests/' + id + '/x',
      '/dashboard/status/requests', '/dashboard/status/x', '/dashboard/hosts/a/b', '/dashboard/requests/bad%20id',
      '/dashboard/app.js/x', '/dashboard/vendor/nope.css',
    ])('%s still answers 404', async (p) => {
      expect((await request(app).get(p)).status).toBe(404);
    });

    it('does not shadow /dashboard/api or the static assets', async () => {
      const me = await request(app).get('/dashboard/api/me');
      expect(me.status).toBe(200);
      expect(me.headers['content-type']).toMatch(/application\/json/);
      const unknownApi = await request(app).get('/dashboard/api/requests/' + id);
      expect(unknownApi.headers['content-type']).toMatch(/application\/json/);
      expect(unknownApi.status).toBe(404);
      for (const [asset, type] of [
        ['app.js', /javascript/], ['inventory.js', /javascript/], ['style.css', /text\/css/], ['theme.css', /text\/css/],
        ['components/edr-navbar.js', /javascript/], ['vendor/bootstrap.css', /text\/css/], ['vendor/fonts/fonts.css', /text\/css/],
      ] as const) {
        const res = await request(app).get('/dashboard/' + asset);
        expect(res.status).toBe(200);
        expect(res.headers['content-type']).toMatch(type);
      }
    });

    it('the page references its assets absolutely, so they load from a deep path; base-uri stays none', async () => {
      const refs = [...index.matchAll(/\s(?:href|src)="([^"]*)"/g)].map(m => m[1]);
      for (const r of refs) expect(r).toMatch(/^(\/dashboard\/|data:)/);
      expect(CSP).toContain("base-uri 'none'");
      expect(index).not.toMatch(/<base\b/);
    });
  });

  describe('theme', () => {
    const saved = process.env.DASHBOARD_THEME;
    afterEach(() => {
      if (saved === undefined) delete process.env.DASHBOARD_THEME;
      else process.env.DASHBOARD_THEME = saved;
    });

    async function themeOf(env?: string, option?: string) {
      if (env === undefined) delete process.env.DASHBOARD_THEME;
      else process.env.DASHBOARD_THEME = env;
      const app = express();
      const handle = registerDashboard(app, {
        port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false, theme: option,
      });
      await handle.ready;
      const css = await request(app).get('/dashboard/theme.css');
      const me = await request(app).get('/dashboard/api/me');
      await handle.stop();
      return { css, me };
    }

    it('defaults to gravityzone', async () => {
      const { css, me } = await themeOf();
      expect(css.status).toBe(200);
      expect(css.headers['content-type']).toMatch(/^text\/css/);
      expect(css.headers['cache-control']).toBe('no-store');
      expect(css.headers['content-security-policy']).toBe(CSP);
      expect(css.text).toContain('DASHBOARD_THEME=gravityzone');
      expect(css.text).toContain('#009ee0');
      expect(me.body.theme).toBe('gravityzone');
    });

    it('serves the brick theme when DASHBOARD_THEME=brick', async () => {
      const { css, me } = await themeOf('brick');
      expect(css.status).toBe(200);
      expect(css.headers['content-type']).toMatch(/^text\/css/);
      expect(css.text).toContain('DASHBOARD_THEME=brick');
      expect(css.text).not.toContain('#009ee0');
      expect(me.body.theme).toBe('brick');
    });

    it('serves gravityzone for DASHBOARD_THEME=gravityzone and unknown values', async () => {
      expect((await themeOf('GravityZone')).css.text).toContain('DASHBOARD_THEME=gravityzone');
      const unknown = await themeOf('../style');
      expect(unknown.css.text).toContain('DASHBOARD_THEME=gravityzone');
      expect(unknown.me.body.theme).toBe('gravityzone');
    });

    it('the theme option overrides the environment', async () => {
      const { css, me } = await themeOf('gravityzone', 'brick');
      expect(css.text).toContain('DASHBOARD_THEME=brick');
      expect(me.body.theme).toBe('brick');
    });

    it('resolveTheme normalises values', () => {
      expect(resolveTheme(undefined)).toBe('gravityzone');
      expect(resolveTheme('')).toBe('gravityzone');
      expect(resolveTheme(' Brick ')).toBe('brick');
      expect(resolveTheme('bogus')).toBe('gravityzone');
    });
  });
});
