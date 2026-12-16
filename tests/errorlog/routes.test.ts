/** /dashboard/api/errors (admins) and /dashboard/api/client-errors (any dashboard user). */
import express from 'express';
import request from 'supertest';
import { registerDashboard } from '../../src/dashboard/index';
import { csvCell, parseWhen, pathOnly } from '../../src/errorlog/routes';
import type { FileQueuePort } from '../../src/dashboard/queue-port';
import { makeLog } from './helpers';

const ADMIN = { 'X-Authentik-Username': 'alice', 'X-Authentik-Groups': 'edr-users|edr-admins' };
const USER = { 'X-Authentik-Username': 'bob', 'X-Authentik-Groups': 'edr-users' };

const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };

async function setup(clientRateLimit?: { max: number; windowMs: number }, extra: { clientGlobalRateLimit?: { max: number; windowMs: number }; maxGroups?: number } = {}) {
  const log = await makeLog({ maxSamples: 2, ...(extra.maxGroups ? { maxGroups: extra.maxGroups } : {}) });
  const app = express();
  const spy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
  const h = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
    errorLog: { store: () => log.store, recorder: log.recorder, clientRateLimit, clientGlobalRateLimit: extra.clientGlobalRateLimit } });
  spy.mockRestore();
  await h.ready;
  return { app, ...log, stop: async () => { await h.stop(); await log.store.close(); } };
}

describe('admin error log API', () => {
  const env = { ...process.env };
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { process.env = env; });

  it('is admin only and refuses cross-origin browsers', async () => {
    const { app, stop } = await setup();
    try {
      expect((await request(app).get('/dashboard/api/errors').set(USER)).status).toBe(403);
      expect((await request(app).get('/dashboard/api/errors/export').set(USER)).status).toBe(403);
      expect((await request(app).get('/dashboard/api/errors').set(ADMIN).set('Sec-Fetch-Site', 'cross-site')).status).toBe(403);
      expect((await request(app).get('/dashboard/api/errors').set(ADMIN).set('Origin', 'https://evil.example')).status).toBe(403);
      expect((await request(app).get('/dashboard/api/errors').set(ADMIN)).status).toBe(200);
    } finally {
      await stop();
    }
  });

  it('lists with filters, hides info by default, and pages', async () => {
    const { app, recorder, stop } = await setup();
    try {
      recorder.record({ source: 'http', severity: 'info', status: 404, route: '/x', message: 'Route not found' });
      for (let i = 0; i < 3; i++) recorder.record({ source: 'job', severity: 'error', kind: 'path_missing', message: `missing ${i}` });
      recorder.record({ source: 'mail', severity: 'warn', message: 'relay slow' });
      let r = await request(app).get('/dashboard/api/errors').set(ADMIN);
      expect(r.body.meta).toMatchObject({ total: 2, page: 1 });
      expect(r.body.data[0]).toMatchObject({ id: expect.stringMatching(/^[0-9a-f]{24}$/) });
      expect(r.body.summary).toMatchObject({ groups: 2, occurrences: 4 });
      expect(r.body.limits).toMatchObject({ maxSamples: 2 });
      expect(r.body.filters.severity).toEqual(['error', 'warn']);
      r = await request(app).get('/dashboard/api/errors?severity=all&sort=count&per_page=1&page=2').set(ADMIN);
      expect(r.body.meta).toMatchObject({ total: 3, per_page: 1, total_pages: 3 });
      r = await request(app).get('/dashboard/api/errors?source=mail&since=7d').set(ADMIN);
      expect(r.body.data.map((g: { source: string }) => g.source)).toEqual(['mail']);
      r = await request(app).get('/dashboard/api/errors?min_count=2&q=missing').set(ADMIN);
      expect(r.body.data).toHaveLength(1);
      for (const bad of ['severity=fatal', 'sort=id', 'since=yesterday', 'state=closed', 'source=Bad%20Source']) {
        const b = await request(app).get(`/dashboard/api/errors?${bad}`).set(ADMIN);
        expect([bad, b.status, b.body.code]).toEqual([bad, 400, 'invalid_filter']);
      }
    } finally {
      await stop();
    }
  });

  it('get, acknowledge, resolve with note, reopen, delete, purge', async () => {
    const { app, recorder, stop } = await setup();
    try {
      recorder.record({ source: 'console', severity: 'error', message: 'disk full', context: { a: 1 } });
      recorder.record({ source: 'console', severity: 'error', message: 'other thing' });
      const list = await request(app).get('/dashboard/api/errors').set(ADMIN);
      const id = list.body.data.find((g: { title: string }) => g.title === 'disk full').id;
      const one = await request(app).get(`/dashboard/api/errors/${id}`).set(ADMIN);
      expect(one.body.samples).toEqual([expect.objectContaining({ message: 'disk full', context: { a: 1 }, version: '9.9.9+abc1234' })]);
      expect((await request(app).get('/dashboard/api/errors/0123456789abcdef01234567').set(ADMIN)).status).toBe(404);
      expect((await request(app).get('/dashboard/api/errors/not-an-id').set(ADMIN)).status).toBe(404);
      let p = await request(app).patch(`/dashboard/api/errors/${id}`).set(ADMIN).send({ state: 'acknowledged' });
      expect(p.body).toMatchObject({ state: 'acknowledged', stateBy: 'alice' });
      expect(p.body.samples).toBeUndefined();
      p = await request(app).patch(`/dashboard/api/errors/${id}`).set(ADMIN).send({ state: 'resolved', note: 'fixed in 1.1' });
      expect(p.body).toMatchObject({ state: 'resolved', note: 'fixed in 1.1', resolvedVersion: '9.9.9+abc1234' });
      expect((await request(app).patch(`/dashboard/api/errors/${id}`).set(ADMIN).send({ state: 'gone' })).body.code).toBe('invalid_state');
      expect((await request(app).patch(`/dashboard/api/errors/${id}`).set(ADMIN).send({ state: 'open', note: 'x'.repeat(501) })).status).toBe(400);
      expect((await request(app).patch(`/dashboard/api/errors/${id}`).set(USER).send({ state: 'open' })).status).toBe(403);
      // occurs again: reopened
      recorder.record({ source: 'console', severity: 'error', message: 'disk full' });
      expect((await request(app).get(`/dashboard/api/errors/${id}`).set(ADMIN)).body).toMatchObject({ state: 'open', reopenCount: 1, count: 2 });
      expect((await request(app).delete('/dashboard/api/errors').set(ADMIN)).body.code).toBe('invalid_filter');
      await request(app).patch(`/dashboard/api/errors/${id}`).set(ADMIN).send({ state: 'resolved' });
      const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
      expect((await request(app).delete('/dashboard/api/errors?state=resolved').set(ADMIN)).body).toEqual({ deleted: 1 });
      log.mockRestore();
      const other = (await request(app).get('/dashboard/api/errors').set(ADMIN)).body.data[0].id;
      expect((await request(app).delete(`/dashboard/api/errors/${other}`).set(ADMIN)).body).toEqual({ deleted: true });
      expect((await request(app).delete(`/dashboard/api/errors/${other}`).set(ADMIN)).status).toBe(404);
    } finally {
      await stop();
    }
  });

  it('exports everything as JSON (version range, totals, samples), NDJSON and CSV', async () => {
    const { app, recorder, stop } = await setup();
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      recorder.record({ source: 'http', severity: 'info', status: 404, route: '/x', message: 'Route not found', at: Date.parse('2026-10-01T00:00:00Z') });
      recorder.record({ source: 'console', severity: 'error', message: '=cmd|"/c calc"!A1', at: Date.parse('2026-11-01T00:00:00Z') });
      const j = await request(app).get('/dashboard/api/errors/export').set(ADMIN);
      expect(j.headers['content-disposition']).toMatch(/^attachment; filename="bdhelper-errors-\d{8}T\d{6}Z\.json"$/);
      expect(j.body).toMatchObject({
        format: 'bdhelper-error-log', version: 1, build: { version: '9.9.9+abc1234' },
        range: { firstSeen: '2026-10-01T00:00:00.000Z', lastSeen: '2026-11-01T00:00:00.000Z' },
        versions: { first: '9.9.9+abc1234', last: '9.9.9+abc1234' },
        totals: { groups: 2, occurrences: 2 },
      });
      expect(j.body.groups).toHaveLength(2);
      expect(j.body.groups[0].samples).toHaveLength(1);
      const n = await request(app).get('/dashboard/api/errors/export?format=ndjson&severity=error').set(ADMIN);
      const lines = n.text.trim().split('\n').map(l => JSON.parse(l));
      expect(lines.map(l => l.type)).toEqual(['header', 'group']);
      const c = await request(app).get('/dashboard/api/errors/export?format=csv').set(ADMIN);
      expect(c.headers['content-type']).toMatch(/text\/csv/);
      expect(c.text.split('\r\n')[0]).toMatch(/^id,source,severity,state,count,first_seen,last_seen/);
      expect(c.text).toContain('"\'=cmd|""/c calc""!A1"');
      expect((await request(app).get('/dashboard/api/errors/export?format=xml').set(ADMIN)).status).toBe(400);
    } finally {
      log.mockRestore();
      await stop();
    }
  });

  it('answers 503 while the store is not open', async () => {
    const app = express();
    const spy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const h = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false, errorLog: { store: () => null } });
    spy.mockRestore();
    try {
      const r = await request(app).get('/dashboard/api/errors').set(ADMIN);
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('error_log_unavailable');
      expect(JSON.stringify(r.body)).not.toMatch(/\/setup/);
    } finally {
      await h.stop();
    }
  });
});

describe('client error reports', () => {
  it('records for the header user (never the body), keeps paths only, validates and caps', async () => {
    const { app, store, recorder, stop } = await setup();
    try {
      let r = await request(app).post('/dashboard/api/client-errors').set(USER).send({
        kind: 'error', message: 'TypeError: x is null', stack: 'at f (app.js:1:2)', user: 'mallory', username: 'mallory',
        page: 'https://bdhelper.example/dashboard/requests/123?token=abc#frag', script: '/dashboard/app.js?v=1', line: 10, col: 5,
      });
      expect(r.status).toBe(204);
      r = await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'fetch', message: 'GET /dashboard/api/requests/9 failed: HTTP 500', api: '/dashboard/api/requests/9?x=1', method: 'get', status: 500 });
      expect(r.status).toBe(204);
      expect((await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'evil', message: 'x' })).body.code).toBe('invalid_report');
      expect((await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'error' })).status).toBe(400);
      expect((await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'error', message: 'x'.repeat(9000) })).status).toBe(413);
      expect((await request(app).post('/dashboard/api/client-errors').set(USER).set('Origin', 'https://evil.example').send({ kind: 'error', message: 'x' })).status).toBe(403);
      await recorder.flush();
      const rows = (await store.list({ sources: ['client'] })).rows;
      const page = rows.find(g => g.kind === 'error')!;
      expect(page).toMatchObject({ severity: 'warn', route: '/dashboard/requests/:id' });
      const s = (await store.get(page.id))!.samples[0];
      expect(s.context).toMatchObject({ user: 'bob', page: '/dashboard/requests/123', script: '/dashboard/app.js', line: 10, col: 5 });
      expect(JSON.stringify(s)).not.toMatch(/mallory|token=abc|frag/);
      expect(rows.find(g => g.kind === 'fetch')).toMatchObject({ severity: 'info', route: 'GET /dashboard/api/requests/:id', status: 500 });
    } finally {
      await stop();
    }
  });

  it('is rate limited per user', async () => {
    const { app, stop } = await setup({ max: 2, windowMs: 60_000 });
    try {
      for (let i = 0; i < 2; i++) expect((await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'console', message: `m${i}` })).status).toBe(204);
      const r = await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'console', message: 'm3' });
      expect(r.status).toBe(429);
      expect(r.headers['retry-after']).toMatch(/^\d+$/);
      expect((await request(app).post('/dashboard/api/client-errors').set(ADMIN).send({ kind: 'console', message: 'other user' })).status).toBe(204);
    } finally {
      await stop();
    }
  });
});

describe('client reports cannot crowd out or impersonate server errors', () => {
  it('a flood of unique reports leaves every server-side group intact and the client groups capped', async () => {
    const { app, store, recorder, stop } = await setup({ max: 10_000, windowMs: 60_000 }, { clientGlobalRateLimit: { max: 10_000, windowMs: 60_000 }, maxGroups: 100 });
    try {
      const server = ['http', 'console', 'process', 'job', 'inventory', 'mail', 'login'];
      for (const [i, src] of server.entries()) recorder.record({ source: src, severity: 'error', message: `server failure ${String.fromCharCode(97 + i)}` });
      await recorder.flush();
      // Unique words (no digits) per report, so the hard client normalisation cannot merge them
      const word = (i: number) => Array.from({ length: 4 }, (_, k) => String.fromCharCode(97 + (Math.floor(i / 26 ** k) % 26))).join('');
      for (let i = 0; i < 300; i++) {
        await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'error', message: `crafted ${word(i)} report` });
      }
      await recorder.flush();
      const all = (await store.list({ limit: 200, severities: undefined })).rows;
      for (const src of server) expect(all.filter(g => g.source === src)).toHaveLength(1);
      expect(all.filter(g => g.source === 'client').length).toBe(10); // clientGroupCap(100)
    } finally {
      await stop();
    }
  });

  it('trivially varied messages collapse into one group', async () => {
    const { app, store, recorder, stop } = await setup();
    try {
      for (const m of ["Cannot read 'a1' of x42", "Cannot read 'zz' of y7", 'Cannot read "q" of id9']) {
        await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'error', message: m });
      }
      await recorder.flush();
      const rows = (await store.list({ sources: ['client'] })).rows;
      expect(rows).toHaveLength(1);
      expect(rows[0].count).toBe(3);
    } finally {
      await stop();
    }
  });

  it('the global limit sheds and counts', async () => {
    const { app, stop } = await setup({ max: 100, windowMs: 60_000 }, { clientGlobalRateLimit: { max: 3, windowMs: 60_000 } });
    try {
      const codes: number[] = [];
      for (const who of [USER, ADMIN, USER, ADMIN, { 'X-Authentik-Username': 'carol', 'X-Authentik-Groups': 'edr-users' }]) {
        codes.push((await request(app).post('/dashboard/api/client-errors').set(who).send({ kind: 'console', message: 'm' })).status);
      }
      expect(codes).toEqual([204, 204, 204, 429, 429]);
      const list = await request(app).get('/dashboard/api/errors').set(ADMIN);
      expect(list.body.recorder.shed).toBe(2);
      const exp = await request(app).get('/dashboard/api/errors/export').set(ADMIN);
      expect(exp.body.recorder.shed).toBe(2);
    } finally {
      await stop();
    }
  });

  it('cannot claim another source, severity, user, version or time; wrong field types are refused', async () => {
    const { app, store, recorder, stop } = await setup();
    try {
      const r = await request(app).post('/dashboard/api/client-errors').set(USER).send({
        kind: 'error', message: 'spoof attempt', source: 'process', severity: 'error', user: 'alice', version: '0.0.1', at: '2020-01-01T00:00:00Z', context: { user: 'alice' },
      });
      expect(r.status).toBe(204);
      for (const bad of [{ stack: { a: 1 } }, { page: ['x'] }, { line: '10' }, { status: 'nope' }, { method: 5 }]) {
        const b = await request(app).post('/dashboard/api/client-errors').set(USER).send({ kind: 'error', message: 'x', ...bad });
        expect([JSON.stringify(bad), b.status, b.body.code]).toEqual([JSON.stringify(bad), 400, 'invalid_report']);
      }
      await recorder.flush();
      const [g] = (await store.list({ q: 'spoof' })).rows;
      expect(g).toMatchObject({ source: 'client', severity: 'warn', lastVersion: '9.9.9+abc1234' });
      expect(Date.parse(g.lastSeen)).toBeGreaterThan(Date.now() - 60_000);
      expect((await store.get(g.id))!.samples[0].context).toMatchObject({ user: 'bob' });
    } finally {
      await stop();
    }
  });
});

describe('helpers', () => {
  it('parseWhen, pathOnly, csvCell', () => {
    expect(parseWhen('7d', 's', Date.parse('2026-11-08T00:00:00Z'))).toBe('2026-11-01T00:00:00.000Z');
    expect(parseWhen('2026-11-01T10:00:00+01:00', 's')).toBe('2026-11-01T09:00:00.000Z');
    expect(parseWhen('', 's')).toBeUndefined();
    expect(() => parseWhen('soon', 's')).toThrow();
    expect(pathOnly('https://h/a/b?c#d')).toBe('/a/b');
    expect(pathOnly('')).toBeNull();
    expect(csvCell('+1')).toBe('"\'+1"');
    expect(csvCell(null)).toBe('""');
  });
});
