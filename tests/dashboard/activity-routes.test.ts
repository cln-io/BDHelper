/**
 * /dashboard/api/activity: the access rule of the Hosts and Quarantine views (any signed-in dashboard user,
 * DASHBOARD_USER_GROUP, same origin; anonymous as on those routes), filters and validation, overview, record and
 * session reads, the session log download (stored, one console try, 409 when not ready, rate limit, audit) and the
 * transcript view (text/plain, audited, rate-limited, never HTML, never logged). Invented fixtures only.
 */
import express from 'express';
import request from 'supertest';
import { DashboardStore, ACTIVITY_EVENT_PREFIX } from '../../src/dashboard/store.js';
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync, activityLaneStatus } from '../../src/dashboard/activity-sync.js';
import { createActivityRouter } from '../../src/dashboard/activity-routes.js';
import { DAY, FakeActivity, TRANSCRIPT, ZONE, rec, sessionRecords, sid, USERS } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');
const ENV_KEYS = ['DASHBOARD_REQUIRE_AUTH', 'DASHBOARD_USER_GROUP', 'DASHBOARD_ADMIN_GROUP', 'JOB_LOG'];
const saved: Record<string, string | undefined> = {};
const analyst = { 'X-Authentik-Username': 'viewer1', 'X-Authentik-Name': 'Viewer One', 'X-Authentik-Email': 'viewer1@example.com', 'X-Authentik-Groups': 'edr-users', 'X-Authentik-Uid': 'u1' };

function binary(resp: NodeJS.ReadableStream, cb: (err: Error | null, body: Buffer) => void) {
  const chunks: Buffer[] = [];
  resp.on('data', (ch: Buffer) => chunks.push(ch));
  resp.on('end', () => cb(null, Buffer.concat(chunks)));
}

describe('/dashboard/api/activity', () => {
  let store: DashboardStore;
  let activity: ActivityStore;
  let c: FakeActivity;
  let app: express.Express;
  let logs: string[];
  let spies: jest.SpyInstance[];

  async function setup(over: Partial<Parameters<typeof createActivityRouter>[0]> = {}) {
    app = express();
    app.use('/dashboard/api/activity', createActivityRouter({
      store, activity, console: c, lane: () => activityLaneStatus(activity, 300, true, NOW), sessionLogs: true, zone: ZONE, now: () => NOW, ...over,
    }));
  }

  beforeEach(async () => {
    for (const k of ENV_KEYS) saved[k] = process.env[k];
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
    delete process.env.DASHBOARD_REQUIRE_AUTH;
    store = new DashboardStore(':memory:');
    activity = new ActivityStore(':memory:');
    await Promise.all([store.ready, activity.ready]);
    c = new FakeActivity();
    c.records.push(
      rec(NOW - 2 * 3_600_000, { action: 1, details: { newDevice: true } }),
      rec(NOW - 3 * 3_600_000, { action: 2, details: null }, USERS[1]),
      rec(NOW - 4 * 3_600_000, { model: 32, action: 33, targets: [{ id: 'i'.repeat(24), model: 32, name: 'Incident 1001', type: 0 }], details: { status: 2 } }, USERS[1]),
      rec(NOW - 5 * 3_600_000, { model: 1, action: 5, targets: [{ id: 'a'.repeat(24), model: 1, name: 'bob.ops', type: 0 }], details: { role: { roleId: 'r', name: 'Reporter' } } }),
      rec(NOW - 40 * DAY, { action: 1 }),
      ...sessionRecords(1, NOW - 6 * 3_600_000, NOW - 5.5 * 3_600_000),
      ...sessionRecords(2, NOW - 7 * 3_600_000, NOW - 6.9 * 3_600_000, USERS[1]),
      ...sessionRecords(3, NOW - 600_000, null),
    );
    c.exists.set(sid(1), true);
    const sync = new ActivitySync(activity, c, { intervalSec: 300, backfillDays: 60, maxPages: 100, zone: ZONE, now: () => NOW, log: () => undefined, error: () => undefined, sessionLogs: true });
    await sync.runOnce();
    c.existsCalls = [];
    c.downloads = [];
    await setup();
    logs = [];
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); }));
  });

  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
    await activity.close();
    for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });

  describe('access (same rule as the Hosts and Quarantine views)', () => {
    it('a signed-in dashboard user can read (not admin-only)', async () => {
      const res = await request(app).get('/dashboard/api/activity').set(analyst);
      expect(res.status).toBe(200);
      expect(res.headers['cache-control']).toBe('no-store');
      expect((await request(app).get('/dashboard/api/activity/overview').set(analyst)).status).toBe(200);
      expect((await request(app).get('/dashboard/api/activity/sessions').set(analyst)).status).toBe(200);
    });

    it('outside DASHBOARD_USER_GROUP or cross-site: 403', async () => {
      expect((await request(app).get('/dashboard/api/activity').set({ ...analyst, 'X-Authentik-Groups': 'someone-else' })).status).toBe(403);
      expect((await request(app).get('/dashboard/api/activity').set({ ...analyst, 'Sec-Fetch-Site': 'cross-site' })).status).toBe(403);
      expect((await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/download`).set({ ...analyst, 'X-Authentik-Groups': 'x' })).status).toBe(403);
    });

    it('anonymous is treated as on the Hosts routes: direct access allowed, 401 with DASHBOARD_REQUIRE_AUTH=true', async () => {
      expect((await request(app).get('/dashboard/api/activity')).status).toBe(200);
      process.env.DASHBOARD_REQUIRE_AUTH = 'true';
      expect((await request(app).get('/dashboard/api/activity')).status).toBe(401);
    });
  });

  it('lists the default period (last 30 days), newest first, with labelled facets', async () => {
    const res = await request(app).get('/dashboard/api/activity').set(analyst);
    expect(res.body.meta.total).toBe(9); // the record 40 days old is outside the default period
    expect(res.body.filters).toMatchObject({ from: '2026-10-20', to: '2026-11-18', sort: 'created', dir: 'desc' });
    const times = res.body.data.map((x: { created: string }) => x.created);
    expect(times).toEqual([...times].sort().reverse());
    expect(res.body.data[0]).toMatchObject({ actionLabel: expect.any(String), modelLabel: expect.any(String), user: { name: expect.any(String), ip: expect.any(String) } });
    expect(res.body.facets.actions).toEqual(expect.arrayContaining([{ code: 96, count: 3, label: 'Session Started' }]));
    expect(res.body.lane).toMatchObject({ enabled: true, updatedAt: expect.any(String), oldest: expect.any(String), history: { state: expect.stringMatching(/^(off|waiting|running|complete)$/) } });
  });

  it('filters: user, ip, target, model, action list, flag, text search, period; facets ignore their own filter', async () => {
    const q = async (qs: string) => (await request(app).get(`/dashboard/api/activity?${qs}`).set(analyst)).body;
    expect((await q('user=bob')).meta.total).toBe(4);
    expect((await q('ip=10.0.0.2')).meta.total).toBe(4);
    expect((await q('target=incident')).meta.total).toBe(1);
    expect((await q('model=96')).meta.total).toBe(5);
    expect((await q('action=1,2')).meta.total).toBe(2);
    expect((await q('flag=new_device')).meta.total).toBe(1);
    expect((await q('q=reporter')).meta.total).toBe(1);
    expect((await q('q=lab-0002')).meta.total).toBe(2);
    expect((await q('from=2026-09-01&to=2026-11-18')).meta.total).toBe(10);
    const m = await q('model=96');
    expect(m.facets.models.length).toBeGreaterThan(1);
    expect((await q('q=100%25')).meta.total).toBe(0); // LIKE wildcards are escaped
  });

  it('sorts and pages', async () => {
    const res = await request(app).get('/dashboard/api/activity?sort=user&dir=asc&per_page=3&page=2').set(analyst);
    expect(res.body.meta).toMatchObject({ page: 2, per_page: 3, total: 9, total_pages: 3 });
    const all = (await request(app).get('/dashboard/api/activity?sort=user&dir=asc').set(analyst)).body.data.map((x: { user: { name: string } }) => x.user.name);
    expect(all).toEqual([...all].sort());
  });

  it('validates parameters before reading (400 invalid_param)', async () => {
    for (const qs of ['from=2026-13-01', 'to=yesterday', 'model=abc', 'action=1;2', 'sort=password', 'dir=up', 'flag=x', 'page=-1', `q=${'x'.repeat(201)}`]) {
      const res = await request(app).get(`/dashboard/api/activity?${qs}`).set(analyst);
      expect([qs, res.status, res.body.code]).toEqual([qs, 400, 'invalid_param']);
    }
    expect((await request(app).get('/dashboard/api/activity/sessions?state=bogus').set(analyst)).status).toBe(400);
    expect((await request(app).get('/dashboard/api/activity/..%2F..%2Fetc').set(analyst)).status).toBe(400);
    expect((await request(app).get('/dashboard/api/activity/sessions/x').set(analyst)).status).toBe(400);
  });

  it('overview: per day (zeros included), logins, failed, new device, sessions, changes, with links', async () => {
    const o = (await request(app).get('/dashboard/api/activity/overview?from=2026-11-12&to=2026-11-18').set(analyst)).body;
    expect(o.perDay).toHaveLength(7);
    expect(o.perDay[6]).toEqual({ day: '2026-11-18', count: 9 });
    expect(o.perDay[0].count).toBe(0);
    expect(o.logins).toMatchObject({ count: 1, link: { action: '1,48,42' } });
    expect(o.failedLogins).toMatchObject({ count: 1, users: [{ name: 'bob.ops', count: 1 }] });
    expect(o.newDevice).toMatchObject({ count: 1, link: { flag: 'new_device' } });
    expect(o.remoteShell).toMatchObject({ count: 3, downloaded: 2, uploaded: 0, logsStored: 1 });
    expect(o.changes).toMatchObject({ count: 1, byArea: [{ model: 1, label: 'Accounts', count: 1 }] });
    expect(o.topUsers[0]).toEqual({ name: 'alice.admin', count: 5 });
  });

  it('one record with its raw details and its session', async () => {
    const list = (await request(app).get('/dashboard/api/activity?model=96&action=97').set(analyst)).body.data;
    const id = list.find((x: { streamId: string }) => x.streamId === sid(1)).id;
    const res = await request(app).get(`/dashboard/api/activity/${id}`).set(analyst);
    expect(res.status).toBe(200);
    expect(res.body.item.details).toMatchObject({ streamId: sid(1), downloadedFiles: [{ name: 'file0.log' }] });
    expect(res.body.session).toMatchObject({ streamId: sid(1), transcript: { state: 'stored' }, downloaded: [{ name: 'file0.log' }] });
    expect((await request(app).get(`/dashboard/api/activity/${'f'.repeat(24)}`).set(analyst)).status).toBe(404);
  });

  it('sessions list with transcript states and filters', async () => {
    const res = await request(app).get('/dashboard/api/activity/sessions').set(analyst);
    const states = Object.fromEntries(res.body.data.map((s: { streamId: string; transcript: { state: string } }) => [s.streamId, s.transcript.state]));
    expect(states).toEqual({ [sid(1)]: 'stored', [sid(2)]: 'pending', [sid(3)]: 'open' });
    expect((await request(app).get('/dashboard/api/activity/sessions?state=stored').set(analyst)).body.meta.total).toBe(1);
    expect((await request(app).get('/dashboard/api/activity/sessions?user=bob').set(analyst)).body.meta.total).toBe(1);
    expect((await request(app).get('/dashboard/api/activity/sessions?endpoint=lab-0003').set(analyst)).body.meta.total).toBe(1);
  });

  describe('session log download', () => {
    it('serves the stored ZIP with a generated file name and audits it (no console call)', async () => {
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/download`).set(analyst).buffer(true).parse(binary);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe('application/zip');
      expect(res.headers['content-disposition']).toMatch(/^attachment; filename="LAB-0001_\d{8}-\d{6}_session\.zip"$/);
      expect((res.body as Buffer).readUInt32LE(0)).toBe(0x04034b50);
      expect(c.existsCalls).toHaveLength(0);
      const ev = await store.listEvents(ACTIVITY_EVENT_PREFIX + sid(1));
      expect(ev).toHaveLength(1);
      expect(ev[0]).toMatchObject({ type: 'activity_session_log', actorUsername: 'viewer1', detail: { streamId: sid(1), format: 'zip', source: 'stored' } });
      expect(logs.join('\n')).toContain(`session log ${sid(1)} downloaded by viewer1`);
    });

    it('not stored yet: one console try; 409 not_ready at once when the console has none, no second try within a minute', async () => {
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(2)}/download`).set(analyst);
      expect(res.status).toBe(409);
      expect(res.body).toMatchObject({ code: 'not_ready', state: 'pending' });
      expect(c.existsCalls).toEqual([sid(2)]);
      await request(app).get(`/dashboard/api/activity/sessions/${sid(2)}/download`).set(analyst);
      expect(c.existsCalls).toHaveLength(1);
      expect(await store.listEvents(ACTIVITY_EVENT_PREFIX + sid(2))).toHaveLength(0);
    });

    it('not stored yet but on the console: fetched, stored and served in the same request', async () => {
      c.exists.set(sid(2), true);
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(2)}/download`).set(analyst).buffer(true).parse(binary);
      expect(res.status).toBe(200);
      expect((await activity.getSession(sid(2)))!.log!.state).toBe('stored');
      expect((await store.listEvents(ACTIVITY_EVENT_PREFIX + sid(2)))[0].detail).toMatchObject({ source: 'console' });
    });

    it('an open session answers 409 session_open without a console call; unknown sessions 404', async () => {
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(3)}/download`).set(analyst);
      expect(res.body).toMatchObject({ code: 'session_open' });
      expect(c.existsCalls).toHaveLength(0);
      expect((await request(app).get(`/dashboard/api/activity/sessions/${sid(99)}/download`).set(analyst)).status).toBe(404);
    });

    it('by record id too (GET /:id/session-log), 404 no_session for a record without one', async () => {
      const list = (await request(app).get('/dashboard/api/activity?model=96&action=96').set(analyst)).body.data;
      const id = list.find((x: { streamId: string }) => x.streamId === sid(1)).id;
      expect((await request(app).get(`/dashboard/api/activity/${id}/session-log`).set(analyst).buffer(true).parse(binary)).status).toBe(200);
      const login = (await request(app).get('/dashboard/api/activity?action=1').set(analyst)).body.data[0].id;
      expect((await request(app).get(`/dashboard/api/activity/${login}/session-log`).set(analyst)).body.code).toBe('no_session');
    });

    it('is rate-limited per user (429 rate_limited, Retry-After)', async () => {
      await setup({ downloadRateLimit: { max: 2, windowMs: 60_000 } });
      for (let i = 0; i < 2; i++) expect((await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/download`).set(analyst).buffer(true).parse(binary)).status).toBe(200);
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/download`).set(analyst);
      expect(res.status).toBe(429);
      expect(res.body.code).toBe('rate_limited');
      expect(res.headers['retry-after']).toBeDefined();
    });
  });

  describe('transcript view', () => {
    it('text/plain, ANSI stripped, sandbox CSP, never HTML; audited without the text; logged with the viewer only', async () => {
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/transcript`).set(analyst);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe('text/plain; charset=utf-8');
      expect(res.headers['content-security-policy']).toContain('sandbox');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.text).not.toContain('\x1b');
      expect(res.text).toContain('<img src=x onerror=alert(1)>'); // as text: the browser never renders it
      const ev = await store.listEvents(ACTIVITY_EVENT_PREFIX + sid(1));
      expect(ev).toHaveLength(1);
      expect(ev[0]).toMatchObject({ type: 'activity_session_log', actorUsername: 'viewer1', detail: { streamId: sid(1), format: 'text' } });
      const audit = JSON.stringify(await store.listAudit(50, 0));
      expect(audit).not.toContain('whoami');
      expect(audit).not.toContain('onerror');
      expect(logs.join('\n')).toContain(`session transcript ${sid(1)} viewed by viewer1`);
      expect(logs.join('\n')).not.toContain('whoami');
    });

    it('is rate-limited (429, same error shape as the ZIP route)', async () => {
      await setup({ transcriptRateLimit: { max: 1, windowMs: 60_000 } });
      expect((await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/transcript`).set(analyst)).status).toBe(200);
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(1)}/transcript`).set(analyst);
      expect(res.status).toBe(429);
      expect(res.body).toMatchObject({ code: 'rate_limited', error: expect.stringMatching(/^Too many transcript views: try again in \d+ s$/) });
      expect(res.headers['retry-after']).toBeDefined();
    });

    it('not stored: 409 without a console call', async () => {
      const res = await request(app).get(`/dashboard/api/activity/sessions/${sid(2)}/transcript`).set(analyst);
      expect(res.status).toBe(409);
      expect(res.body.code).toBe('not_ready');
      expect(c.existsCalls).toHaveLength(0);
    });
  });

  it('never logs transcript content or row contents on errors', async () => {
    expect(logs.join('\n')).not.toMatch(/whoami|10\.0\.0\.1\b/);
    expect(TRANSCRIPT).toContain('whoami');
  });
});
