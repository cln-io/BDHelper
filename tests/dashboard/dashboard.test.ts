/**
 * File request dashboard: auth, visibility, request lifecycle, sync, download.
 */
import express from 'express';
import request from 'supertest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import sqlite3 from 'sqlite3';
import { parseGroups } from '../../src/dashboard/authentik.js';
import { createDashboardApiRouter, downloadMeta } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import { readZip } from '../../src/queue/password-zip.js';
import { mapJobStatus, syncAll } from '../../src/dashboard/sync.js';
import { contentFromJob, snapshotFromJob, type FileQueuePort, type QueueJobSnapshot } from '../../src/dashboard/queue-port.js';
import type { HostSummary } from '../../src/dashboard/hosts.js';

class FakePort implements FileQueuePort {
  jobs = new Map<string, QueueJobSnapshot>();
  contents = new Map<string, Buffer>();
  submitted: Array<{ endpointId: string; filePath: string; requestedBy: string }> = [];
  cancelled: string[] = [];
  getCalls = 0;
  private seq = 0;

  async submit(input: { endpointId: string; filePath: string; requestedBy: string }) {
    this.submitted.push(input);
    const jobId = `job-${++this.seq}`;
    this.jobs.set(jobId, { status: 'pending', attempts: 0 });
    return { jobId };
  }
  async get(jobId: string) {
    this.getCalls++;
    return this.jobs.get(jobId) ?? null;
  }
  async cancel(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j || j.status === 'completed') return false;
    j.status = 'cancelled';
    this.cancelled.push(jobId);
    return true;
  }
  async content(jobId: string) {
    return this.contents.get(jobId) ?? null;
  }
  evicted: string[] = [];
  async evict(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j || j.status !== 'completed' || j.contentEvictedAt) return false;
    j.contentEvictedAt = new Date().toISOString();
    j.evictReason = 'manual';
    this.contents.delete(jobId);
    this.evicted.push(jobId);
    return true;
  }
}

const HOSTS: HostSummary[] = [
  { id: 'pe-1', endpointId: 'ep-1', name: 'DESKTOP-01', fqdn: 'desktop-01.corp', ip: '10.0.0.1', os: 'Windows 11', isOnline: false, lastSeen: null },
];

const ENV_KEYS = ['DASHBOARD_REQUIRE_AUTH', 'DASHBOARD_USER_GROUP', 'DASHBOARD_ADMIN_GROUP', 'AUTHENTIK_LOGOUT_URL', 'DOWNLOAD_ARCHIVE_PASSWORD', 'DASHBOARD_THEME'];
const ZIP = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from('zip-body')]);

function binary(resp: NodeJS.ReadableStream, cb: (err: Error | null, body: Buffer) => void) {
  const chunks: Buffer[] = [];
  resp.on('data', (c: Buffer) => chunks.push(c));
  resp.on('end', () => cb(null, Buffer.concat(chunks)));
}

function user(username: string, groups: string, name = username) {
  return {
    'X-Authentik-Username': username,
    'X-Authentik-Name': name,
    'X-Authentik-Email': `${username}@example.com`,
    'X-Authentik-Groups': groups,
    'X-Authentik-Uid': `uid-${username}`,
  };
}

describe('dashboard', () => {
  let store: DashboardStore;
  let port: FakePort;
  let app: express.Application;
  const saved: Record<string, string | undefined> = {};

  beforeEach(async () => {
    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    store = new DashboardStore(':memory:');
    await store.ready;
    port = new FakePort();
    app = express();
    app.use(express.json());
    app.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS }));
  });

  afterEach(async () => {
    await store.close();
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  });

  async function create(headers: Record<string, string>, filePath = 'C:\\Users\\jdoe\\Desktop\\report, final.docx') {
    const res = await request(app).post('/dashboard/api/requests').set(headers)
      .send({ hostQuery: 'DESKTOP', hostId: 'pe-1', filePath, reason: 'INC-1' });
    expect(res.status).toBe(201);
    return res.body;
  }

  describe('Authentik headers', () => {
    it('splits groups on pipe only, never comma', () => {
      expect(parseGroups('edr-users|Domain Admins, EU|edr-admins')).toEqual(['edr-users', 'Domain Admins, EU', 'edr-admins']);
      expect(parseGroups('')).toEqual([]);
      expect(parseGroups(' a | |b ')).toEqual(['a', 'b']);
    });

    it('/me returns the parsed user, logout URL and admin flag', async () => {
      process.env.AUTHENTIK_LOGOUT_URL = '/custom/logout';
      const res = await request(app).get('/dashboard/api/me').set(user('jdoe', 'edr-users|a,b', 'Jane Doe'));
      expect(res.status).toBe(200);
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.body).toEqual({
        user: { username: 'jdoe', name: 'Jane Doe', email: 'jdoe@example.com', groups: ['edr-users', 'a,b'], uid: 'uid-jdoe' },
        logoutUrl: '/custom/logout',
        isAdmin: false,
        theme: 'gravityzone',
        download: { archivePassword: 'infected', retentionDays: null },
      });
    });

    it('/me exposes DASHBOARD_THEME (gravityzone | brick)', async () => {
      process.env.DASHBOARD_THEME = 'brick';
      expect((await request(app).get('/dashboard/api/me').set(user('jdoe', 'edr-users'))).body.theme).toBe('brick');
    });

    it('/me exposes the configured archive password (empty = none)', async () => {
      const custom = express();
      custom.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS, archivePassword: '' }));
      const res = await request(custom).get('/dashboard/api/me').set(user('jdoe', 'edr-users'));
      expect(res.body.download).toEqual({ archivePassword: '', retentionDays: null });
      process.env.DOWNLOAD_ARCHIVE_PASSWORD = 'secret';
      const env = express();
      env.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS }));
      expect((await request(env).get('/dashboard/api/me')).body.download).toEqual({ archivePassword: 'secret', retentionDays: null });
    });

    it('treats missing headers as direct access unless DASHBOARD_REQUIRE_AUTH=true', async () => {
      const direct = await request(app).get('/dashboard/api/me');
      expect(direct.status).toBe(200);
      expect(direct.body.user).toBeNull();
      expect(direct.body.logoutUrl).toBe('/outpost.goauthentik.io/sign_out');

      process.env.DASHBOARD_REQUIRE_AUTH = 'true';
      const res = await request(app).get('/dashboard/api/me');
      expect(res.status).toBe(401);
      expect(res.body.error).toBe('Unauthorized');
    });

    it('403s users outside DASHBOARD_USER_GROUP; admins are implicitly users', async () => {
      const res = await request(app).get('/dashboard/api/requests').set(user('mallory', 'staff|edr-users-readonly'));
      expect(res.status).toBe(403);
      expect(res.body).toEqual({
        error: 'Forbidden', message: 'Requires group: edr-users', userGroups: ['staff', 'edr-users-readonly'],
      });
      const admin = await request(app).get('/dashboard/api/requests').set(user('boss', 'edr-admins'));
      expect(admin.status).toBe(200);
    });

    it('rejects cross-site browser requests', async () => {
      const res = await request(app).get('/dashboard/api/me').set(user('jdoe', 'edr-users'))
        .set('Origin', 'https://evil.example').set('Host', 'edr.example.com');
      expect(res.status).toBe(403);
    });
  });

  describe('requests', () => {
    it('creation calls the queue port and writes a created event', async () => {
      const r = await create(user('jdoe', 'edr-users', 'Jane Doe'));
      expect(port.submitted).toEqual([
        { endpointId: 'ep-1', filePath: 'C:\\Users\\jdoe\\Desktop\\report, final.docx', requestedBy: 'jdoe' },
      ]);
      expect(r).toMatchObject({
        hostname: 'DESKTOP-01', endpointId: 'ep-1', deviceOnlineAtSubmit: false, status: 'waiting_for_host',
        queueJobId: 'job-1', requestedByUsername: 'jdoe', requestedByName: 'Jane Doe', requestedByEmail: 'jdoe@example.com',
        reason: 'INC-1',
      });
      const events = await store.listEvents(r.id);
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ type: 'created', actorUsername: 'jdoe' });
      expect(events[0].detail).toMatchObject({ queueJobId: 'job-1', endpointId: 'ep-1' });
    });

    it('stores a pasted path without its surrounding quotes', async () => {
      const r = await create(user('alice', 'edr-users'), '"C:\\Users\\jdoe\\Desktop\\report.docx"');
      expect(r.filePath).toBe('C:\\Users\\jdoe\\Desktop\\report.docx');
      expect(port.submitted[0].filePath).toBe('C:\\Users\\jdoe\\Desktop\\report.docx');
      const r2 = await create(user('alice', 'edr-users'), "  '/home/u/x'  ");
      expect(r2.filePath).toBe('/home/u/x');
    });

    it('validates the file path', async () => {
      const h = user('jdoe', 'edr-users');
      for (const filePath of ['', 'a\nb', 'a\0b', 'x'.repeat(1025)]) {
        const res = await request(app).post('/dashboard/api/requests').set(h).send({ hostId: 'pe-1', filePath });
        expect(res.status).toBe(400);
        expect(res.body.fields.filePath).toBeDefined();
      }
      const noHost = await request(app).post('/dashboard/api/requests').set(h).send({ filePath: '/etc/hosts' });
      expect(noHost.status).toBe(400);
      expect(port.submitted).toHaveLength(0);
    });

    it('owners see only their own requests; admins see all', async () => {
      const a = await create(user('alice', 'edr-users'));
      await create(user('bob', 'edr-users'));

      const mine = await request(app).get('/dashboard/api/requests?mine=1').set(user('alice', 'edr-users'));
      expect(mine.body.data.map((r: { id: string }) => r.id)).toEqual([a.id]);
      expect(mine.body.meta.total).toBe(1);

      const sneaky = await request(app).get('/dashboard/api/requests?all=1').set(user('alice', 'edr-users'));
      expect(sneaky.status).toBe(403);

      const foreign = await request(app).get(`/dashboard/api/requests/${a.id}`).set(user('bob', 'edr-users'));
      expect(foreign.status).toBe(404);
      const foreignCancel = await request(app).post(`/dashboard/api/requests/${a.id}/cancel`).set(user('bob', 'edr-users'));
      expect(foreignCancel.status).toBe(404);

      const all = await request(app).get('/dashboard/api/requests?all=1').set(user('root', 'edr-admins'));
      expect(all.status).toBe(200);
      expect(all.body.meta.total).toBe(2);

      const adminView = await request(app).get(`/dashboard/api/requests/${a.id}`).set(user('root', 'edr-admins'));
      expect(adminView.status).toBe(200);

      const audit = await request(app).get('/dashboard/api/audit').set(user('alice', 'edr-users'));
      expect(audit.status).toBe(403);
      const adminAudit = await request(app).get('/dashboard/api/audit').set(user('root', 'edr-admins'));
      expect(adminAudit.status).toBe(200);
      expect(adminAudit.body.data[0]).toMatchObject({ type: 'viewed', actorUsername: 'root', hostname: 'DESKTOP-01' });
    });

    it('cancel by owner cancels the queue job and records an event', async () => {
      const r = await create(user('alice', 'edr-users'));
      const res = await request(app).post(`/dashboard/api/requests/${r.id}/cancel`).set(user('alice', 'edr-users'));
      expect(res.status).toBe(200);
      expect(res.body.status).toBe('cancelled');
      expect(port.cancelled).toEqual(['job-1']);
      const types = (await store.listEvents(r.id)).map(e => e.type);
      expect(types).toEqual(['created', 'cancelled']);
    });

    it('409 on a non-cancellable job returns only {error, code} (no request record)', async () => {
      const r = await create(user('alice', 'edr-users'));
      port.cancel = async () => false;
      const res = await request(app).post(`/dashboard/api/requests/${r.id}/cancel`).set(user('alice', 'edr-users'));
      expect(res.status).toBe(409);
      expect(res.body).toEqual({ error: 'The queue job could not be cancelled', code: 'not_cancellable' });
    });
  });

  describe('sync', () => {
    it('maps queue statuses', () => {
      expect(mapJobStatus({ status: 'pending', attempts: 0, isHostOnline: false })).toBe('waiting_for_host');
      expect(mapJobStatus({ status: 'pending', attempts: 0, isHostOnline: true })).toBe('retrieving');
      expect(mapJobStatus({ status: 'processing', attempts: 1, isHostOnline: true })).toBe('retrieving');
      expect(mapJobStatus({ status: 'pending', attempts: 0 })).toBe('queued');
      expect(mapJobStatus({ status: 'pending', attempts: 3, error: 'Device is offline' })).toBe('waiting_for_host');
      expect(mapJobStatus({ status: 'pending', attempts: 3, error: 'Session expired' })).toBe('queued');
      expect(mapJobStatus({ status: 'completed', attempts: 1 })).toBe('ready');
      expect(mapJobStatus({ status: 'failed', attempts: 1 })).toBe('failed');
      expect(mapJobStatus({ status: 'cancelled', attempts: 1 })).toBe('cancelled');
      expect(mapJobStatus({ status: 'expired', attempts: 1 })).toBe('expired');
    });

    it('copies job fields and writes status_changed events only on change', async () => {
      const r = await create(user('alice', 'edr-users'));
      const statusEvents = async () => (await store.listEvents(r.id)).filter(e => e.type === 'status_changed');

      // pending with unknown host state keeps the offline-at-submit status
      port.jobs.set('job-1', { status: 'pending', attempts: 0 });
      expect(await syncAll(store, port)).toBe(0);

      // pending + offline: still waiting_for_host -> no event, but fields copied
      port.jobs.set('job-1', { status: 'pending', attempts: 2, nextAttempt: '2026-11-05T10:00:00.000Z', error: 'host offline', isHostOnline: false });
      expect(await syncAll(store, port)).toBe(0);
      let cur = await store.getRequest(r.id);
      expect(cur).toMatchObject({ status: 'waiting_for_host', attempts: 2, nextAttemptAt: '2026-11-05T10:00:00.000Z', lastError: 'host offline' });
      expect(await statusEvents()).toHaveLength(0);

      port.jobs.set('job-1', { status: 'processing', attempts: 3, isHostOnline: true });
      expect(await syncAll(store, port)).toBe(1);
      expect(await syncAll(store, port)).toBe(0);
      expect(await statusEvents()).toHaveLength(1);

      port.jobs.set('job-1', { status: 'completed', attempts: 3, fileSize: 5 });
      await syncAll(store, port);
      cur = await store.getRequest(r.id);
      expect(cur).toMatchObject({ status: 'ready', fileSize: 5, lastError: null });
      expect(cur?.completedAt).toBeTruthy();
      const evs = await statusEvents();
      expect(evs.map(e => [e.detail?.from, e.detail?.to])).toEqual([['waiting_for_host', 'retrieving'], ['retrieving', 'ready']]);

      // terminal requests are no longer polled
      const calls = port.getCalls;
      await syncAll(store, port);
      expect(port.getCalls).toBe(calls);
    });
  });

  describe('download', () => {
    it('streams the file as an attachment and records the actor', async () => {
      const r = await create(user('alice', 'edr-users'));
      const early = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users'));
      expect(early.status).toBe(409);

      port.jobs.set('job-1', { status: 'completed', attempts: 1, fileSize: 5 });
      port.contents.set('job-1', Buffer.from('hello'));
      await syncAll(store, port);

      const res = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('root', 'edr-admins'))
        .buffer(true).parse((resp, cb) => {
          const chunks: Buffer[] = [];
          resp.on('data', (c: Buffer) => chunks.push(c));
          resp.on('end', () => cb(null, Buffer.concat(chunks)));
        });
      expect(res.status).toBe(200);
      // Wrapped in a password ZIP (DOWNLOAD_ARCHIVE_PASSWORD, default "infected") holding the stored content
      const inner = readZip(res.body as Buffer, 'infected');
      expect(inner).toMatchObject({ name: 'report, final.docx' });
      expect(inner.content.toString()).toBe('hello');
      expect(() => readZip(res.body as Buffer, 'wrong')).toThrow(/password/);
      expect(res.headers['content-disposition']).toContain('filename="report, final.docx.zip"');
      expect(res.headers['content-type']).toBe('application/zip');

      const cur = await store.getRequest(r.id);
      expect(cur).toMatchObject({ downloadedByUsername: 'root', downloadCount: 1 });
      expect(cur?.downloadedAt).toBeTruthy();
      const ev = (await store.listEvents(r.id)).filter(e => e.type === 'downloaded');
      expect(ev).toHaveLength(1);
      expect(ev[0]).toMatchObject({ actorUsername: 'root', detail: { bytes: 5, passwordZip: true } });
    });

    it('DOWNLOAD_ARCHIVE_PASSWORD "" serves the stored content as is', async () => {
      const plain = express();
      plain.use(express.json());
      plain.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS, archivePassword: '' }));
      const r = await create(user('alice', 'edr-users'));
      port.jobs.set('job-1', { status: 'completed', attempts: 1, fileSize: 5 });
      port.contents.set('job-1', Buffer.from('hello'));
      await syncAll(store, port);
      const res = await request(plain).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users')).buffer(true).parse(binary);
      expect((res.body as Buffer).toString()).toBe('hello');
      expect(res.headers['content-type']).toBe('application/octet-stream');
    });

    describe('download start signal (?dl=<token>)', () => {
      const TOKEN = 'a1B2c3D4e5F6g7H8i9J0';
      const cookies = (res: request.Response): string[] => {
        const c = res.headers['set-cookie'] as unknown;
        return Array.isArray(c) ? c : typeof c === 'string' ? [c] : [];
      };
      // What the browser sends for the dashboard's hidden iframe.
      const IFRAME = { 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Dest': 'iframe' };
      const as = (h: Record<string, string> = IFRAME) => ({ ...user('alice', 'edr-users'), ...h });
      // The dashboard's header middleware (registerDashboard) runs in front of the router.
      const framed = (): express.Application => {
        const a = express();
        a.use('/dashboard', (_req, res, next) => {
          res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'");
          res.setHeader('X-Frame-Options', 'DENY');
          next();
        });
        a.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS }));
        return a;
      };
      async function ready(): Promise<string> {
        const r = await create(user('alice', 'edr-users'));
        port.jobs.set('job-1', { status: 'completed', attempts: 1, fileSize: 5 });
        port.contents.set('job-1', Buffer.from('hello'));
        await syncAll(store, port);
        return r.id;
      }
      const get = (a: express.Application, url: string, headers: Record<string, string>) =>
        request(a).get(url).set(headers).buffer(true).parse(binary);

      it('same-origin iframe request: one fixed-name cookie carrying the token, readable by the page, limited to /dashboard, short-lived', async () => {
        const id = await ready();
        const res = await get(framed(), `/dashboard/api/requests/${id}/download?dl=${TOKEN}`, as());
        expect(res.status).toBe(200);
        expect(readZip(res.body as Buffer, 'infected').content.toString()).toBe('hello');
        expect(cookies(res)).toEqual([`bdh_dl_0=${TOKEN}.ok; Path=/dashboard; Max-Age=60; SameSite=Lax`]);
        // framed by the dashboard's own hidden iframe only
        expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
        expect(res.headers['content-security-policy']).toBe("default-src 'self'; frame-ancestors 'self'");
        // the slot picks one of four fixed names
        const s3 = await get(framed(), `/dashboard/api/requests/${id}/download?dl=${TOKEN}&dls=3`, as());
        expect(cookies(s3)).toEqual([`bdh_dl_3=${TOKEN}.ok; Path=/dashboard; Max-Age=60; SameSite=Lax`]);
      });

      it('two downloads in the same slot set the same cookie name (overwrite, never accumulate)', async () => {
        const id = await ready();
        const other = 'Zz9Yy8Xx7Ww6Vv5Uu4Tt';
        const a = cookies(await get(app, `/dashboard/api/requests/${id}/download?dl=${TOKEN}`, as()));
        const b = cookies(await get(app, `/dashboard/api/requests/${id}/download?dl=${other}`, as()));
        expect(a).toHaveLength(1);
        expect(b).toHaveLength(1);
        expect(a[0].split('=')[0]).toBe('bdh_dl_0');
        expect(b[0].split('=')[0]).toBe('bdh_dl_0');
        expect(b[0]).toContain(`=${other}.ok;`);
      });

      it('Secure on https (behind the proxy: X-Forwarded-Proto)', async () => {
        const id = await ready();
        const res = await get(app, `/dashboard/api/requests/${id}/download?dl=${TOKEN}`, { ...as(), 'X-Forwarded-Proto': 'https' });
        expect(cookies(res)[0]).toMatch(/; SameSite=Lax; Secure$/);
      });

      it('error responses carry the status and the error text, never "ok"', async () => {
        const r = await create(user('alice', 'edr-users'));
        const early = await request(app).get(`/dashboard/api/requests/${r.id}/download?dl=${TOKEN}`).set(as());
        expect(early.status).toBe(409);
        expect(cookies(early)).toEqual([`bdh_dl_0=${TOKEN}.409:${encodeURIComponent('Request is waiting_for_host, not ready')}; Path=/dashboard; Max-Age=60; SameSite=Lax`]);
        const missing = await request(app).get(`/dashboard/api/requests/nope/download?dl=${TOKEN}`).set(as());
        expect(missing.status).toBe(404);
        expect(cookies(missing)[0]).toContain(`bdh_dl_0=${TOKEN}.404:Request%20not%20found;`);
      });

      it('the group gate (sendJsonQuiet) answers with the signal too', async () => {
        const id = await ready();
        const res = await request(app).get(`/dashboard/api/requests/${id}/download?dl=${TOKEN}`).set({ ...user('mallory', 'other'), ...IFRAME });
        expect(res.status).toBe(403);
        expect(cookies(res)[0]).toMatch(new RegExp(`^bdh_dl_0=${TOKEN}\\.403:Forbidden`));
      });

      it('cross-site, non-iframe or header-less requests get the file but no cookie, framing stays denied', async () => {
        const id = await ready();
        const cases: Array<Record<string, string>> = [
          { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'iframe' },
          { 'Sec-Fetch-Site': 'same-site', 'Sec-Fetch-Dest': 'iframe' },
          { 'Sec-Fetch-Site': 'none', 'Sec-Fetch-Dest': 'document' },
          { 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Dest': 'document' },
          { 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Dest': 'image' },
          { ...IFRAME, Referer: 'https://evil.example/page' },
          { ...IFRAME, Origin: 'https://evil.example' },
          {}, // curl / old browser
        ];
        for (const h of cases) {
          const res = await get(framed(), `/dashboard/api/requests/${id}/download?dl=${TOKEN}`, as(h));
          const k = JSON.stringify(h);
          // cross-site is refused by sameOriginOnly (403, still no cookie); everything else gets the file
          expect([k, res.status]).toEqual([k, h['Sec-Fetch-Site'] === 'cross-site' || h.Origin ? 403 : 200]);
          expect([k, cookies(res)]).toEqual([k, []]);
          expect(res.headers['x-frame-options']).toBe('DENY');
          expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
        }
        // a Referer of this host is fine
        const ok = await get(framed(), `/dashboard/api/requests/${id}/download?dl=${TOKEN}`, as({ ...IFRAME, Host: '127.0.0.1', Referer: 'http://127.0.0.1/dashboard/' }));
        expect(cookies(ok)).toHaveLength(1);
      });

      it('malformed or oversized tokens and bad slots get no cookie', async () => {
        const id = await ready();
        for (const q of ['', '?dl=short', `?dl=${TOKEN};x=1`, `?dl=${TOKEN}%3Bx`, `?dl=${'a'.repeat(33)}`, `?dl=${'a'.repeat(4000)}`,
          `?dl=${TOKEN}&dl=${TOKEN}`, `?dl=${TOKEN}&dls=4`, `?dl=${TOKEN}&dls=-1`, `?dl=${TOKEN}&dls=01`, `?dl=${TOKEN}&dls=x`]) {
          const res = await get(framed(), `/dashboard/api/requests/${id}/download${q}`, as());
          expect([q, res.status]).toEqual([q, 200]);
          expect([q, cookies(res)]).toEqual([q, []]);
          expect(res.headers['x-frame-options']).toBe('DENY');
        }
      });

      it('other routes ignore dl', async () => {
        const id = await ready();
        const res = await request(framed()).get(`/dashboard/api/requests/${id}?dl=${TOKEN}`).set(as());
        expect(res.status).toBe(200);
        expect(cookies(res)).toEqual([]);
        expect(res.headers['x-frame-options']).toBe('DENY');
      });
    });
  });

  describe('zip download', () => {
    it('serves the console archive as <name>.zip with application/zip (stored metadata)', async () => {
      const r = await create(user('alice', 'edr-users'));
      port.jobs.set('job-1', {
        status: 'completed', attempts: 1, fileSize: ZIP.length, fileName: 'report, final.docx.zip', contentType: 'application/zip',
      });
      port.contents.set('job-1', ZIP);
      await syncAll(store, port);
      expect(await store.getRequest(r.id)).toMatchObject({ fileName: 'report, final.docx.zip', contentType: 'application/zip' });

      const res = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users'))
        .buffer(true).parse(binary);
      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe('application/zip');
      expect(res.headers['content-disposition']).toContain('filename="report, final.docx.zip"');
      expect(readZip(res.body as Buffer, 'infected')).toMatchObject({ name: 'report, final.docx.zip', content: ZIP });
    });

    it('recognises a ZIP without stored metadata by its magic bytes', async () => {
      const r = await create(user('alice', 'edr-users'), '/home/alice/sample.bin');
      port.jobs.set('job-1', { status: 'completed', attempts: 1 });
      port.contents.set('job-1', ZIP);
      await syncAll(store, port);
      const res = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users'))
        .buffer(true).parse(binary);
      expect(res.headers['content-type']).toBe('application/zip');
      expect(res.headers['content-disposition']).toContain('filename="sample.bin.zip"');
    });

    it('downloadMeta keeps the original name for non-zip content', () => {
      const fr = { filePath: 'C:\\x\\a.txt', fileName: null, contentType: null };
      expect(downloadMeta(fr, Buffer.from('plain'))).toEqual({ fileName: 'a.txt', contentType: 'application/octet-stream' });
      expect(downloadMeta(fr, ZIP)).toEqual({ fileName: 'a.txt.zip', contentType: 'application/zip' });
      expect(downloadMeta({ filePath: '/x/b.zip', fileName: null, contentType: null }, ZIP).fileName).toBe('b.zip');
      expect(downloadMeta({ ...fr, contentType: 'bad type\r\n' }, Buffer.from('p')).contentType).toBe('application/octet-stream');
    });
  });

  describe('content eviction', () => {
    it('DELETE /requests/:id/content evicts manually (owner or admin) and writes content_deleted', async () => {
      const r = await create(user('alice', 'edr-users'));
      expect((await request(app).delete(`/dashboard/api/requests/${r.id}/content`).set(user('alice', 'edr-users'))).status).toBe(409);
      port.jobs.set('job-1', { status: 'completed', attempts: 1, fileSize: 5, contentExpiresAt: '2026-11-19T00:00:00.000Z' });
      port.contents.set('job-1', Buffer.from('hello'));
      await syncAll(store, port);
      expect(await store.getRequest(r.id)).toMatchObject({ status: 'ready', contentExpiresAt: '2026-11-19T00:00:00.000Z' });

      expect((await request(app).delete(`/dashboard/api/requests/${r.id}/content`).set(user('bob', 'edr-users'))).status).toBe(404);
      const res = await request(app).delete(`/dashboard/api/requests/${r.id}/content`).set(user('alice', 'edr-users'));
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ status: 'evicted', evictReason: 'manual', contentExpiresAt: null });
      expect(res.body.contentEvictedAt).toBeTruthy();
      expect(port.evicted).toEqual(['job-1']);
      const ev = (await store.listEvents(r.id)).filter(e => e.type === 'content_deleted');
      expect(ev).toHaveLength(1);
      expect(ev[0]).toMatchObject({ actorUsername: 'alice', detail: { reason: 'manual', from: 'ready' } });

      const dl = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users'));
      expect(dl.status).toBe(409);
      const filtered = await request(app).get('/dashboard/api/requests?status=evicted').set(user('alice', 'edr-users'));
      expect(filtered.body.data).toHaveLength(1);
    });

    it('sync maps an evicted job to evicted (ready requests are re-checked with includeReady)', async () => {
      const r = await create(user('alice', 'edr-users'));
      port.jobs.set('job-1', { status: 'completed', attempts: 1 });
      await syncAll(store, port);
      port.jobs.set('job-1', { status: 'completed', attempts: 1, contentEvictedAt: '2026-11-05T12:00:00.000Z', evictReason: 'quota' });
      expect(await syncAll(store, port)).toBe(0); // ready is not polled every tick
      expect(await syncAll(store, port, { includeReady: true })).toBe(1);
      expect(await store.getRequest(r.id)).toMatchObject({ status: 'evicted', evictReason: 'quota', contentEvictedAt: '2026-11-05T12:00:00.000Z' });
      const last = (await store.listEvents(r.id)).filter(e => e.type === 'status_changed').pop();
      expect(last?.detail).toMatchObject({ from: 'ready', to: 'evicted', evictReason: 'quota' });
    });

    it('a download that finds the content gone records the eviction and says why', async () => {
      const r = await create(user('alice', 'edr-users'));
      port.jobs.set('job-1', { status: 'completed', attempts: 1 });
      await syncAll(store, port);
      port.jobs.set('job-1', { status: 'completed', attempts: 1, contentEvictedAt: '2026-11-05T12:00:00.000Z', evictReason: 'retention' });
      const res = await request(app).get(`/dashboard/api/requests/${r.id}/download`).set(user('alice', 'edr-users'));
      expect(res.status).toBe(410);
      expect(res.body).toEqual({ error: 'File content was evicted (retention)', code: 'content_evicted' });
      expect((await store.getRequest(r.id))?.status).toBe('evicted');
    });
  });

  describe('store migration', () => {
    it('adds file_name / content_type to an old database, idempotently', async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dash-mig-'));
      const file = path.join(dir, 'old.db');
      // First-release schema (without the added columns) with one row
      await new Promise<void>((resolve, reject) => {
        const db = new sqlite3.Database(file);
        db.exec(`CREATE TABLE file_requests (id TEXT PRIMARY KEY, host_query TEXT NOT NULL, hostname TEXT NOT NULL,
          endpoint_id TEXT NOT NULL, device_online_at_submit INTEGER, file_path TEXT NOT NULL, reason TEXT,
          requested_by_username TEXT NOT NULL, requested_by_name TEXT, requested_by_email TEXT, created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL, status TEXT NOT NULL, queue_job_id TEXT, attempts INTEGER NOT NULL DEFAULT 0,
          next_attempt_at TEXT, last_error TEXT, file_size INTEGER, completed_at TEXT, downloaded_by_username TEXT,
          downloaded_at TEXT, download_count INTEGER NOT NULL DEFAULT 0);
          INSERT INTO file_requests (id, host_query, hostname, endpoint_id, file_path, requested_by_username, created_at, updated_at, status)
          VALUES ('old-1', 'h', 'h', 'ep', '/x', 'alice', '2026-01-01', '2026-01-01', 'ready');`,
        err => db.close(() => (err ? reject(err) : resolve())));
      });
      try {
        for (let i = 0; i < 2; i++) {
          const s = new DashboardStore(file);
          await s.ready;
          const cols = await s.columns();
          expect(cols.filter(c => c === 'file_name')).toHaveLength(1);
          expect(cols.filter(c => c === 'content_type')).toHaveLength(1);
          expect(cols).toEqual(expect.arrayContaining(['content_evicted_at', 'evict_reason', 'content_expires_at']));
          expect(await s.getRequest('old-1')).toMatchObject({ fileName: null, contentType: null, status: 'ready' });
          await s.close();
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  describe('HTTP queue port shapes', () => {
    it('reads both the current and the rewritten job shapes', () => {
      expect(snapshotFromJob({ status: 'completed', attempts: 2, fileSize: 3, fileContent: 'YWJj' })).toMatchObject({ status: 'completed', attempts: 2, fileSize: 3 });
      expect(contentFromJob({ fileContent: 'YWJj' })?.toString()).toBe('abc');
      expect(contentFromJob({ content: 'YWJj' })?.toString()).toBe('abc');
      expect(contentFromJob({ result: { content: { encoding: 'base64', data: 'YWJj' } } })?.toString()).toBe('abc');
      expect(contentFromJob({ status: 'pending' })).toBeNull();
      expect(snapshotFromJob({ status: 'completed', attempts: 1, maxAttempts: 9, result: { fileName: 'a.zip', contentType: 'application/zip' } }))
        .toMatchObject({ maxAttempts: 9, fileName: 'a.zip', contentType: 'application/zip', progress: null });
      expect(snapshotFromJob({ status: 'processing', attempts: 1, progress: { receivedBytes: 5, totalBytes: 10, updatedAt: '2026-01-01T00:00:00Z' } }).progress)
        .toEqual({ receivedBytes: 5, totalBytes: 10, updatedAt: '2026-01-01T00:00:00Z' });
    });
  });
});
