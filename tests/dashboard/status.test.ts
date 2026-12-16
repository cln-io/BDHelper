/**
 * Status page: percent calculation, session probe cache and the /dashboard/api/status payload.
 */
import express from 'express';
import request from 'supertest';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import { syncAll } from '../../src/dashboard/sync.js';
import { createSessionProbe, hostOnly, isPathMissing, lastStageFromEvents, progressFor } from '../../src/dashboard/status.js';
import type { FileQueuePort, QueueJobSnapshot } from '../../src/dashboard/queue-port.js';

class FakePort implements FileQueuePort {
  jobs = new Map<string, QueueJobSnapshot>();
  private seq = 0;
  async submit() {
    const jobId = `job-${++this.seq}`;
    this.jobs.set(jobId, { status: 'pending', attempts: 0 });
    return { jobId };
  }
  async get(jobId: string) { return this.jobs.get(jobId) ?? null; }
  async cancel() { return true; }
  async content() { return null; }
}

const HOSTS = [{ id: 'pe-1', endpointId: 'ep-1', name: 'DESKTOP-01', fqdn: null, ip: null, os: null, isOnline: true, lastSeen: null }];
const hdr = (u: string, g = 'edr-users') => ({ 'X-Authentik-Username': u, 'X-Authentik-Groups': g });

describe('progressFor', () => {
  it('maps stages to percent and scales retrieving by bytes', () => {
    expect(progressFor('queued')).toMatchObject({ stage: 0, percent: 10, tone: 'brand', animated: false });
    expect(progressFor('waiting_for_host')).toMatchObject({ stage: 1, percent: 25 });
    expect(progressFor('retrieving')).toMatchObject({ stage: 2, percent: 40, animated: true });
    const p = (r: number, t: number | null) => ({ receivedBytes: r, totalBytes: t, updatedAt: '' });
    expect(progressFor('retrieving', p(0, 100)).percent).toBe(40);
    expect(progressFor('retrieving', p(50, 100)).percent).toBe(68);
    expect(progressFor('retrieving', p(100, 100)).percent).toBe(95);
    expect(progressFor('retrieving', p(500, 100)).percent).toBe(95);
    expect(progressFor('retrieving', p(50, null)).percent).toBe(40);
    expect(progressFor('ready')).toMatchObject({ stage: 3, percent: 100, tone: 'success' });
    expect(progressFor('failed', null, 2)).toMatchObject({ stage: 2, percent: 40, tone: 'danger' });
    expect(progressFor('cancelled', null, 1)).toMatchObject({ stage: 1, percent: 25, tone: 'danger' });
    expect(progressFor('expired')).toMatchObject({ stage: 0, percent: 10, tone: 'danger' });
    expect(progressFor('evicted')).toMatchObject({ stage: 3, percent: 100, tone: 'muted' });
  });

  it('derives the stage a terminal request stopped at from its events', () => {
    const ev = (type: string, detail: Record<string, unknown>) => ({ id: 1, requestId: 'r', at: '', actorUsername: null, type: type as any, detail });
    expect(lastStageFromEvents({ status: 'failed', attempts: 3 }, [ev('status_changed', { from: 'waiting_for_host', to: 'failed' })])).toBe(1);
    expect(lastStageFromEvents({ status: 'cancelled', attempts: 0 }, [ev('cancelled', { from: 'queued' })])).toBe(0);
    expect(lastStageFromEvents({ status: 'failed', attempts: 2 }, [])).toBe(2);
  });

  it('recognises the existence-precheck failure', () => {
    expect(isPathMissing('Path does not exist on endpoint: C:\\x (pathExists: false)')).toBe(true);
    expect(isPathMissing('boom')).toBe(false);
    expect(isPathMissing(null)).toBe(false);
  });

  it('hostOnly strips scheme and path', () => {
    expect(hostOnly('https://cloud.gravityzone.example.com/foo')).toBe('cloud.gravityzone.example.com');
    expect(hostOnly('nonsense')).toBeNull();
  });
});

describe('createSessionProbe', () => {
  it('caches for the TTL and never throws', async () => {
    let t = 0;
    const probeSession = jest.fn(async () => 'ok' as const);
    const probe = createSessionProbe({ probeSession, isAuthenticated: () => true }, 15000, () => t);
    expect((await probe()).session).toBe('ok');
    t = 10000;
    await probe();
    expect(probeSession).toHaveBeenCalledTimes(1);
    t = 20000;
    await probe();
    expect(probeSession).toHaveBeenCalledTimes(2);

    const failing = createSessionProbe({ probeSession: async () => { throw new Error('ECONNREFUSED'); } });
    expect(await failing()).toMatchObject({ session: 'none', error: 'ECONNREFUSED' });
    const noSession = jest.fn();
    expect((await createSessionProbe({ probeSession: noSession, isAuthenticated: () => false })()).session).toBe('none');
    expect(noSession).not.toHaveBeenCalled();
  });

  it('a failing check is a console warning once per distinct error (not per poll) and a recovery line', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      let t = 0;
      let fail: string | null = 'ECONNREFUSED';
      const probe = createSessionProbe({ probeSession: async () => { if (fail) throw new Error(fail); return 'ok' as const; } }, 1000, () => t);
      for (let i = 0; i < 3; i++) { await probe(); t += 2000; }
      expect(warn.mock.calls.map(c => String(c[0]))).toEqual(['[status] console session check failed (shown on the Status page as Console unreachable): ECONNREFUSED']);
      fail = 'ETIMEDOUT';
      await probe(); t += 2000;
      expect(warn).toHaveBeenCalledTimes(2);
      fail = null;
      await probe();
      expect(log.mock.calls.map(c => String(c[0]))).toContain('[status] console session check works again (was: ETIMEDOUT)');
    } finally {
      warn.mockRestore();
      log.mockRestore();
    }
  });
});

describe('GET /dashboard/api/status', () => {
  let store: DashboardStore;
  let port: FakePort;
  let app: express.Application;
  const savedGroup = process.env.DASHBOARD_USER_GROUP;

  beforeEach(async () => {
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    store = new DashboardStore(':memory:');
    await store.ready;
    port = new FakePort();
    app = express();
    app.use('/dashboard/api', createDashboardApiRouter({
      store, port, lookup: async () => HOSTS, archivePassword: 'infected',
      status: {
        version: '9.9.9',
        storage: async () => ({
          usedBytes: 10, quotaBytes: 100, percent: 10, retentionDays: 14, jobsWithContent: 1, oldestContentAt: null,
          evictedCount: { quota: 2, retention: 0, manual: 0 }, lastSweepAt: null,
        }),
        console: { baseUrl: 'https://console.example.com/x', probeSession: async () => 'ok', lastAuthAt: () => new Date('2026-11-05T08:00:00Z') },
        queue: {
          getStats: async () => ({ pendingJobs: 1, processingJobs: 1, completedJobs: 4, storedInConsoleJobs: 0, failedJobs: 2, expiredJobs: 0, cancelledJobs: 1 }),
          getWorkerState: () => ({ running: true, lastCycleAt: new Date('2026-11-05T09:00:00Z'), nextCycleAt: new Date('2026-11-05T09:00:30Z') }),
        },
      },
    }));
  });

  afterEach(async () => {
    await store.close();
    if (savedGroup === undefined) delete process.env.DASHBOARD_USER_GROUP;
    else process.env.DASHBOARD_USER_GROUP = savedGroup;
  });

  async function create(u: string, filePath: string) {
    const res = await request(app).post('/dashboard/api/requests').set(hdr(u)).send({ hostQuery: 'DESKTOP', hostId: 'pe-1', filePath });
    expect(res.status).toBe(201);
    return res.body;
  }

  it('returns server, console, queue, active (with byte progress) and recent', async () => {
    const a = await create('alice', '/tmp/a.bin');
    const b = await create('alice', '/tmp/b.bin');
    port.jobs.set('job-1', {
      status: 'processing', attempts: 1, maxAttempts: 100, isHostOnline: true,
      progress: { receivedBytes: 50, totalBytes: 100, updatedAt: '2026-11-05T09:00:01Z' },
    });
    port.jobs.set('job-2', { status: 'failed', attempts: 3, error: 'boom' });
    await syncAll(store, port);

    const res = await request(app).get('/dashboard/api/status').set(hdr('root', 'edr-admins'));
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const body = res.body;
    expect(body.scope).toBe('all');
    expect(body.server).toMatchObject({ version: '9.9.9', nodeVersion: process.version });
    expect(typeof body.server.uptimeSec).toBe('number');
    expect(body.console).toMatchObject({ baseUrl: 'console.example.com', session: 'ok', lastAuthAt: '2026-11-05T08:00:00.000Z' });
    expect(body.queue).toMatchObject({
      pending: 1, processing: 1, waitingForHost: 0, completed: 4, storedInConsole: 0, failed: 2, expired: 0, cancelled: 1,
      workerRunning: true, lastCycleAt: '2026-11-05T09:00:00.000Z', nextCycleAt: '2026-11-05T09:00:30.000Z',
    });
    expect(body.download).toEqual({ archivePassword: 'infected', retentionDays: null });
    expect(body.storage).toMatchObject({ usedBytes: 10, quotaBytes: 100, percent: 10, retentionDays: 14, evictedCount: { quota: 2 } });
    expect(body.active).toHaveLength(1);
    expect(body.active[0]).toMatchObject({
      id: a.id, hostname: 'DESKTOP-01', filePath: '/tmp/a.bin', requester: 'alice', status: 'retrieving', stage: 2, percent: 68,
      attempts: 1, maxAttempts: 100, isHostOnline: true, progress: { receivedBytes: 50, totalBytes: 100 },
    });
    expect(body.recent).toHaveLength(1);
    expect(body.recent[0]).toMatchObject({ id: b.id, status: 'failed', stage: 0, tone: 'danger', lastError: 'boom' });
    expect(typeof body.recent[0].durationSec).toBe('number');
  });

  it('shows non-admins only their own requests and survives missing sources', async () => {
    await create('alice', '/tmp/a.bin');
    await create('bob', '/tmp/b.bin');
    const res = await request(app).get('/dashboard/api/status').set(hdr('bob'));
    expect(res.body.scope).toBe('mine');
    expect(res.body.active.map((r: { requester: string }) => r.requester)).toEqual(['bob']);

    const bare = express();
    bare.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => HOSTS }));
    const r2 = await request(bare).get('/dashboard/api/status').set(hdr('bob'));
    expect(r2.status).toBe(200);
    expect(r2.body.console.session).toBe('none');
    expect(r2.body.queue).toMatchObject({ pending: null, workerRunning: null, waitingForHost: 0 });
    expect(r2.body.storage).toBeNull();
  });

  it('lists a missing-path failure under recent with reason "File not found"', async () => {
    const a = await create('alice', '/tmp/nope');
    port.jobs.set('job-1', { status: 'failed', attempts: 1, error: 'Path does not exist on endpoint: /tmp/nope (pathExists: false)' });
    await syncAll(store, port);
    const res = await request(app).get('/dashboard/api/status').set(hdr('alice'));
    expect(res.body.recent[0]).toMatchObject({ id: a.id, status: 'failed', reason: 'File not found', pathExists: false });
  });
});
