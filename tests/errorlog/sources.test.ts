/**
 * Every error source reaches the error log with its structured fields: HTTP error responses (route
 * pattern, severity, no double console record), queue job failures, inventory lane failures, mail.
 */
import express from 'express';
import request from 'supertest';
import { errorLog, recordConsole } from '../../src/errorlog/recorder';
import { ErrorLogStore } from '../../src/errorlog/store';
import { installConsoleSink } from '../../src/errorlog/index';
import { installConsoleRing } from '../../src/diagnose/log-ring';
import { errorResponseLogger, httpSeverity, ERROR_LOG_STACK } from '../../src/server/error-log';
import { JobDatabase } from '../../src/queue/job-queue';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue';
import { InventoryStore } from '../../src/inventory/store';
import { InventorySync, type InventorySource } from '../../src/inventory/sync';
import { DashboardStore } from '../../src/dashboard/store';
import { Mailer, readMailConfig } from '../../src/notify/mailer';
import { RequestNotifier } from '../../src/notify/notifications';
import { logSafeUrl } from '../../src/server/app';

let store: ErrorLogStore;
const groups = async () => { await errorLog.flush(); return (await store.list({ limit: 200 })).rows; };

beforeAll(() => {
  installConsoleRing();
  installConsoleSink(errorLog);
});

beforeEach(async () => {
  store = new ErrorLogStore(':memory:', { maxGroups: 500, maxSamples: 5, retentionDays: 90 });
  await store.ready;
  await errorLog.detach();
  await errorLog.flush();
  errorLog.attach(store);
  // Drop whatever earlier tests left pending
  await errorLog.flush();
  await store.purge({});
});

afterEach(async () => {
  await errorLog.detach(store);
  await store.close();
});

describe('HTTP error responses', () => {
  function app() {
    const a = express();
    a.use(errorResponseLogger({ safeUrl: logSafeUrl, warn: () => undefined, error: l => console.error(l) }));
    const r = express.Router();
    r.get('/items/:id', (_req, res) => { res.status(502).json({ error: 'Upstream failed', code: 'upstream' }); });
    r.post('/items', (_req, res) => { res.status(409).json({ error: 'Already queued' }); });
    a.use('/api', r);
    a.get('/boom', (_req, res) => { res.locals[ERROR_LOG_STACK] = 'Error: boom\n    at handler'; res.status(500).json({ error: 'Internal error' }); });
    a.get('/api/devices/:id/download/*filepath', (_req, res) => { res.status(404).json({ error: 'File not found' }); });
    a.use((_req, res) => { res.status(404).json({ error: 'Route not found' }); });
    return a;
  }

  it('groups by route pattern, keeps method/status/user/duration, and stores the console line only once', async () => {
    const spy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      for (const id of ['WEB01', 'DESKTOP-002', 'a1b2c3']) await request(app()).get(`/api/items/${id}?token=x`).set('X-Authentik-Username', 'alice');
      await request(app()).post('/api/items');
      await request(app()).get('/boom');
      await request(app()).get('/wp-login.php');
      await request(app()).get('/api/devices/WEB01/download/C%3A%5CUsers%5Cbob%5Csecret.docx');
    } finally {
      spy.mockRestore();
    }
    const rows = await groups();
    const byStatus = Object.fromEntries(rows.map(r => [`${r.status} ${r.route}`, r]));
    expect(byStatus['502 /api/items/:id']).toMatchObject({ source: 'http', severity: 'error', kind: 'GET', count: 3 });
    expect(byStatus['409 /api/items']).toMatchObject({ severity: 'warn' });
    expect(byStatus['500 /boom']).toMatchObject({ severity: 'error' });
    expect(byStatus['404 /wp-login.php']).toMatchObject({ severity: 'info' });
    // Every [http] line went to the console but none became a `console` group
    expect(rows.filter(r => r.source === 'console')).toEqual([]);
    const g = await store.get(byStatus['502 /api/items/:id'].id);
    expect(g!.samples[0].context).toMatchObject({ method: 'GET', path: expect.stringMatching(/^\/api\/items\//), status: 502, user: 'alice', durationMs: expect.any(Number) });
    expect(JSON.stringify(g)).not.toContain('token=x');
    expect((await store.get(byStatus['500 /boom'].id))!.samples[0].stack).toContain('at handler');
    // The remote path of a download is fingerprinted (logSafeUrl), never stored
    const all = JSON.stringify(await Promise.all(rows.map(r => store.get(r.id))));
    expect(all).not.toContain('secret.docx');
    expect(all).not.toContain('%5Cbob');
  });

  it('severity rules', () => {
    expect(httpSeverity(503, false)).toBe('error');
    expect(httpSeverity(400, false)).toBe('warn');
    expect(httpSeverity(429, false)).toBe('warn');
    for (const s of [401, 403, 404, 405]) expect(httpSeverity(s, false)).toBe('info');
    expect(httpSeverity(200, true)).toBe('warn');
  });
});

describe('queue job failures', () => {
  const device = { protectedEntityId: 'pe1', endpointId: 'ep1', name: 'HOST1', fqdn: null, ip: null, os: null,
    isOnline: true, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const };
  const client = () => ({ resolve: jest.fn(async () => device), isOnline: jest.fn(async () => true) } as any);
  const failing = (error: string) => ({ executeOperations: jest.fn(async () => [{ success: false, fileName: 'a', fileSize: 0, fileContent: Buffer.alloc(0), error }]) } as any);

  it('records job id, host, error class and outcome; the path follows JOB_LOG_PATHS', async () => {
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const db = new JobDatabase(':memory:');
    await db.ready;
    process.env.JOB_LOG_PATHS = 'hash';
    try {
      const q = new FileRetrievalQueue(client(), failing('Path does not exist on endpoint: C:\\Users\\bob\\private.txt (pathExists: false)'), { db, storage: null });
      const id = await q.submitJob({ deviceId: 'pe1', filePath: 'C:\\Users\\bob\\private.txt', requestedBy: 'alice' });
      await q.runCycle();
      const t = new FileRetrievalQueue(client(), failing('Keystroke was not acknowledged by the server'), { db, storage: null });
      await t.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 'alice' });
      await t.runCycle();
      const rows = (await groups()).filter(r => r.source === 'job');
      const failed = rows.find(r => r.kind === 'path_missing')!;
      expect(failed).toMatchObject({ severity: 'error', route: 'retrieve' });
      const ctx = (await store.get(failed.id))!.samples[0].context!;
      expect(ctx).toMatchObject({ jobId: id, host: 'HOST1', errorClass: 'path_missing', outcome: 'permanent', attempt: 1, requestedBy: 'alice' });
      expect(String(ctx.path)).toMatch(/^<path \d+ chars, sha256:/);
      expect(rows.find(r => r.kind !== 'path_missing')).toMatchObject({ severity: 'warn' });
    } finally {
      delete process.env.JOB_LOG_PATHS;
      log.mockRestore();
      await db.release();
    }
  });

  it('waiting for an offline host is not an error', async () => {
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const db = new JobDatabase(':memory:');
    await db.ready;
    try {
      const q = new FileRetrievalQueue(client(), failing('Device HOST1 is offline'), { db, storage: null });
      await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 'alice' });
      await q.runCycle();
      expect((await groups()).filter(r => r.source === 'job')).toEqual([]);
    } finally {
      log.mockRestore();
      await db.release();
    }
  });
});

describe('inventory lanes', () => {
  it('a failed sweep is an error with the lane counters', async () => {
    const inv = new InventoryStore(':memory:');
    const src: InventorySource = { listPage: async () => { throw new Error('getEndpointsList HTTP 503'); }, entityInfo: async () => null };
    const sync = new InventorySync(inv, src, { config: { pageDelayMs: 0 }, log: () => undefined });
    const res = await sync.runLane('endpoints');
    expect(res.ok).toBe(false);
    const [g] = (await groups()).filter(r => r.source === 'inventory');
    expect(g).toMatchObject({ severity: 'error', kind: 'endpoints' });
    expect(g.title).toContain('getEndpointsList HTTP 503');
    expect((await store.get(g.id))!.samples[0].context).toMatchObject({ lane: 'endpoints' });
    await inv.close();
  });
});

describe('mail notifications', () => {
  it('the final failure is one structured record; each attempt warning is a console record', async () => {
    // A spy replaces the hooked console.warn: forward to the sink the hook would call
    const warn = jest.spyOn(console, 'warn').mockImplementation((...a: unknown[]) => recordConsole('warn', a));
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const ds = new DashboardStore(':memory:');
    await ds.ready;
    try {
      const transport = { sendMail: async () => { throw Object.assign(new Error('421 relay busy'), { code: 'EENVELOPE', responseCode: 421 }); } };
      const mailer = new Mailer(readMailConfig({ MAIL_ENABLED: 'true', SMTP_SERVER: 'relay.test', EMAIL_FROM_ADDRESS: 'bd@example.org' }), transport as never);
      const n = new RequestNotifier({ store: ds, mailer, archivePassword: 'infected', retentionDays: 14, backoffMs: 0 });
      const fr = await ds.createRequest({
        hostQuery: 'H', hostname: 'H', endpointId: 'ep', deviceOnlineAtSubmit: true, filePath: 'C:\\x', reason: null,
        requestedByUsername: 'jdoe', requestedByName: null, requestedByEmail: 'jdoe@example.org', status: 'ready', queueJobId: 'j',
      });
      expect(await (n as any).trigger(fr.id, 'ready')).toBe('failed');
      const rows = await groups();
      const mail = rows.find(r => r.source === 'mail')!;
      expect(mail).toMatchObject({ severity: 'error', kind: 'notification', route: 'ready' });
      expect((await store.get(mail.id))!.samples[0].context).toMatchObject({ requestId: fr.id, attempts: 3 });
      expect(JSON.stringify(await store.get(mail.id))).not.toContain('jdoe@example.org');
      const attempts = rows.find(r => r.source === 'console' && r.kind === 'mail')!;
      expect(attempts.count).toBe(3);
      expect(attempts.pattern).toContain('attempt <n>/<n> failed');
    } finally {
      warn.mockRestore();
      log.mockRestore();
      await ds.close();
    }
  });
});
