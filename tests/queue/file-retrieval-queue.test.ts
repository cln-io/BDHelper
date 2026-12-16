/**
 * Tests for the generic job queue and the retrieval/upload wrappers (real in-memory SQLite).
 */
import sqlite3 from 'sqlite3';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { JobDatabase, attemptsWithin, backoffMs, jobBudget, readQueueExpiresInDays, DEFAULT_EXPIRES_IN_DAYS, QueueValidationError } from '../../src/queue/job-queue.js';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue.js';
import { FileUploadQueue } from '../../src/queue/file-upload-queue.js';
import http from 'http';
import { isPrivateAddress, assertSafeWebhookUrl, createSafeLookup, postWebhook } from '../../src/queue/webhook.js';

// DeviceResolver stub: "pe1" (protected entity) / "ep1" (endpoint) / "HOST1" (hostname) are one device
/** Poll until `cond` holds (no fixed sleeps: a busy machine must not flip the outcome). */
async function until(cond: () => boolean | Promise<boolean>, ms = 4_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error('condition not met in time');
    await new Promise(r => setTimeout(r, 2));
  }
}

function makeClient(online: { value: boolean }) {
  const device = () => ({
    protectedEntityId: 'pe1', endpointId: 'ep1', name: 'HOST1', fqdn: null, ip: null, os: null,
    isOnline: online.value, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const
  });
  return {
    resolve: jest.fn(async (ref: string) => {
      if (['pe1', 'ep1', 'HOST1'].includes(ref)) return device();
      throw new Error(`Device "${ref}" not found`);
    }),
    isOnline: jest.fn(async (id: string) => (id === 'pe1' ? online.value : null))
  } as any;
}

// Download results come back through the public executeOperations API (FileDownloadResponse)
function makeOrchestrator(download: jest.Mock = jest.fn(async () => Buffer.from([0x50, 0x4b, 0x03, 0x04]))) {
  const orch: any = {
    downloadFile: download,
    executeOperations: jest.fn(async (req: any) => {
      const op = req.operations[0];
      if (op.type === 'download') {
        const content = await download(req.deviceId, op.data.filePath);
        return [{ success: true, fileContent: content, fileSize: content.length }];
      }
      return [{ success: true, fileSize: 3 }];
    })
  };
  return orch;
}

describe('job queue helpers', () => {
  it('backoff grows 1m,2m,5m,15m,30m and caps at 1h', () => {
    expect([1, 2, 3, 4, 5, 6, 7, 50].map(a => backoffMs(a) / 60000)).toEqual([1, 2, 5, 15, 30, 60, 60, 60]);
  });

  it('counts the attempts that fit into a window (1+2+5+15+30 min, then hourly)', () => {
    // 53 min for the first five gaps, then one attempt per hour
    expect(attemptsWithin(14 * 86400000)).toBe(341);
    expect(attemptsWithin(7 * 86400000)).toBe(173);
    expect(attemptsWithin(86400000)).toBe(29);
  });

  it('the default budget is every attempt in the 14-day window; an explicit one is honoured or clamped', () => {
    expect(DEFAULT_EXPIRES_IN_DAYS).toBe(14);
    expect(jobBudget({}, 14)).toEqual({ windowMs: 14 * 86400000, maxAttempts: 341 });
    expect(jobBudget({ maxAttempts: 5 }, 14)).toEqual({ windowMs: 14 * 86400000, maxAttempts: 5 });
    expect(jobBudget({ maxAttempts: 100000 }, 14).maxAttempts).toBe(341);
    expect(jobBudget({ expiresInDays: 7 }, 14)).toEqual({ windowMs: 7 * 86400000, maxAttempts: 173 });
    expect(jobBudget({ expiresInDays: 10000 }, 14).windowMs).toBe(365 * 86400000);
    // the last attempt of the default budget still lies inside the window, the next one would not
    const { windowMs, maxAttempts } = jobBudget({}, 14);
    let at = 0;
    for (let a = 1; a < maxAttempts; a++) at += backoffMs(a);
    expect(at).toBeLessThan(windowMs);
    expect(at + backoffMs(maxAttempts)).toBeGreaterThanOrEqual(windowMs);
  });

  it('reads QUEUE_EXPIRES_IN_DAYS (default 14, positive, at most 365)', () => {
    const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      expect(readQueueExpiresInDays({})).toBe(14);
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: '' })).toBe(14);
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: '21' })).toBe(21);
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: '0.5' })).toBe(0.5);
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: '9999' })).toBe(365);
      expect(err).not.toHaveBeenCalled();
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: '0' })).toBe(14);
      expect(readQueueExpiresInDays({ QUEUE_EXPIRES_IN_DAYS: 'two weeks' })).toBe(14);
      expect(err).toHaveBeenCalledTimes(2);
      expect(String(err.mock.calls[0][0])).toContain('QUEUE_EXPIRES_IN_DAYS');
    } finally {
      err.mockRestore();
    }
  });

  it('flags private, loopback and link-local addresses', () => {
    for (const ip of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1']) {
      expect(isPrivateAddress(ip)).toBe(true);
    }
    expect(isPrivateAddress('8.8.8.8')).toBe(false);
    expect(isPrivateAddress('2606:4700:4700::1111')).toBe(false);
  });

  it('rejects non-http and private webhook URLs', async () => {
    delete process.env.WEBHOOK_ALLOW_PRIVATE;
    await expect(assertSafeWebhookUrl('ftp://example.com/x')).rejects.toThrow(/http/);
    await expect(assertSafeWebhookUrl('http://127.0.0.1:8080/hook')).rejects.toThrow(/private/);
    await expect(assertSafeWebhookUrl('http://[::1]/hook')).rejects.toThrow(/private/);
    process.env.WEBHOOK_ALLOW_PRIVATE = 'true';
    await expect(assertSafeWebhookUrl('http://127.0.0.1/hook')).resolves.toBeInstanceOf(URL);
    delete process.env.WEBHOOK_ALLOW_PRIVATE;
  });
});

describe('webhook delivery (DNS-rebinding safe lookup)', () => {
  const stub = (addrs: string[]) => async () => addrs.map(a => ({ address: a, family: a.includes(':') ? 6 : 4 }));
  const call = (lookup: ReturnType<typeof createSafeLookup>, all: boolean) =>
    new Promise<{ err: any; addr: any }>(resolve => lookup('hook.example.com', { all }, (err, addr) => resolve({ err, addr })));

  beforeEach(() => { delete process.env.WEBHOOK_ALLOW_PRIVATE; });

  it('rejects a host resolving to any private address', async () => {
    const r = await call(createSafeLookup(stub(['93.184.216.34', '10.0.0.1'])), true);
    expect(r.err?.code).toBe('EWEBHOOKBLOCKED');
    const single = await call(createSafeLookup(stub(['93.184.216.34', '10.0.0.1'])), false);
    expect(single.err?.code).toBe('EWEBHOOKBLOCKED');
  });

  it('passes the checked public addresses to the socket', async () => {
    const all = await call(createSafeLookup(stub(['93.184.216.34', '2606:2800:220:1::1'])), true);
    expect(all.err).toBeNull();
    expect(all.addr.map((a: any) => a.address)).toEqual(['93.184.216.34', '2606:2800:220:1::1']);
    const one = await call(createSafeLookup(stub(['93.184.216.34'])), false);
    expect(one).toEqual({ err: null, addr: '93.184.216.34' });
  });

  it('postWebhook fails before connecting when lookup returns a private address', async () => {
    const server = http.createServer((_req, res) => res.end('ok'));
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as any).port;
    let hit = false;
    server.on('request', () => { hit = true; });
    await expect(postWebhook(`http://hook.example.com:${port}/x`, { a: 1 },
      { lookup: createSafeLookup(stub(['93.184.216.34', '127.0.0.1'])) })).rejects.toThrow(/private/);
    expect(hit).toBe(false);
    server.close();
  });

  it('postWebhook connects through the pinned lookup, sends JSON and keeps the Host header', async () => {
    let seen: { host?: string; body: string; type?: string } = { body: '' };
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => { seen = { host: req.headers.host, body, type: req.headers['content-type'] }; res.end('ok'); });
    });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as any).port;
    // Resolver points the public-looking name at the local test server; blocklist disabled for this test only
    const lookup = createSafeLookup(stub(['127.0.0.1']), () => false);
    await expect(postWebhook(`http://hook.example.com:${port}/x`, { jobId: 'j1' }, { lookup })).resolves.toBe(200);
    expect(seen).toEqual({ host: `hook.example.com:${port}`, body: '{"jobId":"j1"}', type: 'application/json' });
    server.close();
  });

  it('treats redirects as failures and blocks private IP literals', async () => {
    const server = http.createServer((_req, res) => { res.statusCode = 302; res.setHeader('Location', 'http://169.254.169.254/'); res.end(); });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as any).port;
    await expect(postWebhook(`http://hook.example.com:${port}/`, {}, { lookup: createSafeLookup(stub(['127.0.0.1']), () => false) }))
      .rejects.toThrow(/redirect 302/);
    server.close();
    await expect(postWebhook('http://10.0.0.1/x', {})).rejects.toThrow(/private/);
  });
});

describe('FileRetrievalQueue', () => {
  let db: JobDatabase;
  const online = { value: true };

  beforeEach(async () => {
    online.value = true;
    db = new JobDatabase(':memory:');
    await db.ready;
  });

  afterEach(async () => {
    await db.release();
  });

  it('creates all indexes', async () => {
    const rows = await db.all<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'jobs' AND name LIKE 'idx_%'`);
    expect(rows.map(r => r.name).sort()).toEqual(['idx_jobs_created_at', 'idx_jobs_device_id', 'idx_jobs_expires_at', 'idx_jobs_kind_status_next']);
  });

  it('resolves a hostname at submit (exact match only)', async () => {
    const client = makeClient(online);
    const q = new FileRetrievalQueue(client, makeOrchestrator(), { db });
    const id = await q.submitJob({ deviceId: 'HOST1', filePath: '/x', requestedBy: 't' });
    expect((await q.getJob(id))?.endpointId).toBe('ep1');
    expect(client.resolve).toHaveBeenCalledWith('HOST1', { exactOnly: true });
  });

  it('resolves the endpoint at submit, downloads bytes, and keeps content out of lists', async () => {
    const orch = makeOrchestrator();
    const q = new FileRetrievalQueue(makeClient(online), orch, { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: 'C:\\temp\\a.zip', requestedBy: 'test' });

    expect((await q.getJob(id))?.endpointId).toBe('ep1');
    await q.runCycle();

    expect(orch.downloadFile).toHaveBeenCalledWith('ep1', 'C:\\temp\\a.zip');
    const listed = await q.listJobs();
    expect(listed[0].status).toBe('completed');
    expect(listed[0].content).toBeUndefined();
    expect(listed[0].contentSize).toBe(4);
    const full = await q.getJob(id, { includeContent: true });
    expect(full?.content?.toString('hex')).toBe('504b0304');
    expect(full?.result).toEqual({ fileName: 'a.zip', fileSize: 4 });
  });

  it('does not attempt a download while the device is offline and backs off', async () => {
    online.value = false;
    const orch = makeOrchestrator();
    const q = new FileRetrievalQueue(makeClient(online), orch, { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    await q.runCycle();
    const job = await q.getJob(id);
    expect(orch.downloadFile).not.toHaveBeenCalled();
    expect(job?.status).toBe('pending');
    expect(job?.attempts).toBe(1);
    expect(job!.nextAttempt.getTime()).toBeGreaterThan(Date.now() + 50000);
  });

  it('keeps the archive name/type from the orchestrator and exposes live progress while transferring', async () => {
    let release!: () => void;
    const gate = new Promise<void>(r => { release = r; });
    const seen: Array<unknown> = [];
    const orch: any = {
      executeOperations: jest.fn(async (req: any) => {
        const op = req.operations[0];
        op.data.onProgress(0, 8);
        op.data.onProgress(4, 8);
        await gate;
        return [{ success: true, fileName: 'a.txt.zip', contentType: 'application/zip', fileContent: Buffer.from('PK\x03\x04body'), fileSize: 8 }];
      })
    };
    const q = new FileRetrievalQueue(makeClient(online), orch, { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/tmp/a.txt', requestedBy: 't' });
    const cycle = q.runCycle();
    await until(() => orch.executeOperations.mock.calls.length > 0); // the transfer is under way (no fixed sleep)
    seen.push(q.getProgress(id));
    expect(q.getWorkerState()).toMatchObject({ running: false, cycleInProgress: true });
    release();
    await cycle;
    expect(seen[0]).toMatchObject({ received: 4, total: 8 });
    expect(q.getProgress(id)).toBeNull();
    expect((await q.getJob(id))?.result).toEqual({ fileName: 'a.txt.zip', fileSize: 8, contentType: 'application/zip' });
  });

  it('overlapping cycles share one run (no double processing)', async () => {
    let release!: () => void;
    const gate = new Promise<void>(r => { release = r; });
    const download = jest.fn(async () => { await gate; return Buffer.from('x'); });
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(download), { db });
    await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    const a = q.runCycle();
    const b = q.runCycle();
    expect(a).toBe(b);
    await until(() => download.mock.calls.length > 0); // the shared run is downloading (no fixed sleep)
    release();
    await a;
    expect(download).toHaveBeenCalledTimes(1);
  });

  it('cancel sticks even if the running attempt finishes later', async () => {
    let release!: () => void;
    const gate = new Promise<void>(r => { release = r; });
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(jest.fn(async () => { await gate; return Buffer.from('x'); })), { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    const cycle = q.runCycle();
    await until(async () => (await q.getJob(id))?.status === 'processing'); // the attempt is running (no fixed sleep)
    expect((await q.getJob(id))?.status).toBe('processing');
    expect(await q.cancelJob(id)).toBe(true);
    release();
    await cycle;
    const job = await q.getJob(id, { includeContent: true });
    expect(job?.status).toBe('cancelled');
    expect(job?.content).toBeUndefined();
  });

  it('retry resets attempts; completed jobs cannot be retried', async () => {
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(jest.fn(async () => { throw new Error('boom'); })), { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't', maxAttempts: 1 });
    await q.runCycle();
    expect((await q.getJob(id))?.status).toBe('failed');
    expect(await q.retryJob(id)).toBe(true);
    const job = await q.getJob(id);
    expect(job?.status).toBe('pending');
    expect(job?.attempts).toBe(0);

    const ok = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db });
    const id2 = await ok.submitJob({ deviceId: 'pe1', filePath: '/y', requestedBy: 't' });
    await db.run(`UPDATE jobs SET status = 'completed' WHERE id = ?`, [id2]);
    expect(await ok.retryJob(id2)).toBe(false);
  });

  it('a request without limits keeps trying for 14 days with the budget that fits; the option overrides the window', async () => {
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    const job = (await q.getJob(id))!;
    expect(job.maxAttempts).toBe(341);
    expect(job.expiresAt.getTime() - job.createdAt.getTime()).toBe(14 * 86400000);
    expect((await db.get<any>(`SELECT expiry_window_ms FROM jobs WHERE id = ?`, [id]))?.expiry_window_ms).toBe(14 * 86400000);

    const short = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db, defaultExpiresInDays: 1 });
    const j2 = (await short.getJob(await short.submitJob({ deviceId: 'pe1', filePath: '/y', requestedBy: 't' })))!;
    expect(j2.maxAttempts).toBe(29);
    expect(j2.expiresAt.getTime() - j2.createdAt.getTime()).toBe(86400000);
    const j3 = (await q.getJob(await q.submitJob({ deviceId: 'pe1', filePath: '/z', requestedBy: 't', maxAttempts: 7 })))!;
    expect(j3.maxAttempts).toBe(7);
  });

  it('upload jobs get the same window and budget', async () => {
    const q = new FileUploadQueue(makeClient(online), makeOrchestrator(), { db });
    const id = await q.submitJob({ deviceId: 'pe1', fileName: 'a.txt', fileContent: Buffer.from('abc').toString('base64'), requestedBy: 't' });
    const job = (await q.getJob(id))!;
    expect(job.maxAttempts).toBe(341);
    expect(job.expiresAt.getTime() - job.createdAt.getTime()).toBe(14 * 86400000);
  });

  it('an offline attempt whose next try falls after the expiry ends the job as expired, also on its last budgeted attempt', async () => {
    online.value = false;
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't', maxAttempts: 3 });
    await db.run(`UPDATE jobs SET attempts = 2, expires_at = ? WHERE id = ?`, [new Date(Date.now() + 60000).toISOString(), id]);
    await q.runCycle();
    expect((await q.getJob(id))?.status).toBe('expired');

    // budget used up well inside the window: failed, as before
    const id2 = await q.submitJob({ deviceId: 'pe1', filePath: '/y', requestedBy: 't', maxAttempts: 3 });
    await db.run(`UPDATE jobs SET attempts = 2 WHERE id = ?`, [id2]);
    await q.runCycle();
    expect((await q.getJob(id2))?.status).toBe('failed');
  });

  it('re-queueing an expired job gives it its recorded window again from now (not the stretched one)', async () => {
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    // created 40 days ago, expiry already stretched by an earlier re-queue, expired yesterday
    await db.run(`UPDATE jobs SET status = 'expired', created_at = ?, expires_at = ? WHERE id = ?`,
      [new Date(Date.now() - 40 * 86400000).toISOString(), new Date(Date.now() - 86400000).toISOString(), id]);
    expect(await q.retryJob(id)).toBe(true);
    const job = (await q.getJob(id))!;
    expect(job.status).toBe('pending');
    expect(job.attempts).toBe(0);
    expect(job.maxAttempts).toBe(341);
    expect(Math.abs(job.expiresAt.getTime() - (Date.now() + 14 * 86400000))).toBeLessThan(5000);

    // rows from before the column: expires_at - created_at, as before
    const id2 = await q.submitJob({ deviceId: 'pe1', filePath: '/y', requestedBy: 't' });
    await db.run(`UPDATE jobs SET status = 'expired', expiry_window_ms = NULL, created_at = ?, expires_at = ? WHERE id = ?`,
      [new Date(Date.now() - 4 * 86400000).toISOString(), new Date(Date.now() - 86400000).toISOString(), id2]);
    expect(await q.retryJob(id2)).toBe(true);
    expect(Math.abs((await q.getJob(id2))!.expiresAt.getTime() - (Date.now() + 3 * 86400000))).toBeLessThan(5000);
  });

  it('recovers stale processing jobs', async () => {
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db, staleProcessingMinutes: 10 });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't' });
    await db.run(`UPDATE jobs SET status = 'processing', claimed_at = ? WHERE id = ?`, [new Date(Date.now() - 3600000).toISOString(), id]);
    expect(await q.recoverStaleJobs()).toBe(1);
    expect((await q.getJob(id))?.status).toBe('pending');
  });

  it('rejects private webhook URLs at submit', async () => {
    const q = new FileRetrievalQueue(makeClient(online), makeOrchestrator(), { db });
    await expect(q.submitJob({ deviceId: 'pe1', filePath: '/x', requestedBy: 't', webhookUrl: 'http://169.254.169.254/' }))
      .rejects.toBeInstanceOf(QueueValidationError);
  });
});

describe('FileUploadQueue', () => {
  it('marks console-only uploads as stored_in_console', async () => {
    const db = new JobDatabase(':memory:');
    await db.ready;
    const orch = makeOrchestrator();
    const q = new FileUploadQueue(makeClient({ value: true }), orch, { db });
    const id = await q.submitJob({ deviceId: 'pe1', fileName: 'a.txt', fileContent: Buffer.from('abc').toString('base64'), requestedBy: 't' });
    await q.runCycle();
    const job = await q.getJob(id);
    expect(job?.status).toBe('stored_in_console');
    expect(job?.result?.endpointDelivered).toBe(false);
    expect(orch.executeOperations.mock.calls[0][0].operations[0].data.file.toString()).toBe('abc');
    await db.release();
  });
});

describe('retry window upgrade of waiting jobs', () => {
  it('extends jobs still waiting under the old 7-day / 100-attempt defaults to 14 days from creation, once', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'jobq-')), 'queue.db');
    const day = 86400000;
    const c = Date.now() - 3 * day;
    const iso = (t: number) => new Date(t).toISOString();
    // [id, status, max_attempts, expires_at]
    const rows: Array<[string, string, number, string]> = [
      ['old-default', 'pending', 100, iso(c + 7 * day)],
      ['old-processing', 'processing', 100, iso(c + 7 * day)],
      ['explicit-attempts', 'pending', 20, iso(c + 7 * day)],
      ['explicit-window', 'pending', 100, iso(c + 3 * day)],
      ['finished', 'expired', 100, iso(c + 7 * day)],
    ];
    await new Promise<void>((resolve, reject) => {
      const old = new sqlite3.Database(file);
      old.exec(`
        CREATE TABLE jobs (id TEXT PRIMARY KEY, kind TEXT NOT NULL, device_id TEXT NOT NULL, endpoint_id TEXT,
          requested_by TEXT NOT NULL, webhook_url TEXT, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 100, created_at TEXT NOT NULL, last_attempt TEXT, next_attempt TEXT NOT NULL,
          expires_at TEXT NOT NULL, completed_at TEXT, claimed_at TEXT, payload TEXT NOT NULL DEFAULT '{}', result TEXT,
          error TEXT, content BLOB, content_size INTEGER, content_evicted_at TEXT, evict_reason TEXT, last_download_at TEXT);
        ${rows.map(([id, status, max, exp]) => `INSERT INTO jobs (id, kind, device_id, requested_by, status, attempts, max_attempts,
          created_at, next_attempt, expires_at) VALUES ('${id}', 'file_retrieval', 'pe1', 't', '${status}', 90, ${max},
          '${iso(c)}', '${iso(c)}', '${exp}');`).join('\n')}
        PRAGMA user_version = 1;
      `, err => old.close(() => (err ? reject(err) : resolve())));
    });

    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const db = new JobDatabase(file);
      await db.ready;
      const got = new Map((await db.all<any>(`SELECT id, max_attempts, expires_at, expiry_window_ms FROM jobs`)).map(r => [r.id, r]));
      for (const id of ['old-default', 'old-processing']) {
        expect(got.get(id)).toEqual({ id, max_attempts: 341, expires_at: iso(c + 14 * day), expiry_window_ms: 14 * day });
      }
      expect(got.get('explicit-attempts')).toMatchObject({ max_attempts: 20, expires_at: iso(c + 7 * day), expiry_window_ms: null });
      expect(got.get('explicit-window')).toMatchObject({ max_attempts: 100, expires_at: iso(c + 3 * day), expiry_window_ms: null });
      expect(got.get('finished')).toMatchObject({ max_attempts: 100, expires_at: iso(c + 7 * day) });
      expect(log.mock.calls.some(a => /2 waiting job\(s\) created under the old 7-day/.test(String(a[0])))).toBe(true);
      expect((await db.get<any>('PRAGMA user_version'))?.user_version).toBe(2);
      // once only: a row put back to the old shape is not touched on the next open
      await db.run(`UPDATE jobs SET max_attempts = 100, expires_at = ?, expiry_window_ms = NULL WHERE id = 'old-default'`, [iso(c + 7 * day)]);
      await db.release();
      const again = new JobDatabase(file);
      await again.ready;
      expect((await again.get<any>(`SELECT max_attempts FROM jobs WHERE id = 'old-default'`))?.max_attempts).toBe(100);
      await again.release();
    } finally {
      log.mockRestore();
    }
  });
});

describe('legacy migration', () => {
  it('imports old file_retrieval_jobs / file_upload_jobs rows once', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'jobq-')), 'queue.db');
    await new Promise<void>((resolve, reject) => {
      const legacy = new sqlite3.Database(file);
      legacy.exec(`
        CREATE TABLE file_retrieval_jobs (id TEXT PRIMARY KEY, device_id TEXT, file_path TEXT, requested_by TEXT, webhook_url TEXT,
          status TEXT, attempts INTEGER, max_attempts INTEGER, created_at TEXT, last_attempt TEXT, next_attempt TEXT, expires_at TEXT,
          completed_at TEXT, file_content BLOB, file_name TEXT, file_size INTEGER, error TEXT);
        INSERT INTO file_retrieval_jobs VALUES ('r1','pe1','/a','t',NULL,'failed',3,100,'2025-01-01T00:00:00.000Z',NULL,
          '2025-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z',NULL,NULL,NULL,NULL,'Cancelled by user');
        CREATE TABLE file_upload_jobs (id TEXT PRIMARY KEY, device_id TEXT, file_name TEXT, destination_path TEXT, requested_by TEXT,
          webhook_url TEXT, status TEXT, attempts INTEGER, max_attempts INTEGER, created_at TEXT, last_attempt TEXT, next_attempt TEXT,
          expires_at TEXT, completed_at TEXT, file_size INTEGER, error TEXT, file_content BLOB);
        INSERT INTO file_upload_jobs VALUES ('u1','pe1','a.txt',NULL,'t',NULL,'completed',1,100,'2025-01-01T00:00:00.000Z',NULL,
          '2025-01-01T00:00:00.000Z','2099-01-01T00:00:00.000Z','2025-01-01T00:01:00.000Z',3,NULL,X'616263');
      `, err => legacy.close(() => (err ? reject(err) : resolve())));
    });

    const db = new JobDatabase(file);
    await db.ready;
    const rows = await db.all<any>(`SELECT id, kind, status, payload, content_size FROM jobs ORDER BY id`);
    expect(rows).toEqual([
      { id: 'r1', kind: 'file_retrieval', status: 'cancelled', payload: '{"filePath":"/a"}', content_size: null },
      { id: 'u1', kind: 'file_upload', status: 'stored_in_console', payload: '{"fileName":"a.txt","destinationPath":null}', content_size: 3 }
    ]);
    await db.release();
  });
});
