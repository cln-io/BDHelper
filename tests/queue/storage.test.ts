/**
 * Retrieved-content storage policy: retention sweep, oldest-first quota eviction,
 * post-completion quota check, manual eviction, and that job expiry is unaffected.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { JobDatabase } from '../../src/queue/job-queue.js';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue.js';
import { DEFAULT_STORAGE_QUOTA_BYTES, readStoragePolicy, type StoragePolicy } from '../../src/queue/storage.js';

function makeClient() {
  const device = { protectedEntityId: 'pe1', endpointId: 'ep1', name: 'HOST1', fqdn: null, ip: null, os: null,
    isOnline: true, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const };
  return { resolve: jest.fn(async () => device), isOnline: jest.fn(async () => true) } as any;
}

/** Orchestrator whose download returns `sizes[filePath]` bytes. */
function makeOrchestrator(sizes: Record<string, number>) {
  return {
    executeOperations: jest.fn(async (req: any) => {
      const p = req.operations[0].data.filePath as string;
      const content = Buffer.alloc(sizes[p] ?? 1, 0x41);
      return [{ success: true, fileContent: content, fileSize: content.length }];
    })
  } as any;
}

const policy = (p: Partial<StoragePolicy> = {}): StoragePolicy => ({ quotaBytes: 100, retentionDays: 14, sweepIntervalMs: 60000, ...p });

describe('storage policy', () => {
  let db: JobDatabase;
  beforeEach(async () => {
    db = new JobDatabase(':memory:');
    await db.ready;
  });
  afterEach(async () => {
    await db.release();
  });

  async function retrieve(q: FileRetrievalQueue, filePath: string, completedAt?: string): Promise<string> {
    const id = await q.submitJob({ deviceId: 'pe1', filePath, requestedBy: 't' });
    await q.runCycle();
    if (completedAt) await db.run('UPDATE jobs SET completed_at = ? WHERE id = ?', [completedAt, id]);
    return id;
  }

  it('a failing storage sweep is a console error, not swallowed', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({}), { db, storage: policy() });
    jest.spyOn(q, 'sweepStorage').mockRejectedValue(new Error('SQLITE_BUSY: database is locked'));
    const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      q.startWorker(60_000);
      for (const end = Date.now() + 4_000; Date.now() < end && !err.mock.calls.length;) await new Promise(r => setTimeout(r, 10)); // until logged (bounded)
      expect(err.mock.calls.map(c => String(c[0]))).toContainEqual(expect.stringMatching(/\[FILE-QUEUE\] Storage sweep failed \(retention and quota eviction did not run\): SQLITE_BUSY/));
    } finally {
      q.stopWorker();
      err.mockRestore();
      log.mockRestore();
    }
  });

  it('reads env with a 2 GiB / 14 day / 10 min default', () => {
    expect(DEFAULT_STORAGE_QUOTA_BYTES).toBe(2147483648);
    expect(readStoragePolicy({})).toEqual({ quotaBytes: 2147483648, retentionDays: 31, sweepIntervalMs: 600000 });
    expect(readStoragePolicy({ STORAGE_QUOTA_BYTES: '0', STORAGE_RETENTION_DAYS: '3', STORAGE_SWEEP_INTERVAL_MS: 'x' }))
      .toEqual({ quotaBytes: 0, retentionDays: 3, sweepIntervalMs: 600000 });
  });

  it('adds the eviction columns idempotently', async () => {
    const cols = (await db.all<{ name: string }>('PRAGMA table_info(jobs)')).map(c => c.name);
    expect(cols).toEqual(expect.arrayContaining(['content_evicted_at', 'evict_reason', 'last_download_at']));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jobs-mig-'));
    try {
      for (let i = 0; i < 2; i++) {
        const f = new JobDatabase(path.join(dir, 'q.db'));
        await f.ready;
        const c = (await f.all<{ name: string }>('PRAGMA table_info(jobs)')).map(x => x.name);
        expect(c.filter(n => n === 'evict_reason')).toHaveLength(1);
        await f.release();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('retention sweep evicts content older than the window and keeps the row', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({ '/old': 5, '/new': 5 }), { db, storage: policy() });
    const old = await retrieve(q, '/old', new Date(Date.now() - 15 * 86400000).toISOString());
    const fresh = await retrieve(q, '/new');
    expect(await q.sweepStorage()).toEqual({ retention: 1, quota: 0 });
    const o = await q.getJob(old, { includeContent: true });
    expect(o).toMatchObject({ status: 'completed', evictReason: 'retention', contentSize: 5 });
    expect(o?.content).toBeUndefined();
    expect(o?.contentEvictedAt).toBeInstanceOf(Date);
    expect((await q.getJob(fresh, { includeContent: true }))?.content?.length).toBe(5);
    const stats = await q.getStorageStats();
    expect(stats).toMatchObject({ usedBytes: 5, quotaBytes: 100, percent: 5, retentionDays: 14, jobsWithContent: 1,
      evictedCount: { quota: 0, retention: 1, manual: 0 } });
    expect(stats.lastSweepAt).toBeTruthy();
  });

  it('quota eviction removes the oldest completed jobs first until under quota', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({ '/a': 40, '/b': 40, '/c': 40 }),
      { db, storage: policy({ quotaBytes: 1000 }) });
    const a = await retrieve(q, '/a', '2026-11-01T00:00:00.000Z');
    const b = await retrieve(q, '/b', '2026-11-02T00:00:00.000Z');
    const c = await retrieve(q, '/c', '2026-11-03T00:00:00.000Z');
    (q as any).storage.quotaBytes = 50; // shrink the quota: 120 bytes stored
    expect(await q.enforceQuota()).toBe(2);
    expect((await q.getJob(a))?.evictReason).toBe('quota');
    expect((await q.getJob(b))?.evictReason).toBe('quota');
    expect((await q.getJob(c))?.evictReason).toBeUndefined();
    expect((await q.getStorageStats()).usedBytes).toBe(40);
  });

  it('ties on completed_at go to the least recently downloaded', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({ '/a': 30, '/b': 30 }), { db, storage: policy({ quotaBytes: 1000 }) });
    const same = '2026-11-01T00:00:00.000Z';
    const a = await retrieve(q, '/a', same);
    const b = await retrieve(q, '/b', same);
    await q.markDownloaded(a);
    (q as any).storage.quotaBytes = 40;
    await q.enforceQuota();
    expect((await q.getJob(b))?.evictReason).toBe('quota');
    expect((await q.getJob(a))?.evictReason).toBeUndefined();
  });

  it('checks the quota right after a job completes', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({ '/a': 60, '/b': 60 }), { db, storage: policy({ quotaBytes: 100 }) });
    const a = await retrieve(q, '/a');
    await db.run('UPDATE jobs SET completed_at = ? WHERE id = ?', ['2026-01-01T00:00:00.000Z', a]);
    const b = await retrieve(q, '/b'); // 120 > 100: the older one goes without waiting for a sweep
    expect((await q.getJob(a))?.evictReason).toBe('quota');
    expect((await q.getJob(b, { includeContent: true }))?.content?.length).toBe(60);
  });

  it('manual eviction, idempotent', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({ '/a': 3 }), { db, storage: policy() });
    const a = await retrieve(q, '/a');
    expect(await q.evictContent(a, 'manual')).toBe(true);
    expect(await q.evictContent(a, 'manual')).toBe(false);
    expect((await q.getStorageStats()).evictedCount.manual).toBe(1);
  });

  it('rejects new retrievals when the quota is 0', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({}), { db, storage: policy({ quotaBytes: 0 }) });
    await expect(q.submitJob({ deviceId: 'pe1', filePath: '/a', requestedBy: 't' })).rejects.toThrow(/STORAGE_QUOTA_BYTES is 0/);
  });

  it('does not touch job expiry: an expired pending job is still expired, not evicted', async () => {
    const q = new FileRetrievalQueue(makeClient(), makeOrchestrator({}), { db, storage: policy() });
    const id = await q.submitJob({ deviceId: 'pe1', filePath: '/a', requestedBy: 't' });
    await db.run(`UPDATE jobs SET expires_at = ? WHERE id = ?`, ['2000-01-01T00:00:00.000Z', id]);
    await q.sweepStorage();
    await q.runCycle();
    const job = await q.getJob(id);
    expect(job?.status).toBe('expired');
    expect(job?.contentEvictedAt).toBeUndefined();
  });
});
