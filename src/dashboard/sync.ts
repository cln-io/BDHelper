/**
 * Background sync: mirrors queue job state into dashboard requests.
 */
import type { FileQueuePort, QueueJobSnapshot } from './queue-port.js';
import type { DashboardStore, FileRequest, RequestStatus } from './store.js';

const OFFLINE_ERROR = /offline|not online|unreachable|not connected|no connection|timed? ?out/i;

/** Map a queue job snapshot to a request status (null = unknown queue status, keep current). */
export function mapJobStatus(job: QueueJobSnapshot): RequestStatus | null {
  switch (job.status) {
    case 'completed':
      return job.contentEvictedAt ? 'evicted' : 'ready';
    case 'failed':
      return 'failed';
    case 'cancelled':
    case 'canceled':
      return 'cancelled';
    case 'expired':
      return 'expired';
    case 'processing':
    case 'running':
      return 'retrieving';
    case 'pending':
    case 'queued':
      if (job.isHostOnline === true) return 'retrieving';
      if (job.isHostOnline === false) return 'waiting_for_host';
      // Host state unknown (today's queue does not report it): only call it
      // waiting_for_host when the last error says the host was unreachable;
      // other retries (session/transfer errors) stay queued.
      return job.attempts > 0 && OFFLINE_ERROR.test(job.error || '') ? 'waiting_for_host' : 'queued';
    default:
      return null;
  }
}

const SYSTEM_ACTOR = 'system';
export const READY_SYNC_EVERY = 12;

/** Sync one request; returns true when the status changed. */
export async function syncRequest(store: DashboardStore, port: FileQueuePort, req: FileRequest): Promise<boolean> {
  if (!req.queueJobId) return false;
  const job = await port.get(req.queueJobId);
  if (job === null) {
    if (req.status === 'ready') return false; // keep a finished request; the download route reports missing content
    await store.updateRequest(req.id, { status: 'failed', lastError: 'Queue job no longer exists' });
    await store.addEvent(req.id, 'status_changed', SYSTEM_ACTOR, {
      from: req.status, to: 'failed', reason: 'queue job not found',
    });
    return true;
  }
  let next = mapJobStatus(job) ?? req.status;
  // Unknown host state must not flip a request known to be waiting (e.g. host offline at submit) back to queued.
  if (next === 'queued' && req.status === 'waiting_for_host' && (job.isHostOnline ?? null) === null) next = 'waiting_for_host';
  const patch: Partial<FileRequest> = {};
  if (job.attempts !== req.attempts) patch.attempts = job.attempts;
  const nextAttempt = job.nextAttempt ?? null;
  if (nextAttempt !== req.nextAttemptAt) patch.nextAttemptAt = nextAttempt;
  const err = job.error ?? null;
  if (err !== req.lastError) patch.lastError = err;
  if (job.fileSize !== undefined && job.fileSize !== null && job.fileSize !== req.fileSize) patch.fileSize = job.fileSize;
  if (job.fileName && job.fileName !== req.fileName) patch.fileName = job.fileName;
  if (job.contentType && job.contentType !== req.contentType) patch.contentType = job.contentType;
  if (job.contentEvictedAt && job.contentEvictedAt !== req.contentEvictedAt) {
    patch.contentEvictedAt = job.contentEvictedAt;
    patch.evictReason = job.evictReason ?? null;
  }
  if (job.contentExpiresAt !== undefined && (job.contentExpiresAt ?? null) !== req.contentExpiresAt) {
    patch.contentExpiresAt = job.contentExpiresAt ?? null;
  }
  const changed = next !== req.status;
  if (changed) {
    patch.status = next;
    if (next === 'ready') patch.completedAt = new Date().toISOString();
  }
  if (Object.keys(patch).length > 0) await store.updateRequest(req.id, patch);
  if (changed) {
    await store.addEvent(req.id, 'status_changed', SYSTEM_ACTOR, {
      from: req.status,
      to: next,
      queueStatus: job.status,
      attempts: job.attempts,
      ...(err ? { error: err } : {}),
      ...(next === 'evicted' ? { evictReason: job.evictReason ?? null } : {}),
    });
  }
  return changed;
}

/**
 * Sync every active request. `includeReady` also re-checks ready requests, whose content
 * the queue may have evicted (quota / retention); the loop does that every READY_SYNC_EVERY ticks.
 */
export async function syncAll(store: DashboardStore, port: FileQueuePort, opts: { includeReady?: boolean } = {}): Promise<number> {
  const active = [...await store.listActive(), ...(opts.includeReady ? await store.listReady() : [])];
  let changed = 0;
  for (const req of active) {
    try {
      if (await syncRequest(store, port, req)) changed++;
    } catch (e) {
      // Transient queue errors: try again next tick. Never log request headers / identities here.
      console.warn(`[dashboard] sync failed for request ${req.id}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return changed;
}

export function startSyncLoop(store: DashboardStore, port: FileQueuePort, intervalMs: number): () => void {
  let running = false;
  let tick = 0;
  const timer = setInterval(() => {
    if (running) return;
    running = true;
    syncAll(store, port, { includeReady: tick++ % READY_SYNC_EVERY === 0 })
      .catch(e => console.warn(`[dashboard] sync loop error: ${e instanceof Error ? e.message : String(e)}`))
      .finally(() => {
        running = false;
      });
  }, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
