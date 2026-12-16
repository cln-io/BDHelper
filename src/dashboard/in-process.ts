/**
 * In-process dashboard ports: call the file retrieval JobQueue and the server's
 * DeviceResolver directly instead of looping back over HTTP. EDRAPIServer passes
 * these to registerDashboard(); the HTTP ports in queue-port.ts / hosts.ts remain
 * as a fallback for a dashboard hosted without them.
 */
import { redactForLog } from '../server/log-safe.js';
import type { FileRetrievalJob, QueueJobRequest } from '../types/index.js';
import type { DeviceResolver } from '../server/device-resolver.js';
import { isMongoId } from '../server/device-resolver.js';
import type { DeviceSummary } from '../types/index.js';
import type { FileQueuePort, QueueJobSnapshot } from './queue-port.js';
import type { DeviceLookup, HostSummary } from './hosts.js';

/** What the port needs from FileRetrievalQueue. */
export interface RetrievalQueueLike {
  submitJob(request: QueueJobRequest): Promise<string>;
  getJob(jobId: string, opts?: { includeContent?: boolean }): Promise<FileRetrievalJob | null>;
  cancelJob(jobId: string): Promise<boolean>;
  /** Live byte progress of a running attempt (JobQueue.getProgress). */
  getProgress?(jobId: string): { received: number; total: number | null; updatedAt: Date } | null;
  /** Storage policy hooks (JobQueue). */
  evictContent?(jobId: string, reason: 'manual'): Promise<boolean>;
  markDownloaded?(jobId: string): Promise<void>;
  getStoragePolicy?(): { retentionDays: number } | null;
}

export type OnlineResolver = Pick<DeviceResolver, 'isOnline' | 'resolve'>;

const ACTIVE = new Set(['pending', 'processing']);

/**
 * Online flag per device with a short TTL: the dashboard sync polls every active
 * request every few seconds and must not turn that into one RPC per tick.
 */
export function createOnlineCache(devices: OnlineResolver, ttlMs: number = 30_000, now: () => number = Date.now) {
  const cache = new Map<string, { at: number; value: boolean | null }>();
  const lastError = new Map<string, string>();
  return async (job: FileRetrievalJob): Promise<boolean | null> => {
    const key = job.payload.protectedEntityId || job.endpointId || job.deviceId;
    const hit = cache.get(key);
    if (hit && now() - hit.at < ttlMs) return hit.value;
    let value: boolean | null = null;
    try {
      value = job.payload.protectedEntityId
        ? await devices.isOnline(job.payload.protectedEntityId)
        : (await devices.resolve(job.endpointId || job.deviceId, { exactOnly: true })).isOnline;
      lastError.delete(key);
    } catch (e) {
      value = null; // unknown; the dashboard keeps its current state
      // Repeats every TTL per device while it lasts: one line per device and distinct error
      const why = redactForLog(e);
      if (lastError.get(key) !== why) console.warn(`[dashboard] online check for ${key} failed, host state stays as it was: ${why}`);
      lastError.set(key, why);
      if (lastError.size > 1000) lastError.clear();
    }
    cache.set(key, { at: now(), value });
    if (cache.size > 1000) {
      for (const [k, v] of cache) if (now() - v.at >= ttlMs) cache.delete(k);
    }
    return value;
  };
}

export function snapshotFromQueueJob(
  job: FileRetrievalJob,
  isHostOnline: boolean | null,
  progress: { received: number; total: number | null; updatedAt: Date } | null = null,
  retentionDays: number | null = null
): QueueJobSnapshot {
  const snap: QueueJobSnapshot = {
    status: job.status,
    attempts: job.attempts,
    nextAttempt: job.nextAttempt ? job.nextAttempt.toISOString() : null,
    error: job.error ?? null,
    fileSize: job.result?.fileSize ?? job.contentSize ?? null,
    isHostOnline,
    maxAttempts: job.maxAttempts ?? null,
  };
  if (job.result?.fileName) snap.fileName = job.result.fileName;
  if (job.result?.contentType) snap.contentType = job.result.contentType;
  if (job.contentEvictedAt) {
    snap.contentEvictedAt = job.contentEvictedAt.toISOString();
    snap.evictReason = job.evictReason ?? null;
  } else if (job.status === 'completed' && job.completedAt && retentionDays && retentionDays > 0) {
    snap.contentExpiresAt = new Date(job.completedAt.getTime() + retentionDays * 86400000).toISOString();
  }
  if (progress) {
    snap.progress = { receivedBytes: progress.received, totalBytes: progress.total, updatedAt: progress.updatedAt.toISOString() };
  }
  return snap;
}

export function createJobQueuePort(queue: RetrievalQueueLike, devices: OnlineResolver, opts: { onlineTtlMs?: number } = {}): FileQueuePort {
  const online = createOnlineCache(devices, opts.onlineTtlMs);
  return {
    async submit(input) {
      const jobId = await queue.submitJob({ deviceId: input.endpointId, filePath: input.filePath, requestedBy: input.requestedBy });
      return { jobId };
    },
    async get(jobId) {
      const job = await queue.getJob(jobId);
      if (!job) return null;
      const active = ACTIVE.has(job.status);
      return snapshotFromQueueJob(job, active ? await online(job) : null,
        active && queue.getProgress ? queue.getProgress(jobId) : null,
        queue.getStoragePolicy?.()?.retentionDays ?? null);
    },
    cancel: jobId => queue.cancelJob(jobId),
    async content(jobId) {
      const job = await queue.getJob(jobId, { includeContent: true });
      if (job?.content && queue.markDownloaded) await queue.markDownloaded(jobId).catch(() => undefined);
      return job?.content ?? null;
    },
    ...(queue.evictContent ? { evict: (jobId: string) => queue.evictContent!(jobId, 'manual') } : {}),
  };
}

export function hostFromSummary(d: DeviceSummary): HostSummary {
  return {
    id: d.protectedEntityId,
    endpointId: d.endpointId,
    name: d.name,
    fqdn: d.fqdn,
    ip: d.ip,
    os: d.os,
    isOnline: d.isOnline,
    lastSeen: d.lastSync,
  };
}

/** Host search box: one name-filtered readRecordsNirvana (exact matches first), or an id lookup. */
export function createResolverDeviceLookup(resolver: Pick<DeviceResolver, 'search' | 'resolve'>): DeviceLookup {
  return async (query: string) => {
    const q = query.trim();
    if (isMongoId(q)) {
      try {
        return [hostFromSummary(await resolver.resolve(q))];
      } catch {
        // not an id after all: fall through to the name search
      }
    }
    const { exact, prefix } = await resolver.search(q);
    const seen = new Set<string>();
    return [...exact, ...prefix]
      .filter(d => (seen.has(d.protectedEntityId) ? false : (seen.add(d.protectedEntityId), true)))
      .map(hostFromSummary);
  };
}
