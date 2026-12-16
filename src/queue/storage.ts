/**
 * Storage policy for retrieved file content (the BLOBs the job queue keeps in queue.db).
 * Content eviction is independent of job expiry: `expires_at` limits how long a *pending*
 * job keeps retrying; the policy below limits how long *completed* content is kept.
 */

export const DEFAULT_STORAGE_QUOTA_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
export const DEFAULT_STORAGE_RETENTION_DAYS = 31;
export const DEFAULT_STORAGE_SWEEP_INTERVAL_MS = 10 * 60 * 1000;

export type EvictReason = 'quota' | 'retention' | 'manual';

export interface StoragePolicy {
  quotaBytes: number;      // 0 = storing retrieved content is disabled (submit is rejected)
  retentionDays: number;   // 0 = no age limit
  sweepIntervalMs: number;
}

export interface StorageStats {
  usedBytes: number;
  quotaBytes: number;
  percent: number;
  retentionDays: number;
  jobsWithContent: number;
  oldestContentAt: string | null;
  evictedCount: Record<EvictReason, number>;
  lastSweepAt: string | null;
}

function nonNegative(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

/** STORAGE_QUOTA_BYTES (default 2 GiB), STORAGE_RETENTION_DAYS (31), STORAGE_SWEEP_INTERVAL_MS (10 min). */
export function readStoragePolicy(env: NodeJS.ProcessEnv = process.env): StoragePolicy {
  return {
    quotaBytes: nonNegative(env.STORAGE_QUOTA_BYTES, DEFAULT_STORAGE_QUOTA_BYTES),
    retentionDays: nonNegative(env.STORAGE_RETENTION_DAYS, DEFAULT_STORAGE_RETENTION_DAYS),
    sweepIntervalMs: Math.max(nonNegative(env.STORAGE_SWEEP_INTERVAL_MS, DEFAULT_STORAGE_SWEEP_INTERVAL_MS), 1000),
  };
}
