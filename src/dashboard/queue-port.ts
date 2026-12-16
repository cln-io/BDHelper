/**
 * Port between the dashboard and the file retrieval queue.
 *
 * The dashboard deliberately does not touch queue internals (the queue is
 * being replaced by a generic JobQueue). The default implementation talks to
 * the public REST routes over HTTP. The integration pass may swap this for a
 * direct in-process port (pass `queuePort` to registerDashboard()) that calls
 * the JobQueue directly — the interface below is all the dashboard needs.
 */

export interface QueueJobSnapshot {
  status: string;
  attempts: number;
  nextAttempt?: string | null;
  error?: string | null;
  fileSize?: number | null;
  isHostOnline?: boolean | null;
  maxAttempts?: number | null;
  /** From the job result: "<base>.zip" / application/zip for the console archive. */
  fileName?: string | null;
  contentType?: string | null;
  /** Live byte progress of a running attempt (in-memory on the queue; absent when idle). */
  progress?: TransferProgress | null;
  /** Storage policy: content dropped (job row kept) and when content of a completed job will expire. */
  contentEvictedAt?: string | null;
  evictReason?: string | null;
  contentExpiresAt?: string | null;
}

export interface TransferProgress {
  receivedBytes: number;
  totalBytes: number | null;
  updatedAt: string;
}

export interface FileQueuePort {
  submit(input: { endpointId: string; filePath: string; requestedBy: string }): Promise<{ jobId: string }>;
  get(jobId: string): Promise<QueueJobSnapshot | null>;
  cancel(jobId: string): Promise<boolean>;
  content(jobId: string): Promise<Buffer | null>;
  /** Drop the stored content (reason 'manual'); optional: the HTTP port cannot. */
  evict?(jobId: string): Promise<boolean>;
}

type Json = Record<string, unknown>;

function isObj(v: unknown): v is Json {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Unwrap `{job:{...}}`, `{data:{...}}` envelopes; return the job-like object. */
export function unwrapJob(body: unknown): Json | null {
  if (!isObj(body)) return null;
  for (const key of ['job', 'data']) {
    const inner = body[key];
    if (isObj(inner) && (typeof inner.status === 'string' || typeof inner.id === 'string')) {
      return inner;
    }
  }
  return body;
}

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return null;
}

/** Map a queue job JSON (old or new shape) to the snapshot the dashboard uses. */
export function snapshotFromJob(job: Json): QueueJobSnapshot {
  const result = isObj(job.result) ? job.result : {};
  const err = job.error ?? job.lastError ?? job.last_error;
  const online = job.isHostOnline ?? job.hostOnline ?? job.deviceOnline ?? job.isOnline;
  return {
    status: String(job.status ?? 'unknown').toLowerCase(),
    attempts: num(job.attempts) ?? 0,
    nextAttempt: str(job.nextAttempt) ?? str(job.next_attempt) ?? str(job.nextAttemptAt) ?? null,
    error: typeof err === 'string' ? err : isObj(err) && typeof err.message === 'string' ? err.message : null,
    fileSize: num(job.fileSize) ?? num(job.file_size) ?? num(result.fileSize) ?? num(result.size) ?? null,
    isHostOnline: typeof online === 'boolean' ? online : null,
    maxAttempts: num(job.maxAttempts) ?? num(job.max_attempts) ?? null,
    fileName: str(result.fileName) ?? str(job.fileName) ?? null,
    contentType: str(result.contentType) ?? str(job.contentType) ?? null,
    progress: progressFrom(job.progress),
    contentEvictedAt: str(job.contentEvictedAt) ?? null,
    evictReason: str(job.evictReason) ?? null,
  };
}

function progressFrom(v: unknown): TransferProgress | null {
  if (!isObj(v)) return null;
  const received = num(v.receivedBytes) ?? num(v.received);
  if (received === null) return null;
  const updated = v.updatedAt;
  return {
    receivedBytes: received,
    totalBytes: num(v.totalBytes) ?? num(v.total) ?? null,
    updatedAt: typeof updated === 'string' ? updated : updated instanceof Date ? updated.toISOString() : new Date().toISOString(),
  };
}

/** Extract file bytes from a job JSON: base64 `fileContent` (today) or `content` (after rewrite). */
export function contentFromJob(job: Json): Buffer | null {
  const result = isObj(job.result) ? job.result : {};
  const candidates: unknown[] = [job.fileContent, job.content, result.fileContent, result.content];
  for (const c of candidates) {
    if (typeof c === 'string' && c.length > 0) return Buffer.from(c, 'base64');
    if (isObj(c)) {
      // { encoding: 'base64', data: '...' } or Node Buffer JSON { type:'Buffer', data:[...] }
      if (typeof c.data === 'string') return Buffer.from(c.data, c.encoding === 'utf8' ? 'utf8' : 'base64');
      if (Array.isArray(c.data)) return Buffer.from(c.data as number[]);
    }
  }
  return null;
}

/**
 * HTTP implementation against the existing public routes:
 *   POST   /api/queue/files            {deviceId, filePath, requestedBy}
 *   GET    /api/queue/files/:jobId     (content inline today; `?include=content` after the rewrite)
 *   DELETE /api/queue/files/:jobId
 */
export function createHttpQueuePort(baseUrl: string, timeoutMs: number = 15000): FileQueuePort {
  const base = baseUrl.replace(/\/+$/, '');
  const jobUrl = (jobId: string, query = ''): string => `${base}/api/queue/files/${encodeURIComponent(jobId)}${query}`;

  async function fetchJson(url: string, init: RequestInit = {}): Promise<{ status: number; body: unknown }> {
    const resp = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    const text = await resp.text();
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    return { status: resp.status, body };
  }

  return {
    async submit(input): Promise<{ jobId: string }> {
      const { status, body } = await fetchJson(`${base}/api/queue/files`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: input.endpointId, filePath: input.filePath, requestedBy: input.requestedBy }),
      });
      const obj = unwrapJob(body);
      const jobId = obj ? str(obj.jobId) ?? str(obj.id) : null;
      if (status === 503 && isObj(body) && body.code === 'remote_shell_unavailable') {
        // Keep the gate's shape (status, code, readiness) so the dashboard answers 503 with the same details
        const msg = typeof body.error === 'string' ? body.error : 'Remote shell unavailable';
        throw Object.assign(new Error(msg), { status: 503, code: 'remote_shell_unavailable', readiness: isObj(body.remoteShell) ? body.remoteShell : null });
      }
      if (status >= 300 || !jobId) {
        const msg = isObj(body) && typeof body.error === 'string' ? body.error : `queue returned HTTP ${status}`;
        throw new Error(`Queue submit failed: ${msg}`);
      }
      return { jobId };
    },

    async get(jobId): Promise<QueueJobSnapshot | null> {
      const { status, body } = await fetchJson(jobUrl(jobId));
      if (status === 404) return null;
      if (status >= 300) throw new Error(`Queue get failed: HTTP ${status}`);
      const job = unwrapJob(body);
      return job ? snapshotFromJob(job) : null;
    },

    async cancel(jobId): Promise<boolean> {
      const { status } = await fetchJson(jobUrl(jobId), { method: 'DELETE' });
      return status >= 200 && status < 300;
    },

    async content(jobId): Promise<Buffer | null> {
      // New shape first; old server ignores the query and includes content anyway.
      const { status, body } = await fetchJson(jobUrl(jobId, '?include=content'));
      if (status === 404) return null;
      if (status >= 300) throw new Error(`Queue content failed: HTTP ${status}`);
      const job = unwrapJob(body);
      return job ? contentFromJob(job) : null;
    },
  };
}
