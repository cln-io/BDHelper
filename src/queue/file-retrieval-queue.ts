import crypto from 'crypto';
import type { RemoteSessionOrchestrator } from '../orchestrator/remote-session-orchestrator.js';
import type {
  FileRetrievalPayload,
  FileRetrievalResult,
  FileRetrievalJob,
  QueueJobRequest,
  WebhookPayload
} from '../types/index.js';
import {
  JobQueue, JobQueueOptions, ExecutionOutcome, PermanentJobError, QueueValidationError, type JobContext, type JobRun
} from './job-queue.js';
import { attachNotes, fmtMs, fmtSize, yn } from './job-log.js';
import { normalizeRemotePath } from '../orchestrator/remote-path.js';
import { readStoragePolicy } from './storage.js';
import type { DeviceStatusSource } from '../server/device-resolver.js';

const WEBHOOK_MAX_CONTENT_BYTES = parseInt(process.env.WEBHOOK_MAX_CONTENT_BYTES || String(10 * 1024 * 1024), 10);

function toBuffer(raw: unknown): Buffer {
  if (Buffer.isBuffer(raw)) return raw;
  if (raw instanceof Uint8Array) return Buffer.from(raw);
  if (raw && typeof raw === 'object') {
    const r = raw as Record<string, unknown>;
    if (r.success === false) throw new Error(String(r.error || 'Download failed'));
    const inner = r.content ?? r.fileContent;
    if (Buffer.isBuffer(inner)) return inner;
    if (inner instanceof Uint8Array) return Buffer.from(inner);
    if (typeof inner === 'string') return Buffer.from(inner, 'utf8');
  }
  throw new Error('Orchestrator returned no file content');
}

/**
 * Download errors retrying cannot fix (the file is not there / not readable / not a file).
 * Host offline, WebSocket/session/auth problems and timeouts are NOT matched and stay retryable.
 */
const PERMANENT_ERROR = /not found|no such file|cannot find|does not exist|access denied|permission denied|is a directory|path (is )?invalid|invalid file path/i;
const DOWNLOAD_READY_TIMEOUT = /download-ready notification not received/i;

export type RetrievalErrorClass = 'permanent' | 'download_timeout' | 'retryable';

export function classifyRetrievalError(message: string): RetrievalErrorClass {
  if (PERMANENT_ERROR.test(message)) return 'permanent';
  if (DOWNLOAD_READY_TIMEOUT.test(message)) return 'download_timeout';
  return 'retryable';
}

/** DOWNLOAD_PERMANENT_AFTER_TIMEOUTS (default 3): consecutive download-ready timeouts with the host online. */
export function permanentAfterTimeouts(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.DOWNLOAD_PERMANENT_AFTER_TIMEOUTS);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 3;
}

/** Verdict rows the orchestrator returned with a failed download (precheck command, websocket events seen). */
function diagnosticNotes(raw: unknown, payload: FileRetrievalPayload, failure: Error): string[] {
  const r = raw && typeof raw === 'object' && !Buffer.isBuffer(raw) ? raw as Record<string, unknown> : {};
  const notes: string[] = [];
  if (typeof r.precheckCommand === 'string') notes.push(`precheck sent: ${r.precheckCommand}`);
  if (Array.isArray(r.waitEvents)) {
    const names = r.waitEvents as string[];
    const counts = new Map<string, number>();
    for (const n of names) counts.set(n, (counts.get(n) ?? 0) + 1);
    notes.push(`ws events while waiting: ${names.length}${names.length ? ` (${[...counts].map(([k, v]) => `${k}×${v}`).join(', ')}; each listed above as "ws event while waiting")` : ' (nothing arrived on the socket after prepareDownloadingProcess)'}`);
  }
  if (/download-ready/i.test(failure.message) && !(failure instanceof PermanentJobError)) {
    notes.push(`timeouts in a row: ${payload.downloadTimeouts !== undefined ? (payload.downloadTimeouts ?? 0) + 1 : 1} of ${permanentAfterTimeouts()} before the job fails (DOWNLOAD_PERMANENT_AFTER_TIMEOUTS)`);
  }
  return notes;
}

/** Remote-session lock window of one attempt: the transfer wait (SHELL_DOWNLOAD_TIMEOUT_MS) + 5 min for the rest. */
export function sessionTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.SHELL_DOWNLOAD_TIMEOUT_MS);
  return (Number.isFinite(n) && n >= 0 && env.SHELL_DOWNLOAD_TIMEOUT_MS !== '' && env.SHELL_DOWNLOAD_TIMEOUT_MS !== undefined ? n : 900000) + 5 * 60 * 1000;
}

function baseName(filePath: string): string {
  return filePath.split(/[\\/]/).pop() || 'downloaded_file';
}

/** Queue that pulls a file from an endpoint once it is online (kind = file_retrieval). */
export class FileRetrievalQueue extends JobQueue<FileRetrievalPayload, FileRetrievalResult> {
  constructor(
    private readonly devices: DeviceStatusSource,
    private readonly orchestrator: RemoteSessionOrchestrator,
    opts: JobQueueOptions = {}
  ) {
    // Retrieved content is subject to STORAGE_QUOTA_BYTES / STORAGE_RETENTION_DAYS unless the caller passes storage: null
    super('file_retrieval', 'FILE-QUEUE', { ...opts, storage: opts.storage === undefined ? readStoragePolicy() : opts.storage });
  }

  /** Validates input, resolves the endpoint id once (best effort) and stores the job. */
  async submitJob(request: QueueJobRequest): Promise<string> {
    if (request && typeof request.filePath === 'string') {
      request = { ...request, filePath: normalizeRemotePath(request.filePath) };
    }
    if (!request?.deviceId || !request.filePath || !request.requestedBy) {
      throw new QueueValidationError('deviceId, filePath, and requestedBy are required');
    }
    if (this.storage && this.storage.quotaBytes === 0) {
      throw new QueueValidationError('File retrieval is disabled: STORAGE_QUOTA_BYTES is 0, so retrieved content cannot be stored');
    }
    let endpointId: string | undefined;
    let protectedEntityId: string | undefined;
    let hostname: string | undefined;
    try {
      // State-changing: exact name/FQDN or a real id only (no prefix match)
      const status = await this.devices.resolve(request.deviceId, { exactOnly: true });
      endpointId = status.endpointId;
      protectedEntityId = status.protectedEntityId;
      hostname = status.name || undefined;
    } catch (err) {
      // Console unreachable or id unknown right now: resolve again on the first attempt
      console.log(`⚠️ [FILE-QUEUE] Device ${request.deviceId} not resolved at submit:`, err instanceof Error ? err.message : err);
    }
    const job = await this.insertJob({
      deviceId: request.deviceId,
      endpointId,
      requestedBy: request.requestedBy,
      webhookUrl: request.webhookUrl,
      maxAttempts: request.maxAttempts,
      expiresInDays: request.expiresInDays,
      payload: { filePath: request.filePath, protectedEntityId, ...(hostname ? { hostname } : {}) }
    });
    return job.id;
  }

  protected override describeJob(job: FileRetrievalJob): JobContext {
    return { ...super.describeJob(job), kind: 'retrieve', path: job.payload?.filePath ?? null };
  }

  protected override describeOutcome(_job: FileRetrievalJob, outcome: ExecutionOutcome<FileRetrievalResult>): string {
    const r = outcome.result;
    const sha = outcome.content ? crypto.createHash('sha256').update(outcome.content).digest('hex') : null;
    return `${JSON.stringify(r.fileName)} ${fmtSize(r.fileSize)}${r.contentType ? ` ${r.contentType}` : ''}${sha ? ` · sha256 ${sha}` : ''}`;
  }

  protected async execute(job: FileRetrievalJob, run?: JobRun): Promise<ExecutionOutcome<FileRetrievalResult>> {
    const log = run?.log;
    let endpointId = job.endpointId;
    let online: boolean | null;
    let payload = job.payload;
    const t0 = Date.now();
    if (!endpointId || !job.payload.protectedEntityId) {
      let status;
      try {
        status = await this.devices.resolve(job.deviceId, { exactOnly: true });
      } catch (err) {
        log?.(`resolve device ${job.deviceId}: FAILED in ${fmtMs(Date.now() - t0)}: ${err instanceof Error ? err.message : String(err)}`);
        throw err;
      }
      endpointId = status.endpointId;
      online = status.isOnline;
      payload = { ...job.payload, protectedEntityId: status.protectedEntityId, ...(status.name ? { hostname: status.name } : {}) };
      if (status.name) run?.setHost(status.name);
      await this.saveResolution(job.id, endpointId, payload);
      log?.(`resolve device: ${status.name ?? '?'} → endpoint ${endpointId}, protected entity ${status.protectedEntityId ?? '?'}, online ${yn(online)}, remote access ${yn(status.remoteAccessCapable)}, source ${status.source ?? 'console'} (matched by ${status.matchedBy}) in ${fmtMs(Date.now() - t0)}`);
    } else {
      online = await this.devices.isOnline(job.payload.protectedEntityId);
      if (log && !job.payload.hostname) await this.learnHostname(job, endpointId, this.devices, run);
      log?.(`host online check (console getEntityInfo): online ${yn(online)} · endpoint ${endpointId} in ${fmtMs(Date.now() - t0)}`);
    }
    if (online === false) {
      throw new Error(`Device ${job.deviceId} is offline`);
    }

    // Orchestrator.downloadFile is private (shell, details, path): go through the public operation API
    const results = await this.orchestrator.executeOperations({
      deviceId: endpointId,
      requestType: 'queue',
      requestId: job.id,
      operations: [{
        type: 'download',
        data: { filePath: job.payload.filePath, onProgress: (received, total) => this.reportProgress(job.id, received, total) }
      }],
      priority: 2,
      // The lock must outlive the wait for remoteAccessUploadFinished (packing a large path takes minutes)
      timeoutMs: sessionTimeoutMs(),
      ...(log ? { log } : {})
    });
    const raw = results?.[0];
    let content: Buffer;
    try {
      content = toBuffer(raw);
    } catch (err) {
      // The orchestrator knows the error code (validateDownloadPath / remoteAccessUploadFinished): honour its verdict
      // both ways; the message heuristics only decide when it does not say
      const flag = raw && typeof raw === 'object' ? (raw as { permanent?: unknown }).permanent : undefined;
      const failure = flag === true
        ? new PermanentJobError(err instanceof Error ? err.message : String(err))
        : flag === false
          ? (err instanceof Error ? err : new Error(String(err)))
          : await this.classifyFailure(job.id, endpointId, payload, online, err);
      throw attachNotes(failure, diagnosticNotes(raw, payload, failure));
    }
    if (payload.downloadTimeouts) await this.saveResolution(job.id, endpointId, { ...payload, downloadTimeouts: 0 });
    // The storage flow returns the console's ZIP as "<base>.zip" / application/zip
    const meta = raw && typeof raw === 'object' && !Buffer.isBuffer(raw) ? raw as Record<string, unknown> : {};
    const result: FileRetrievalResult = {
      fileName: typeof meta.fileName === 'string' && meta.fileName ? meta.fileName : baseName(job.payload.filePath),
      fileSize: content.length
    };
    if (typeof meta.contentType === 'string' && meta.contentType) result.contentType = meta.contentType;
    return { status: 'completed', result, content };
  }

  /** Turn a failed download into a retryable Error or a PermanentJobError (job → failed now). */
  private async classifyFailure(
    jobId: string, endpointId: string, payload: FileRetrievalPayload, online: boolean | null, err: unknown
  ): Promise<Error> {
    const message = err instanceof Error ? err.message : String(err);
    const kind = classifyRetrievalError(message);
    if (kind === 'permanent') return new PermanentJobError(message);
    if (kind === 'download_timeout' && online === true) {
      const count = (payload.downloadTimeouts ?? 0) + 1;
      await this.saveResolution(jobId, endpointId, { ...payload, downloadTimeouts: count });
      const limit = permanentAfterTimeouts();
      if (count >= limit) {
        return new PermanentJobError(
          `Download-ready notification not received in ${count} consecutive attempts while the host was online: ` +
          'no remoteAccessUploadFinished frame arrived (the endpoint may still be packing a large path, or the frame differs from the console client)'
        );
      }
      return err instanceof Error ? err : new Error(message);
    }
    if (payload.downloadTimeouts) await this.saveResolution(jobId, endpointId, { ...payload, downloadTimeouts: 0 });
    return err instanceof Error ? err : new Error(message);
  }

  protected webhookFields(job: FileRetrievalJob): Partial<WebhookPayload> {
    const fields: Partial<WebhookPayload> = { filePath: job.payload.filePath };
    if (job.status === 'completed' && job.result) {
      fields.fileName = job.result.fileName;
      fields.fileSize = job.result.fileSize;
      if (job.content && job.content.length <= WEBHOOK_MAX_CONTENT_BYTES) {
        fields.fileContent = job.content.toString('base64');
      }
    }
    return fields;
  }
}

export default FileRetrievalQueue;
