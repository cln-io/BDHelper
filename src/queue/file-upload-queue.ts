import type { RemoteSessionOrchestrator } from '../orchestrator/remote-session-orchestrator.js';
import { uploadFileNameProblem } from './upload-file-name.js';
import type {
  FileUploadPayload,
  FileUploadResult,
  FileUploadJob,
  UploadQueueJobRequest,
  WebhookPayload
} from '../types/index.js';
import { JobQueue, JobQueueOptions, ExecutionOutcome, PermanentJobError, QueueValidationError, type JobContext, type JobRun } from './job-queue.js';
import { sessionTimeoutMs } from './file-retrieval-queue.js';
import { fmtMs, fmtSize, yn } from './job-log.js';
import type { DeviceStatusSource } from '../server/device-resolver.js';

/** Queue that pushes a file to an endpoint once it is online (kind = file_upload). */
export class FileUploadQueue extends JobQueue<FileUploadPayload, FileUploadResult> {
  constructor(
    private readonly devices: DeviceStatusSource,
    private readonly orchestrator: RemoteSessionOrchestrator,
    opts: JobQueueOptions = {}
  ) {
    super('file_upload', 'UPLOAD-QUEUE', opts);
  }

  async submitJob(request: UploadQueueJobRequest): Promise<string> {
    if (!request?.deviceId || !request.fileName || !request.fileContent || !request.requestedBy) {
      throw new QueueValidationError('deviceId, fileName, fileContent (base64), and requestedBy are required');
    }
    if (typeof request.fileContent !== 'string' || typeof request.fileName !== 'string') {
      throw new QueueValidationError('fileName and fileContent (base64) must be strings');
    }
    const nameProblem = uploadFileNameProblem(request.fileName);
    if (nameProblem) throw new QueueValidationError(nameProblem);
    const content = Buffer.from(request.fileContent, 'base64');
    if (content.length === 0) {
      throw new QueueValidationError('fileContent is empty or not valid base64');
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
      console.log(`⚠️ [UPLOAD-QUEUE] Device ${request.deviceId} not resolved at submit:`, err instanceof Error ? err.message : err);
    }
    const job = await this.insertJob({
      deviceId: request.deviceId,
      endpointId,
      requestedBy: request.requestedBy,
      webhookUrl: request.webhookUrl,
      maxAttempts: request.maxAttempts,
      expiresInDays: request.expiresInDays,
      payload: { fileName: request.fileName, destinationPath: request.destinationPath, protectedEntityId, ...(hostname ? { hostname } : {}) },
      content
    });
    return job.id;
  }

  protected override jobPaths(job: FileUploadJob): Array<string | null | undefined> {
    return [job.payload?.destinationPath, job.payload?.fileName];
  }

  protected override describeJob(job: FileUploadJob): JobContext {
    const p = job.payload;
    return { ...super.describeJob(job), kind: 'upload', path: p?.destinationPath ?? p?.fileName ?? null };
  }

  protected override describeOutcome(_job: FileUploadJob, outcome: ExecutionOutcome<FileUploadResult>): string {
    const r = outcome.result;
    return `${fmtSize(r.fileSize)} stored in console storage${r.fileId ? ` (file id ${r.fileId})` : ''} · delivered to the endpoint ${yn(r.endpointDelivered)}`;
  }

  protected async execute(job: FileUploadJob, run?: JobRun): Promise<ExecutionOutcome<FileUploadResult>> {
    const log = run?.log;
    let endpointId = job.endpointId;
    let online: boolean | null;
    const t0 = Date.now();
    if (!endpointId || !job.payload.protectedEntityId) {
      const status = await this.devices.resolve(job.deviceId, { exactOnly: true });
      endpointId = status.endpointId;
      online = status.isOnline;
      if (status.name) run?.setHost(status.name);
      await this.saveResolution(job.id, endpointId, { ...job.payload, protectedEntityId: status.protectedEntityId, ...(status.name ? { hostname: status.name } : {}) });
      log?.(`resolve device: ${status.name ?? '?'} → endpoint ${endpointId}, online ${yn(online)}, source ${status.source ?? 'console'} in ${fmtMs(Date.now() - t0)}`);
    } else {
      online = await this.devices.isOnline(job.payload.protectedEntityId);
      if (log && !job.payload.hostname) await this.learnHostname(job, endpointId, this.devices, run);
      log?.(`host online check (console getEntityInfo): online ${yn(online)} · endpoint ${endpointId} in ${fmtMs(Date.now() - t0)}`);
    }
    if (online === false) {
      throw new Error(`Device ${job.deviceId} is offline`);
    }

    const withContent = await this.getJob(job.id, { includeContent: true });
    const file = withContent?.content;
    if (!file || file.length === 0) {
      throw new Error('Upload job has no stored content');
    }

    const results = await this.orchestrator.executeOperations({
      deviceId: endpointId,
      requestType: 'queue',
      requestId: job.id,
      operations: [{ type: 'upload', data: { file, fileName: job.payload.fileName, destinationPath: job.payload.destinationPath } }],
      priority: 2,
      timeoutMs: sessionTimeoutMs(),
      ...(log ? { log } : {})
    });
    const r: any = results?.[0];
    if (!r || r.success === false) {
      if (r?.permanent === true) throw new PermanentJobError(r.error || 'Upload failed');
      throw new Error(r?.error || 'Upload failed');
    }
    const fileId: string | undefined = r.fileId ?? r.id ?? r.files?.[0]?.id;
    const endpointDelivered = r.endpointDelivered === true || r.delivered === true;
    return {
      // Console storage upload is not proof of delivery on the endpoint
      status: endpointDelivered ? 'completed' : 'stored_in_console',
      result: { fileId, fileSize: typeof r.fileSize === 'number' ? r.fileSize : file.length, endpointDelivered }
    };
  }

  protected webhookFields(job: FileUploadJob): Partial<WebhookPayload> {
    return {
      fileName: job.payload.fileName,
      fileSize: job.result?.fileSize ?? job.contentSize,
      ...(job.result?.fileId ? { fileId: job.result.fileId } : {})
    };
  }
}

export default FileUploadQueue;
