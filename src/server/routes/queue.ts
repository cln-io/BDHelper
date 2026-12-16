/**
 * Job queue routes: file retrieval (/api/queue/files) and upload (/api/queue/uploads),
 * queue stats and host status. List/get/cancel/retry only touch the local SQLite DB.
 */
import type express from 'express';
import { RemoteShellUnavailableError, logUnavailable, unavailableBody } from '../remote-shell-readiness.js';
import type { ServerContext } from '../context.js';
import type { QueueJob, QueueJobResponse } from '../../types/index.js';
import { JobQueue, QueueValidationError } from '../../queue/job-queue.js';
import { buildPaginationMeta, route, sendKnownError } from '../http.js';
import { normalizeRemotePath } from '../../orchestrator/remote-path.js';

/** 503 remote_shell_unavailable for /api routes: the shared body plus a timestamp, logged once. */
export function sendRemoteShellUnavailable(res: express.Response, error: RemoteShellUnavailableError, where: string): void {
  const body = unavailableBody(error.message, error.readiness);
  logUnavailable(where, body);
  res.status(503).json({ ...body, timestamp: new Date().toISOString() });
}

export class QueueHelpers {
  constructor(private readonly ctx: ServerContext) {}

  serializeJob(job: QueueJob<any, any>, base: string, includeContent: boolean = false): Record<string, unknown> {
    const { content, ...rest } = job;
    const out: Record<string, unknown> = { ...rest, poll: `${base}/${job.id}` };
    if (includeContent) {
      out.fileContent = content ? content.toString('base64') : null;
    }
    if (job.error && /not authorized|unauthorized/i.test(job.error)) {
      out.hints = [
        'Remote access not authorized. Check role permissions, scope, and endpoint policy.',
        `Run GET /api/devices/${job.deviceId}/remote-access for diagnostics.`
      ];
    }
    return out;
  }

  sendQueueError(res: express.Response, error: unknown, fallback: string): void {
    if (error instanceof RemoteShellUnavailableError) {
      // Route pattern, not the URL (no ids or paths in the line)
      const pattern = res.req?.route?.path;
      sendRemoteShellUnavailable(res, error, typeof pattern === 'string' ? `${res.req.method} ${pattern}` : fallback);
      return;
    }
    // Validation (400), console not configured / login held back / unreachable (503), login rejected (502)
    if (sendKnownError(res, error)) return;
    const status = error instanceof QueueValidationError ? 400 : 500;
    if (status === 500) console.error(`${fallback}:`, error);
    res.status(status).json({
      error: error instanceof Error ? error.message : fallback,
      timestamp: new Date().toISOString()
    });
  }
}

export function registerQueueRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new QueueHelpers(ctx);

  const intOrUndefined = (v: unknown) => (v === undefined || v === null || v === '' ? undefined : Number(v));

  /**
   * @swagger
   * components:
   *   schemas:
   *     RemoteShellReadiness:
   *       type: object
   *       description: Last remote-shell probe (connect + authenticate on the console Socket.IO service, no shell)
   *       properties:
   *         ok: { type: boolean }
   *         checkedAt: { type: string, format: date-time }
   *         host: { type: string, nullable: true, description: WebSocket host probed }
   *         connectMs: { type: integer, nullable: true }
   *         reason: { type: string, enum: [ok, not-logged-in, no-ws-url, connect-failed, auth-rejected, unknown] }
   *         error: { type: string, nullable: true, description: "One line for humans, e.g. \"Authentication failed (code 23)\"" }
   *         serverError:
   *           type: object
   *           nullable: true
   *           properties:
   *             message: { type: string }
   *             code: { oneOf: [{ type: integer }, { type: string }] }
   *         durationMs: { type: integer, description: Probe duration }
   *     RemoteShellUnavailable:
   *       type: object
   *       description: "503 body sent while the remote-shell gate is enforced and the last probe failed (POST /api/queue/files, POST /api/queue/uploads, POST /api/devices/{id}/upload, POST /api/devices/{id}/download, POST /api/devices/{id}/exec; POST /dashboard/api/requests sends the same fields without timestamp). The console websocket service as a whole is unusable; an offline host is not a reason for this answer (its jobs queue and wait)."
   *       properties:
   *         error: { type: string, example: "Remote shell unavailable: the websocket service rejected the session (Authentication failed (code 23)). ..." }
   *         code: { type: string, enum: [remote_shell_unavailable] }
   *         remoteShell:
   *           allOf: [{ $ref: '#/components/schemas/RemoteShellReadiness' }]
   *           nullable: true
   *           description: The probe result that closed the gate (state, reason, host, server error)
   *         action: { type: string, nullable: true, description: What the operator should do before retrying, example: "Log in again (POST /api/auth) so the websocket service gets a fresh session and check the [REMOTE-SHELL] probe lines in the service log, then re-probe with POST /api/queue/remote-shell/check (or wait for the next automatic check) and retry the request." }
   *         statusPage: { type: string, example: "/dashboard/status" }
   *         timestamp: { type: string, format: date-time }
   *     QueueJobSubmitted:
   *       type: object
   *       properties:
   *         jobId: { type: string, format: uuid }
   *         status: { type: string, example: pending }
   *         expiresAt: { type: string, format: date-time }
   *         poll: { type: string, example: "/api/queue/files/3d6f2d18-6f3b-4f74-9f0c-6d0a7a9e2c1b" }
   *         message: { type: string }
   *         endpointId: { type: string, nullable: true, description: "Endpoint id resolved at submit (null: resolved on the first attempt)" }
   *         maxAttempts: { type: integer, description: "Attempt budget: the requested value clamped to the attempts that fit in the expiry window, or (none requested) all of them" }
   *         timestamp: { type: string, format: date-time }
   *     QueueJobView:
   *       type: object
   *       description: A queue job row (file retrieval or upload). File contents only with ?include=content.
   *       properties:
   *         id: { type: string, format: uuid }
   *         kind: { type: string, enum: [file_retrieval, file_upload] }
   *         deviceId: { type: string, description: Device reference as submitted }
   *         endpointId: { type: string }
   *         requestedBy: { type: string }
   *         webhookUrl: { type: string }
   *         status: { type: string, enum: [pending, processing, completed, stored_in_console, failed, expired, cancelled] }
   *         attempts: { type: integer }
   *         maxAttempts: { type: integer }
   *         createdAt: { type: string, format: date-time }
   *         lastAttempt: { type: string, format: date-time }
   *         nextAttempt: { type: string, format: date-time }
   *         expiresAt: { type: string, format: date-time }
   *         completedAt: { type: string, format: date-time }
   *         claimedAt: { type: string, format: date-time }
   *         payload:
   *           type: object
   *           description: "Retrieval: { filePath, protectedEntityId?, hostname?, downloadTimeouts? }. Upload: { fileName, destinationPath?, protectedEntityId?, hostname? }"
   *         result:
   *           type: object
   *           description: "Retrieval: { fileName, fileSize, contentType? }. Upload: { fileId?, fileSize, endpointDelivered }"
   *         error: { type: string }
   *         contentSize: { type: integer, description: "Stored BLOB size (retrieval: downloaded bytes, upload: input bytes)" }
   *         contentEvictedAt: { type: string, format: date-time, description: Content dropped by the storage policy (row kept) }
   *         evictReason: { type: string, enum: [quota, retention, manual] }
   *         lastDownloadAt: { type: string, format: date-time }
   *         poll: { type: string, description: URL of this job }
   *         fileContent: { type: string, format: byte, nullable: true, description: "Base64 content, only with ?include=content" }
   *         hints: { type: array, items: { type: string }, description: "Only when the error says the remote access was not authorized" }
   *     QueueJobList:
   *       type: object
   *       properties:
   *         meta:
   *           type: object
   *           properties:
   *             previous: { type: integer, nullable: true }
   *             next: { type: integer, nullable: true }
   *             current_page: { type: string }
   *             previous_page: { type: string, nullable: true }
   *             next_page: { type: string, nullable: true }
   *             per_page: { type: integer }
   *             pages: { type: integer }
   *             count: { type: integer }
   *         filters:
   *           type: object
   *           properties:
   *             status: { type: string, nullable: true }
   *             deviceId: { type: string, nullable: true }
   *             requestedBy: { type: string, nullable: true }
   *             page: { type: integer }
   *             per_page: { type: integer }
   *         data:
   *           type: array
   *           items: { $ref: '#/components/schemas/QueueJobView' }
   */

  /**
   * @swagger
   * /api/queue/files:
   *   post:
   *     summary: Submit file retrieval job
   *     description: |
   *       Queues a download of `filePath` from the device (one pair of surrounding quotes is stripped from the path).
   *       The device reference is resolved (exact name/FQDN or id) to the endpoint id once at submit, best effort; each
   *       attempt checks the real online flag and retries with backoff (1m, 2m, 5m, 15m, 30m, then hourly).
   *
   *       Refused with 503 `remote_shell_unavailable` while the remote-shell gate is enforced (REMOTE_SHELL_GATE not
   *       `false`) and the last probe failed; the first probe runs on demand if none ran yet.
   *       400 when deviceId/filePath/requestedBy are missing, when STORAGE_QUOTA_BYTES is 0 (retrieval disabled) or
   *       when `webhookUrl` is not a public http(s) URL without credentials (WEBHOOK_ALLOW_PRIVATE=true allows private ranges).
   *     tags:
   *       - File Queue
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [deviceId, filePath, requestedBy]
   *             properties:
   *               deviceId: { type: string, description: "Hostname, endpoint id or protected entity id", example: "5f0000000000000000000002" }
   *               filePath: { type: string, example: "C:\\Windows\\System32\\drivers\\etc\\hosts" }
   *               requestedBy: { type: string, example: "soar" }
   *               webhookUrl: { type: string, description: Called when the job finishes }
   *               maxAttempts: { type: integer, description: "Default: every attempt that fits into the expiry window (14 days = 341: 1, 2, 5, 15, 30 min, then hourly; an offline check counts as an attempt), so only the window ends the job. A smaller value is honoured, a larger one clamped to what fits" }
   *               expiresInDays: { type: number, default: 14, description: "Retry window in days (QUEUE_EXPIRES_IN_DAYS sets the default; at most 365)" }
   *     responses:
   *       201:
   *         description: Job created
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobSubmitted' }
   *       400:
   *         description: Invalid input, retrieval disabled or webhook URL refused
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure (error carries the message)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable), or the console is unreachable (Retry-After)
   *           or its login is held back / blocked (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   *   get:
   *     summary: List file retrieval jobs (never includes file contents)
   *     description: Local database only, newest first. `deviceId` matches the submitted reference or the resolved endpoint id.
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: status, in: query, schema: { type: string, enum: [pending, processing, completed, stored_in_console, failed, expired, cancelled] } }
   *       - { name: deviceId, in: query, schema: { type: string } }
   *       - { name: requestedBy, in: query, schema: { type: string } }
   *       - { name: page, in: query, schema: { type: integer, default: 1, minimum: 1 } }
   *       - { name: per_page, in: query, schema: { type: integer, default: 50, minimum: 1, maximum: 500 }, description: "Alias: limit" }
   *     responses:
   *       200:
   *         description: Page of jobs
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobList' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   * /api/queue/files/{jobId}:
   *   get:
   *     summary: Get a file retrieval job (add ?include=content for the base64 file)
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *       - { name: include, in: query, schema: { type: string, enum: [content] }, description: "Comma list; `content` adds fileContent (base64)" }
   *     responses:
   *       200:
   *         description: Job (plus timestamp)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobView' }
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *   delete:
   *     summary: Cancel a pending/processing job (a running attempt cannot overwrite the cancellation)
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: Cancelled
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 message: { type: string, example: "Job cancelled" }
   *                 jobId: { type: string }
   *                 status: { type: string, enum: [cancelled] }
   *                 timestamp: { type: string, format: date-time }
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: "Job is not pending/processing (error: \"Job is <status> and cannot be cancelled\")"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   * /api/queue/files/{jobId}/retry:
   *   post:
   *     summary: Retry a failed/expired/cancelled/pending job now (attempt counter reset)
   *     description: Sets the job pending with an immediate next attempt; an expired window is extended by the original window length.
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: Scheduled
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 message: { type: string, example: "Job scheduled for immediate retry" }
   *                 jobId: { type: string }
   *                 status: { type: string, enum: [pending] }
   *                 timestamp: { type: string, format: date-time }
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: Job is processing, completed or stored_in_console
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.post('/api/queue/files', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      await ctx.remoteShell.assertReady();
      const b = req.body || {};
      const jobId = await ctx.fileQueue.submitJob({
        deviceId: b.deviceId,
        filePath: normalizeRemotePath(b.filePath),
        requestedBy: b.requestedBy,
        webhookUrl: b.webhookUrl || undefined,
        maxAttempts: intOrUndefined(b.maxAttempts),
        expiresInDays: intOrUndefined(b.expiresInDays)
      });
      const job = await ctx.fileQueue.getJob(jobId);
      const response: QueueJobResponse = {
        jobId,
        status: job?.status || 'pending',
        expiresAt: job?.expiresAt.toISOString(),
        poll: `/api/queue/files/${jobId}`,
        message: 'File retrieval job submitted successfully'
      };
      res.status(201).json({ ...response, endpointId: job?.endpointId ?? null, maxAttempts: job?.maxAttempts, timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'Failed to submit job');
    }
  });

  /**
   * @swagger
   * /api/queue/uploads:
   *   post:
   *     summary: Submit file upload job
   *     description: |
   *       Queues an upload to the device. With `destinationPath` (a folder on the endpoint) the job opens a remote shell,
   *       stores the file in GravityZone storage with `metadata {streamId, path}` and ends `completed` when the endpoint
   *       reports the delivery; without it, or without that confirmation, the job ends `stored_in_console`.
   *
   *       400 (validated at submit): deviceId/fileName/fileContent/requestedBy missing or not strings; `fileContent`
   *       empty or not base64; `webhookUrl` not a public http(s) URL; `fileName` not a plain file name: longer than
   *       255, leading/trailing whitespace, control characters, `/` or `\`, any of `: * ? " < > |`, `..`, a trailing dot,
   *       or a reserved device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without extension).
   *
   *       Refused with 503 `remote_shell_unavailable` while the remote-shell gate is enforced and the last probe failed.
   *       Body limit UPLOAD_BODY_LIMIT (default 50mb); a larger body is answered 413 by the body parser.
   *     tags:
   *       - File Queue
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [deviceId, fileName, fileContent, requestedBy]
   *             properties:
   *               deviceId: { type: string, description: "Hostname, endpoint id or protected entity id" }
   *               fileName: { type: string, maxLength: 255, description: Plain file name (no path), example: "script.ps1" }
   *               fileContent: { type: string, format: byte, description: Base64 file content }
   *               requestedBy: { type: string }
   *               destinationPath: { type: string, description: "Folder on the endpoint; omitted = stored in console storage only" }
   *               webhookUrl: { type: string }
   *               maxAttempts: { type: integer, description: "Default: every attempt that fits into the expiry window (14 days = 341: 1, 2, 5, 15, 30 min, then hourly; an offline check counts as an attempt), so only the window ends the job. A smaller value is honoured, a larger one clamped to what fits" }
   *               expiresInDays: { type: number, default: 14, description: "Retry window in days (QUEUE_EXPIRES_IN_DAYS sets the default; at most 365)" }
   *     responses:
   *       201:
   *         description: Job created
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobSubmitted' }
   *       400:
   *         description: Invalid input (see description)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       413:
   *         description: Request body larger than UPLOAD_BODY_LIMIT
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable), or the console is unreachable (Retry-After)
   *           or its login is held back / blocked (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   *   get:
   *     summary: List upload jobs (never includes file contents)
   *     description: Local database only, newest first. `deviceId` matches the submitted reference or the resolved endpoint id.
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: status, in: query, schema: { type: string, enum: [pending, processing, completed, stored_in_console, failed, expired, cancelled] } }
   *       - { name: deviceId, in: query, schema: { type: string } }
   *       - { name: requestedBy, in: query, schema: { type: string } }
   *       - { name: page, in: query, schema: { type: integer, default: 1, minimum: 1 } }
   *       - { name: per_page, in: query, schema: { type: integer, default: 50, minimum: 1, maximum: 500 }, description: "Alias: limit" }
   *     responses:
   *       200:
   *         description: Page of jobs
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobList' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   * /api/queue/uploads/{jobId}:
   *   get:
   *     summary: Get an upload job (add ?include=content for the base64 input)
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *       - { name: include, in: query, schema: { type: string, enum: [content] }, description: "Comma list; `content` adds fileContent (base64 input file)" }
   *     responses:
   *       200:
   *         description: Job (plus timestamp)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QueueJobView' }
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *   delete:
   *     summary: Cancel a pending/processing upload job
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: "Cancelled: { message, jobId, status: cancelled, timestamp }"
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: Job is not pending/processing
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   * /api/queue/uploads/{jobId}/retry:
   *   post:
   *     summary: Retry a failed/expired/cancelled/pending upload job now (attempt counter reset)
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: jobId, in: path, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: "Scheduled: { message, jobId, status: pending, timestamp }"
   *       404:
   *         description: Job not found
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: Job is processing, completed or stored_in_console
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.post('/api/queue/uploads', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      await ctx.remoteShell.assertReady();
      const b = req.body || {};
      const jobId = await ctx.uploadQueue.submitJob({
        deviceId: b.deviceId,
        fileName: b.fileName,
        fileContent: b.fileContent,
        requestedBy: b.requestedBy,
        destinationPath: b.destinationPath || undefined,
        webhookUrl: b.webhookUrl || undefined,
        maxAttempts: intOrUndefined(b.maxAttempts),
        expiresInDays: intOrUndefined(b.expiresInDays)
      });
      const job = await ctx.uploadQueue.getJob(jobId);
      const response: QueueJobResponse = {
        jobId,
        status: job?.status || 'pending',
        expiresAt: job?.expiresAt.toISOString(),
        poll: `/api/queue/uploads/${jobId}`,
        message: 'File upload job submitted successfully'
      };
      res.status(201).json({ ...response, endpointId: job?.endpointId ?? null, maxAttempts: job?.maxAttempts, timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'Failed to submit upload job');
    }
  });

  // List / get / cancel / retry are identical for both kinds and only touch the local DB
  const queues: Array<[string, JobQueue<any, any>]> = [
    ['/api/queue/files', ctx.fileQueue],
    ['/api/queue/uploads', ctx.uploadQueue]
  ];
  for (const [base, queue] of queues) {
    app.get(base, async (req, res) => {
      try {
        const page = Math.max(parseInt(req.query.page as string) || 1, 1);
        const limit = Math.min(Math.max(parseInt((req.query.per_page || req.query.limit) as string) || 50, 1), 500);
        const filters = {
          status: (req.query.status as string) || undefined,
          deviceId: (req.query.deviceId as string) || undefined,
          requestedBy: (req.query.requestedBy as string) || undefined
        };
        const [jobs, total] = await Promise.all([
          queue.listJobs({ ...filters, page, limit }),
          queue.countJobs(filters)
        ]);
        res.json({
          meta: buildPaginationMeta(req, total, page, limit),
          filters: { ...filters, page, per_page: limit },
          data: jobs.map(j => h.serializeJob(j, base))
        });
      } catch (error) {
        h.sendQueueError(res, error, 'Failed to list jobs');
      }
    });

    app.get(`${base}/:jobId`, async (req, res) => {
      try {
        const includeContent = String(req.query.include || '').split(',').includes('content');
        const job = await queue.getJob(req.params.jobId, { includeContent });
        if (!job) return res.status(404).json({ error: 'Job not found', timestamp: new Date().toISOString() });
        res.json({ ...h.serializeJob(job, base, includeContent), timestamp: new Date().toISOString() });
      } catch (error) {
        h.sendQueueError(res, error, 'Failed to get job');
      }
    });

    app.delete(`${base}/:jobId`, async (req, res) => {
      try {
        const job = await queue.getJob(req.params.jobId);
        if (!job) return res.status(404).json({ error: 'Job not found', timestamp: new Date().toISOString() });
        if (!(await queue.cancelJob(job.id))) {
          return res.status(409).json({ error: `Job is ${job.status} and cannot be cancelled`, timestamp: new Date().toISOString() });
        }
        res.json({ message: 'Job cancelled', jobId: job.id, status: 'cancelled', timestamp: new Date().toISOString() });
      } catch (error) {
        h.sendQueueError(res, error, 'Failed to cancel job');
      }
    });

    app.post(`${base}/:jobId/retry`, async (req, res) => {
      try {
        const job = await queue.getJob(req.params.jobId);
        if (!job) return res.status(404).json({ error: 'Job not found', timestamp: new Date().toISOString() });
        if (!(await queue.retryJob(job.id))) {
          return res.status(409).json({
            error: `Job is ${job.status}; only failed, expired, cancelled or pending jobs can be retried`,
            timestamp: new Date().toISOString()
          });
        }
        res.json({ message: 'Job scheduled for immediate retry', jobId: job.id, status: 'pending', timestamp: new Date().toISOString() });
      } catch (error) {
        h.sendQueueError(res, error, 'Failed to retry job');
      }
    });
  }

  /**
   * @swagger
   * /api/queue/remote-shell:
   *   get:
   *     summary: Remote-shell readiness (last probe result, no new probe)
   *     description: |
   *       File retrieval and upload ride the console's Socket.IO remote shell. After each login the server probes
   *       it (connect + `authenticate`, no shell) and again every REMOTE_SHELL_RECHECK_MIN minutes (default 10). While the
   *       probe fails and REMOTE_SHELL_GATE is not `false` (`enforced: true`), `POST /api/queue/files`,
   *       `POST /api/queue/uploads` and new dashboard requests answer 503 `remote_shell_unavailable` and the queue
   *       workers pause (jobs stay pending). Does not log in; `readiness` is null before the first probe.
   *     tags:
   *       - File Queue
   *     responses:
   *       200:
   *         description: Gate state
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 enforced: { type: boolean, description: "false when REMOTE_SHELL_GATE=false" }
   *                 readiness:
   *                   allOf: [{ $ref: '#/components/schemas/RemoteShellReadiness' }]
   *                   nullable: true
   *                 timestamp: { type: string, format: date-time }
   * /api/queue/remote-shell/check:
   *   post:
   *     summary: Probe the remote shell now and return the fresh readiness
   *     description: Logs in if needed, then runs the probe (single-flight; a failed probe is a 200 with `readiness.ok` false).
   *     tags:
   *       - File Queue
   *     responses:
   *       200:
   *         description: Fresh gate state
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 enforced: { type: boolean }
   *                 readiness: { $ref: '#/components/schemas/RemoteShellReadiness' }
   *                 timestamp: { type: string, format: date-time }
   *       500:
   *         description: Unexpected error
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/queue/remote-shell', (_req, res) => {
    res.json({ enforced: ctx.remoteShell.isEnforced(), readiness: ctx.remoteShell.get(), timestamp: new Date().toISOString() });
  });
  app.post('/api/queue/remote-shell/check', async (_req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const readiness = await ctx.remoteShell.check();
      res.json({ enforced: ctx.remoteShell.isEnforced(), readiness, timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'Remote shell check failed');
    }
  });

  /**
   * @swagger
   * /api/queue/stats:
   *   get:
   *     summary: Queue statistics per kind
   *     tags:
   *       - File Queue
   *     responses:
   *       200:
   *         description: Statistics for both queues
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 files: { $ref: '#/components/schemas/QueueStats' }
   *                 uploads: { $ref: '#/components/schemas/QueueStats' }
   *                 timestamp: { type: string, format: date-time }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/queue/stats', async (req, res) => {
    try {
      const [files, uploads] = await Promise.all([ctx.fileQueue.getStats(), ctx.uploadQueue.getStats()]);
      res.json({ files, uploads, timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'Failed to get queue statistics');
    }
  });

  /**
   * @swagger
   * /api/queue/storage:
   *   get:
   *     summary: Retrieved-content storage (quota, retention, evictions)
   *     description: |
   *       Content held by completed file retrieval jobs. STORAGE_QUOTA_BYTES (default 2 GiB; 0 disables retrieval),
   *       STORAGE_RETENTION_DAYS (default 31). Evicted jobs keep their row and metadata.
   *     tags:
   *       - File Queue
   *     responses:
   *       200:
   *         description: Storage statistics
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 usedBytes: { type: integer }
   *                 quotaBytes: { type: integer }
   *                 percent: { type: number, description: "usedBytes / quotaBytes in percent, one decimal" }
   *                 retentionDays: { type: integer }
   *                 jobsWithContent: { type: integer }
   *                 oldestContentAt: { type: string, format: date-time, nullable: true }
   *                 evictedCount:
   *                   type: object
   *                   properties:
   *                     quota: { type: integer }
   *                     retention: { type: integer }
   *                     manual: { type: integer }
   *                 lastSweepAt: { type: string, format: date-time, nullable: true }
   *                 timestamp: { type: string, format: date-time }
   *       500:
   *         description: Database failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/queue/storage', async (req, res) => {
    try {
      res.json({ ...(await ctx.fileQueue.getStorageStats()), timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'Failed to get storage statistics');
    }
  });

  /**
   * @swagger
   * /api/queue/maintenance/vacuum:
   *   post:
   *     summary: VACUUM the queue database (return space freed by evicted content to the OS)
   *     description: "Evicting content frees pages inside queue.db; the file only shrinks after VACUUM (or with auto_vacuum=INCREMENTAL). VACUUM locks the database while it runs."
   *     tags:
   *       - File Queue
   *     responses:
   *       200:
   *         description: Database file size before and after (null for an in-memory database or when unreadable)
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 beforeBytes: { type: integer, nullable: true }
   *                 afterBytes: { type: integer, nullable: true }
   *                 timestamp: { type: string, format: date-time }
   *       500:
   *         description: VACUUM failed
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.post('/api/queue/maintenance/vacuum', async (req, res) => {
    try {
      const result = await ctx.fileQueue.vacuum();
      console.log(`🧹 [QUEUE-DB] VACUUM: ${result.beforeBytes ?? '?'} → ${result.afterBytes ?? '?'} bytes`);
      res.json({ ...result, timestamp: new Date().toISOString() });
    } catch (error) {
      h.sendQueueError(res, error, 'VACUUM failed');
    }
  });

  /**
   * @swagger
   * /api/queue/hosts/{deviceId}/status:
   *   get:
   *     summary: Real online status of a device (resolver row, specifics.isOnline)
   *     description: Resolves the reference (exact name/FQDN, id, or a unique name prefix) via the hostname index and/or the console.
   *     tags:
   *       - File Queue
   *     parameters:
   *       - { name: deviceId, in: path, required: true, schema: { type: string }, description: "Hostname, endpoint id or protected entity id" }
   *     responses:
   *       200:
   *         description: Resolved device plus the reference from the URL
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/DeviceSummary'
   *                 - type: object
   *                   properties:
   *                     deviceId: { type: string, description: Reference from the URL }
   *                     matchedBy: { type: string, enum: [endpointId, protectedEntityId, exact, prefix, ip] }
   *                     source: { type: string, enum: [index, index+live, live] }
   *                     timestamp: { type: string, format: date-time }
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: Several devices match (`candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       500:
   *         description: Unexpected error
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/queue/hosts/:deviceId/status', route('Failed to get host status', async (req, res) => {
    await ctx.ensureAuthenticated();
    const device = await ctx.deviceResolver.resolve(String(req.params.deviceId));
    res.json({ deviceId: req.params.deviceId, ...device, timestamp: new Date().toISOString() });
  }));
}
