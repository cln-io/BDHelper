/**
 * Remote shell routes: command execution, file upload/download through the session
 * orchestrator (one session per host), and the per-host session lock status.
 */
import type express from 'express';
import type { ServerContext } from '../context.js';
import type { RemoteOperation } from '../../orchestrator/remote-session-orchestrator.js';
import { normalizeRemotePath } from '../../orchestrator/remote-path.js';
import { fingerprint, logSensitive } from '../log-safe.js';
import type { APIResponse, ShellCommandResponse } from '../../types/index.js';
import { sessionTimeoutMs } from '../../queue/file-retrieval-queue.js';
import { RemoteShellUnavailableError } from '../remote-shell-readiness.js';
import { sendRemoteShellUnavailable } from './queue.js';
import { uploadFileNameProblem } from '../../queue/upload-file-name.js';
import { knownErrorResponse, sendKnownError } from '../http.js';

export class ShellHelpers {
  constructor(private readonly ctx: ServerContext) {}

  createResponse<T>(data?: T, error?: string): APIResponse<T> {
    return {
      success: !error,
      ...(data && { data }),
      ...(error && { error }),
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Remote-shell readiness gate for the shell routes: false (503 remote_shell_unavailable sent and logged) while the
   * gate is enforced and the console websocket service is known to be unusable. Called once before the sync/async
   * split, so both the orchestrator session and the queued job are covered. Host online state is not checked here.
   */
  async passRemoteShellGate(res: express.Response, where: string): Promise<boolean> {
    try {
      await this.ctx.remoteShell.assertReady();
      return true;
    } catch (error) {
      if (error instanceof RemoteShellUnavailableError) {
        sendRemoteShellUnavailable(res, error, where);
        return false;
      }
      throw error;
    }
  }

  // File Transfer Methods
  // Session-Orchestrated File Transfer Methods
  async uploadFileToEndpoint(deviceRef: string, file: Buffer, fileName: string, destinationPath?: string) {
    try {
      console.log('\n📤 [API] Uploading file');
      console.log('📤 [API] Device ref:', deviceRef);
      console.log('📤 [API] File name:', fileName);
      console.log('📤 [API] File size:', file.length, 'bytes');
      console.log(`📤 [API] Destination: ${destinationPath ? fingerprint(destinationPath) : '/tmp'}`);
      // Resolve hostname or ID to endpoint ID
      const endpointId = await this.ctx.resolveDeviceRefToEndpointId(deviceRef);
      
      const operations: RemoteOperation[] = [{
        type: 'upload',
        data: {
          file,
          fileName,
          destinationPath
        }
      }];

      console.log('📤 [API] Submitting to session orchestrator...');
      const results = await this.ctx.sessionOrchestrator.executeOperations({
        deviceId: endpointId,
        requestType: 'api',
        requestId: `upload-${Date.now()}`,
        operations,
        priority: 1, // API requests have higher priority
        timeoutMs: 5 * 60 * 1000 // 5 minute timeout for file uploads
      });

      const result = results[0];
      console.log('📤 [API] Upload result:', {
        success: result.success,
        fileName: result.fileName,
        fileSize: result.fileSize,
        uploadTime: result.uploadTime,
        error: result.error
      });
      
      if (!result.success) {
        console.error('❌ [API] Upload failed:', result.error);
        throw new Error(result.error || 'File upload failed');
      }

      console.log('✅ [API] Upload successful!');
      return this.createResponse(result);
    } catch (error) {
      // Device not found, console login / transport failure: the route answers those with their own status
      if (knownErrorResponse(error)) throw error;
      return this.createResponse(null, error instanceof Error ? error.message : 'File upload failed');
    }
  }

  async downloadFileFromEndpoint(deviceRef: string, filePath: string) {
    try {
      console.log('\n📥 [API] Downloading file');
      console.log('📥 [API] Device ref:', deviceRef);
      logSensitive('📥 [API] File path', filePath);

      // Resolve hostname or ID to endpoint ID
      const endpointId = await this.ctx.resolveDeviceRefToEndpointId(deviceRef);
      
      const operations: RemoteOperation[] = [{
        type: 'download',
        data: { filePath }
      }];

      console.log('📥 [API] Submitting to session orchestrator...');
      const results = await this.ctx.sessionOrchestrator.executeOperations({
        deviceId: endpointId,
        requestType: 'api',
        requestId: `download-${Date.now()}`,
        operations,
        priority: 1, // API requests have higher priority
        timeoutMs: sessionTimeoutMs() // transfer wait (SHELL_DOWNLOAD_TIMEOUT_MS) + 5 min
      });

      const result = results[0];
      console.log('📥 [API] Download result:', {
        success: result.success,
        fileName: result.fileName,
        fileSize: result.fileSize,
        downloadTime: result.downloadTime,
        error: result.error
      });
      
      if (!result.success) {
        console.error('❌ [API] Download failed:', result.error);
        throw new Error(result.error || 'File download failed');
      }

      console.log('✅ [API] Download successful!');
      console.log('📥 [API] File size:', result.fileSize, 'bytes');
      return this.createResponse(result);
    } catch (error) {
      if (knownErrorResponse(error)) throw error;
      return this.createResponse(null, error instanceof Error ? error.message : 'File download failed');
    }
  }

  async executeRemoteCommand(deviceId: string, command: string): Promise<ShellCommandResponse> {
    console.log('\n💻 [API] Executing remote command');
    console.log('💻 [API] Device:', deviceId);
    logSensitive('💻 [API] Command', command);
    
    const operations: RemoteOperation[] = [{
      type: 'command',
      data: { command }
    }];

    console.log('💻 [API] Submitting to session orchestrator...');
    const results = await this.ctx.sessionOrchestrator.executeOperations({
      deviceId,
      requestType: 'api',
      requestId: `cmd-${Date.now()}`,
      operations,
      priority: 1, // API requests have higher priority than queue jobs
      timeoutMs: 60 * 1000 // 1 minute timeout for API commands
    });

    const result = results[0];
    console.log('💻 [API] Command result:', {
      success: result.success,
      outputLength: result.output?.length || 0,
      executionTime: result.executionTime,
      error: result.error
    });
    
    return result;
  }
}

export function registerShellRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new ShellHelpers(ctx);

  /**
   * @swagger
   * components:
   *   schemas:
   *     ShellAccessDenied:
   *       type: object
   *       properties:
   *         error: { type: string, example: "Remote access not authorized for this endpoint" }
   *         security: { type: string, example: "Access denied by GravityZone authorization" }
   *         timestamp: { type: string, format: date-time }
   *     ShellAsyncAccepted:
   *       type: object
   *       description: Job enqueued (async=true)
   *       properties:
   *         jobId: { type: string, format: uuid }
   *         status: { type: string, enum: [pending] }
   *         message: { type: string, example: "Upload enqueued. Poll /api/queue/uploads/{jobId} for status." }
   *         timestamp: { type: string, format: date-time }
   *     ShellDownloadJson:
   *       type: object
   *       description: Legacy JSON envelope (format=json)
   *       properties:
   *         content: { type: string, format: byte, description: "Base64 file content (the console archive for the storage flow)" }
   *         name: { type: string, example: "notepad.exe.zip" }
   *         size: { type: integer, example: 2048 }
   *         contentType: { type: string, example: "application/zip" }
   *         method: { type: string, enum: [storage, shell] }
   *         success: { type: boolean, example: true }
   *         timestamp: { type: string, format: date-time }
   */

  /**
   * @swagger
   * /api/devices/{id}/exec:
   *   post:
   *     summary: Execute remote command
   *     description: |
   *       Runs a command on the endpoint through a remote-shell session (session orchestrator, 1 minute timeout).
   *       Requires ALLOW_EXEC=true (403 otherwise; checked after the console login). The device reference is
   *       resolved exactly (name/FQDN or id); an unknown device answers 404, an ambiguous one 409.
   *       Refused with 503 `remote_shell_unavailable` (after the ALLOW_EXEC and `command` checks, before any session)
   *       while the remote-shell gate is enforced and the last probe failed; the first probe runs on demand if none ran yet.
   *     tags:
   *       - Remote Operations
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Device reference (hostname, endpoint id or protected entity id)
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required:
   *               - command
   *             properties:
   *               command:
   *                 type: string
   *                 description: Command to execute
   *                 example: "Get-Process | Where-Object {$_.CPU -gt 100}"
   *         application/x-www-form-urlencoded:
   *           schema:
   *             type: object
   *             required: [command]
   *             properties:
   *               command: { type: string }
   *     responses:
   *       200:
   *         description: Command ran (`success` false when the shell reported a failure)
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/CommandResult'
   *       400:
   *         description: "`command` missing (body also carries `examples`)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: ALLOW_EXEC is not true, or GravityZone refused remote access to this endpoint
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAccessDenied' }
   *       409:
   *         description: "Endpoint offline (error: \"Endpoint appears to be offline; remote shell unavailable\"), or several devices match the reference (`candidates`)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       500:
   *         description: "Execution failed (error: \"Command execution failed\")"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable: why (error), the probe (remoteShell) and what to
   *           do (action)), console not configured, or the console unreachable (Retry-After) / its login held back or blocked
   *           (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleNotConfigured'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   */
  app.post('/api/devices/:id/exec', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      
      // Security Check: Verify ALLOW_EXEC is enabled
      if (!ctx.config.allowExec) {
        console.warn('🚫 [SECURITY] Command execution blocked: ALLOW_EXEC=false');
        return res.status(403).json({
          error: 'Remote command execution is disabled. Set ALLOW_EXEC=true to enable.',
          security: 'Command execution blocked by security policy',
          timestamp: new Date().toISOString()
        });
      }
      
      // WebSocket connections are now established on-demand - no pre-checking required
      console.log('🔗 [WEBSOCKET] Command execution will establish connection on-demand');
      
      const { command } = req.body ?? {}; // Express 5: req.body is undefined when no parser read a body
      
      if (!command) {
        return res.status(400).json({
          error: 'command is required',
          examples: {
            json: { command: 'ls -la' },
            formData: 'Send as form-data with key "command" and value "ls -la"'
          },
          timestamp: new Date().toISOString()
        });
      }
      
      console.log('✅ [SECURITY] Command execution allowed: ALLOW_EXEC=true');
      if (!(await h.passRemoteShellGate(res, 'POST /api/devices/:id/exec'))) return;
      // Allow hostname in :id; resolve to endpointId
      const endpointId = await ctx.resolveDeviceRefToEndpointId(req.params.id);
      const result = await h.executeRemoteCommand(endpointId, command);
      res.json({
        output: result.output || '',
        success: result.success,
        duration: result.executionTime,
        timestamp: new Date().toISOString()
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Error executing command:', message);
      // Device not found / ambiguous, console login or transport failure
      if (sendKnownError(res, error)) return;
      // Map common preflight failures to appropriate status codes
      if (/not authorized/i.test(message) || /unauthorized/i.test(message)) {
        return res.status(403).json({
          error: 'Remote access not authorized for this endpoint',
          security: 'Access denied by GravityZone authorization',
          timestamp: new Date().toISOString()
        });
      }
      if (/offline/i.test(message)) {
        return res.status(409).json({
          error: 'Endpoint appears to be offline; remote shell unavailable',
          timestamp: new Date().toISOString()
        });
      }
      res.status(500).json({
        error: 'Command execution failed',
        timestamp: new Date().toISOString()
      });
    }
  });

  /**
   * @swagger
   * /api/devices/{id}/upload:
   *   post:
   *     summary: Upload file to GravityZone remote-access storage
   *     description: |
   *       Stores a file in GravityZone console storage for remote access (`POST /storage/remoteAccess`, as the
   *       console UI does) through a remote-shell session (5 minute timeout). The file is NOT pushed to the
   *       endpoint: HTTP 202 with `status: "stored_in_console"` and `endpointPush: "not_implemented"`.
   *       To deliver a file to the endpoint use `POST /api/queue/uploads` with `destinationPath`.
   *
   *       `path` is rejected with 400 (no destination can be chosen here).
   *       `async=true` (query or body) enqueues an upload job without destination instead (202 with jobId; poll
   *       `/api/queue/uploads/{jobId}`); `requestedBy` comes from the `X-Requested-By` header, the body, or `api`.
   *       Both modes are refused with 503 `remote_shell_unavailable` (after the input checks, before a session is opened or
   *       a job is queued) while the remote-shell gate is enforced and the last probe failed, as `POST /api/queue/*` is: the
   *       console websocket service is unusable, so a job could only wait for the operator. An offline host is not refused
   *       here (sync: 409; async: the job is queued and waits for the host).
   *
   *       The upload name rules answer 400 `invalid_file_name` (`field: "name"`) in both modes: path separators, `..`,
   *       `: * ? " < > |`, control characters (NUL, CR, LF...), trailing dot, leading or trailing whitespace, longer than
   *       255, reserved device names such as CON, NUL or COM1 (with or without extension).
   *       Body limit UPLOAD_BODY_LIMIT (default 50mb); a larger body is answered 413 by the body parser.
   *     tags:
   *       - File Operations
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Device reference (hostname, endpoint id or protected entity id)
   *         example: "WS-0001"
   *       - in: query
   *         name: async
   *         required: false
   *         schema:
   *           type: boolean
   *         description: If true, enqueue an upload job and return 202 with jobId
   *       - in: header
   *         name: X-Requested-By
   *         required: false
   *         schema:
   *           type: string
   *         description: Queue requester (async mode)
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required:
   *               - file
   *               - name
   *             properties:
   *               file:
   *                 type: string
   *                 format: byte
   *                 description: Base64 encoded file content
   *               name:
   *                 type: string
   *                 description: Plain file name
   *                 example: "script.sh"
   *               path:
   *                 type: string
   *                 description: Not supported. Requests that include it are rejected with 400.
   *               async:
   *                 type: boolean
   *                 description: If true, enqueue an upload job instead of the synchronous upload
   *               requestedBy:
   *                 type: string
   *                 description: Queue requester when async is true (X-Requested-By header wins)
   *               webhookUrl:
   *                 type: string
   *                 description: Completion webhook (async only)
   *         application/x-www-form-urlencoded:
   *           schema:
   *             type: object
   *             required:
   *               - file
   *               - name
   *             properties:
   *               file:
   *                 type: string
   *                 description: Base64 encoded file content
   *               name:
   *                 type: string
   *               path:
   *                 type: string
   *                 description: Not supported. Requests that include it are rejected with 400.
   *               async:
   *                 type: boolean
   *               requestedBy:
   *                 type: string
   *               webhookUrl:
   *                 type: string
   *     responses:
   *       202:
   *         description: |
   *           Synchronous mode: file stored in console storage (not pushed to the endpoint).
   *           Async mode: upload job enqueued (ShellAsyncAccepted).
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - type: object
   *                   properties:
   *                     success:
   *                       type: boolean
   *                       example: true
   *                     status:
   *                       type: string
   *                       enum: [stored_in_console]
   *                     fileId:
   *                       type: string
   *                       example: "5f0000000000000000000011"
   *                     url:
   *                       type: string
   *                     endpointPush:
   *                       type: string
   *                       enum: [not_implemented]
   *                     name:
   *                       type: string
   *                     size:
   *                       type: integer
   *                       example: 1024
   *                     timestamp:
   *                       type: string
   *                       format: date-time
   *                 - $ref: '#/components/schemas/ShellAsyncAccepted'
   *       400:
   *         description: |
   *           Body not an object; `file` or `name` missing or not strings; `path` given; a name the upload name rules
   *           refuse (`code: invalid_file_name`, `field: name`; reserved device names included); empty or malformed base64;
   *           async mode: the upload job refused at submit (`code: validation_failed`).
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       413:
   *         description: Request body larger than UPLOAD_BODY_LIMIT
   *       403:
   *         description: GravityZone refused remote access to this endpoint
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAccessDenied' }
   *       409:
   *         description: "Endpoint offline (error: \"Endpoint appears to be offline; remote shell unavailable\"), or several devices match the reference (`candidates`)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       500:
   *         description: "Upload failed in the remote session (error: \"File upload failed\")"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable: why (error), the probe (remoteShell) and what to
   *           do (action)), console not configured, or the console unreachable (Retry-After) / its login held back or blocked
   *           (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleNotConfigured'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   */
  // Upload File
  app.post('/api/devices/:id/upload', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      
      // Validate request body exists and is an object
      if (!req.body || typeof req.body !== 'object') {
        return res.status(400).json({
          error: 'Invalid request body - expected JSON object or form data',
          received: typeof req.body,
          supportedFormats: ['application/json', 'application/x-www-form-urlencoded'],
          timestamp: new Date().toISOString()
        });
      }
      
      const { file, name, path } = req.body;

      // Validate required fields
      if (!file || !name) {
        return res.status(400).json({
          error: 'file and name are required in request body',
          examples: {
            json: { 
              file: 'base64-encoded-content', 
              name: 'filename.txt',
              path: '/tmp/uploads' 
            },
            formData: 'Send as form-data with keys: "file" (base64), "name" (filename), "path" (optional destination)'
          },
          timestamp: new Date().toISOString()
        });
      }
      
      // Validate field types
      if (typeof file !== 'string') {
        return res.status(400).json({
          error: 'file must be a base64-encoded string',
          received: typeof file,
          timestamp: new Date().toISOString()
        });
      }
      
      if (typeof name !== 'string') {
        return res.status(400).json({
          error: 'name must be a string',
          received: typeof name,
          timestamp: new Date().toISOString()
        });
      }
      
      // This synchronous route stores in console storage only; the endpoint push is a queue job
      // (POST /api/queue/uploads with destinationPath), see the Swagger description.
      if (path !== undefined && path !== null && path !== '') {
        return res.status(400).json({
          error: 'path is not supported on this route: use POST /api/queue/uploads with destinationPath to deliver the file to the endpoint',
          timestamp: new Date().toISOString()
        });
      }

      // The upload name rules (path separators, `..`, reserved device names...) in both modes: a client mistake is a 400
      const nameProblem = uploadFileNameProblem(name);
      if (nameProblem) {
        return res.status(400).json({
          error: `Invalid filename: ${nameProblem.replace(/^fileName /, 'name ')}`,
          field: 'name',
          code: 'invalid_file_name',
          timestamp: new Date().toISOString()
        });
      }
      
      // Validate and decode base64
      let fileBuffer: Buffer;
      try {
        fileBuffer = Buffer.from(file, 'base64');
        if (fileBuffer.length === 0) {
          return res.status(400).json({
            error: 'Invalid file - empty or malformed base64 content',
            timestamp: new Date().toISOString()
          });
        }
      } catch (base64Error) {
        return res.status(400).json({
          error: 'Invalid file - malformed base64 encoding',
          details: base64Error instanceof Error ? base64Error.message : 'Base64 decode failed',
          timestamp: new Date().toISOString()
        });
      }
      
      console.log(`📤 [API] Upload request: ${req.params.id} -> ${name} (${fileBuffer.length} bytes)`);
      // Gate before the sync/async split: neither a session nor a queued job while the websocket service is unusable
      if (!(await h.passRemoteShellGate(res, 'POST /api/devices/:id/upload'))) return;

      // Async mode: route via Upload Queue
      const asyncMode = String(req.query.async || req.body?.async || '').toLowerCase() === 'true';
      if (asyncMode) {
        const requestedBy = (req.header('x-requested-by') || req.body?.requestedBy || 'api').toString();
        const webhookUrl = (req.body?.webhookUrl || '').toString() || undefined;
        const jobId = await ctx.uploadQueue.submitJob({
          deviceId: req.params.id,
          fileName: name,
          fileContent: file,
          requestedBy,
          webhookUrl
        });
        return res.status(202).json({
          jobId,
          status: 'pending',
          message: 'Upload enqueued. Poll /api/queue/uploads/{jobId} for status.',
          timestamp: new Date().toISOString()
        });
      }

      const result = await h.uploadFileToEndpoint(req.params.id, fileBuffer, name);
      
      // Validate result structure
      if (!result) {
        throw new Error('Upload operation returned null result');
      }
      
      if (result.error) {
        console.error('❌ [API] Upload failed:', result.error);
        return res.status(500).json({
          error: 'File upload failed',
          timestamp: new Date().toISOString()
        });
      }
      
      console.log(`✅ [API] Stored in console storage: ${name} -> ${result.data?.fileId}`);

      // 202: accepted into console storage only; NOT delivered to the endpoint.
      res.status(202).json({
        success: result.data?.success || false,
        status: 'stored_in_console',
        fileId: result.data?.fileId,
        url: result.data?.url,
        endpointPush: 'not_implemented',
        name,
        size: fileBuffer.length,
        timestamp: new Date().toISOString()
      });
      
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('❌ [API] Upload failed:', message);
      // Queue validation (async mode), device not found / ambiguous, console login or transport failure
      if (sendKnownError(res, error)) return;
      if (/not authorized/i.test(message) || /unauthorized/i.test(message)) {
        return res.status(403).json({
          error: 'Remote access not authorized for this endpoint',
          security: 'Access denied by GravityZone authorization',
          timestamp: new Date().toISOString()
        });
      }
      if (/offline/i.test(message)) {
        return res.status(409).json({
          error: 'Endpoint appears to be offline; remote shell unavailable',
          timestamp: new Date().toISOString()
        });
      }
      res.status(500).json({
        error: 'File upload failed',
        // upstream details are logged above, not returned
        timestamp: new Date().toISOString()
      });
    }
  });

  /**
   * @swagger
   * /api/devices/{id}/download/{filepath}:
   *   post:
   *     summary: Download file from device (path in the URL)
   *     description: |
   *       Downloads a file from the endpoint. Path in the URL (`/download/{filepath}`, URL-decoded) or in the body
   *       (`/download` with `{"path": ...}`); both with different values is a 400. One pair of surrounding quotes is stripped.
   *
   *       **How it works** (as the console UI): storage-limit pre-check, then
   *       `RemoteShellActivity.prepareDownloadingProcess` inside a remote-shell session, then the console fetches the file
   *       into its remote-access storage and the API returns it as the console's **archive** (zip or 7z as the console sends
   *       it, entry = path without drive letter). The storage id arrives in the `remoteAccessUploadFinished` stream frame;
   *       without it the request fails after SHELL_DOWNLOAD_TIMEOUT_MS. `DOWNLOAD_VIA_SHELL=true` enables the legacy
   *       text-only fallback (Get-Content / type / cat).
   *
   *       The response body is the file itself (`Content-Disposition: attachment`, `X-Download-Method: storage|shell`);
   *       `format=json` (query or body) returns the legacy JSON envelope with base64 `content`.
   *       `async=true` (query or body) enqueues a file retrieval job instead (202; poll `/api/queue/files/{jobId}`);
   *       `requestedBy` comes from the `X-Requested-By` header, the body, or `api`.
   *       Both modes are refused with 503 `remote_shell_unavailable` (after the input checks, before a session is opened or
   *       a job is queued) while the remote-shell gate is enforced and the last probe failed, as `POST /api/queue/*` is: the
   *       console websocket service is unusable, so a job could only wait for the operator. An offline host is not refused
   *       here (sync: 409; async: the job is queued and waits for the host).
   *
   *       400 for paths with `..` segments, control characters, `'`, `"`, backticks, `|`, `;`, `&`, `<`, `>`, `$(` or `${`,
   *       a blank path, a bad URL encoding, or an orchestrator "Invalid file path" refusal.
   *     tags:
   *       - File Operations
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Device reference (hostname, endpoint id or protected entity id)
   *         example: "5f0000000000000000000001"
   *       - in: path
   *         name: filepath
   *         required: true
   *         schema:
   *           type: string
   *         description: File path on the endpoint (rest of the URL, may contain slashes; URL-encode special characters)
   *         example: "tmp/logfile.txt"
   *       - in: query
   *         name: async
   *         required: false
   *         schema:
   *           type: boolean
   *         description: If true, enqueue a file retrieval job and return 202 with jobId
   *       - in: query
   *         name: format
   *         required: false
   *         schema:
   *           type: string
   *           enum: [json]
   *         description: "json: return the JSON envelope with base64 content instead of the file"
   *       - in: header
   *         name: X-Requested-By
   *         required: false
   *         schema:
   *           type: string
   *         description: Queue requester (async mode)
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               path:
   *                 type: string
   *                 description: Optional; must equal the URL path if given
   *               async:
   *                 type: boolean
   *                 description: If true, enqueue a file retrieval job instead of the synchronous download
   *               format:
   *                 type: string
   *                 enum: [json]
   *               requestedBy:
   *                 type: string
   *                 description: Queue requester when async is true (X-Requested-By header wins)
   *               webhookUrl:
   *                 type: string
   *                 description: Completion webhook (async only)
   *     responses:
   *       200:
   *         description: The file (archive for the storage flow); with `format=json` the JSON envelope.
   *         headers:
   *           Content-Disposition:
   *             schema: { type: string }
   *           X-Download-Method:
   *             schema: { type: string, enum: [storage, shell] }
   *         content:
   *           application/zip:
   *             schema:
   *               type: string
   *               format: binary
   *           application/octet-stream:
   *             schema:
   *               type: string
   *               format: binary
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellDownloadJson' }
   *       202:
   *         description: "File retrieval job enqueued (async=true); message points to /api/queue/files/{jobId}"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAsyncAccepted' }
   *       400:
   *         description: Invalid path or path conflict
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: GravityZone refused remote access to this endpoint
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAccessDenied' }
   *       409:
   *         description: "Endpoint offline (error: \"Endpoint appears to be offline; remote shell unavailable\"), or several devices match the reference (`candidates`)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       500:
   *         description: "Download failed in the remote session (error: \"File download failed\")"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable: why (error), the probe (remoteShell) and what to
   *           do (action)), console not configured, or the console unreachable (Retry-After) / its login held back or blocked
   *           (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleNotConfigured'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   * /api/devices/{id}/download:
   *   post:
   *     summary: Download file from device (path in the body)
   *     description: |
   *       Downloads a file from the endpoint. Path in the URL (`/download/{filepath}`, URL-decoded) or in the body
   *       (`/download` with `{"path": ...}`); both with different values is a 400. One pair of surrounding quotes is stripped.
   *
   *       **How it works** (as the console UI): storage-limit pre-check, then
   *       `RemoteShellActivity.prepareDownloadingProcess` inside a remote-shell session, then the console fetches the file
   *       into its remote-access storage and the API returns it as the console's **archive** (zip or 7z as the console sends
   *       it, entry = path without drive letter). The storage id arrives in the `remoteAccessUploadFinished` stream frame;
   *       without it the request fails after SHELL_DOWNLOAD_TIMEOUT_MS. `DOWNLOAD_VIA_SHELL=true` enables the legacy
   *       text-only fallback (Get-Content / type / cat).
   *
   *       The response body is the file itself (`Content-Disposition: attachment`, `X-Download-Method: storage|shell`);
   *       `format=json` (query or body) returns the legacy JSON envelope with base64 `content`.
   *       `async=true` (query or body) enqueues a file retrieval job instead (202; poll `/api/queue/files/{jobId}`);
   *       `requestedBy` comes from the `X-Requested-By` header, the body, or `api`.
   *       Both modes are refused with 503 `remote_shell_unavailable` (after the input checks, before a session is opened or
   *       a job is queued) while the remote-shell gate is enforced and the last probe failed, as `POST /api/queue/*` is: the
   *       console websocket service is unusable, so a job could only wait for the operator. An offline host is not refused
   *       here (sync: 409; async: the job is queued and waits for the host).
   *
   *       400 for paths with `..` segments, control characters, `'`, `"`, backticks, `|`, `;`, `&`, `<`, `>`, `$(` or `${`,
   *       a blank path, a bad URL encoding, or an orchestrator "Invalid file path" refusal.
   *     tags:
   *       - File Operations
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Device reference (hostname, endpoint id or protected entity id)
   *         example: "5f0000000000000000000001"
   *       - in: query
   *         name: async
   *         required: false
   *         schema:
   *           type: boolean
   *         description: If true, enqueue a file retrieval job and return 202 with jobId
   *       - in: query
   *         name: format
   *         required: false
   *         schema:
   *           type: string
   *           enum: [json]
   *         description: "json: return the JSON envelope with base64 content instead of the file"
   *       - in: header
   *         name: X-Requested-By
   *         required: false
   *         schema:
   *           type: string
   *         description: Queue requester (async mode)
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required:
   *               - path
   *             properties:
   *               path:
   *                 type: string
   *                 description: "File path on the endpoint (\\ or /; the orchestrator converts / for Windows endpoints)"
   *                 example: "C:\\Windows\\System32\\notepad.exe"
   *               async:
   *                 type: boolean
   *                 description: If true, enqueue a file retrieval job instead of the synchronous download
   *               format:
   *                 type: string
   *                 enum: [json]
   *               requestedBy:
   *                 type: string
   *                 description: Queue requester when async is true (X-Requested-By header wins)
   *               webhookUrl:
   *                 type: string
   *                 description: Completion webhook (async only)
   *         application/x-www-form-urlencoded:
   *           schema:
   *             type: object
   *             required: [path]
   *             properties:
   *               path: { type: string }
   *               async: { type: boolean }
   *               format: { type: string, enum: [json] }
   *     responses:
   *       200:
   *         description: The file (archive for the storage flow); with `format=json` the JSON envelope.
   *         headers:
   *           Content-Disposition:
   *             schema: { type: string }
   *           X-Download-Method:
   *             schema: { type: string, enum: [storage, shell] }
   *         content:
   *           application/zip:
   *             schema:
   *               type: string
   *               format: binary
   *           application/octet-stream:
   *             schema:
   *               type: string
   *               format: binary
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellDownloadJson' }
   *       202:
   *         description: "File retrieval job enqueued (async=true); message points to /api/queue/files/{jobId}"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAsyncAccepted' }
   *       400:
   *         description: Path missing or invalid
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: GravityZone refused remote access to this endpoint
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/ShellAccessDenied' }
   *       409:
   *         description: "Endpoint offline (error: \"Endpoint appears to be offline; remote shell unavailable\"), or several devices match the reference (`candidates`)"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       500:
   *         description: "Download failed in the remote session (error: \"File download failed\")"
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       503:
   *         description: |
   *           Remote shell unavailable (gate closed; RemoteShellUnavailable: why (error), the probe (remoteShell) and what to
   *           do (action)), console not configured, or the console unreachable (Retry-After) / its login held back or blocked
   *           (ConsoleFailure `console_unreachable`, `login_held_back`, `login_blocked`)
   *         content:
   *           application/json:
   *             schema:
   *               oneOf:
   *                 - $ref: '#/components/schemas/RemoteShellUnavailable'
   *                 - $ref: '#/components/schemas/ConsoleNotConfigured'
   *                 - $ref: '#/components/schemas/ConsoleFailure'
   */
  // Download File - supports both URL parameter and request body
  // Express 5 (path-to-regexp 8): the wildcard is named and its value is the list of decoded segments
  app.post(['/api/devices/:id/download/*filepath', '/api/devices/:id/download'], async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      
      // WebSocket connections are now established on-demand - no pre-checking required
      console.log('🔗 [WEBSOCKET] File download will establish connection on-demand');
      
      // Dual-source file path support: URL parameter OR request body
      const fp = (req.params as Record<string, string | string[] | undefined>).filepath;
      const urlPath = (Array.isArray(fp) ? fp.join('/') : fp) || null;
      const bodyPath = req.body?.path || null;
      
      // Conflict detection - prevent ambiguity
      if (urlPath && bodyPath && urlPath !== bodyPath) {
        return res.status(400).json({
          error: 'Path conflict: provide path in URL OR body, not both with different values',
          urlPath,
          bodyPath,
          suggestion: 'Use either URL parameter OR request body, not both',
          timestamp: new Date().toISOString()
        });
      }
      
      // Get the requested path from either source
      const rawPath = urlPath || bodyPath;
      
      // Validate path parameter exists
      if (!rawPath) {
        return res.status(400).json({
          error: 'File path is required',
          options: {
            urlParameter: 'POST /api/devices/:id/download/var/log/application.log',
            requestBody: 'POST /api/devices/:id/download with {"path": "/var/log/application.log"}'
          },
          timestamp: new Date().toISOString()
        });
      }
      
      // Safely decode URL-encoded path (only needed if from URL parameter)
      let path: string;
      if (urlPath) {
        try {
          path = decodeURIComponent(rawPath);
        } catch {
          return res.status(400).json({
            error: 'Invalid path encoding in URL parameter',
            received: rawPath,
            suggestion: 'Use proper URL encoding for special characters in URL paths',
            timestamp: new Date().toISOString()
          });
        }
      } else {
        // Path from body doesn't need URL decoding
        path = rawPath;
      }
      
      // Validate path is a string
      if (typeof path !== 'string') {
        return res.status(400).json({
          error: 'path must be a string',
          received: typeof path,
          timestamp: new Date().toISOString()
        });
      }
      // Pasted paths may carry one pair of surrounding quotes ("C:\x\y.docx"); inner quotes are still rejected below
      path = normalizeRemotePath(path);
      
      // Path validation. Separators are NOT rewritten: Windows endpoints need backslashes
      // (the console sends "C:\\Windows\\System32\\notepad.exe"); the orchestrator converts
      // "/" to "\" once it knows the endpoint shell is Windows.
      // eslint-disable-next-line no-control-regex
      if (path.split(/[\\/]/).includes('..') || /[\u0000-\u001f\u007f]/.test(path)) {
        return res.status(400).json({
          error: 'Invalid file path - contains forbidden characters',
          forbidden: ['..', 'control characters (null bytes, newlines)'],
          timestamp: new Date().toISOString()
        });
      }
      if (/['"`|;&<>]/.test(path) || path.includes('$(') || path.includes('${')) {
        return res.status(400).json({
          error: 'Invalid file path - shell metacharacters are not allowed',
          forbidden: ["'", '"', '`', '|', ';', '&', '<', '>', '$(', '${'],
          timestamp: new Date().toISOString()
        });
      }

      if (!path.trim()) {
        return res.status(400).json({
          error: 'File path cannot be empty',
          received: path,
          timestamp: new Date().toISOString()
        });
      }

      // Log the source for debugging
      const source = urlPath ? 'URL parameter' : 'request body';
      console.log(`📥 [API] Download request: ${req.params.id} -> path (${fingerprint(path)}) (from ${source})`);
      // Gate before the sync/async split: neither a session nor a queued job while the websocket service is unusable
      if (!(await h.passRemoteShellGate(res, 'POST /api/devices/:id/download'))) return;

      // Async mode: route via File Retrieval Queue
      const asyncMode = String(req.query.async || req.body?.async || '').toLowerCase() === 'true';
      if (asyncMode) {
        const requestedBy = (req.header('x-requested-by') || req.body?.requestedBy || 'api').toString();
        const webhookUrl = (req.body?.webhookUrl || '').toString() || undefined;
        const jobId = await ctx.fileQueue.submitJob({
          deviceId: String(req.params.id),
          filePath: path,
          requestedBy,
          webhookUrl
        });
        return res.status(202).json({
          jobId,
          status: 'pending',
          message: 'Download enqueued. Poll /api/queue/files/{jobId} for status.',
          timestamp: new Date().toISOString()
        });
      }

      const result = await h.downloadFileFromEndpoint(String(req.params.id), path);

      // Validate result structure
      if (!result) {
        throw new Error('Download operation returned null result');
      }

      if (result.error || !result.data?.success) {
        const errorMessage = result.error || 'File download failed';
        console.error('❌ [API] Download failed:', errorMessage);
        return res.status(/^Invalid file path/i.test(errorMessage) ? 400 : 500).json({
          // Our own path-validation message is safe to return; upstream errors are not.
          error: /^Invalid file path/i.test(errorMessage) ? errorMessage : 'File download failed',
          timestamp: new Date().toISOString()
        });
      }

      const data = result.data;
      const content: Buffer = Buffer.isBuffer(data.fileContent) ? data.fileContent : Buffer.from(data.fileContent || '');
      const fallbackName = path.split(/[\\/]/).pop() || 'download';
      const fileName = (typeof data.fileName === 'string' && data.fileName) ? data.fileName : fallbackName;
      const contentType = data.contentType || 'application/octet-stream';

      // Legacy JSON envelope (base64) on request: ?format=json
      if (String(req.query.format || req.body?.format || '').toLowerCase() === 'json') {
        console.log(`✅ [API] Download completed: ${fileName} (${content.length} bytes, json)`);
        return res.json({
          content: content.toString('base64'),
          name: fileName,
          size: content.length,
          contentType,
          method: data.method,
          success: true,
          timestamp: new Date().toISOString()
        });
      }

      // Default: send the file itself. Storage flow = ZIP archive (application/zip).
      const asciiName = fileName.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Length', String(content.length));
      res.setHeader('Content-Disposition', `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(fileName)}`);
      if (data.method) res.setHeader('X-Download-Method', data.method);
      console.log(`✅ [API] Download completed: ${fileName} (${content.length} bytes, ${contentType})`);
      res.end(content);
      
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('❌ [API] Download failed:', message);
      // Queue validation (async mode), device not found / ambiguous, console login or transport failure
      if (sendKnownError(res, error)) return;
      if (/not authorized/i.test(message) || /unauthorized/i.test(message)) {
        return res.status(403).json({
          error: 'Remote access not authorized for this endpoint',
          security: 'Access denied by GravityZone authorization',
          timestamp: new Date().toISOString()
        });
      }
      if (/offline/i.test(message)) {
        return res.status(409).json({
          error: 'Endpoint appears to be offline; remote shell unavailable',
          timestamp: new Date().toISOString()
        });
      }
      res.status(500).json({
        error: 'File download failed',
        // upstream details are logged above, not returned
        timestamp: new Date().toISOString()
      });
    }
  });

  /**
   * @swagger
   * /api/sessions/{deviceId}/status:
   *   get:
   *     summary: Remote session lock status
   *     description: |
   *       Shows whether a remote-shell / file-transfer session currently holds the per-endpoint lock
   *       and how many requests (API and queue) are waiting for it. Locks are keyed by the resolved
   *       endpointId, so a hostname or protected-entity id is resolved first.
   *     tags:
   *       - Session Management
   *     parameters:
   *       - in: path
   *         name: deviceId
   *         required: true
   *         schema:
   *           type: string
   *         description: Device reference (hostname, protected-entity id or endpoint id)
   *         example: "5f0000000000000000000001"
   *     responses:
   *       200:
   *         description: Session status retrieved successfully
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 deviceId:
   *                   type: string
   *                   description: Device reference from the URL
   *                 endpointId:
   *                   type: string
   *                   description: Resolved endpoint id (lock key)
   *                 locked:
   *                   type: boolean
   *                 lockInfo:
   *                   type: object
   *                   nullable: true
   *                   properties:
   *                     sessionId:
   *                       type: string
   *                     requestType:
   *                       type: string
   *                       enum: [api, queue]
   *                     requestId:
   *                       type: string
   *                     lockedAt:
   *                       type: string
   *                       format: date-time
   *                     expiresAt:
   *                       type: string
   *                       format: date-time
   *                 waitingCount:
   *                   type: number
   *                 timestamp:
   *                   type: string
   *                   format: date-time
   *       404:
   *         description: Device not found (may carry `candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       409:
   *         description: Several devices match the reference (`candidates`)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: "Unexpected error (error: \"Failed to get session status\")"
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/Error'
   */
  // Get Remote Session Status
  app.get('/api/sessions/:deviceId/status', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const endpointId = await ctx.resolveDeviceRefToEndpointId(req.params.deviceId);
      const sessionStatus = ctx.sessionOrchestrator.getSessionStatus(endpointId);
      const lock = sessionStatus.lockInfo;

      res.json({
        deviceId: req.params.deviceId,
        endpointId,
        locked: sessionStatus.locked,
        lockInfo: lock ? {
          sessionId: lock.sessionId,
          requestType: lock.requestType,
          requestId: lock.requestId,
          lockedAt: lock.lockedAt.toISOString(),
          expiresAt: lock.expiresAt.toISOString()
        } : null,
        waitingCount: sessionStatus.waitingCount,
        timestamp: new Date().toISOString()
      });
    } catch (error) {
      console.error('Error getting session status:', error instanceof Error ? error.message : String(error));
      if (sendKnownError(res, error)) return;
      res.status(500).json({
        error: 'Failed to get session status',
        timestamp: new Date().toISOString()
      });
    }
  });
}
