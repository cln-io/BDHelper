/**
 * Quarantine routes (HAR: CloudEndpoints/model).
 */
import crypto from 'crypto';
import type express from 'express';
import type { ServerContext } from '../context.js';
import type { QuarantineFilter, QuarantineRecord, QuarantineRawRecord, QuarantineValidationResponse } from '../../types/index.js';
import { buildPaginationMeta, sendRouteError } from '../http.js';

export class QuarantineHelpers {
  constructor(private readonly ctx: ServerContext) {}

  // Quarantine / task presentation helpers (labels only for values seen in the HARs)
  static readonly QUARANTINE_ACTION_STATUS: Record<number, string> = {
    0: 'none',
    5: 'retrieving',     // retrieval running (RF#160)
    7: 'archive_ready'   // archiveSpecifics present (RF#162)
  };

  // RPCException from the client (auth layer) or the CloudEndpoints helper
  isRpcException(err: unknown): boolean {
    const e = err as any;
    // A re-login that failed inside the request is a login failure, not the console's verdict on this request
    if (e && e.loginFailure !== undefined) return false;
    return !!e && (e.name === 'RPCException' || e.rpcException === true || e.constructor?.name === 'RPCException');
  }

  transformQuarantineRecord(record: QuarantineRawRecord): QuarantineRecord {
    const src = record.source || ({} as QuarantineRawRecord['source']);
    const threats = Array.isArray(record.threats) ? record.threats : (record.threats ? [record.threats] : []);
    const archive = record.archiveSpecifics ?? null;
    const filePath = src.filePath || '';
    return {
      id: record._id,
      fileId: src.fileId ?? null,
      endpointId: src.endpointId,
      endpointName: src.protectedEntity?.name ?? src.protectedEntity?.eps?.name ?? null,
      endpointIp: src.protectedEntity?.ip ?? null,
      protectedEntityId: src.protectedEntity?.eps?.id ?? null,
      company: src.company?.name ?? null,
      filePath,
      fileName: this.extractFileName(filePath),
      size: typeof record.size === 'number' ? record.size : null,
      threats: threats.map(t => ({ name: t.name, type: t.type })),
      threatName: threats[0]?.name ?? null,
      actionStatus: record.actionStatus,
      actionStatusLabel: QuarantineHelpers.QUARANTINE_ACTION_STATUS[record.actionStatus] ?? null,
      module: record.module ?? null,
      recordSource: record.recordSource ?? null,
      quarantinedDate: record.quarantinedDate,
      canSubmitToSandbox: record.canSubmitToSandbox === true,
      archiveSpecifics: archive,
      download: archive?.fileId
        ? `/api/quarantine/download/${archive.fileId}?name=${encodeURIComponent(archive.archiveName || `${archive.fileId}.zip`)}`
        : null
    };
  }

  transformQuarantineRecords(records: QuarantineRawRecord[]): QuarantineRecord[] {
    return Array.isArray(records) ? records.map(r => this.transformQuarantineRecord(r)) : [];
  }

  extractFileName(filePath: string): string {
    if (!filePath) return '';
    const pathSeparator = filePath.includes('\\') ? '\\' : '/';
    const parts = filePath.split(pathSeparator);
    return parts[parts.length - 1] || '';
  }
}

export function registerQuarantineRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new QuarantineHelpers(ctx);

  // =============================================================================
  // QUARANTINE MANAGEMENT API ENDPOINTS (HAR: CloudEndpoints/model)
  // Flow: list → retrieve (validateRetrieveAction + retrieveQuarantineFile with full records)
  //       → poll record until actionStatus 7 (archiveSpecifics) → download via /storage/quarantine
  // =============================================================================

  /**
   * @swagger
   * components:
   *   schemas:
   *     QuarantineRecordView:
   *       type: object
   *       description: QuarantineEndpoints.readRecords row, flattened
   *       properties:
   *         id: { type: string, description: Record _id (24 hex) }
   *         fileId: { type: string, nullable: true }
   *         endpointId: { type: string }
   *         endpointName: { type: string, nullable: true }
   *         endpointIp: { type: string, nullable: true }
   *         protectedEntityId: { type: string, nullable: true }
   *         company: { type: string, nullable: true }
   *         filePath: { type: string }
   *         fileName: { type: string }
   *         size: { type: integer, nullable: true }
   *         threats:
   *           type: array
   *           items:
   *             type: object
   *             properties:
   *               name: { type: string }
   *               type: { type: integer }
   *         threatName: { type: string, nullable: true }
   *         actionStatus: { type: integer, description: "0 none, 5 retrieving, 7 archive ready" }
   *         actionStatusLabel: { type: string, nullable: true, enum: [none, retrieving, archive_ready, null] }
   *         module: { type: integer, nullable: true }
   *         recordSource: { type: integer, nullable: true }
   *         quarantinedDate: { type: string }
   *         canSubmitToSandbox: { type: boolean }
   *         archiveSpecifics:
   *           type: object
   *           nullable: true
   *           properties:
   *             fileId: { type: string }
   *             url: { type: string }
   *             expiresAt: { type: string }
   *             archiveName: { type: string }
   *         download: { type: string, nullable: true, description: "/api/quarantine/download/{fileId}?name=... once archiveSpecifics is present" }
   */

  /**
   * @swagger
   * /api/quarantine:
   *   get:
   *     summary: List quarantined files
   *     description: |
   *       QuarantineEndpoints.readRecords sorted by quarantinedDate. Without date parameters the last 30 days are listed
   *       (as in the console). Records with `actionStatus` 7 carry `archiveSpecifics` and a `download` URL.
   *       `meta.count` is estimated when the console sends no total (`meta.count_exact` false).
   *     tags:
   *       - Quarantine
   *     parameters:
   *       - { name: page, in: query, schema: { type: integer, default: 1, minimum: 1 } }
   *       - { name: per_page, in: query, schema: { type: integer, default: 100, minimum: 1, maximum: 100 }, description: "Alias: limit" }
   *       - { name: quarantinedDateMin, in: query, schema: { type: string }, example: "2025-07-28T00:00:00" }
   *       - { name: quarantinedDateMax, in: query, schema: { type: string }, example: "2025-08-27T23:59:59" }
   *       - { name: filePath, in: query, schema: { type: string }, description: "source.filePath filter" }
   *       - { name: dir, in: query, schema: { type: string, enum: [ASC, DESC], default: DESC } }
   *     responses:
   *       200:
   *         description: Page of records
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta:
   *                   type: object
   *                   description: Pagination meta (previous, next, current_page, previous_page, next_page, per_page, pages, count) plus count_exact
   *                   properties:
   *                     count_exact: { type: boolean }
   *                 filters:
   *                   type: object
   *                   description: "Applied filter: page, limit, per_page, quarantinedDateMin, quarantinedDateMax, filePath, sort (quarantinedDate), dir"
   *                 data:
   *                   type: array
   *                   items: { $ref: '#/components/schemas/QuarantineRecordView' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected console or local failure (error carries the message)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/quarantine', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const page = Math.max(parseInt(req.query.page as string) || 1, 1);
      const limit = Math.min(Math.max(parseInt((req.query.per_page || req.query.limit) as string) || 100, 1), 100);
      const filters: QuarantineFilter = {
        page,
        limit,
        quarantinedDateMin: (req.query.quarantinedDateMin as string) || undefined,
        quarantinedDateMax: (req.query.quarantinedDateMax as string) || undefined,
        filePath: (req.query.filePath as string) || undefined,
        sort: 'quarantinedDate',
        dir: String(req.query.dir).toUpperCase() === 'ASC' ? 'ASC' : 'DESC'
      };
      const result = await ctx.edrClient.listQuarantine(filters);
      // `total` is not confirmed by any HAR: estimate so that `next` works when a page is full
      const total = result.total ?? ((page - 1) * limit + result.data.length + (result.data.length === limit ? 1 : 0));
      res.json({
        meta: { ...buildPaginationMeta(req, total, page, limit), count_exact: result.total !== undefined },
        filters: { ...filters, per_page: limit },
        data: h.transformQuarantineRecords(result.data)
      });
    } catch (error) {
      sendRouteError(res, error, 'Failed to fetch quarantine data');
    }
  });

  // Shared retrieval: ids → full records → validate per endpoint → retrieveQuarantineFile → 202
  const retrieveQuarantine = async (req: express.Request, res: express.Response, recordIds: string[]) => {
    try {
      await ctx.ensureAuthenticated();
      const ids = [...new Set(recordIds.map(id => String(id).trim()).filter(Boolean))];
      if (ids.length === 0 || ids.some(id => !/^[a-f0-9]{24}$/i.test(id))) {
        return res.status(400).json({
          error: 'recordIds must be a non-empty array of quarantine record ids (24 hex chars)',
          timestamp: new Date().toISOString()
        });
      }
      const days = Math.min(Math.max(parseInt(String(req.body?.days ?? req.query.days ?? '30')) || 30, 1), 365);
      const found = await ctx.edrClient.findQuarantineRecords(ids, { days });
      const missing = ids.filter(id => !found.has(id));
      if (missing.length) {
        return res.status(404).json({
          error: `Quarantine record(s) not found in the last ${days} days`,
          missing,
          timestamp: new Date().toISOString()
        });
      }
      const records = ids.map(id => found.get(id)!);

      for (const endpointId of new Set(records.map(r => r.source?.endpointId).filter(Boolean))) {
        try {
          await ctx.edrClient.validateQuarantineRetrieval(endpointId);
        } catch (err) {
          if (h.isRpcException(err)) {
            return res.status(403).json({
              error: 'Retrieval not allowed for this endpoint',
              endpointId,
              reason: err instanceof Error ? err.message : String(err),
              timestamp: new Date().toISOString()
            });
          }
          throw err;
        }
      }

      const requestedName = String(req.body?.archiveName || '').replace(/\.zip$/i, '').replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 100);
      const archiveName = requestedName || `quarantine-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 15)}`;
      // Explicit request password wins; otherwise DOWNLOAD_ARCHIVE_PASSWORD (default "infected").
      // The console needs some password here, so an empty setting falls back to a generated one.
      const configured = ctx.config.downloadArchivePassword;
      const passwordGenerated = !req.body?.archivePassword && !configured;
      const archivePassword: string = req.body?.archivePassword
        ? String(req.body.archivePassword)
        : configured || `Qz${crypto.randomBytes(12).toString('base64url')}7*`;

      const result = await ctx.edrClient.retrieveQuarantineFile(records, archiveName, archivePassword);
      if (!result.success) {
        throw new Error('Console did not accept the retrieval request');
      }
      res.status(202).json({
        recordIds: ids,
        archiveName: `${archiveName}.zip`,
        archivePassword,
        passwordGenerated,
        poll: `/api/quarantine/${ids[0]}`,
        pollUrls: ids.map(id => `/api/quarantine/${id}`),
        message: 'Retrieval started. Poll the record until actionStatus is 7, then follow its download URL.',
        timestamp: new Date().toISOString()
      });
    } catch (error) {
      sendRouteError(res, error, 'Failed to initiate quarantine retrieval');
    }
  };

  /**
   * @swagger
   * /api/quarantine/retrieve:
   *   post:
   *     summary: Retrieve quarantined files into a password-protected archive
   *     description: |
   *       Looks up the full records (pages through the `days` window; there is no id filter),
   *       runs validateRetrieveAction per endpoint (denied → 403) and retrieveQuarantineFile.
   *       Returns 202; poll `GET /api/quarantine/{recordId}` until `actionStatus` = 7.
   *       If `archivePassword` is omitted, DOWNLOAD_ARCHIVE_PASSWORD (default `infected`) is used;
   *       if that is empty a strong one is generated (`passwordGenerated: true`). The password is always returned.
   *       `archiveName` is sanitised to `[A-Za-z0-9._ -]`, a trailing `.zip` removed, max 100 characters
   *       (default `quarantine-<UTC timestamp>`). Legacy `records` (ids or record objects with `_id`) is accepted in place of `recordIds`.
   *     tags:
   *       - Quarantine
   *     requestBody:
   *       required: true
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             required: [recordIds]
   *             properties:
   *               recordIds: { type: array, items: { type: string, pattern: "^[a-fA-F0-9]{24}$" }, example: ["5f0000000000000000000012"] }
   *               records: { type: array, items: {}, description: "Legacy alias: ids or objects with _id" }
   *               archiveName: { type: string, maxLength: 100, description: "Without .zip (the console appends it)" }
   *               archivePassword: { type: string }
   *               days: { type: integer, default: 30, minimum: 1, maximum: 365, description: "Lookup window (also accepted as query parameter)" }
   *     responses:
   *       202:
   *         description: Retrieval started
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QuarantineRetrievalStarted' }
   *       400:
   *         description: recordIds empty or not 24-hex ids
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: "Retrieval denied by the console: { error, endpointId, reason, timestamp }"
   *       404:
   *         description: "Record(s) not found in the window: { error, missing: string[], timestamp }"
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Console did not accept the retrieval, or an unexpected failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.post('/api/quarantine/retrieve', async (req, res) => {
    const body = req.body || {};
    // Accept legacy `records` (ids or record objects) as well as `recordIds`
    const raw: unknown[] = Array.isArray(body.recordIds) ? body.recordIds : (Array.isArray(body.records) ? body.records : []);
    const ids = raw.map(r => (r && typeof r === 'object' ? String((r as any)._id || '') : String(r)));
    await retrieveQuarantine(req, res, ids);
  });

  /**
   * @swagger
   * components:
   *   schemas:
   *     QuarantineRetrievalStarted:
   *       type: object
   *       properties:
   *         recordIds: { type: array, items: { type: string } }
   *         archiveName: { type: string, example: "quarantine-20250827T120000.zip" }
   *         archivePassword: { type: string }
   *         passwordGenerated: { type: boolean }
   *         poll: { type: string, example: "/api/quarantine/5f0000000000000000000012" }
   *         pollUrls: { type: array, items: { type: string } }
   *         message: { type: string }
   *         timestamp: { type: string, format: date-time }
   * /api/quarantine/{recordId}/retrieve:
   *   post:
   *     summary: Retrieve a single quarantined file (same as POST /api/quarantine/retrieve)
   *     description: Optional body `archiveName`, `archivePassword`, `days` as for POST /api/quarantine/retrieve.
   *     tags:
   *       - Quarantine
   *     parameters:
   *       - { name: recordId, in: path, required: true, schema: { type: string, pattern: "^[a-fA-F0-9]{24}$" } }
   *       - { name: days, in: query, schema: { type: integer, default: 30, minimum: 1, maximum: 365 } }
   *     requestBody:
   *       required: false
   *       content:
   *         application/json:
   *           schema:
   *             type: object
   *             properties:
   *               archiveName: { type: string, maxLength: 100 }
   *               archivePassword: { type: string }
   *               days: { type: integer, default: 30, minimum: 1, maximum: 365 }
   *     responses:
   *       202:
   *         description: Retrieval started
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QuarantineRetrievalStarted' }
   *       400:
   *         description: Not a 24-hex record id
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: Retrieval denied by the console
   *       404:
   *         description: Record not found in the window
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Console did not accept the retrieval, or an unexpected failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.post('/api/quarantine/:recordId/retrieve', async (req, res) => {
    await retrieveQuarantine(req, res, [req.params.recordId]);
  });

  /**
   * @swagger
   * /api/quarantine/download/{fileId}:
   *   get:
   *     summary: Download a retrieved quarantine archive
   *     description: |
   *       `fileId` is `archiveSpecifics.fileId` of a record with actionStatus 7.
   *       Runs QuarantineFiles.validateRetrievedFile, then streams GET /storage/quarantine/{fileId}.
   *     tags:
   *       - Quarantine
   *     parameters:
   *       - { name: fileId, in: path, required: true, schema: { type: string, pattern: "^[A-Za-z0-9_-]+$" } }
   *       - { name: name, in: query, schema: { type: string, maxLength: 150 }, description: "Archive file name for Content-Disposition (sanitised; default quarantine-<fileId>.zip)" }
   *     responses:
   *       200:
   *         description: Password-protected ZIP
   *         content:
   *           application/octet-stream:
   *             schema: { type: string, format: binary }
   *       400:
   *         description: Invalid fileId
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       403:
   *         description: "Console refused the download (validateRetrievedFile): { error, reason, fileId, timestamp }"
   *       404:
   *         description: Archive not found or expired
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       502:
   *         description: Console storage answered non-200 or HTML (session may have expired), or the console login failed (ConsoleFailure)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/quarantine/download/:fileId', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const fileId = req.params.fileId;
      if (!/^[A-Za-z0-9_-]+$/.test(fileId)) {
        return res.status(400).json({ error: 'Invalid fileId', timestamp: new Date().toISOString() });
      }
      try {
        await ctx.edrClient.validateRetrievedFile(fileId);
      } catch (err) {
        if (h.isRpcException(err)) {
          return res.status(403).json({
            error: 'Console refused the archive download',
            reason: err instanceof Error ? err.message : String(err),
            fileId,
            timestamp: new Date().toISOString()
          });
        }
        throw err;
      }

      const upstream = await ctx.edrClient.openQuarantineArchive(fileId);
      const status = upstream.statusCode || 502;
      const ctype = String(upstream.headers['content-type'] || '');
      if (status !== 200 || ctype.includes('text/html')) {
        upstream.resume();
        return res.status(status === 404 ? 404 : 502).json({
          error: status === 404 ? 'Archive not found or expired' : `Console storage returned ${status}${ctype.includes('text/html') ? ' (HTML, session may have expired)' : ''}`,
          fileId,
          timestamp: new Date().toISOString()
        });
      }

      const fallback = `quarantine-${fileId}.zip`;
      const name = String(req.query.name || fallback).replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 150) || fallback;
      res.status(200);
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${name}"`);
      if (upstream.headers['content-length']) {
        res.setHeader('Content-Length', upstream.headers['content-length']);
      }
      upstream.on('error', (err) => {
        console.error('Quarantine archive stream error:', err);
        res.destroy(err);
      });
      upstream.pipe(res);
    } catch (error) {
      sendRouteError(res, error, 'Failed to download file');
    }
  });

  /**
   * @swagger
   * /api/quarantine/validate/{endpointId}:
   *   get:
   *     summary: Check whether quarantine retrieval is allowed for an endpoint
   *     description: QuarantineEndpoints.validateRetrieveAction (null result = allowed, RPC exception = denied, still 200)
   *     tags:
   *       - Quarantine
   *     parameters:
   *       - { name: endpointId, in: path, required: true, schema: { type: string } }
   *     responses:
   *       200:
   *         description: Verdict
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 endpointId: { type: string }
   *                 canRetrieve: { type: boolean }
   *                 reason: { type: string, description: Console exception message when denied }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected failure (an RPC exception of the check itself is a 200 with canRetrieve false)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/quarantine/validate/:endpointId', async (req, res) => {
    const endpointId = req.params.endpointId;
    try {
      await ctx.ensureAuthenticated();
      await ctx.edrClient.validateQuarantineRetrieval(endpointId);
      const response: QuarantineValidationResponse = { endpointId, canRetrieve: true };
      res.json(response);
    } catch (error) {
      if (h.isRpcException(error)) {
        const response: QuarantineValidationResponse = {
          endpointId,
          canRetrieve: false,
          reason: error instanceof Error ? error.message : String(error)
        };
        return res.json(response);
      }
      sendRouteError(res, error, 'Failed to validate quarantine retrieval');
    }
  });

  /**
   * @swagger
   * /api/quarantine/{recordId}:
   *   get:
   *     summary: Get one quarantine record (poll target after a retrieval)
   *     description: |
   *       Pages through the date window (no id filter exists). `actionStatus` 0 → 5 (archive being built)
   *       → 7 (ready: `archiveSpecifics` + `download` URL, valid ~24h).
   *     tags:
   *       - Quarantine
   *     parameters:
   *       - { name: recordId, in: path, required: true, schema: { type: string, pattern: "^[a-fA-F0-9]{24}$" } }
   *       - { name: days, in: query, schema: { type: integer, default: 30, minimum: 1, maximum: 365 } }
   *     responses:
   *       200:
   *         description: The record
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/QuarantineRecordView' }
   *       400:
   *         description: Invalid record id
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   *       404:
   *         description: "Not found in the window: { error, recordId, timestamp }"
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected failure
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/quarantine/:recordId', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const recordId = req.params.recordId;
      if (!/^[a-f0-9]{24}$/i.test(recordId)) {
        return res.status(400).json({ error: 'Invalid record id', timestamp: new Date().toISOString() });
      }
      const days = Math.min(Math.max(parseInt(req.query.days as string) || 30, 1), 365);
      const found = await ctx.edrClient.findQuarantineRecords([recordId], { days });
      const record = found.get(recordId);
      if (!record) {
        return res.status(404).json({
          error: `Quarantine record not found in the last ${days} days`,
          recordId,
          timestamp: new Date().toISOString()
        });
      }
      res.json(h.transformQuarantineRecord(record));
    } catch (error) {
      sendRouteError(res, error, 'Failed to fetch quarantine record');
    }
  });

}
