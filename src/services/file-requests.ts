/**
 * File requests: create, list, read, timeline, cancel, delete content, download (authorisation + audit).
 * Used by /dashboard/api/requests* (src/dashboard/routes.ts) and the MCP tools. docs/services.md.
 */
import type { FileQueuePort } from '../dashboard/queue-port.js';
import type { DeviceLookup, HostSummary } from '../dashboard/hosts.js';
import {
  CANCELLABLE_STATUSES, REQUEST_STATUSES, type AuditEntry, type DashboardStore, type FileRequest, type FileRequestEvent,
} from '../dashboard/store.js';
import { syncRequest } from '../dashboard/sync.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { normalizeRemotePath } from '../orchestrator/remote-path.js';
import { jobLogVerbose } from '../queue/job-log.js';
import { buildZip } from '../queue/password-zip.js';
import type { CompactPresence, PresenceLookup } from '../inventory/presence.js';
import { isRemoteShellUnavailable, logUnavailable, unavailableBody } from '../server/remote-shell-readiness.js';
import { requestLink } from '../notify/notifications.js';
import {
  actorIsAdmin, intInput, pageMeta, requireAdminRole, requireUserRole, ServiceError, strInput, who, withVia, type Actor,
} from './actor.js';

export const MAX_PATH_LENGTH = 1024;
export const MAX_REASON_LENGTH = 1000;
export const MAX_HOST_ID_LENGTH = 128;
export const MAX_HOST_QUERY_LENGTH = 256;

/** Validate a file path. Returns an error message or null. */
export function validateFilePath(p: unknown): string | null {
  if (typeof p !== 'string' || p.trim().length === 0) return 'filePath is required';
  if (p.length > MAX_PATH_LENGTH) return `filePath must be at most ${MAX_PATH_LENGTH} characters`;
  if (p.includes('\0')) return 'filePath must not contain NUL characters';
  if (/[\r\n]/.test(p)) return 'filePath must not contain line breaks';
  return null;
}

/** Original basename for Content-Disposition (handles Windows and POSIX separators). */
export function downloadName(filePath: string): string {
  const parts = filePath.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || 'file';
}

/** ZIP local file header magic ("PK\x03\x04"). */
export function isZip(content: Buffer): boolean {
  return content.length >= 4 && content[0] === 0x50 && content[1] === 0x4b && content[2] === 0x03 && content[3] === 0x04;
}

const SAFE_MIME = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/i;

/**
 * Name and type the browser gets. The console delivers the file inside a ZIP, so the stored
 * queue metadata ("<base>.zip", application/zip) wins; rows synced before that metadata existed
 * are recognised by the ZIP magic. Anything else keeps the original basename.
 */
export function downloadMeta(fr: Pick<FileRequest, 'filePath' | 'fileName' | 'contentType'>, content: Buffer): { fileName: string; contentType: string } {
  const zip = isZip(content);
  const base = downloadName(fr.filePath);
  const stored = fr.fileName ? downloadName(fr.fileName) : '';
  const fileName = stored || (zip && !/\.zip$/i.test(base) ? `${base}.zip` : base);
  const contentType = fr.contentType && SAFE_MIME.test(fr.contentType)
    ? fr.contentType
    : zip ? 'application/zip' : 'application/octet-stream';
  return { fileName, contentType };
}

export interface FileRequestServiceDeps {
  store: DashboardStore;
  port: FileQueuePort;
  lookup: DeviceLookup;
  /** DOWNLOAD_ARCHIVE_PASSWORD ("" = downloads served unwrapped). */
  archivePassword: string;
  /** Host presence tracker: adds `presence` to list rows (best effort). */
  presence?: PresenceLookup;
  /** STORAGE_RETENTION_DAYS of the retrieval queue (null = no age limit). */
  retentionDays?: number | null;
  /** Public base URL of the dashboard (MAIL_BASE_URL) for request links; "" = none. */
  baseUrl?: () => string;
}

export interface CreateRequestInput {
  hostId?: unknown;
  hostQuery?: unknown;
  filePath?: unknown;
  reason?: unknown;
}

export interface ListRequestsInput {
  /** Every requester's requests (admin only). */
  all?: boolean;
  status?: unknown;
  q?: unknown;
  page?: unknown;
  perPage?: unknown;
}

export interface FileRequestRow extends FileRequest {
  presence: CompactPresence | null;
}

export interface ListRequestsResult {
  meta: { total: number; page: number; per_page: number; total_pages: number };
  filters: { scope: 'all' | 'mine'; status: string | null; q: string | null; page: number; per_page: number };
  data: FileRequestRow[];
}

export interface DownloadInfo {
  id: string;
  status: FileRequest['status'];
  ready: boolean;
  hostname: string;
  filePath: string;
  /** Name of the file the download serves (stored name; `.zip` added when it is password-wrapped). */
  fileName: string;
  fileSize: number | null;
  /** Served as a ZipCrypto ZIP with this password ("" = served as stored). */
  archivePassword: string;
  passwordProtected: boolean;
  contentExpiresAt: string | null;
  downloadCount: number;
  /** Dashboard path of the request (opens its details). */
  path: string;
  /** Absolute link when MAIL_BASE_URL is set, else null. */
  url: string | null;
}

export interface PreparedDownload {
  request: FileRequest;
  body: Buffer;
  fileName: string;
  contentType: string;
}

/** Best-effort presence for many keys: a failing or absent tracker yields an empty map. */
async function presenceFor(lookup: PresenceLookup | undefined, keys: Array<string | null | undefined>): Promise<Record<string, CompactPresence>> {
  const ids = keys.filter((k): k is string => typeof k === 'string' && k.length > 0);
  if (!lookup || ids.length === 0) return {};
  try {
    return await lookup(ids);
  } catch {
    return {};
  }
}

function redacted(s: string): string {
  return new Redactor(environmentSecrets()).redactString(s);
}

export function createFileRequestService(deps: FileRequestServiceDeps) {
  const { store, port, lookup, archivePassword } = deps;

  /** 404 for both missing and foreign requests so ids of others' requests are not confirmed. */
  async function loadAuthorized(actor: Actor, id: string): Promise<FileRequest> {
    requireUserRole(actor);
    const fr = await store.getRequest(String(id));
    if (!fr || (!actorIsAdmin(actor) && fr.requestedByUsername !== who(actor))) {
      throw new ServiceError('not_found', 404, 'Request not found', { codeInBody: false });
    }
    return fr;
  }

  /** W, user. Queues a file retrieval; gates: remote shell (503), quota (queue refuses), caps. Audit: created. */
  async function createRequest(actor: Actor, input: CreateRequestInput): Promise<FileRequest> {
    requireUserRole(actor);
    const hostQuery = strInput(input.hostQuery);
    const hostId = strInput(input.hostId);
    // One pair of surrounding quotes (pasted "Copy as path") is stripped; the stored path is the normalized one
    const filePath = normalizeRemotePath(input.filePath);
    const reasonRaw = typeof input.reason === 'string' ? input.reason.trim() : '';
    const errors: Record<string, string> = {};
    if (!hostId) errors.hostId = 'hostId is required (select a host)';
    else if (hostId.length > MAX_HOST_ID_LENGTH || /[\s\0]/.test(hostId)) errors.hostId = 'hostId is invalid';
    const pathErr = validateFilePath(filePath);
    if (pathErr) errors.filePath = pathErr;
    if (reasonRaw.length > MAX_REASON_LENGTH) errors.reason = `reason must be at most ${MAX_REASON_LENGTH} characters`;
    if (hostQuery.length > MAX_HOST_QUERY_LENGTH) errors.hostQuery = 'hostQuery is too long';
    if (Object.keys(errors).length) throw new ServiceError('validation_failed', 400, 'Validation failed', { fields: errors, retryable: false });

    // Best-effort host lookup to record the hostname, endpoint id and online state at submit time.
    let host: HostSummary | undefined;
    try {
      const candidates = await lookup(hostQuery || hostId);
      host = candidates.find(h => h.id === hostId || h.endpointId === hostId);
    } catch {
      host = undefined;
    }
    const endpointId = host?.endpointId || hostId;
    const requestedBy = who(actor);

    let jobId: string;
    try {
      ({ jobId } = await port.submit({ endpointId, filePath: filePath as string, requestedBy }));
    } catch (e) {
      if (isRemoteShellUnavailable(e)) {
        // Same fields as the /api 503 (state, reason, what to do), shown on the form and logged here
        const { error, code, ...details } = unavailableBody(e instanceof Error ? e.message : 'Remote shell unavailable', e.readiness ?? null);
        logUnavailable(`${actor.via === 'mcp' ? 'MCP create_file_request' : 'POST /dashboard/api/requests'} by ${requestedBy}`, { error, code, ...details });
        throw new ServiceError(code, 503, error, { details, retryable: true });
      }
      const message = e instanceof Error ? e.message : String(e);
      console.error(`[dashboard] file request by ${requestedBy} could not be queued: ${redacted(message)}`);
      // STORAGE_QUOTA_BYTES=0: the queue refuses every retrieval. Still a 502 without a code on the dashboard.
      const quota = /STORAGE_QUOTA_BYTES is 0/.test(message);
      throw new ServiceError(quota ? 'quota_disabled' : 'queue_failed', 502, `Could not queue the retrieval: ${message}`, { codeInBody: false, retryable: !quota });
    }

    const online = host?.isOnline ?? null;
    const fr = await store.createRequest({
      hostQuery: hostQuery || hostId,
      hostname: host?.name || hostQuery || hostId,
      endpointId,
      deviceOnlineAtSubmit: online,
      filePath: filePath as string,
      reason: reasonRaw || null,
      requestedByUsername: requestedBy,
      requestedByName: actor.user?.name ?? null,
      requestedByEmail: actor.user?.email || null,
      status: online === false ? 'waiting_for_host' : 'queued',
      queueJobId: jobId,
    });
    await store.addEvent(fr.id, 'created', requestedBy, withVia(actor, {
      hostname: fr.hostname, endpointId, filePath: fr.filePath, queueJobId: jobId, deviceOnline: online,
    }));
    if (!jobLogVerbose()) console.log(`[dashboard] file request ${fr.id} queued as job ${jobId}`);
    return fr;
  }

  /** R, user (own requests); all=true needs admin. */
  async function listRequests(actor: Actor, input: ListRequestsInput): Promise<ListRequestsResult> {
    requireUserRole(actor);
    const all = input.all === true;
    if (all && !actorIsAdmin(actor)) throw new ServiceError('forbidden', 403, 'Viewing all requests requires the admin group', { codeInBody: false, retryable: false });
    const status = strInput(input.status);
    if (status && !(REQUEST_STATUSES as readonly string[]).includes(status)) {
      throw new ServiceError('invalid_input', 400, `Unknown status. Use one of: ${REQUEST_STATUSES.join(', ')}`, { codeInBody: false, retryable: false });
    }
    const q = strInput(input.q).slice(0, 200);
    const page = intInput(input.page, 1, 1, 100000);
    const perPage = intInput(input.perPage, 25, 1, 100);
    const owner = all ? null : who(actor);
    const { rows, total } = await store.listRequests({
      owner, status: status || null, q: q || null, limit: perPage, offset: (page - 1) * perPage,
    });
    const pres = await presenceFor(deps.presence, rows.map(fr => fr.endpointId));
    return {
      meta: pageMeta(total, page, perPage),
      filters: { scope: all ? 'all' : 'mine', status: status || null, q: q || null, page, per_page: perPage },
      data: rows.map(fr => ({ ...fr, presence: (fr.endpointId && pres[fr.endpointId]) || null })),
    };
  }

  /** R (audited), owner or admin. Audit: viewed. */
  async function getRequest(actor: Actor, id: string): Promise<FileRequest> {
    const fr = await loadAuthorized(actor, id);
    await store.addEvent(fr.id, 'viewed', who(actor), withVia(actor));
    return fr;
  }

  /** R, owner or admin: the request's audit events, oldest first. */
  async function listEvents(actor: Actor, id: string): Promise<FileRequestEvent[]> {
    const fr = await loadAuthorized(actor, id);
    return store.listEvents(fr.id);
  }

  /** W, owner or admin: cancels the queue job, then marks the request cancelled. Audit: cancelled. */
  async function cancelRequest(actor: Actor, id: string): Promise<FileRequest> {
    const fr = await loadAuthorized(actor, id);
    if (!CANCELLABLE_STATUSES.has(fr.status)) {
      throw new ServiceError('invalid_state', 409, `Request is ${fr.status} and cannot be cancelled`, { codeInBody: false, retryable: false });
    }
    const ok = fr.queueJobId ? await port.cancel(fr.queueJobId) : true;
    if (!ok) {
      // Job probably finished meanwhile: refresh from the queue and report the current state.
      try {
        await syncRequest(store, port, fr);
      } catch {
        // ignore; state is refreshed by the background sync
      }
      const now = await store.getRequest(fr.id);
      throw new ServiceError('not_cancellable', 409, 'The queue job could not be cancelled', { log: { requestId: fr.id, status: now?.status }, retryable: false });
    }
    await store.updateRequest(fr.id, { status: 'cancelled' });
    await store.addEvent(fr.id, 'cancelled', who(actor), withVia(actor, { from: fr.status }));
    return (await store.getRequest(fr.id)) as FileRequest;
  }

  /** W, owner or admin: delete the retrieved content now (status evicted, reason manual). Audit: content_deleted. */
  async function deleteContent(actor: Actor, id: string): Promise<FileRequest> {
    const fr = await loadAuthorized(actor, id);
    if (fr.status !== 'ready' || !fr.queueJobId) {
      throw new ServiceError('not_ready', 409, `Request is ${fr.status}; only ready content can be deleted`, { retryable: false });
    }
    if (!port.evict) throw new ServiceError('not_supported', 501, 'This queue connection cannot delete content', { retryable: false });
    const ok = await port.evict(fr.queueJobId);
    if (!ok) {
      try {
        await syncRequest(store, port, fr);
      } catch {
        // ignore
      }
      throw new ServiceError('already_evicted', 409, 'The content was already gone', { retryable: false });
    }
    const at = new Date().toISOString();
    await store.updateRequest(fr.id, { status: 'evicted', contentEvictedAt: at, evictReason: 'manual', contentExpiresAt: null });
    await store.addEvent(fr.id, 'content_deleted', who(actor), withVia(actor, { from: fr.status, reason: 'manual', bytes: fr.fileSize }));
    if (!jobLogVerbose()) console.log(`[dashboard] content of request ${fr.id} deleted manually`);
    return (await store.getRequest(fr.id)) as FileRequest;
  }

  /** R, owner or admin: what a download serves (no bytes, no audit). */
  async function downloadInfo(actor: Actor, id: string): Promise<DownloadInfo> {
    const fr = await loadAuthorized(actor, id);
    const stored = fr.fileName ? downloadName(fr.fileName) : downloadName(fr.filePath);
    const fileName = archivePassword && !/\.zip$/i.test(stored) ? `${stored}.zip` : stored;
    const path = `/dashboard/requests/${encodeURIComponent(fr.id)}`;
    const base = deps.baseUrl ? deps.baseUrl() : '';
    return {
      id: fr.id, status: fr.status, ready: fr.status === 'ready' && !!fr.queueJobId, hostname: fr.hostname, filePath: fr.filePath,
      fileName, fileSize: fr.fileSize, archivePassword, passwordProtected: !!archivePassword,
      contentExpiresAt: fr.contentExpiresAt, downloadCount: fr.downloadCount,
      path, url: base ? requestLink(base, fr.id) : null,
    };
  }

  /**
   * W (audited), owner or admin, status ready: reads the stored content and wraps it in the password ZIP.
   * The caller sends the bytes. Audit: downloaded (+ downloadCount).
   */
  async function prepareDownload(actor: Actor, id: string): Promise<PreparedDownload> {
    const fr = await loadAuthorized(actor, id);
    if (fr.status !== 'ready' || !fr.queueJobId) throw new ServiceError('not_ready', 409, `Request is ${fr.status}, not ready`, { codeInBody: false, retryable: false });
    const content = await port.content(fr.queueJobId);
    if (!content) {
      // Evicted by the storage policy since the last ready-sync? Record it, then report why.
      try {
        await syncRequest(store, port, fr);
      } catch {
        // ignore; the background sync catches up
      }
      const now = await store.getRequest(fr.id);
      if (now?.status === 'evicted') {
        throw new ServiceError('content_evicted', 410, `File content was evicted (${now.evictReason || 'storage policy'})`, { retryable: false });
      }
      throw new ServiceError('content_unavailable', 410, 'File content is no longer available from the queue', { codeInBody: false, retryable: false });
    }
    const by = who(actor);
    await store.recordDownload(fr.id, by);
    if (fr.fileSize !== content.length) await store.updateRequest(fr.id, { fileSize: content.length });
    // The stored content is the console's archive WITHOUT a password (the console refuses short passwords):
    // wrap it in a ZipCrypto ZIP with DOWNLOAD_ARCHIVE_PASSWORD (default "infected") so samples never leave
    // the dashboard unprotected; "" = serve as stored.
    const meta = downloadMeta(fr, content);
    const body = archivePassword ? buildZip(content, meta.fileName, archivePassword) : content;
    const fileName = archivePassword && !/\.zip$/i.test(meta.fileName) ? `${meta.fileName}.zip` : meta.fileName;
    const contentType = archivePassword ? 'application/zip' : meta.contentType;
    await store.addEvent(fr.id, 'downloaded', by, withVia(actor, { bytes: content.length, ...(archivePassword ? { passwordZip: true, servedBytes: body.length } : {}) }));
    return { request: fr, body, fileName, contentType };
  }

  /** R, admin: every request event, newest first. */
  async function listAudit(actor: Actor, input: { page?: unknown; perPage?: unknown }): Promise<{
    meta: ReturnType<typeof pageMeta>; filters: { page: number; per_page: number }; data: AuditEntry[];
  }> {
    requireUserRole(actor);
    requireAdminRole(actor);
    const page = intInput(input.page, 1, 1, 100000);
    const perPage = intInput(input.perPage, 50, 1, 200);
    const { rows, total } = await store.listAudit(perPage, (page - 1) * perPage);
    return { meta: pageMeta(total, page, perPage), filters: { page, per_page: perPage }, data: rows };
  }

  return { createRequest, listRequests, getRequest, listEvents, cancelRequest, deleteContent, downloadInfo, prepareDownload, listAudit };
}

export type FileRequestService = ReturnType<typeof createFileRequestService>;
