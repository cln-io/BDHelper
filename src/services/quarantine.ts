/**
 * Quarantine: list the console's quarantine window, read one record (with its audit history), ask the
 * console to retrieve a file (rate limited per user), and the download's authorisation + audit.
 * Used by /dashboard/api/quarantine (src/dashboard/quarantine-routes.ts) and the MCP tools. docs/services.md.
 */
import crypto from 'crypto';
import { QUARANTINE_EVENT_PREFIX, type DashboardStore } from '../dashboard/store.js';
import {
  QuarantineService, SORT_KEYS, STATUS_GROUPS, archiveDownloadName, isDay, newArchiveName, verifyPasswordZip,
  resolveWindow, toItem, type QuarantineConsole, type QuarantineItem, type SortKey,
} from '../dashboard/quarantine.js';
import { isZip } from './file-requests.js';
import { buildZip } from '../queue/password-zip.js';
import { isRpcError } from '../server/route-errors.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { RateLimiter } from '../diagnostics/security.js';
import { jobLogVerbose, showPath } from '../queue/job-log.js';
import type { QuarantineRawRecord } from '../types/index.js';
import { intInput, rateKey, requireUserRole, ServiceError, who, withVia, type Actor } from './actor.js';

export const QUARANTINE_ID_RE = /^[a-f0-9]{24}$/i;
export const DEFAULT_MAX_ARCHIVE = 256 * 1024 * 1024;

export interface QuarantineAccessDeps {
  store: DashboardStore;
  console: QuarantineConsole;
  /** Console read cache / snapshot of the Quarantine tab (default: one over `console`). */
  service?: QuarantineService;
  /** The archive password (quarantineArchivePassword()). */
  password: string;
  /** Retrievals per user (default 30 per 10 minutes). */
  retrieveRateLimit?: { max: number; windowMs: number };
  /** Largest console archive served (default 256 MiB). */
  maxArchiveBytes?: number;
}

/** Where to look for a record: `on` = its quarantine day (from the list), from / to = the list window. */
export interface RecordRef {
  id: unknown;
  on?: unknown;
  from?: unknown;
  to?: unknown;
}

export interface QuarantineListInput {
  from?: unknown;
  to?: unknown;
  q?: unknown;
  host?: unknown;
  threat?: unknown;
  status?: unknown;
  sort?: unknown;
  dir?: unknown;
  page?: unknown;
  perPage?: unknown;
  refresh?: boolean;
}

function str(v: unknown, max: number): string {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}

function redact(s: string): string {
  return new Redactor(environmentSecrets()).redactString(s).slice(0, 600);
}

function sha256(b: Buffer): string {
  return crypto.createHash('sha256').update(b).digest('hex');
}

function qerr(status: number, message: string, code: string, details: Record<string, unknown> = {}, retryAfterSec?: number): ServiceError {
  return new ServiceError(code, status, message, { details, retryAfterSec });
}

function readAll(stream: NodeJS.ReadableStream & { destroy?: (e?: Error) => void }, max: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    stream.on('data', (c: Buffer) => {
      size += c.length;
      if (size > max) {
        stream.destroy?.();
        reject(qerr(502, `The console archive is larger than ${Math.round(max / 1048576)} MiB`, 'archive_too_large'));
        return;
      }
      chunks.push(c);
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

function auditDetail(it: QuarantineItem): Record<string, unknown> {
  return {
    quarantineId: it.id, hostname: it.endpointName, endpointId: it.endpointId, endpointIp: it.endpointIp,
    filePath: it.filePath, threat: it.threatName, size: it.size, quarantinedDate: it.quarantinedDate,
  };
}

export function createQuarantineAccess(deps: QuarantineAccessDeps) {
  const { store, password } = deps;
  const svc = deps.service ?? new QuarantineService(deps.console);
  const limiter = new RateLimiter(deps.retrieveRateLimit?.max ?? 30, deps.retrieveRateLimit?.windowMs ?? 10 * 60_000);
  const maxArchive = deps.maxArchiveBytes ?? DEFAULT_MAX_ARCHIVE;

  function recordId(ref: RecordRef): string {
    const id = String(ref.id || '');
    if (!QUARANTINE_ID_RE.test(id)) throw qerr(400, 'Invalid quarantine record id (24 hex characters)', 'invalid_id');
    return id.toLowerCase();
  }

  async function fresh(ref: RecordRef, id: string): Promise<QuarantineRawRecord> {
    const fallback = resolveWindow(ref.from, ref.to);
    const rec = await svc.lookup(id, isDay(ref.on) ? ref.on : null, fallback);
    if (!rec) {
      throw qerr(404, 'Not in the console\'s quarantine for that period: restored, deleted, or quarantined on another day (open it from the list)', 'not_found');
    }
    return rec;
  }

  /** R, user: one page of the quarantine window with facets. */
  async function list(actor: Actor, input: QuarantineListInput) {
    requireUserRole(actor);
    const window = resolveWindow(input.from, input.to);
    const sortRaw = str(input.sort, 16);
    const sort: SortKey = (SORT_KEYS as readonly string[]).includes(sortRaw) ? sortRaw as SortKey : 'date';
    const dir = str(input.dir, 4).toLowerCase() === 'asc' ? 'asc' : 'desc';
    const statusRaw = str(input.status, 32);
    const status = STATUS_GROUPS[statusRaw] ? statusRaw : '';
    const query = {
      window, q: str(input.q, 200), host: str(input.host, 256), threat: str(input.threat, 256), status,
      sort, dir: dir as 'asc' | 'desc', page: intInput(input.page, 1, 1, 100000), perPage: intInput(input.perPage, 25, 1, 100),
    };
    const ans = await svc.list(query, input.refresh === true);
    const total = ans.total;
    return {
      meta: { total, page: query.page, per_page: query.perPage, total_pages: Math.max(Math.ceil(total / query.perPage), 1) },
      filters: { from: window.from, to: window.to, q: query.q || null, host: query.host || null, threat: query.threat || null, status: status || null, sort, dir, page: query.page, per_page: query.perPage },
      window: ans.window,
      facets: ans.facets,
      archivePassword: password,
      data: ans.rows,
    };
  }

  /** R, user: one record as the console has it now, plus who retrieved / downloaded it here. */
  async function get(actor: Actor, ref: RecordRef) {
    requireUserRole(actor);
    const id = recordId(ref);
    const rec = await fresh(ref, id);
    const history = (await store.listEvents(QUARANTINE_EVENT_PREFIX + id)).map(e => ({ at: e.at, actorUsername: e.actorUsername, type: e.type, detail: e.detail }));
    return { item: toItem(rec), archivePassword: password, history };
  }

  /**
   * W, user, rate limited per user: asks the console to build the password archive of a quarantined file.
   * force=true retrieves again when an archive is ready (it may have expired). Audit: quarantine_retrieve.
   */
  async function retrieve(actor: Actor, ref: RecordRef & { force?: unknown }) {
    requireUserRole(actor);
    const id = recordId(ref);
    const by = who(actor);
    const wait = limiter.check(rateKey(actor));
    if (wait > 0) {
      const sec = Math.ceil(wait / 1000);
      throw qerr(429, `Too many retrieval requests: try again in ${sec} s`, 'rate_limited', {}, sec);
    }
    const force = ref.force === true;
    svc.forget(id); // decide on the console's current state, not a shared read
    const rec = await fresh(ref, id);
    const item = toItem(rec);
    const state = item.retrieval.state;
    if (state === 'in_progress') throw qerr(409, 'The console is already retrieving this file', 'retrieval_in_progress', { item });
    if (state === 'blocked') throw qerr(409, `${item.statusLabel}: the console has another action pending on this record`, 'record_busy', { item });
    if (state === 'ready' && !force) throw qerr(409, 'An archive of this file is ready: download it, or retrieve again if it expired', 'already_retrieved', { item });
    try {
      await deps.console.validateQuarantineRetrieval(item.endpointId);
    } catch (e) {
      if (isRpcError(e)) {
        const reason = redact(e.message || 'denied');
        console.warn(`[quarantine] retrieval of ${id} by ${by} refused by the console for endpoint ${item.endpointId}: ${reason}`);
        throw qerr(403, 'The console does not allow retrieving quarantined files from this endpoint', 'retrieval_not_allowed', { reason });
      }
      throw e;
    }
    const archiveName = newArchiveName();
    const result = await deps.console.retrieveQuarantineFile([rec], archiveName, password);
    if (!result.success) throw qerr(502, 'The console did not accept the retrieval request', 'retrieval_rejected');
    // As the console shows it right after the request (HAR: actionStatus 5, no archive) until the next read says otherwise
    const pending: QuarantineRawRecord = { ...rec, actionStatus: 5, archiveSpecifics: undefined };
    await svc.noteChanged(pending);
    await store.addEvent(QUARANTINE_EVENT_PREFIX + id, 'quarantine_retrieve', by, withVia(actor, { ...auditDetail(item), archiveName, previousStatus: item.actionStatus }));
    if (!jobLogVerbose()) {
      console.log(redact(`[quarantine] retrieval of ${id} (${item.endpointName ?? item.endpointId}) requested by ${by} · archive ${archiveName} · path ${showPath(item.filePath)}`));
    }
    return { item: toItem(pending), archiveName, archivePassword: password };
  }

  /**
   * W (audited), user: fetches the ready console archive and returns it password-protected (the console's
   * own archive when it provably opens with the password, else wrapped). The caller sends the bytes.
   * Audit: quarantine_download.
   */
  async function prepareDownload(actor: Actor, ref: RecordRef): Promise<{ body: Buffer; fileName: string; item: QuarantineItem; sha256: string }> {
    requireUserRole(actor);
    const id = recordId(ref);
    const by = who(actor);
    const rec = await fresh(ref, id);
    const item = toItem(rec);
    if (item.retrieval.state === 'foreign') {
      throw qerr(409, 'This archive was made outside this dashboard and its password is unknown: retrieve the file here first', 'archive_password_unknown');
    }
    const fileId = rec.archiveSpecifics?.fileId;
    if (item.retrieval.state !== 'ready' || !fileId) throw qerr(409, `${item.statusLabel}: retrieve the file first`, 'not_retrieved');
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(fileId)) throw qerr(502, 'The console sent an archive id this service does not accept', 'console_storage_failed');
    try {
      await deps.console.validateRetrievedFile(fileId);
    } catch (e) {
      if (isRpcError(e)) {
        svc.forget(id);
        throw qerr(410, `The console no longer offers this archive (${redact(e.message || 'refused')}): retrieve it again`, 'archive_unavailable');
      }
      throw e;
    }
    const upstream = await deps.console.openQuarantineArchive(fileId);
    const status = upstream.statusCode || 0;
    const ctype = String(upstream.headers['content-type'] || '');
    if (status !== 200 || ctype.includes('text/html')) {
      upstream.resume();
      if (status === 404) { svc.forget(id); throw qerr(410, 'The console no longer has this archive (expired?): retrieve it again', 'archive_unavailable'); }
      throw qerr(502, `Console storage answered ${status}${ctype.includes('text/html') ? ' with a web page (session expired?)' : ''}`, 'console_storage_failed');
    }
    const archive = await readAll(upstream, maxArchive);
    // Served as the console built it only when every entry provably opens with our password (else wrapped)
    const check = verifyPasswordZip(archive, password);
    const encrypted = check.ok;
    const entryName = isZip(archive) ? item.retrieval.archiveName || 'archive.zip' : item.fileName || 'quarantined-file';
    const body = encrypted ? archive : buildZip(archive, entryName, password);
    if (!encrypted) console.warn(`[quarantine] archive of ${id} from the console is not a fully encrypted ZIP that opens with the configured password (${check.reason}; ${archive.length} bytes): served wrapped in a password ZIP`);
    const digest = sha256(body);
    await store.addEvent(QUARANTINE_EVENT_PREFIX + id, 'quarantine_download', by, withVia(actor, {
      ...auditDetail(item), archiveName: item.retrieval.archiveName, bytes: body.length, consoleBytes: archive.length, sha256: digest, wrapped: !encrypted,
    }));
    if (!jobLogVerbose()) console.log(redact(`[quarantine] archive of ${id} (${item.endpointName ?? item.endpointId}) downloaded by ${by}: ${body.length} bytes, sha256 ${digest}${encrypted ? '' : ', wrapped'}`));
    return { body, fileName: archiveDownloadName(item), item, sha256: digest };
  }

  return { list, get, retrieve, prepareDownload };
}

export type QuarantineAccess = ReturnType<typeof createQuarantineAccess>;
