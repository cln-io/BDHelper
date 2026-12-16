/**
 * Remote-shell file transfer frames and error codes, read from the console's own client
 * (webcomponents/main.js v15670: TerminalController.handleStreamMessage / handleUploadFinished /
 * handleDownloadFinished, the download/upload path validators and their error-code enums).
 *
 * Naming is from the ENDPOINT's point of view:
 *  - our DOWNLOAD = the endpoint packs the path and UPLOADS the archive to console storage →
 *    stream-message {streamId, payload:{type:"remoteAccessUploadFinished", remoteAccessUploadFinished:{
 *      status, items:[{errorCode, pattern}], centralizedStorage:{httpResponse:{body:{files:[{id}]}}, error}}}}
 *    then GET /storage/remoteAccess/<files[0].id>.
 *  - our UPLOAD = POST /storage/remoteAccess with a `metadata` field {streamId, path}; the endpoint
 *    DOWNLOADS it → stream-message payload {type:"remoteAccessDownloadFinished",
 *    remoteAccessDownloadFinished:{items:[{errorCode, to}]}}.
 */

export const UPLOAD_FINISHED = 'remoteAccessUploadFinished';
export const DOWNLOAD_FINISHED = 'remoteAccessDownloadFinished';

export const UploadFinishedStatus = { SUCCESS: 'success', GATHER_ITEMS_FAILED: 'gather items failed', UPLOAD_FAILED: 'upload failed', ABORTED: 'aborted' } as const;

interface CodeInfo { text: string; permanent: boolean; pathMissing?: boolean }

/** gzConsoleRemoteShell/validateDownloadPath → {errorCode}. */
export const VALIDATE_DOWNLOAD_CODES: Record<number, CodeInfo> = {
  2: { text: 'invalid file path / not found', permanent: true, pathMissing: true },
  5: { text: 'insufficient permissions', permanent: false },
  123: { text: 'invalid name (unsupported characters)', permanent: true },
  223: { text: 'exceeds the size limit', permanent: false },
  267: { text: 'relative path (give the full path)', permanent: true },
  1168: { text: 'invalid profile (internal)', permanent: false },
  1359: { text: 'internal error', permanent: false },
  4306: { text: 'empty folder', permanent: true },
};

/** remoteAccessUploadFinished items[].errorCode (packing on the endpoint). */
export const PACK_ITEM_CODES: Record<number, CodeInfo> = {
  2: { text: 'path not found', permanent: true, pathMissing: true },
  123: { text: 'invalid name', permanent: true },
  161: { text: 'bad pathname', permanent: true },
  232: { text: 'empty files', permanent: true },
  267: { text: 'relative path', permanent: true },
  313: { text: 'access denied', permanent: false },
  995: { text: 'not processed (cancelled, timed out, size limit or processing error)', permanent: false },
  996: { text: 'incomplete packing', permanent: false },
  1359: { text: 'internal error', permanent: false },
  15616: { text: 'packing failed', permanent: false },
};

/** remoteAccessUploadFinished centralizedStorage.error (endpoint → console storage transfer). */
export const STORAGE_ERROR_CODES: Record<number, CodeInfo> = {
  223: { text: 'archive exceeds the maximum size', permanent: false },
  1223: { text: 'upload cancelled', permanent: false },
  1168: { text: 'invalid profile', permanent: false },
  [-1011]: { text: 'timeout reached', permanent: false },
  [-1002]: { text: 'invalid server', permanent: false },
  [-1003]: { text: 'invalid proxy', permanent: false },
  [-1004]: { text: 'could not connect', permanent: false },
  [-1005]: { text: 'could not log in', permanent: false },
};

/** gzConsoleRemoteShell/validateUploadPath → {valid, errorCode}. */
export const VALIDATE_UPLOAD_CODES: Record<number, CodeInfo> = {
  2: { text: 'path not found', permanent: true },
  3: { text: 'not a directory', permanent: true },
  5: { text: 'access denied', permanent: false },
  8: { text: 'not enough memory or disk space', permanent: false },
  50: { text: 'not implemented', permanent: true },
  123: { text: 'invalid name', permanent: true },
  161: { text: 'empty path', permanent: true },
  267: { text: 'relative path', permanent: true },
  313: { text: 'inside the BEST installation folder', permanent: true },
  1206: { text: 'bad profile', permanent: false },
};

/** remoteAccessDownloadFinished items[].errorCode (the endpoint writing the uploaded file). */
export const PUSH_ITEM_CODES: Record<number, CodeInfo> = {
  2: { text: 'invalid path', permanent: true },
  3: { text: 'path not found', permanent: true },
  5: { text: 'access denied', permanent: false },
  183: { text: 'a file with the same name already exists', permanent: true },
  267: { text: 'relative path', permanent: true },
  313: { text: 'inside the BEST installation folder', permanent: true },
  404: { text: 'not found', permanent: true },
  995: { text: 'not processed (cancelled, timed out, size limit or processing error)', permanent: false },
  1223: { text: 'unsupported characters in the path', permanent: true },
};

export function codeText(table: Record<number, CodeInfo>, code: unknown): string {
  const n = Number(code);
  return table[n]?.text ?? `unknown error code ${String(code)}`;
}

const STORAGE_ID = /^[A-Za-z0-9_-]{8,64}$/;
const HEX24 = /^[0-9a-f]{24}$/i;

export type TransferFinished =
  | { kind: 'none' }
  | { kind: 'success'; storageId: string; warnings: string[]; fallback: boolean }
  | { kind: 'failed'; error: string; permanent: boolean; pathMissing: boolean; status: string };

const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null);

/** The stream-message payload (the browser hands `frame.payload` to handleStreamMessage). */
function payloadOf(message: unknown): Record<string, unknown> | null {
  const m = obj(message);
  return obj(m?.payload) ?? null;
}

/** First `id` that looks like a storage id (24 hex) anywhere in the value (tolerant fallback only). */
function findHexId(v: unknown, depth = 0): string | null {
  if (depth > 8 || v === null || typeof v !== 'object') return null;
  if (Array.isArray(v)) {
    for (const x of v) { const r = findHexId(x, depth + 1); if (r) return r; }
    return null;
  }
  for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
    if (k === 'id' && typeof child === 'string' && HEX24.test(child)) return child;
    const r = findHexId(child, depth + 1);
    if (r) return r;
  }
  return null;
}

/**
 * remoteAccessUploadFinished → success (storage id) / failed (error text, permanent?) / none (other frame).
 * Shell output frames (type "data") never match.
 */
export function parseTransferFinished(message: unknown): TransferFinished {
  const p = payloadOf(message);
  if (!p || p.type !== UPLOAD_FINISHED) return { kind: 'none' };
  const body = obj(p[UPLOAD_FINISHED]) ?? {};
  const status = String(body.status ?? '');
  const items = Array.isArray(body.items) ? body.items.map(obj).filter((x): x is Record<string, unknown> => !!x) : [];
  const itemText = (it: Record<string, unknown>): string => `${codeText(PACK_ITEM_CODES, it.errorCode)} (errorCode ${String(it.errorCode)})${typeof it.pattern === 'string' ? ` for ${it.pattern}` : ''}`;
  if (status === UploadFinishedStatus.SUCCESS) {
    const files = obj(obj(obj(body.centralizedStorage)?.httpResponse)?.body)?.files;
    const first = Array.isArray(files) ? obj(files[0]) : null;
    const warnings = items.filter(it => Number(it.errorCode) !== 0).map(itemText);
    if (first && typeof first.id === 'string' && STORAGE_ID.test(first.id)) return { kind: 'success', storageId: first.id, warnings, fallback: false };
    // Tolerant fallback, constrained to the storage answer (never an endpoint/company id elsewhere in the frame)
    const any = findHexId(obj(body.centralizedStorage));
    if (any) return { kind: 'success', storageId: any, warnings, fallback: true };
    return { kind: 'failed', status, permanent: false, pathMissing: false, error: 'remoteAccessUploadFinished reported success without centralizedStorage.httpResponse.body.files[0].id' };
  }
  if (status === UploadFinishedStatus.UPLOAD_FAILED) {
    const code = obj(body.centralizedStorage)?.error;
    const info = STORAGE_ERROR_CODES[Number(code)];
    return { kind: 'failed', status, permanent: info?.permanent ?? false, pathMissing: false,
      error: `The endpoint packed the file but could not upload the archive to console storage: ${codeText(STORAGE_ERROR_CODES, code)} (centralizedStorage.error ${String(code ?? 'missing')})` };
  }
  if (status === UploadFinishedStatus.ABORTED) {
    return { kind: 'failed', status, permanent: false, pathMissing: false, error: 'The endpoint aborted the transfer (remoteAccessUploadFinished status "aborted")' };
  }
  // "gather items failed" (or an unknown status): per-item errors
  const failing = items.filter(it => Number(it.errorCode) !== 0);
  const missing = failing.find(it => PACK_ITEM_CODES[Number(it.errorCode)]?.pathMissing);
  const permanent = failing.length > 0 && failing.every(it => PACK_ITEM_CODES[Number(it.errorCode)]?.permanent === true);
  const detail = failing.length ? failing.map(itemText).join('; ') : 'no item errors reported';
  return {
    kind: 'failed', status, permanent, pathMissing: !!missing,
    error: `${missing ? 'Path does not exist on endpoint: ' : ''}the endpoint could not pack the requested path (remoteAccessUploadFinished status "${status || 'missing'}"): ${detail}`,
  };
}

export type PushFinished =
  | { kind: 'none' }
  | { kind: 'done'; ok: boolean; delivered: string[]; errors: string[]; permanent: boolean };

/** remoteAccessDownloadFinished (the endpoint wrote the uploaded files): every item errorCode 0 → ok. */
export function parsePushFinished(message: unknown): PushFinished {
  const p = payloadOf(message);
  if (!p || p.type !== DOWNLOAD_FINISHED) return { kind: 'none' };
  const body = obj(p[DOWNLOAD_FINISHED]) ?? {};
  const items = Array.isArray(body.items) ? body.items.map(obj).filter((x): x is Record<string, unknown> => !!x) : [];
  const delivered = items.filter(it => Number(it.errorCode) === 0).map(it => String(it.to ?? '?'));
  const bad = items.filter(it => Number(it.errorCode) !== 0);
  const errors = bad.map(it => `${codeText(PUSH_ITEM_CODES, it.errorCode)} (errorCode ${String(it.errorCode)})${it.to ? ` for ${String(it.to)}` : ''}`);
  return { kind: 'done', ok: items.length > 0 && bad.length === 0, delivered, errors,
    permanent: bad.length > 0 && bad.every(it => PUSH_ITEM_CODES[Number(it.errorCode)]?.permanent === true) };
}

/** The console UI rule for the remote archive password: 12+ chars with upper, lower, digit and special. */
export function isValidRemoteArchivePassword(pw: string): boolean {
  return pw.length >= 12 && /[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw) && /[^A-Za-z0-9]/.test(pw);
}

/** REMOTE_ARCHIVE_PASSWORD (optional): sent to prepareDownloadingProcess; invalid → '' with a warning. */
export function readRemoteArchivePassword(env: NodeJS.ProcessEnv = process.env): string {
  const pw = env.REMOTE_ARCHIVE_PASSWORD ?? '';
  if (!pw) return '';
  if (isValidRemoteArchivePassword(pw)) return pw;
  console.warn('⚠️ [CONFIG] REMOTE_ARCHIVE_PASSWORD ignored: the console requires 12+ characters with upper case, lower case, a digit and a special character');
  return '';
}

/** `remote_shell_HOST_123.7z` from a Content-Disposition header (sanitised; null when absent). */
export function fileNameFromDisposition(header: unknown): string | null {
  if (typeof header !== 'string') return null;
  const star = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(header);
  let name: string | null = null;
  if (star) {
    try { name = decodeURIComponent(star[1].trim()); } catch { name = null; }
  }
  if (!name) {
    const m = /filename\s*=\s*"([^"]*)"|filename\s*=\s*([^;]+)/i.exec(header);
    name = m ? (m[1] ?? m[2] ?? '').trim() : null;
  }
  if (!name) return null;
  const base = name.split(/[\\/]/).pop() ?? '';
  // eslint-disable-next-line no-control-regex
  const safe = base.replace(/[\u0000-\u001f\u007f"<>|:*?]/g, '_').slice(0, 200);
  return safe && safe !== '.' && safe !== '..' ? safe : null;
}

/** Archive type by magic bytes. */
export function sniffArchive(buf: Buffer): { kind: 'zip' | '7z' | 'unknown'; contentType: string; ext: string } {
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50) return { kind: 'zip', contentType: 'application/zip', ext: '.zip' };
  if (buf.length >= 6 && buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf && buf[4] === 0x27 && buf[5] === 0x1c) {
    return { kind: '7z', contentType: 'application/x-7z-compressed', ext: '.7z' };
  }
  return { kind: 'unknown', contentType: 'application/octet-stream', ext: '' };
}
