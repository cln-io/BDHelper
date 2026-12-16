import crypto from 'crypto';
import { uploadFileNameProblem } from '../queue/upload-file-name.js';
import { io, Socket } from 'socket.io-client';
import {
  RemoteShellSession,
  ShellCommandResponse,
  FileUploadResponse,
  FileDownloadResponse,
  EndpointDetails,
  StreamStartAck,
  WebSocketAuthAck,
  HAR_VALIDATED_TERMINAL_SIZE
} from '../types/index.js';
import { EDRClient } from '../client/edr-client.js';
import {
  codeText, fileNameFromDisposition, parsePushFinished, parseTransferFinished, readRemoteArchivePassword, sniffArchive,
  VALIDATE_DOWNLOAD_CODES, VALIDATE_UPLOAD_CODES, type PushFinished, type TransferFinished
} from './transfer-frames.js';
import { normalizeRemotePath } from './remote-path.js';
import { fingerprint, logSensitive } from '../server/log-safe.js';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { describeCookiesSent, fp8 } from '../client/login-log.js';
import { describeWsEvent, fmtMs, fmtSize, jobLogPathsHashed, maskForLog, safeIdent, showPath, type StepLog } from '../queue/job-log.js';

/*
 * Remote shell / file transfer orchestrator: the ONLY remote-shell implementation.
 *
 * Wire protocol (HAR-validated: socket#126, remote_shell_via_chrome#0,
 * connect_to_host_and_type_pwd#0, remote_to_67b...#126):
 *
 *   wss://<microservicesUrl host>/services-v2/?EIO=4&transport=websocket
 *   C 420["authenticate",{jsonrpc:"2.0",id:<uuid>,method:"GzConsoleAuthService/authenticate"}]
 *   S 430[{jsonrpc,id,result:{success:true}}]                      <- Socket.IO ACK, not an event
 *   C 421["stream-start",{method:"GzConsoleRemoteShell/startRemoteShell",
 *          payload:{endpointId,authCode,size:{cols,rows}},streamId:<uuid>}]
 *   S 431[{success:true,streamId:"<socket.id>-<uuid>"}]           <- server-composed stream id
 *   S 42N["stream-message",{streamId,payload:{id,type:"data",data:{message:"<ANSI>"}}}]
 *   C 43N[{"success":true}]                                         <- client acks EVERY server frame
 *   C 42N["stream-message",{payload:{type:"data",data:{encodedBuffer:<b64 of ONE char>},id},streamId}]
 *   S 43N[{"success":true}]
 *   C 42["stream-message",{payload:{type:"streamStop",streamStop:{reason:1},id},streamId}]  <- no ack, no reply
 *
 * Environment knobs (all optional):
 *   SHELL_PROMPT_REGEX            regex tested against the LAST non-empty rendered line (default DEFAULT_PROMPT_REGEX)
 *   SHELL_STARTUP_TIMEOUT_MS      wait for the startup prompt (default 20000)
 *   SHELL_COMMAND_TIMEOUT_MS      hard cap per command (default 120000)
 *   SHELL_IDLE_TIMEOUT_MS         stop collecting after this long without output (default 15000)
 *   SHELL_PROMPT_SETTLE_MS        prompt must stay last for this long (default 150)
 *   SHELL_KEYSTROKE_DELAY_MS      pause after each acked keystroke (default 20)
 *   SHELL_MAX_OUTPUT_BYTES        per-command output cap (default 16 MiB)
 *   SHELL_COLS / SHELL_ROWS       terminal size (default 112x39, HAR)
 *   SHELL_DOWNLOAD_TIMEOUT_MS     wait for the download-ready message (default 120000)
 *   DOWNLOAD_MAX_BYTES            cap for buffering a downloaded ZIP (default 512 MiB)
 *   DOWNLOAD_ARCHIVE_PASSWORD     password requested for the download ZIP (default "infected"; "" = none)
 *   DOWNLOAD_PRECHECK_PATH=false  skip the read-only Test-Path / test -e check before a storage download
 *   DOWNLOAD_VIA_SHELL=true       legacy download by typing Get-Content/type/cat (text files only)
 *   BITDEFENDER_TLS_INSECURE=true accept invalid TLS certificates on the WebSocket (default: verify)
 *   LOG_LEVEL=debug|trace         log protocol details (never secrets or command output)
 */

// streamStop reasons. Only 1 (normal user close) has been observed in the HARs.
export enum StreamStopReason {
  CLEAN_EXIT = 1
}

export interface RemoteSessionLock {
  deviceId: string;         // always the resolved endpointId
  sessionId: string;        // lock token: only the holder with this id may release the lock
  requestType: 'api' | 'queue';
  requestId: string;        // API request ID or Queue job ID
  lockedAt: Date;
  expiresAt: Date;          // Auto-release after timeout
  userId: string;           // For multi-user support later
  session?: RemoteShellSession;
  /** Per-job console story (queue jobs at JOB_LOG=verbose); redacting wrapper, see safeStepLog. */
  log?: SafeLog;
}

/** A step logger that redacts env secrets, session cookies, the csrf token and every TOTP code it was told about. */
export type SafeLog = StepLog & { addSecret(value: string): void };

export interface SessionRequest {
  deviceId: string;
  requestType: 'api' | 'queue';
  requestId: string;
  priority: number;         // API requests = 1, Queue = 2 (lower = higher priority)
  operations: RemoteOperation[];
  timeoutMs: number;
  resolve: (results: any[]) => void;
  reject: (error: Error) => void;
  log?: SafeLog;
}

export interface RemoteOperation {
  type: 'command' | 'upload' | 'download';
  data: {
    // For command operations
    command?: string;

    // For upload operations
    file?: Buffer;
    fileName?: string;
    destinationPath?: string; // ignored: the endpoint push step is not implemented (see uploadFile)

    // For download operations
    filePath?: string;
    /** Byte progress of the archive transfer; total is the Content-Length when the console sends one. */
    onProgress?: DownloadProgressCallback;
  };
}

export type DownloadProgressCallback = (received: number, total: number | null) => void;

export interface OrchestratorOptions {
  // Maps a device reference to the endpointId used as lock key. Defaults to
  // EDRClient.getEndpointIdFromProtectedEntity (accepts protected-entity id or endpointId).
  resolveDeviceRef?: (ref: string) => Promise<string>;
  // Console-side password for remote-shell archives (prepareDownloadingProcess `password`). Default
  // REMOTE_ARCHIVE_PASSWORD or '' (the console UI requires 12+ chars with upper/lower/digit/special, so the
  // DOWNLOAD_ARCHIVE_PASSWORD convention "infected" is NOT sent there; the dashboard wraps downloads itself).
  remoteArchivePassword?: string;
}

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function isDebug(): boolean {
  return process.env.LOG_LEVEL === 'debug' || process.env.LOG_LEVEL === 'trace';
}

function debug(...args: unknown[]): void {
  if (isDebug()) console.log(...args);
}

/** Internal command for the console: as typed (path per JOB_LOG_PATHS), or its fingerprint. */
function showCommand(cmd: string): string {
  return jobLogPathsHashed() ? `<command ${fingerprint(cmd)}>` : cmd;
}

const masked = (v: string | null | undefined): string => (v ? `<id len=${v.length} fp=${fp8(v)}>` : '<none>');

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Default prompt, matched against the last non-empty rendered line:
//   PowerShell "PS C:\WINDOWS\system32>", cmd.exe "C:\Users\x>", POSIX "user@host:~$" / "root@host:/#" / "bash-5.1$".
//   A bare "$ " / "# " prompt is deliberately NOT matched (any output line ending in $ or # would
//   end capture early); set SHELL_PROMPT_REGEX for such shells.
// Every branch is linear (no overlapping quantifiers); see also PROMPT_TAIL_CHARS.
export const DEFAULT_PROMPT_REGEX = String.raw`^(?:PS [^>]*>|[A-Za-z]:\\[^>]*>|[\w.-]+@[\w.-]+(?::[^\s$#]*)?[$#]|(?:ba|z)?sh-[\d.]+[$#])\s*$`;

export function getPromptRegex(): RegExp {
  const custom = process.env.SHELL_PROMPT_REGEX;
  if (custom) {
    try {
      return new RegExp(custom);
    } catch {
      console.warn('⚠️ [SHELL] Invalid SHELL_PROMPT_REGEX; using default prompt regex');
    }
  }
  return new RegExp(DEFAULT_PROMPT_REGEX);
}

// ---------------------------------------------------------------------------
// Pure helpers (exported for unit tests)
// ---------------------------------------------------------------------------

// One base64 frame per character, then Enter ("DQ=="), exactly as the browser sends.
export function encodeCommand(command: string): string[] {
  const keystrokes: string[] = [];
  for (const char of command) {
    keystrokes.push(Buffer.from(char, 'utf8').toString('base64'));
  }
  keystrokes.push(Buffer.from('\r', 'utf8').toString('base64'));
  return keystrokes;
}

// Remove ANSI CSI / OSC / charset escapes and other control characters (keeps \n, \r, \t).
export function stripAnsi(input: string): string {
  return input
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')   // OSC ... BEL / ST
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')                       // CSI
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b[()][A-Za-z0-9]/g, '')                           // charset selection
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b[@-_]/g, '')                                     // other 2-byte escapes
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '');
}

// Strip escapes and apply carriage-return semantics per line: PSReadLine redraws the
// current line with "\r<prompt> <text>", so only the text after the last bare \r counts.
export function renderTerminal(raw: string): string {
  return stripAnsi(raw)
    .split('\n')
    .map(line => {
      const l = line.endsWith('\r') ? line.slice(0, -1) : line;
      const idx = l.lastIndexOf('\r');
      return idx >= 0 ? l.slice(idx + 1) : l;
    })
    .join('\n');
}

export function lastNonEmptyLine(text: string): string {
  const lines = text.split('\n');
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].trim() !== '') return lines[i];
  }
  return '';
}

// Prompt regexes only ever see the last PROMPT_TAIL_CHARS of a line: the line content is
// endpoint-controlled, so this bounds regex cost regardless of the pattern (ReDoS guard).
export const PROMPT_TAIL_CHARS = 256;

export function testPrompt(promptRegex: RegExp, line: string): boolean {
  return promptRegex.test(line.slice(-PROMPT_TAIL_CHARS));
}

// rawAfterEnter = raw stream text received after the Enter keystroke was sent.
// Everything up to the first newline is the tail of the echoed command line; the
// command output follows; the prompt is complete when it is the last line.
export function extractCommandOutput(rawAfterEnter: string, promptRegex: RegExp): { output: string; promptDetected: boolean } {
  const rendered = renderTerminal(rawAfterEnter);
  const nl = rendered.indexOf('\n');
  if (nl < 0) return { output: '', promptDetected: false };
  const lines = rendered.slice(nl + 1).split('\n');
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  let promptDetected = false;
  if (lines.length && testPrompt(promptRegex, lines[lines.length - 1])) {
    promptDetected = true;
    lines.pop();
  }
  const output = lines.map(l => l.replace(/\s+$/, '')).join('\n').replace(/^\n+/, '').replace(/\n+$/, '');
  return { output, promptDetected };
}

// Cheap completion check used while polling: only the tail of the output is rendered.
export function promptAfterEnter(rawAfterEnter: string, promptRegex: RegExp): boolean {
  if (!rawAfterEnter.includes('\n')) return false;
  const tail = renderTerminal(rawAfterEnter.slice(-4096));
  const lines = tail.split('\n');
  if (lines.length < 2 && rawAfterEnter.length <= 4096) return false;
  return testPrompt(promptRegex, lastNonEmptyLine(lines.slice(rawAfterEnter.length <= 4096 ? 1 : 0).join('\n')));
}

export type ShellFlavor = 'powershell' | 'cmd' | 'posix' | 'unknown';

export function detectShellFlavor(renderedText: string): ShellFlavor {
  const last = lastNonEmptyLine(renderedText).slice(-PROMPT_TAIL_CHARS).trim();
  if (/^PS [^>]*>$/.test(last)) return 'powershell';
  if (/^[A-Za-z]:\\[^>]*>$/.test(last)) return 'cmd';
  if (/[$#]$/.test(last)) return 'posix';
  return 'unknown';
}

// Strict allowlist: printable ASCII letters/digits and \ / : . _ - ~ ( ) space only.
// Everything else (quotes of any kind incl. Unicode U+2018-U+201F, backticks, $, %, ;, |, &,
// <, >, control characters, non-ASCII) is rejected, as are ".." segments.
const REMOTE_PATH_ALLOWED = /^[A-Za-z0-9\\/:._\-~() ]+$/;

export function validateRemotePath(input: string): string {
  // Pasted paths may carry one pair of surrounding quotes; the inner path must still pass the allowlist.
  const path = normalizeRemotePath(input);
  if (typeof path !== 'string' || path.trim() === '') {
    throw new Error('Invalid file path: empty');
  }
  if (path.length > 1024) {
    throw new Error('Invalid file path: too long');
  }
  if (!REMOTE_PATH_ALLOWED.test(path)) {
    throw new Error('Invalid file path: only letters, digits, spaces and \\ / : . _ - ~ ( ) are allowed');
  }
  if (path.split(/[\\/]/).includes('..')) {
    throw new Error('Invalid file path: ".." segments are not allowed');
  }
  return path;
}

// PowerShell single-quoted literal: the only special character is ' (doubled to escape).
// The allowlist already excludes quotes; this is defence in depth.
export function quotePowerShellLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

// Paths for Windows endpoints use backslashes (the browser sends "C:\\Windows\\System32\\notepad.exe").
export function toEndpointPath(path: string, flavor: ShellFlavor): string {
  const looksWindows = /^[A-Za-z]:[\\/]/.test(path) || path.startsWith('\\\\');
  if (flavor === 'powershell' || flavor === 'cmd' || (flavor === 'unknown' && looksWindows)) {
    return path.replace(/\//g, '\\');
  }
  return path;
}

// Shell command for the legacy DOWNLOAD_VIA_SHELL mode. The path is validated here.
export function buildShellReadCommand(path: string, flavor: ShellFlavor): string {
  const safe = validateRemotePath(path);
  const effective: ShellFlavor = flavor !== 'unknown'
    ? flavor
    : (/^[A-Za-z]:[\\/]/.test(safe) || safe.includes('\\') ? 'powershell' : 'posix');
  switch (effective) {
    case 'powershell':
      // Single-quoted literal: no variable or subexpression expansion in PowerShell.
      return `Get-Content -Raw -LiteralPath ${quotePowerShellLiteral(toEndpointPath(safe, 'powershell'))}`;
    case 'cmd':
      // The allowlist excludes % ^ ! " so nothing expands inside the double quotes.
      return `type "${toEndpointPath(safe, 'cmd')}"`;
    default:
      // Single quotes: nothing expands in POSIX sh (allowlist excludes ').
      return `cat -- '${safe}'`;
  }
}

// Read-only existence check typed into the shell before a storage download (DOWNLOAD_PRECHECK_PATH).
// The path passes validateRemotePath (strict allowlist: no quotes, $, ;, |, &, backticks ...) and is
// quoted for the shell, so the command is fixed apart from that literal.
export const PATH_EXISTS_MARKER = '__EXISTS__';
export const PATH_MISSING_MARKER = '__MISSING__';

export function resolveShellFamily(path: string, flavor: ShellFlavor): Exclude<ShellFlavor, 'unknown'> {
  if (flavor !== 'unknown') return flavor;
  return /^[A-Za-z]:[\\/]/.test(path) || path.includes('\\') ? 'powershell' : 'posix';
}

export function buildPathExistsCommand(path: string, flavor: ShellFlavor): string {
  const safe = validateRemotePath(path);
  switch (resolveShellFamily(safe, flavor)) {
    case 'powershell':
      // Prints a line "True" or "False"; single-quoted literal: no expansion
      return `Test-Path -LiteralPath ${quotePowerShellLiteral(toEndpointPath(safe, 'powershell'))}`;
    case 'cmd':
      return `if exist "${toEndpointPath(safe, 'cmd')}" (echo ${PATH_EXISTS_MARKER}) else (echo ${PATH_MISSING_MARKER})`;
    default:
      return `test -e '${safe}' && echo ${PATH_EXISTS_MARKER} || echo ${PATH_MISSING_MARKER}`;
  }
}

/**
 * true / false from the check's output, null when undecidable (then the download proceeds).
 * Only whole lines count, so the echoed command line (which contains the markers) never matches.
 */
export function parsePathExists(output: string, flavor: ShellFlavor): boolean | null {
  const lines = output.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const family = flavor === 'unknown' ? null : flavor;
  for (let i = lines.length - 1; i >= 0; i--) {
    const l = lines[i];
    if (family === 'powershell' || family === null) {
      if (l === 'True') return true;
      if (l === 'False') return false;
    }
    if (family !== 'powershell') {
      if (l === PATH_EXISTS_MARKER) return true;
      if (l === PATH_MISSING_MARKER) return false;
    }
  }
  return null;
}

export const PATH_MISSING_PREFIX = 'Path does not exist on endpoint:';

// Shell output frames (type "data" with data.message) are endpoint-controlled: never inspected for transfer data.
export function isShellOutputFrame(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  const payload = (value as { payload?: { type?: unknown; data?: { message?: unknown } } }).payload ?? value;
  const p = payload as { type?: unknown; data?: { message?: unknown } };
  return p.type === 'data' && typeof p.data?.message === 'string';
}

export { parseTransferFinished, parsePushFinished } from './transfer-frames.js';

function describeShape(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return typeof value;
  if (Array.isArray(value)) return `array(${value.length})`;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (k === 'message' && typeof v === 'string') out[k] = `string(${v.length})`;
    else if (v !== null && typeof v === 'object') out[k] = describeShape(v);
    else out[k] = typeof v === 'string' && v.length <= 80 ? v : typeof v;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

type StreamWatcher = (event: string, message: unknown) => void;

interface ActiveShell extends RemoteShellSession {
  buffer: string;        // decoded output since `base`
  base: number;          // absolute offset of buffer[0]
  lastDataAt: number;
  truncated: boolean;
  closed: boolean;       // socket disconnected or server streamStop
  closeReason?: string;
  stopped: boolean;      // terminateSession already ran
  flavor: ShellFlavor;
  watchers: Set<StreamWatcher>;
  log?: SafeLog;
}

type WaitOutcome = 'matched' | 'timeout' | 'idle' | 'closed';

export class RemoteSessionOrchestrator {
  private edrClient: EDRClient;
  private resolveDeviceRef: (ref: string) => Promise<string>;
  private readonly remoteArchivePassword: string;
  private activeLocks: Map<string, RemoteSessionLock> = new Map(); // endpointId -> lock
  private waitingRequests: Map<string, SessionRequest[]> = new Map(); // endpointId -> queue
  private sessionTimeout: number = 5 * 60 * 1000; // 5 minutes max session time
  private cleanupInterval: NodeJS.Timeout;
  private wsBaseCache: { url: string; at: number } | null = null;
  private draining: Set<string> = new Set(); // endpoints whose expired session is still closing

  constructor(edrClient: EDRClient, options: OrchestratorOptions = {}) {
    this.edrClient = edrClient;
    this.resolveDeviceRef = options.resolveDeviceRef
      || ((ref: string) => this.edrClient.getEndpointIdFromProtectedEntity(ref));
    this.remoteArchivePassword = options.remoteArchivePassword ?? readRemoteArchivePassword();

    this.cleanupInterval = setInterval(() => {
      this.cleanupExpiredSessions();
    }, 30000);
    // Do not keep the process alive just for the cleanup timer.
    this.cleanupInterval.unref?.();
  }

  // Execute operations with session coordination (one session per endpoint).
  async executeOperations(request: {
    deviceId: string;
    requestType: 'api' | 'queue';
    requestId: string;
    operations: RemoteOperation[];
    priority?: number;
    timeoutMs?: number;
    /** Step lines for the per-job console story (prefixed by the caller); every line is redacted here. */
    log?: StepLog;
  }): Promise<any[]> {
    const log = request.log ? this.safeStepLog(request.log) : undefined;
    // Lock key is always the resolved endpointId, so API calls (hostname/entity id)
    // and queue jobs for the same host serialize on the same lock.
    const t0 = Date.now();
    let endpointId: string;
    try {
      endpointId = await this.resolveDeviceRef(request.deviceId);
    } catch (e) {
      log?.(`remote session: device ref ${request.deviceId} not usable after ${fmtMs(Date.now() - t0)}: ${e instanceof Error ? e.message : String(e)}`);
      throw e;
    }

    return new Promise((resolve, reject) => {
      const sessionRequest: SessionRequest = {
        deviceId: endpointId,
        requestType: request.requestType,
        requestId: request.requestId,
        priority: request.priority || (request.requestType === 'api' ? 1 : 2),
        operations: request.operations,
        timeoutMs: request.timeoutMs || this.sessionTimeout,
        resolve,
        reject,
        log
      };

      this.queueRequest(sessionRequest);
    });
  }

  /** Redactor with env secrets, the remote archive password and the live session cookies / csrf token. */
  private liveRedactor(): Redactor {
    const r = new Redactor([...environmentSecrets(), this.remoteArchivePassword]);
    try { r.addCookies(this.edrClient.getSessionCookies?.() ?? {}); } catch { /* no session */ }
    try { r.addSecret((this.edrClient as { getSessionInfo?: () => { csrfToken: string | null } }).getSessionInfo?.()?.csrfToken); } catch { /* no session */ }
    return r;
  }

  /** Wrap a caller's step logger: last-guard value redaction with the live session secrets. */
  private safeStepLog(log: StepLog): SafeLog {
    const extra = new Set<string>();
    const safe = ((line: string) => {
      try {
        const r = new Redactor([...environmentSecrets(), ...extra, this.remoteArchivePassword]);
        try { r.addCookies(this.edrClient.getSessionCookies?.() ?? {}); } catch { /* no session */ }
        try { r.addSecret((this.edrClient as { getSessionInfo?: () => { csrfToken: string | null } }).getSessionInfo?.()?.csrfToken); } catch { /* no session */ }
        log(r.redactString(line));
      } catch {
        // logging never breaks a transfer
      }
    }) as SafeLog;
    safe.addSecret = (v: string) => { if (v) extra.add(v); };
    return safe;
  }

  private queueRequest(request: SessionRequest): void {
    const { deviceId } = request;

    if (!request.log) console.log('🎯 [ORCHESTRATOR] New request:', {
      deviceId,
      requestType: request.requestType,
      requestId: request.requestId,
      operations: request.operations.map(op => op.type),
      priority: request.priority
    });

    const existingLock = this.activeLocks.get(deviceId);
    if (existingLock && this.isLockExpired(existingLock)) {
      this.forceExpireLock(deviceId, existingLock);
    }

    if (!this.activeLocks.has(deviceId) && !this.draining.has(deviceId)) {
      this.startRequest(request);
      return;
    }

    const holder = this.activeLocks.get(deviceId);
    request.log?.(`remote session: endpoint ${deviceId} busy (${holder ? `held by ${holder.requestType}:${holder.requestId}, lock expires in ${Math.floor((holder.expiresAt.getTime() - Date.now()) / 1000)} s` : 'expired session still closing'}): waiting for the lock`);
    if (!request.log) console.log('🔴 [ORCHESTRATOR] Endpoint busy, queueing request:', {
      deviceId,
      holder: holder ? `${holder.requestType}:${holder.requestId}` : 'expired session still closing',
      expiresIn: holder ? Math.floor((holder.expiresAt.getTime() - Date.now()) / 1000) + 's' : 'n/a'
    });

    if (!this.waitingRequests.has(deviceId)) {
      this.waitingRequests.set(deviceId, []);
    }
    const queue = this.waitingRequests.get(deviceId)!;
    const insertIndex = queue.findIndex(r => r.priority > request.priority);
    if (insertIndex === -1) queue.push(request);
    else queue.splice(insertIndex, 0, request);
    console.log(`📋 [ORCHESTRATOR] ${queue.length} request(s) waiting for ${deviceId}`);
  }

  // Acquire the lock synchronously (no await between check and set), then run.
  private startRequest(request: SessionRequest): void {
    const lock: RemoteSessionLock = {
      deviceId: request.deviceId,
      sessionId: this.generateSessionId(),
      requestType: request.requestType,
      requestId: request.requestId,
      lockedAt: new Date(),
      expiresAt: new Date(Date.now() + request.timeoutMs),
      userId: 'default',
      log: request.log
    };
    this.activeLocks.set(request.deviceId, lock);
    void this.processRequest(request, lock);
  }

  private async processRequest(request: SessionRequest, lock: RemoteSessionLock): Promise<void> {
    const { deviceId, requestId, requestType, operations } = request;
    const log = request.log;
    if (log) log(`remote session: lock acquired for endpoint ${deviceId} (${operations.map(o => o.type).join(', ')}; lock timeout ${fmtMs(request.timeoutMs)})`);
    else console.log(`🔒 [ORCHESTRATOR] Lock acquired for ${deviceId} by ${requestType}:${requestId} (${operations.length} op(s))`);

    try {
      const startTime = Date.now();
      const results = await this.executeBatchOperations(lock, operations);
      if (!log) console.log(`✅ [ORCHESTRATOR] ${deviceId}: operations finished in ${Date.now() - startTime}ms`, results.map(r => (r?.success ? '✓' : '✗')));
      request.resolve(results);
    } catch (error) {
      if (log) log(`remote session FAILED: ${error instanceof Error ? error.message : String(error)}`);
      else console.error(`❌ [ORCHESTRATOR] ${deviceId}: session failed:`, error instanceof Error ? error.message : String(error));
      request.reject(error instanceof Error ? error : new Error('Unknown error'));
    } finally {
      await this.releaseSession(deviceId, lock.sessionId);
    }
  }

  private async executeBatchOperations(lock: RemoteSessionLock, operations: RemoteOperation[]): Promise<any[]> {
    const endpointId = lock.deviceId;
    const log = lock.log;
    // Upload with a destination folder = push to the endpoint (metadata {streamId, path}): needs a live stream
    const needsShell = operations.some(op => op.type !== 'upload' || !!op.data.destinationPath);

    // Endpoint details: used for the remote-access precheck and companyId (storage limit).
    let details: EndpointDetails | null = null;
    const tDetails = Date.now();
    try {
      details = await this.edrClient.getEndpointDetails(endpointId);
      log?.(`endpoint details: ${details?.name ?? '?'} · remote access feature ${details?.features?.remoteAccess === false ? 'DISABLED' : details?.features?.remoteAccess === true ? 'enabled' : 'unknown'} · managed ${details?.isManaged === false ? 'NO' : details?.isManaged === true ? 'yes' : 'unknown'} · company ${details?.companyId ?? '?'} in ${fmtMs(Date.now() - tDetails)}`);
    } catch (e) {
      if (log) log(`endpoint details: could not load in ${fmtMs(Date.now() - tDetails)} (continuing): ${e instanceof Error ? e.message : String(e)}`);
      else console.warn('⚠️ [BATCH] Could not load endpoint details:', e instanceof Error ? e.message : String(e));
    }

    if (needsShell && details) {
      if (details.features?.remoteAccess === false) {
        throw new Error('Remote access not authorized: the remote access feature is disabled for this endpoint');
      }
      if (details.isManaged === false) {
        throw new Error('Remote access not authorized: endpoint is not managed');
      }
    }

    let shell: ActiveShell | null = null;
    try {
      if (needsShell) {
        // Informational only: the UI also gets false here and then asks for the 2FA code.
        const tIdp = Date.now();
        try {
          const authCheck = await this.edrClient.checkRemoteAccess(endpointId);
          if (log) log(`isIdpRequestAuthorized: ${String(authCheck.authorized)} in ${fmtMs(Date.now() - tIdp)} (informational; the console UI also sees false and then asks for the 2FA code)`);
          else debug('ℹ️ [BATCH] isIdpRequestAuthorized:', authCheck.authorized);
        } catch (e) {
          if (log) log(`isIdpRequestAuthorized: failed in ${fmtMs(Date.now() - tIdp)} (informational): ${e instanceof Error ? e.message : String(e)}`);
          else debug('ℹ️ [BATCH] isIdpRequestAuthorized failed:', e instanceof Error ? e.message : String(e));
        }

        this.assertLockHeld(lock);
        shell = await this.startRemoteSession(endpointId, log);
        lock.session = shell;
        // The lock may have been force-expired while the session was starting.
        this.assertLockHeld(lock);
      }

      const results: any[] = [];
      for (let i = 0; i < operations.length; i++) {
        const op = operations[i];
        this.assertLockHeld(lock);
        const opStart = Date.now();
        const result = await this.executeOperation(shell, details, op, log);
        if (!log) console.log(`${result?.success ? '✅' : '❌'} [BATCH] Operation ${i + 1}/${operations.length} (${op.type}) in ${Date.now() - opStart}ms${result?.error ? `: ${result.error}` : ''}`);
        results.push(result);
      }
      return results;
    } finally {
      if (shell) {
        await this.terminateSession(shell);
        if (lock.session === shell) lock.session = undefined;
      }
    }
  }

  private async executeOperation(shell: ActiveShell | null, details: EndpointDetails | null, operation: RemoteOperation, log?: SafeLog): Promise<any> {
    switch (operation.type) {
      case 'command':
        if (process.env.ALLOW_EXEC !== 'true') {
          console.warn('🚫 [SECURITY] Command execution blocked by orchestrator: ALLOW_EXEC is not true');
          throw new Error('Remote command execution is disabled. Set ALLOW_EXEC=true to enable.');
        }
        return await this.executeCommand(this.requireShell(shell), operation.data.command || '');

      case 'upload':
        return await this.uploadFile(shell, details, operation.data, log);

      case 'download':
        return await this.downloadFile(this.requireShell(shell), details, operation.data.filePath || '', {
          onProgress: operation.data.onProgress
        });

      default:
        throw new Error(`Unknown operation type: ${(operation as RemoteOperation).type}`);
    }
  }

  private requireShell(shell: ActiveShell | null): ActiveShell {
    if (!shell) throw new Error('Remote shell session not available');
    return shell;
  }

  // ---------------------------------------------------------------------------
  // Command execution
  // ---------------------------------------------------------------------------

  private async executeCommand(shell: ActiveShell, command: string): Promise<ShellCommandResponse> {
    const startTime = Date.now();
    const cmd = command.replace(/[\r\n]+$/, '');

    if (!cmd) {
      return { command, output: '', executionTime: 0, success: false, error: 'command is empty' };
    }
    if (/[\r\n]/.test(cmd)) {
      return { command, output: '', executionTime: 0, success: false, error: 'Multi-line commands are not supported; send one line' };
    }
    if (shell.closed) {
      return { command, output: '', executionTime: 0, success: false, error: `Remote shell is closed (${shell.closeReason || 'unknown reason'})` };
    }

    if (shell.log) shell.log(`shell: typing ${showCommand(cmd)} (${[...cmd].length} keystrokes + Enter)`);
    else logSensitive('💻 [COMMAND] Executing command', cmd);

    try {
      // Start a fresh capture window for this command.
      this.resetBuffer(shell);

      const keystrokes = encodeCommand(cmd);
      for (let i = 0; i < keystrokes.length - 1; i++) {
        await this.sendKeystroke(shell, keystrokes[i]);
      }
      // Offset recorded right before Enter: output = what arrives after the echo's newline.
      const enterOffset = this.currentOffset(shell);
      await this.sendKeystroke(shell, keystrokes[keystrokes.length - 1]);
      shell.lastDataAt = Date.now();

      const promptRegex = getPromptRegex();
      const outcome = await this.waitUntil(shell, {
        check: () => promptAfterEnter(this.textFrom(shell, enterOffset), promptRegex),
        timeoutMs: envInt('SHELL_COMMAND_TIMEOUT_MS', 120000),
        idleMs: envInt('SHELL_IDLE_TIMEOUT_MS', 15000),
        settleMs: envInt('SHELL_PROMPT_SETTLE_MS', 150)
      });

      const { output, promptDetected } = extractCommandOutput(this.textFrom(shell, enterOffset), promptRegex);
      const timedOut = !promptDetected && (outcome === 'timeout' || outcome === 'idle');
      if (!shell.log) console.log(`📥 [COMMAND] ${output.length} chars of output (outcome=${outcome}, prompt=${promptDetected})`);

      const result: ShellCommandResponse = {
        command,
        output,
        executionTime: Date.now() - startTime,
        success: promptDetected || (outcome !== 'closed' && output.length > 0),
        promptDetected,
        timedOut,
        truncated: shell.truncated
      };
      if (!promptDetected) {
        result.error = outcome === 'closed'
          ? `Remote shell closed before the command finished (${shell.closeReason || 'unknown reason'})`
          : 'Shell prompt not detected before timeout; output may be partial (set SHELL_PROMPT_REGEX for custom prompts)';
      }
      return result;
    } catch (error) {
      console.error('❌ [COMMAND] Command execution failed:', error instanceof Error ? error.message : String(error));
      return {
        command,
        output: '',
        executionTime: Date.now() - startTime,
        success: false,
        error: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  // Keystrokes are sent WITH an ack id, like the browser (42N[...] -> 43N[{success:true}]).
  private async sendKeystroke(shell: ActiveShell, encodedKeystroke: string): Promise<void> {
    if (shell.closed) throw new Error(`Remote shell is closed (${shell.closeReason || 'unknown reason'})`);
    const message = {
      payload: {
        type: 'data',
        data: { encodedBuffer: encodedKeystroke },
        id: crypto.randomUUID()
      },
      streamId: shell.streamId
    };
    try {
      await shell.socket.timeout(10000).emitWithAck('stream-message', message);
    } catch {
      throw new Error('Keystroke was not acknowledged by the server');
    }
    const delay = envInt('SHELL_KEYSTROKE_DELAY_MS', 20);
    if (delay > 0) await sleep(delay);
  }

  // ---------------------------------------------------------------------------
  // File transfer
  // ---------------------------------------------------------------------------

  // Upload (console v15670 UploadWindowController / TerminalController.handleDownloadFinished):
  //   rpc-json gzConsoleRemoteShell/validateUploadPath {path: <folder>, streamId} → {valid, errorCode}
  //   POST /storage/remoteAccess multipart: one part per file (name = file name) + field `metadata` =
  //     JSON {streamId: <server stream id>, path: <folder>}; the metadata makes the console push the file
  //   stream-message payload {type:"remoteAccessDownloadFinished", remoteAccessDownloadFinished:{items:[{errorCode, to}]}}
  // Without a destination folder (or without the finished frame) the file stays in console storage
  // ("stored_in_console").
  private async uploadFile(shell: ActiveShell | null, details: EndpointDetails | null, data: RemoteOperation['data'], log?: SafeLog): Promise<FileUploadResponse> {
    const startTime = Date.now();
    const fileName = data.fileName || 'upload.bin';
    const file = data.file;
    const fileSize = Buffer.isBuffer(file) ? file.length : 0;
    const destination = data.destinationPath ? data.destinationPath.trim() : '';
    let permanent = false;

    try {
      // Second line of defence for every caller (queue jobs are also checked at submit): never hand the
      // console a name that could escape the destination folder.
      const nameProblem = uploadFileNameProblem(fileName);
      if (nameProblem) { permanent = true; throw new Error(`Upload refused: ${nameProblem}`); }
      if (!Buffer.isBuffer(file) || file.length === 0) {
        throw new Error('Upload requires a non-empty file buffer');
      }

      let limit: number | null = null;
      try {
        limit = await this.edrClient.getCentralizedStorageLimit(details?.companyId);
      } catch (e) {
        if (log) log(`upload: storage limit could not be read (continuing): ${e instanceof Error ? e.message : String(e)}`);
        else console.warn('⚠️ [UPLOAD] Could not read centralized storage limit:', e instanceof Error ? e.message : String(e));
      }
      if (limit !== null && file.length > limit) {
        throw new Error(`File exceeds the remote-access storage limit (${file.length} > ${limit} bytes)`);
      }

      const push = !!(shell && destination);
      if (push && shell) {
        let folder: string;
        try {
          folder = toEndpointPath(validateRemotePath(destination), shell.flavor);
        } catch (e) {
          permanent = true;
          throw e;
        }
        try {
          const r = await this.rpcJson(shell, 'gzConsoleRemoteShell/validateUploadPath', { path: folder, streamId: shell.serverStreamId }) as { valid?: unknown; errorCode?: unknown } | null;
          const code = typeof r?.errorCode === 'number' ? r.errorCode : typeof r?.errorCode === 'string' && /^-?\d+$/.test(r.errorCode) ? Number(r.errorCode) : NaN;
          log?.(`upload: validateUploadPath ${showPath(folder)} → valid ${String(r?.valid)}, errorCode ${String(r?.errorCode)}${code ? ` (${codeText(VALIDATE_UPLOAD_CODES, code)})` : ''}`);
          if (r?.valid !== true && r?.valid !== false && !Number.isFinite(code)) throw new Error('malformed validateUploadPath answer (no valid flag, no numeric errorCode)');
          if (r?.valid === false || (Number.isFinite(code) && code !== 0)) {
            permanent = VALIDATE_UPLOAD_CODES[code]?.permanent ?? false;
            throw new Error(`The endpoint refused the upload folder ${folder}: ${codeText(VALIDATE_UPLOAD_CODES, code)} (validateUploadPath errorCode ${code})`);
          }
        } catch (e) {
          if (e instanceof Error && e.message.startsWith('The endpoint refused')) throw e;
          log?.(`upload: validateUploadPath unavailable (${e instanceof Error ? e.message : String(e)}); continuing, the endpoint reports problems in remoteAccessDownloadFinished`);
        }

        let finished: PushFinished = { kind: 'none' };
        const watcher: StreamWatcher = (event, message) => {
          if (event !== 'stream-message' || finished.kind !== 'none') return;
          const parsed = parsePushFinished(message);
          if (parsed.kind === 'none') return;
          finished = parsed;
          const frameStream = (message as { streamId?: unknown }).streamId;
          log?.(`upload: remoteAccessDownloadFinished after ${fmtMs(Date.now() - startTime)} · frame carries the ${frameStream === shell.serverStreamId ? 'server stream id' : frameStream === shell.streamId ? 'client stream id' : 'no/other stream id'} · ${parsed.ok ? `delivered to ${parsed.delivered.map(t => showPath(t)).join(', ')}` : `FAILED: ${parsed.errors.join('; ')}`}`);
        };
        shell.watchers.add(watcher);
        try {
          const metadata = { streamId: shell.serverStreamId, path: folder };
          log?.(`upload: POST /storage/remoteAccess ${JSON.stringify(fileName)} ${fmtSize(file.length)} sha256 ${crypto.createHash('sha256').update(file).digest('hex')} · metadata {streamId: ${masked(shell.serverStreamId)}, path: ${showPath(folder)}}`);
          const tUp = Date.now();
          const stored = await this.edrClient.uploadToRemoteAccessStorage(file, fileName, metadata);
          log?.(`upload: stored in console storage as ${masked(stored.fileId)} in ${fmtMs(Date.now() - tUp)}; waiting for the endpoint to fetch it (remoteAccessDownloadFinished)`);
          const timeoutMs = envInt('SHELL_DOWNLOAD_TIMEOUT_MS', 900000);
          if (finished.kind === 'none') {
            await this.waitUntil(shell, { check: () => finished.kind !== 'none', timeoutMs, settleMs: 0 });
          }
          const done = finished as PushFinished;
          if (done.kind === 'done' && done.ok) {
            return { success: true, status: 'delivered', endpointDelivered: true, fileId: stored.fileId, url: stored.url,
              fileName, fileSize, uploadTime: Date.now() - startTime, destinationPath: folder, deliveredTo: done.delivered };
          }
          if (done.kind === 'done') {
            permanent = done.permanent;
            throw new Error(`The endpoint could not write the uploaded file: ${done.errors.join('; ') || 'no items reported'}`);
          }
          log?.(`upload: remoteAccessDownloadFinished NOT received within ${fmtMs(timeoutMs)}${shell.closed ? ` (shell closed: ${shell.closeReason ?? 'unknown'})` : ''}: the file stays in console storage`);
          return { success: true, status: 'stored_in_console', endpointDelivered: false, endpointPush: 'not_confirmed', fileId: stored.fileId, url: stored.url,
            fileName, fileSize, uploadTime: Date.now() - startTime, destinationPath: folder };
        } finally {
          shell.watchers.delete(watcher);
        }
      }

      log?.(`upload: storage limit ${limit === null ? 'unknown' : fmtSize(limit)} · POST /storage/remoteAccess ${JSON.stringify(fileName)} ${fmtSize(file.length)} sha256 ${crypto.createHash('sha256').update(file).digest('hex')} (no destination folder: console storage only)`);
      const tUp = Date.now();
      const stored = await this.edrClient.uploadToRemoteAccessStorage(file, fileName);
      if (log) log(`upload: stored in console storage as ${masked(stored.fileId)} in ${fmtMs(Date.now() - tUp)}; no destinationPath, so nothing is pushed to the endpoint (status stored_in_console)`);
      else console.log(`📤 [UPLOAD] Stored in console storage: ${stored.fileId} (${file.length} bytes); no destinationPath, not pushed to the endpoint`);

      return {
        success: true,
        status: 'stored_in_console',
        endpointDelivered: false,
        fileId: stored.fileId,
        url: stored.url,
        endpointPush: 'no_destination',
        fileName,
        fileSize,
        uploadTime: Date.now() - startTime
      };
    } catch (error) {
      log?.(`upload FAILED after ${fmtMs(Date.now() - startTime)}: ${error instanceof Error ? error.message : String(error)}`);
      return {
        success: false,
        fileName,
        fileSize,
        uploadTime: Date.now() - startTime,
        error: error instanceof Error ? error.message : 'Unknown upload error',
        permanent
      };
    }
  }

  // Download (HAR remote_session #118 -> #122 -> #124, console v15670 webcomponents):
  //   rpc-json gzConsoleRemoteShell/validateDownloadPath {path, streamId} → {errorCode} (0 = ok; fallback: Test-Path)
  //   Company.getCompanyCentralizedStorageLimit {profile:"remoteAccess"} pre-check
  //   RemoteShellActivity.prepareDownloadingProcess {streamId:<server id>, path, password}
  //     (password '' unless REMOTE_ARCHIVE_PASSWORD: the console requires 12+ complex characters)
  //   stream-message payload {type:"remoteAccessUploadFinished", remoteAccessUploadFinished:{status, items,
  //     centralizedStorage:{httpResponse:{body:{files:[{id}]}}, error}}} (the endpoint "uploads" the archive)
  //   GET /storage/remoteAccess/<files[0].id> -> archive (zip or 7z, Content-Disposition remote_shell_<HOST>_<ts>.7z)
  private async downloadFile(
    shell: ActiveShell,
    details: EndpointDetails | null,
    filePath: string,
    opts: { onProgress?: DownloadProgressCallback } = {}
  ): Promise<FileDownloadResponse> {
    const progress = (received: number, total: number | null): void => {
      if (!opts.onProgress) return;
      try {
        opts.onProgress(received, total);
      } catch {
        // progress reporting must never break a transfer
      }
    };
    const log = shell.log;
    const startTime = Date.now();
    const baseName = filePath.split(/[\\/]/).pop() || 'downloaded_file';
    // Console-story diagnostics carried back with a failure (never content)
    const diag: { precheckCommand?: string; waitEvents?: string[]; permanent?: boolean } = {};

    const fail = (error: unknown): FileDownloadResponse => ({
      success: false,
      fileName: baseName,
      fileSize: 0,
      fileContent: Buffer.alloc(0),
      downloadTime: Date.now() - startTime,
      error: error instanceof Error ? error.message : String(error),
      ...diag
    });

    try {
      filePath = validateRemotePath(filePath);
    } catch (e) {
      log?.(`download: path refused by the allowlist: ${e instanceof Error ? e.message : String(e)}`);
      return fail(e);
    }

    if (process.env.DOWNLOAD_VIA_SHELL === 'true') {
      log?.('download: DOWNLOAD_VIA_SHELL=true, reading the file through the shell (text only)');
      return this.downloadViaShell(shell, filePath, startTime, baseName);
    }

    try {
      const endpointPath = toEndpointPath(filePath, shell.flavor);

      if (process.env.DOWNLOAD_PRECHECK_PATH !== 'false') {
        // The console's own check first (what the download dialog runs); the shell Test-Path only when it is unavailable
        const validated = await this.validateDownloadPath(shell, endpointPath, diag);
        if (!validated) await this.precheckPath(shell, filePath, diag);
      } else {
        log?.('precheck: skipped (DOWNLOAD_PRECHECK_PATH=false)');
      }

      let limit: number | null = null;
      const tLimit = Date.now();
      try {
        limit = await this.edrClient.getCentralizedStorageLimit(details?.companyId);
        log?.(`download: company remote-access storage limit ${limit === null ? 'unknown' : fmtSize(limit)} in ${fmtMs(Date.now() - tLimit)}`);
      } catch (e) {
        if (log) log(`download: storage limit could not be read in ${fmtMs(Date.now() - tLimit)} (continuing): ${e instanceof Error ? e.message : String(e)}`);
        else console.warn('⚠️ [DOWNLOAD] Could not read centralized storage limit:', e instanceof Error ? e.message : String(e));
      }
      if (limit === 0) {
        throw new Error('Remote-access centralized storage is disabled for this company (limit 0)');
      }

      let finished: TransferFinished = { kind: 'none' };
      // Every frame that arrives while waiting is printed (shape only, ids by fingerprint), so the first live
      // run shows which streamId the finished frame carries and where files[0] sits.
      const MAX_LISTED = 40;
      const seen: string[] = [];
      const lineRedactor = new Redactor([...environmentSecrets(), this.remoteArchivePassword]);
      try {
        lineRedactor.addCookies(this.edrClient.getSessionCookies?.() ?? {});
        lineRedactor.addSecret((this.edrClient as { getSessionInfo?: () => { csrfToken: string | null } }).getSessionInfo?.()?.csrfToken);
      } catch { /* no session */ }
      let waitStart = Date.now();
      const watcher: StreamWatcher = (event, message) => {
        const payload = (message as { payload?: { type?: unknown } } | null)?.payload;
        seen.push(payload?.type !== undefined ? `${safeIdent(String(event))}:${safeIdent(String(payload.type), 40)}` : safeIdent(String(event)));
        if (log) {
          if (seen.length <= MAX_LISTED) {
            try { log(`ws event while waiting #${seen.length} +${fmtMs(Date.now() - waitStart)}: ${describeWsEvent(event, message, lineRedactor)}`); } catch { /* logging never breaks the wait */ }
          } else if (seen.length === MAX_LISTED + 1) {
            log(`ws event while waiting: more than ${MAX_LISTED} events, only counting from here on`);
          }
        } else {
          debug('🔎 [DOWNLOAD] WS message during download:', event, 'type=', payload?.type, 'shape=', JSON.stringify(describeShape(message)));
        }
        if (finished.kind !== 'none' || event !== 'stream-message') return;
        const parsed = parseTransferFinished(message);
        if (parsed.kind === 'none') return;
        finished = parsed;
        if (log) {
          // The whole finished body (ids fingerprinted), so the first live run shows the files[0] fields
          try {
            const body = (payload as Record<string, unknown> | undefined)?.remoteAccessUploadFinished ?? null;
            const files = (((body as { centralizedStorage?: { httpResponse?: { body?: { files?: unknown } } } } | null)?.centralizedStorage?.httpResponse?.body?.files));
            const first = Array.isArray(files) && files[0] && typeof files[0] === 'object' ? Object.keys(files[0] as object).map(k => safeIdent(k, 40)).join(', ') : 'none';
            const shape = JSON.stringify(maskForLog(body, lineRedactor)) ?? 'null';
            log(`remoteAccessUploadFinished body: files[0] keys [${first}] · ${shape.length > 800 ? `${shape.slice(0, 800)}…(+${shape.length - 800})` : shape}`);
          } catch { /* logging never breaks the wait */ }
        }
        const frameStream = (message as { streamId?: unknown }).streamId;
        const which = frameStream === shell.serverStreamId ? 'server stream id' : frameStream === shell.streamId ? 'client stream id' : 'no/other stream id';
        if (parsed.kind === 'success') {
          const msg = `remoteAccessUploadFinished: status success after ${fmtMs(Date.now() - waitStart)} · frame carries the ${which} · storage id ${masked(parsed.storageId)}${parsed.fallback ? ' found OUTSIDE centralizedStorage.httpResponse.body.files[0].id (tolerant fallback: please report this frame shape)' : ' from centralizedStorage.httpResponse.body.files[0].id'}${parsed.warnings.length ? ` · item warnings: ${parsed.warnings.join('; ')}` : ''}`;
          if (log) log(msg);
          else console.log(`📦 [DOWNLOAD] ${msg}`);
          if (parsed.fallback) console.warn(`⚠️ [DOWNLOAD] ${msg}`);
        } else {
          const msg = `remoteAccessUploadFinished: status ${JSON.stringify(parsed.status)} after ${fmtMs(Date.now() - waitStart)} · frame carries the ${which} · ${parsed.error}`;
          if (log) log(msg);
          else console.warn(`⚠️ [DOWNLOAD] ${msg}`);
        }
      };
      shell.watchers.add(watcher);

      const timeoutMs = envInt('SHELL_DOWNLOAD_TIMEOUT_MS', 900000);
      try {
        log?.(`download: RPC RemoteShellActivity.prepareDownloadingProcess sent · params {streamId: ${masked(shell.serverStreamId)}, path: ${showPath(endpointPath)}, password: ${this.remoteArchivePassword ? `set (${this.remoteArchivePassword.length} chars, REMOTE_ARCHIVE_PASSWORD)` : 'empty (no console-side archive password)'}}`);
        const tRpc = Date.now();
        waitStart = tRpc;
        const rpcResult = await this.edrClient.prepareRemoteDownload(shell.serverStreamId, endpointPath, this.remoteArchivePassword);
        if (log) {
          let shape = '';
          try { shape = JSON.stringify(maskForLog(rpcResult ?? null, lineRedactor)) ?? 'undefined'; } catch { shape = '<unserialisable>'; }
          log(`download: prepareDownloadingProcess answered in ${fmtMs(Date.now() - tRpc)} · result ${shape.length > 300 ? `${shape.slice(0, 300)}…` : shape}`);
        } else {
          debug('🔎 [DOWNLOAD] prepareDownloadingProcess result shape:', JSON.stringify(describeShape(rpcResult)));
        }
        if (finished.kind === 'none') {
          log?.(`download: waiting up to ${fmtMs(timeoutMs)} for remoteAccessUploadFinished (the endpoint packs the path and uploads the archive to console storage; SHELL_DOWNLOAD_TIMEOUT_MS)`);
          await this.waitUntil(shell, {
            check: () => finished.kind !== 'none',
            timeoutMs,
            settleMs: 0
          });
        }
      } finally {
        shell.watchers.delete(watcher);
        diag.waitEvents = seen;
      }

      const done = finished as TransferFinished;
      if (done.kind === 'failed') {
        diag.permanent = done.permanent;
        throw new Error(done.pathMissing ? `${PATH_MISSING_PREFIX} ${endpointPath} (${done.error.replace(/^Path does not exist on endpoint: /, '')})` : done.error);
      }
      if (done.kind === 'none') {
        if (log) {
          const counts = new Map<string, number>();
          for (const n of seen) counts.set(n, (counts.get(n) ?? 0) + 1);
          log(`download-ready: NOT received after ${fmtMs(Date.now() - waitStart)}${shell.closed ? ` (shell closed: ${shell.closeReason ?? 'unknown'})` : ''} · ${seen.length} websocket event(s) while waiting${seen.length ? `: ${[...counts].map(([k, v]) => `${k}×${v}`).join(', ')}` : ': none'}`);
        }
        throw new Error(
          `Download-ready notification not received from GravityZone: no remoteAccessUploadFinished frame within ${Math.round(timeoutMs / 1000)} s` +
          `${shell.closed ? ` (the remote shell closed: ${shell.closeReason ?? 'unknown reason'})` : ''}; the endpoint may still be packing a large path (SHELL_DOWNLOAD_TIMEOUT_MS).`
        );
      }
      const storageId = done.storageId;

      const consoleHost = (() => { try { return new URL(this.edrClient.getBaseUrl()).host; } catch { return 'console'; } })();
      const tGet = Date.now();
      let res;
      try {
        res = await this.edrClient.openRemoteAccessDownload(storageId);
      } catch (e) {
        log?.(`storage: GET https://${consoleHost}/storage/remoteAccess/${masked(storageId)} FAILED in ${fmtMs(Date.now() - tGet)}: ${e instanceof Error ? e.message : String(e)}`);
        throw e;
      }
      const cap = Math.min(limit ?? Number.MAX_SAFE_INTEGER, envInt('DOWNLOAD_MAX_BYTES', 512 * 1024 * 1024));
      const lengthHeader = Number(res.headers?.['content-length']);
      const expected = Number.isFinite(lengthHeader) && lengthHeader > 0 ? lengthHeader : null;
      const dispositionName = fileNameFromDisposition(res.headers?.['content-disposition']);
      log?.(`storage: GET https://${consoleHost}/storage/remoteAccess/${masked(storageId)} → HTTP ${res.statusCode ?? '?'} in ${fmtMs(Date.now() - tGet)} · content-type ${String(res.headers?.['content-type'] ?? '?').slice(0, 60)} · content-length ${expected === null ? 'not sent' : fmtSize(expected)} · content-disposition name ${dispositionName ? JSON.stringify(dispositionName) : 'none'} · cap ${fmtSize(cap)}`);
      const chunks: Buffer[] = [];
      let total = 0;
      let lastLogAt = Date.now();
      let lastPct = 0;
      progress(0, expected);
      for await (const chunk of res) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        progress(total, expected);
        if (log) {
          const pct = expected ? Math.floor((total / expected) * 100) : null;
          const now = Date.now();
          const big = expected === null || expected >= 1024 * 1024;
          if (big && ((pct !== null && pct >= lastPct + 10 && pct < 100) || now - lastLogAt >= 5000)) {
            log(`storage: ${fmtSize(total)}${expected ? ` of ${fmtSize(expected)} (${pct} %)` : ''} received after ${fmtMs(now - tGet)}`);
            lastLogAt = now;
            if (pct !== null) lastPct = pct - (pct % 10);
          }
        }
        if (total > cap) {
          res.destroy();
          throw new Error(`Downloaded archive exceeds ${cap} bytes (DOWNLOAD_MAX_BYTES)`);
        }
        chunks.push(buf);
      }
      const fileContent = Buffer.concat(chunks);
      const sha256 = crypto.createHash('sha256').update(fileContent).digest('hex');
      // The console sends an ARCHIVE (zip or 7z, entry = the path without the drive letter): kept as is
      const sniff = sniffArchive(fileContent);
      const fileName = dispositionName
        ? (sniff.ext && !dispositionName.toLowerCase().endsWith(sniff.ext) ? `${dispositionName}${sniff.ext}` : dispositionName)
        : `${baseName}${sniff.ext || '.bin'}`;
      if (log) {
        log(`storage: ${fmtSize(fileContent.length)} received in ${fmtMs(Date.now() - tGet)}${expected !== null && expected !== fileContent.length ? ` (content-length said ${expected})` : ''} · sha256 ${sha256}`);
        log(`package: ${JSON.stringify(fileName)} ${sniff.contentType} (magic bytes: ${sniff.kind}) · console-side archive password ${this.remoteArchivePassword ? 'set (REMOTE_ARCHIVE_PASSWORD)' : 'none'} · download total ${fmtMs(Date.now() - startTime)}`);
      } else {
        console.log(`📦 [DOWNLOAD] Archive received: ${fileContent.length} bytes (${sniff.kind})`);
      }

      return {
        success: true,
        fileName,
        fileSize: fileContent.length,
        fileContent,
        downloadTime: Date.now() - startTime,
        contentType: sniff.contentType,
        method: 'storage',
        storageId,
        sha256
      };
    } catch (error) {
      if (log) log(`download FAILED after ${fmtMs(Date.now() - startTime)}: ${error instanceof Error ? error.message : String(error)}`);
      else console.error('❌ [DOWNLOAD] Failed:', error instanceof Error ? error.message : String(error));
      return fail(error);
    }
  }

  /**
   * gzConsoleRemoteShell/validateDownloadPath over rpc-json, as the console's download dialog does.
   * true = the path is valid; throws on a refusal (errorCode ≠ 0; 2 → PATH_MISSING_PREFIX, the dashboard's
   * "File not found"); false = the RPC itself failed / timed out (not confirmed live yet) → caller falls back
   * to the shell Test-Path.
   */
  private async validateDownloadPath(shell: ActiveShell, endpointPath: string, diag: { precheckCommand?: string; permanent?: boolean }): Promise<boolean> {
    let result: unknown;
    diag.precheckCommand = `rpc-json gzConsoleRemoteShell/validateDownloadPath {path: ${showPath(endpointPath)}}`;
    try {
      result = await this.rpcJson(shell, 'gzConsoleRemoteShell/validateDownloadPath', { path: endpointPath, streamId: shell.serverStreamId });
    } catch (e) {
      const msg = `validateDownloadPath unavailable (${e instanceof Error ? e.message : String(e)}): falling back to the shell Test-Path precheck`;
      if (shell.log) shell.log(`precheck: ${msg}`);
      else console.warn(`⚠️ [DOWNLOAD] ${msg}`);
      return false;
    }
    const rawCode = (result as { errorCode?: unknown } | null)?.errorCode;
    const code = typeof rawCode === 'number' ? rawCode : typeof rawCode === 'string' && /^-?\d+$/.test(rawCode) ? Number(rawCode) : NaN;
    if (!Number.isFinite(code)) {
      shell.log?.('precheck: validateDownloadPath answered without a numeric errorCode: falling back to the shell Test-Path precheck');
      return false;
    }
    shell.log?.(`precheck (validateDownloadPath): errorCode ${code} → ${code === 0 ? 'path OK' : codeText(VALIDATE_DOWNLOAD_CODES, code)}`);
    if (code === 0) return true;
    const info = VALIDATE_DOWNLOAD_CODES[code];
    diag.permanent = info?.permanent ?? false;
    if (info?.pathMissing) throw new Error(`${PATH_MISSING_PREFIX} ${endpointPath} (validateDownloadPath errorCode ${code})`);
    throw new Error(`The endpoint refused the download path: ${codeText(VALIDATE_DOWNLOAD_CODES, code)} (validateDownloadPath errorCode ${code})`);
  }

  /**
   * rpc-json request on the remote-shell socket, the console client's shape:
   *   emit("rpc-json", {jsonrpc:"2.0", method, params:{payload}, id}, ack) → ack {id, result} | {id, error}.
   * Tolerates an array-wrapped ack; the raw ack shape is logged (redacted) since it is not confirmed live yet.
   */
  private async rpcJson(shell: ActiveShell, method: string, payload: Record<string, unknown>): Promise<unknown> {
    const id = crypto.randomUUID();
    const t0 = Date.now();
    let raw: unknown;
    try {
      raw = await shell.socket.timeout(envInt('SHELL_RPC_TIMEOUT_MS', 15000)).emitWithAck('rpc-json', { jsonrpc: '2.0', method, params: { payload }, id });
    } catch {
      shell.log?.(`rpc-json ${method}: no ack after ${fmtMs(Date.now() - t0)}`);
      throw new Error(`rpc-json ${method}: no ack (timeout)`);
    }
    const ack = (Array.isArray(raw) ? raw[0] : raw) as { id?: unknown; result?: unknown; error?: unknown } | null | undefined;
    if (shell.log) {
      let shape = '';
      try { shape = JSON.stringify(maskForLog(raw ?? null, new Redactor(environmentSecrets()))) ?? 'undefined'; } catch { shape = '<unserialisable>'; }
      shell.log(`rpc-json ${method}: ack in ${fmtMs(Date.now() - t0)} · ${Array.isArray(raw) ? 'array-wrapped' : typeof raw} · id ${ack?.id === id ? 'matches' : ack?.id === undefined ? 'absent' : 'DIFFERS'} · ${shape.length > 300 ? `${shape.slice(0, 300)}…` : shape}`);
    }
    if (!ack || typeof ack !== 'object') throw new Error(`rpc-json ${method}: invalid response`);
    if (ack.id !== undefined && ack.id !== id) throw new Error(`rpc-json ${method}: invalid response id`);
    if (ack.error) {
      const e = ack.error as { message?: unknown; code?: unknown };
      throw new Error(`rpc-json ${method} error: ${typeof e === 'object' ? `${String(e.message ?? 'error')}${e.code !== undefined ? ` (code ${String(e.code)})` : ''}` : String(e)}`);
    }
    if (ack.result === undefined) throw new Error(`rpc-json ${method}: invalid response (no result)`);
    return ack.result;
  }

  /**
   * Existence check before prepareDownloadingProcess (DOWNLOAD_PRECHECK_PATH, default on).
   * Deliberately NOT gated by ALLOW_EXEC: it is an internal, read-only command built from a fixed
   * template (Test-Path / test -e / if exist) around a path that passed the same strict allowlist
   * and quoting as the download itself; it never runs user-supplied commands.
   * Missing → throws "Path does not exist on endpoint: …" (the queue treats it as permanent).
   * Undecidable output (custom prompt, odd shell) → the download proceeds as before.
   */
  private async precheckPath(shell: ActiveShell, filePath: string, diag: { precheckCommand?: string } = {}): Promise<void> {
    const command = buildPathExistsCommand(filePath, shell.flavor);
    diag.precheckCommand = showCommand(command);
    const t0 = Date.now();
    const response = await this.executeCommand(shell, command);
    const exists = response.success ? parsePathExists(response.output, shell.flavor) : null;
    if (shell.log) {
      shell.log(`precheck (${resolveShellFamily(filePath, shell.flavor)}): ${showCommand(command)} → exists ${exists === true ? 'YES' : exists === false ? 'NO' : 'UNDECIDED'} in ${fmtMs(Date.now() - t0)} (prompt back ${response.promptDetected ? 'yes' : 'no'}, ${response.output.length} chars of output${response.error ? `, ${response.error}` : ''})`);
    } else {
      debug(`🔎 [DOWNLOAD] Path precheck (${resolveShellFamily(filePath, shell.flavor)}): exists=${exists}`);
    }
    if (exists === false) {
      throw new Error(`${PATH_MISSING_PREFIX} ${toEndpointPath(filePath, shell.flavor)} (pathExists: false)`);
    }
    if (exists === null) {
      if (shell.log) shell.log('precheck inconclusive: downloading anyway');
      else console.warn(`⚠️ [DOWNLOAD] Path precheck inconclusive${response.error ? `: ${response.error}` : ''}; downloading anyway`);
    }
  }

  // Legacy, opt-in (DOWNLOAD_VIA_SHELL=true): type the file through the shell. Text only;
  // the result is the rendered terminal output (line wrapping and encoding are lossy).
  private async downloadViaShell(shell: ActiveShell, filePath: string, startTime: number, baseName: string): Promise<FileDownloadResponse> {
    try {
      // This types a command into the shell, so it obeys the same gate as /exec.
      if (process.env.ALLOW_EXEC !== 'true') {
        throw new Error('DOWNLOAD_VIA_SHELL types commands into the remote shell and requires ALLOW_EXEC=true');
      }
      const command = buildShellReadCommand(filePath, shell.flavor);
      const shellResponse = await this.executeCommand(shell, command);
      if (!shellResponse.success) {
        throw new Error(`File download failed: ${shellResponse.error}`);
      }
      const fileContent = Buffer.from(shellResponse.output, 'utf8');
      return {
        success: true,
        fileName: baseName,
        fileSize: fileContent.length,
        fileContent,
        downloadTime: Date.now() - startTime,
        contentType: 'application/octet-stream',
        method: 'shell'
      };
    } catch (error) {
      return {
        success: false,
        fileName: baseName,
        fileSize: 0,
        fileContent: Buffer.alloc(0),
        downloadTime: Date.now() - startTime,
        error: error instanceof Error ? error.message : 'Unknown download error'
      };
    }
  }

  // ---------------------------------------------------------------------------
  // Session lifecycle
  // ---------------------------------------------------------------------------

  private async getWebSocketBase(): Promise<string> {
    if (this.wsBaseCache && Date.now() - this.wsBaseCache.at < 10 * 60 * 1000) {
      return this.wsBaseCache.url;
    }
    const discovered = await this.edrClient.discoverWebSocketUrl();
    // microservicesUrl is "https://wbs.<domain>:443/"; a configured fallback may be a full wss URL.
    const parsed = new URL(discovered);
    const protocol = parsed.protocol === 'wss:' ? 'https:' : parsed.protocol === 'ws:' ? 'http:' : parsed.protocol;
    const url = `${protocol}//${parsed.host}`;
    this.wsBaseCache = { url, at: Date.now() };
    return url;
  }

  private async startRemoteSession(endpointId: string, log?: SafeLog): Promise<ActiveShell> {
    const tStart = Date.now();
    let step = 'websocket url';
    let t = Date.now();
    try {
      const cached = !!this.wsBaseCache && Date.now() - this.wsBaseCache.at < 10 * 60 * 1000;
      const base = await this.getWebSocketBase();
      step = 'socket connect';
      t = Date.now();
      const socket = await this.connectSocket(base);
      if (log) {
        let cookies = 'none';
        try { cookies = describeCookiesSent(Object.entries(this.edrClient.getSessionCookies())); } catch { /* no session */ }
        log(`shell: socket connected to ${base.replace(/^https?:\/\//, 'wss://')}/services-v2/ (${cached ? 'cached' : 'discovered'} host) in ${fmtMs(Date.now() - t)} · cookies sent: ${cookies}`);
      }
      const shell = this.createShell(socket, endpointId);
      shell.log = log;
      try {
        step = 'authenticate';
        t = Date.now();
        await this.authenticateWebSocket(socket);
        log?.(`shell: authenticate ack success in ${fmtMs(Date.now() - t)} (csrfToken sent ${(this.edrClient as { getSessionInfo?: () => { csrfToken: string | null } }).getSessionInfo?.()?.csrfToken ? 'yes' : 'no'})`);
        step = 'stream-start';
        t = Date.now();
        await this.startStream(shell);
        step = 'startup prompt';
        t = Date.now();
        const outcome = await this.waitForStartupPrompt(shell);
        if (log) log(`shell: startup prompt ${outcome === 'matched' ? 'seen' : `NOT detected (${outcome})`} in ${fmtMs(Date.now() - t)} · shell flavour ${shell.flavor} · ${shell.buffer.length} chars of banner · ready in ${fmtMs(Date.now() - tStart)} total`);
        else console.log(`✅ [SESSION] Remote shell ready for ${endpointId} (shell=${shell.flavor})`);
        return shell;
      } catch (error) {
        await this.terminateSession(shell);
        throw error;
      }
    } catch (error) {
      log?.(`shell: ${step} FAILED after ${fmtMs(Date.now() - t)}: ${error instanceof Error ? error.message : String(error)}`);
      throw new Error(`Failed to start remote session: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  private connectSocket(baseUrl: string): Promise<Socket> {
    const cookieString = Object.entries(this.edrClient.getSessionCookies())
      .map(([key, value]) => `${key}=${value}`)
      .join('; ');
    const connectTimeout = envInt('SHELL_CONNECT_TIMEOUT_MS', 10000);
    const insecure = process.env.BITDEFENDER_TLS_INSECURE === 'true';

    const socket = io(baseUrl, {
      path: '/services-v2/',
      transports: ['websocket'],
      timeout: connectTimeout,
      reconnection: false,
      forceNew: true,
      autoConnect: false,
      rejectUnauthorized: !insecure,
      extraHeaders: {
        'Cookie': cookieString,
        'Origin': this.edrClient.getBaseUrl(),
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0'
      }
    });

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.disconnect();
        reject(new Error('WebSocket connection timeout'));
      }, connectTimeout + 1000);

      socket.once('connect', () => {
        clearTimeout(timer);
        debug('🔌 [SOCKET] Connected');
        resolve(socket);
      });
      socket.once('connect_error', (error: Error) => {
        clearTimeout(timer);
        socket.disconnect();
        reject(new Error(`WebSocket connection failed: ${error.message}`));
      });
      socket.connect();
    });
  }

  // Registers the one-per-session listeners BEFORE stream-start, so the very first
  // server frames (banner, startup prompt) are captured and acked.
  private createShell(socket: Socket, endpointId: string): ActiveShell {
    const shell: ActiveShell = {
      streamId: '',
      serverStreamId: '',
      socket,
      endpointId,
      buffer: '',
      base: 0,
      lastDataAt: Date.now(),
      truncated: false,
      closed: false,
      stopped: false,
      flavor: 'unknown',
      watchers: new Set()
    };

    socket.on('stream-message', (message: unknown, ack?: unknown) => {
      // The browser acks every server frame with {"success":true}.
      if (typeof ack === 'function') ack({ success: true });
      this.onStreamMessage(shell, message);
    });

    socket.onAny((event: string, ...args: unknown[]) => {
      if (event === 'stream-message') return;
      const last = args[args.length - 1];
      if (typeof last === 'function') (last as (r: unknown) => void)({ success: true });
      if (event === 'rate-limit') {
        debug('📊 [SOCKET] rate-limit:', JSON.stringify(args[0]));
        return;
      }
      debug('🔎 [SOCKET] event:', event, JSON.stringify(describeShape(args[0])));
      for (const watcher of shell.watchers) watcher(event, args[0]);
    });

    socket.on('disconnect', (reason: string) => {
      shell.closed = true;
      shell.closeReason = shell.closeReason || `disconnected: ${reason}`;
      debug('🔌 [SOCKET] Disconnected:', reason);
    });

    return shell;
  }

  private onStreamMessage(shell: ActiveShell, message: unknown): void {
    if (!message || typeof message !== 'object') return;
    const msg = message as { streamId?: unknown; payload?: { type?: unknown; data?: Record<string, unknown>; streamStop?: unknown } };
    if (typeof msg.streamId === 'string' && msg.streamId !== shell.streamId && msg.streamId !== shell.serverStreamId) {
      if (shell.log && msg.payload?.type !== 'data') shell.log(`ws: stream-message for ANOTHER stream ignored (${masked(msg.streamId)}; ours ${masked(shell.streamId)} / ${masked(shell.serverStreamId)}) payload.type=${safeIdent(String(msg.payload?.type))}`);
      else debug('🔎 [STREAM] Ignoring message for another stream');
      return;
    }

    const payload = msg.payload;
    const text = payload?.type === 'data' ? payload.data?.message : undefined;
    if (typeof text === 'string') {
      if (shell.buffer.length + text.length > envInt('SHELL_MAX_OUTPUT_BYTES', 16 * 1024 * 1024)) {
        shell.truncated = true;
      } else {
        shell.buffer += text;
      }
      shell.lastDataAt = Date.now();
    } else {
      debug('🔎 [STREAM] Non-output stream message:', JSON.stringify(describeShape(message)));
      if (payload?.type === 'streamStop' || payload?.type === 'streamError') {
        shell.closed = true;
        const detail = payload.type === 'streamError'
          ? (() => { try { return ` ${JSON.stringify(maskForLog((payload as Record<string, unknown>).streamError ?? null, this.liveRedactor())).slice(0, 200)}`; } catch { return ''; } })()
          : (() => { const r = (payload as { streamStop?: { reason?: unknown } }).streamStop?.reason; return r !== undefined ? ` (reason ${String(r)})` : ''; })();
        shell.closeReason = `server sent ${payload.type}${detail}`;
        shell.log?.(`shell: ${shell.closeReason}`);
      } else if (payload?.type === 'streamReady') {
        shell.log?.('shell: streamReady received');
      }
    }

    for (const watcher of shell.watchers) watcher('stream-message', message);
  }

  // 420["authenticate",...] -> 430[{jsonrpc,id,result:{success:true}}] (Socket.IO ack).
  private async authenticateWebSocket(socket: Socket): Promise<void> {
    // Current consoles require the session's csrfToken in params (browser frame seen live 2026-11-16);
    // without it the service answers "Authentication failed" (code 23) and disconnects.
    const csrfToken = (this.edrClient as { getSessionInfo?: () => { csrfToken: string | null } }).getSessionInfo?.()?.csrfToken ?? null;
    const message = {
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method: 'GzConsoleAuthService/authenticate',
      ...(csrfToken ? { params: { csrfToken } } : {})
    };
    let ack: WebSocketAuthAck | undefined;
    try {
      ack = await socket.timeout(envInt('SHELL_AUTH_TIMEOUT_MS', 10000)).emitWithAck('authenticate', message);
    } catch {
      throw new Error('WebSocket authentication timeout (no ack from server)');
    }
    if (!ack?.result?.success) {
      throw new Error('WebSocket authentication rejected by server');
    }
    debug('🔐 [SOCKET] Authenticated');
  }

  // 421["stream-start",...] -> 431[{success:true,streamId:"<socket.id>-<uuid>"}] (Socket.IO ack).
  // On an explicit rejection (likely a TOTP that rolled over) retry once in the next TOTP window.
  private async startStream(shell: ActiveShell): Promise<void> {
    const size = {
      cols: envInt('SHELL_COLS', HAR_VALIDATED_TERMINAL_SIZE.cols) || HAR_VALIDATED_TERMINAL_SIZE.cols,
      rows: envInt('SHELL_ROWS', HAR_VALIDATED_TERMINAL_SIZE.rows) || HAR_VALIDATED_TERMINAL_SIZE.rows
    };
    let lastError: Error = new Error('Remote shell start failed');

    for (let attempt = 1; attempt <= 2; attempt++) {
      if (attempt === 2) {
        const msIntoWindow = Date.now() % 30000;
        await sleep(30000 - msIntoWindow + 250);
      }
      const authCode = await this.freshTotp();
      shell.log?.addSecret(authCode);
      const streamId = crypto.randomUUID();
      shell.streamId = streamId;
      const tAck = Date.now();

      let ack: StreamStartAck | undefined;
      try {
        ack = await shell.socket.timeout(envInt('SHELL_STREAM_START_TIMEOUT_MS', 15000)).emitWithAck('stream-start', {
          method: 'GzConsoleRemoteShell/startRemoteShell',
          payload: { endpointId: shell.endpointId, authCode, size },
          streamId
        });
      } catch {
        shell.log?.(`shell: stream-start sent (TOTP sent yes, try ${attempt}/2): NO ack after ${fmtMs(Date.now() - tAck)}`);
        // No ack: do not burn another code on a server that is not answering.
        throw new Error('Remote shell start timeout (no ack from server)');
      }

      if (ack?.success === true) {
        shell.serverStreamId = typeof ack.streamId === 'string' && ack.streamId
          ? ack.streamId
          : `${shell.socket.id}-${streamId}`;
        if (shell.log) shell.log(`shell: stream-start ack success in ${fmtMs(Date.now() - tAck)} (TOTP sent yes, try ${attempt}/2, client stream ${masked(streamId)}, server stream ${masked(shell.serverStreamId)}${typeof ack.streamId === 'string' && ack.streamId ? '' : ' composed locally'})`);
        else debug('🖥️ [SESSION] Stream started:', shell.serverStreamId);
        return;
      }
      shell.log?.(`shell: stream-start REJECTED in ${fmtMs(Date.now() - tAck)} (TOTP sent yes, try ${attempt}/2) · ack ${(() => { try { return JSON.stringify(maskForLog(ack ?? null, new Redactor(environmentSecrets()))).slice(0, 300); } catch { return '?'; } })()}`);

      lastError = new Error(`Remote shell start rejected by server${ack ? `: ${JSON.stringify(describeShape(ack))}` : ''}`);
      console.warn(`⚠️ [SESSION] stream-start rejected (attempt ${attempt}/2)`);
    }
    throw lastError;
  }

  // Avoid sending a code that expires in transit: wait for the next window if < 3 s remain.
  private async freshTotp(): Promise<string> {
    const remainingMs = 30000 - (Date.now() % 30000);
    if (remainingMs < 3000) await sleep(remainingMs + 250);
    return this.edrClient.generateFreshTOTP();
  }

  private async waitForStartupPrompt(shell: ActiveShell): Promise<WaitOutcome> {
    const promptRegex = getPromptRegex();
    const outcome = await this.waitUntil(shell, {
      check: () => testPrompt(promptRegex, lastNonEmptyLine(renderTerminal(shell.buffer.slice(-4096)))),
      timeoutMs: envInt('SHELL_STARTUP_TIMEOUT_MS', 20000),
      settleMs: envInt('SHELL_PROMPT_SETTLE_MS', 150)
    });
    if (outcome === 'closed') {
      throw new Error(`Remote shell closed during startup (${shell.closeReason || 'unknown reason'})`);
    }
    shell.flavor = detectShellFlavor(renderTerminal(shell.buffer));
    if (outcome !== 'matched' && !shell.log) {
      console.warn('⚠️ [SESSION] Startup prompt not detected; continuing (set SHELL_PROMPT_REGEX for custom prompts)');
    }
    return outcome;
  }

  // Polls the session state until `check` holds and the buffer has been stable for
  // settleMs, or the socket closes, or a timeout/idle limit is reached.
  private waitUntil(shell: ActiveShell, opts: { check: () => boolean; timeoutMs: number; idleMs?: number; settleMs: number }): Promise<WaitOutcome> {
    return new Promise(resolve => {
      const start = Date.now();
      let matchedAt: number | null = null;
      let matchedOffset = -1;
      const timer = setInterval(() => {
        const now = Date.now();
        if (opts.check()) {
          const offset = this.currentOffset(shell);
          if (matchedAt === null || offset !== matchedOffset) {
            matchedAt = now;
            matchedOffset = offset;
          }
          if (now - matchedAt >= opts.settleMs) return finish('matched');
        } else {
          matchedAt = null;
        }
        if (shell.closed) return finish('closed');
        if (now - start >= opts.timeoutMs) return finish('timeout');
        if (opts.idleMs && now - shell.lastDataAt >= opts.idleMs) return finish('idle');
      }, 25);
      const finish = (outcome: WaitOutcome): void => {
        clearInterval(timer);
        resolve(outcome);
      };
    });
  }

  private currentOffset(shell: ActiveShell): number {
    return shell.base + shell.buffer.length;
  }

  private textFrom(shell: ActiveShell, absoluteOffset: number): string {
    return shell.buffer.slice(Math.max(0, absoluteOffset - shell.base));
  }

  private resetBuffer(shell: ActiveShell): void {
    shell.base += shell.buffer.length;
    shell.buffer = '';
    shell.truncated = false;
  }

  // Browser close: stream-message streamStop {reason:1}, sent WITHOUT ack id; the server
  // sends no reply. So: emit, give the transport a moment to flush, disconnect. Idempotent.
  private async terminateSession(session: RemoteShellSession, reason: StreamStopReason = StreamStopReason.CLEAN_EXIT): Promise<void> {
    const shell = session as Partial<ActiveShell> & RemoteShellSession;
    if (shell.stopped) return;
    shell.stopped = true;
    const socket = session.socket;
    if (!socket) return;

    try {
      if (socket.connected && session.streamId && !shell.closed) {
        socket.emit('stream-message', {
          payload: {
            type: 'streamStop',
            streamStop: { reason },
            id: crypto.randomUUID()
          },
          streamId: session.streamId
        });
        await sleep(100);
      }
    } catch (error) {
      debug('⚠️ [SESSION] streamStop emit failed:', error instanceof Error ? error.message : String(error));
    } finally {
      shell.closed = true;
      shell.closeReason = shell.closeReason || 'terminated by client';
      socket.offAny();
      socket.removeAllListeners();
      socket.disconnect();
      debug(`🛑 [SESSION] Session for ${session.endpointId} terminated`);
    }
  }

  // Release only if the caller still holds the lock (token = lock.sessionId). After a
  // forced expiry another request may own the lock; it must not be deleted.
  private async releaseSession(deviceId: string, sessionId: string): Promise<void> {
    const lock = this.activeLocks.get(deviceId);
    if (!lock || lock.sessionId !== sessionId) {
      debug(`🔓 [ORCHESTRATOR] Lock for ${deviceId} already released or re-acquired; nothing to release`);
      return;
    }
    if (lock.session) {
      await this.terminateSession(lock.session);
    }
    // Re-check: terminateSession awaited, but only this holder can have deleted it.
    if (this.activeLocks.get(deviceId)?.sessionId === sessionId) {
      this.activeLocks.delete(deviceId);
      if (lock.log) lock.log(`remote session closed (streamStop sent), lock released after ${fmtMs(Date.now() - lock.lockedAt.getTime())}`);
      else console.log(`🔓 [ORCHESTRATOR] Lock released for ${deviceId} after ${Math.floor((Date.now() - lock.lockedAt.getTime()) / 1000)}s`);
      this.startNextWaiting(deviceId);
    }
  }

  private startNextWaiting(deviceId: string): void {
    if (this.activeLocks.has(deviceId)) return;
    const waitingQueue = this.waitingRequests.get(deviceId);
    if (!waitingQueue || waitingQueue.length === 0) {
      this.waitingRequests.delete(deviceId);
      return;
    }
    const nextRequest = waitingQueue.shift()!;
    if (waitingQueue.length === 0) this.waitingRequests.delete(deviceId);
    console.log(`🔄 [ORCHESTRATOR] Starting next request for ${deviceId}: ${nextRequest.requestType}:${nextRequest.requestId}`);
    this.startRequest(nextRequest);
  }

  // Expired lock: close its socket (the running operation then ends), drop the lock and
  // start the next waiter. The original processRequest's later release is a no-op
  // because its token no longer matches.
  private forceExpireLock(deviceId: string, lock: RemoteSessionLock): void {
    if (this.activeLocks.get(deviceId)?.sessionId !== lock.sessionId) return;
    console.warn(`🧹 [CLEANUP] Lock for ${deviceId} held by ${lock.requestType}:${lock.requestId} expired; forcing release`);
    this.activeLocks.delete(deviceId);
    // Do not start the next waiter until the expired session's socket is closed, so two
    // shells never overlap on one endpoint. The stale holder notices via assertLockHeld.
    this.draining.add(deviceId);
    const stop = lock.session ? this.terminateSession(lock.session) : Promise.resolve();
    void stop.catch(() => undefined).finally(() => {
      this.draining.delete(deviceId);
      this.startNextWaiting(deviceId);
    });
  }

  private assertLockHeld(lock: RemoteSessionLock): void {
    if (this.activeLocks.get(lock.deviceId)?.sessionId !== lock.sessionId) {
      throw new Error('Remote session lock expired before the operation could run');
    }
  }

  private cleanupExpiredSessions(): void {
    for (const [deviceId, lock] of Array.from(this.activeLocks.entries())) {
      if (this.isLockExpired(lock)) {
        this.forceExpireLock(deviceId, lock);
      }
    }
  }

  private isLockExpired(lock: RemoteSessionLock): boolean {
    return new Date() > lock.expiresAt;
  }

  // Current session status. lockInfo is returned without the live session/socket
  // (circular, not serializable).
  getSessionStatus(deviceId: string): {
    locked: boolean;
    lockInfo?: RemoteSessionLock;
    waitingCount: number;
  } {
    const lock = this.activeLocks.get(deviceId);
    const waitingQueue = this.waitingRequests.get(deviceId) || [];
    let lockInfo: RemoteSessionLock | undefined;
    if (lock) {
      lockInfo = { ...lock };
      delete lockInfo.session;
    }
    return {
      locked: !!lock && !this.isLockExpired(lock),
      lockInfo,
      waitingCount: waitingQueue.length
    };
  }

  private generateSessionId(): string {
    return crypto.randomUUID();
  }

  async close(): Promise<void> {
    console.log('🛑 Shutting down Remote Session Orchestrator...');
    clearInterval(this.cleanupInterval);

    for (const lock of this.activeLocks.values()) {
      if (lock.session) {
        try {
          await this.terminateSession(lock.session);
        } catch (error) {
          console.warn('⚠️ [ORCHESTRATOR] Failed to terminate session on shutdown:', error instanceof Error ? error.message : String(error));
        }
      }
    }
    for (const queue of this.waitingRequests.values()) {
      queue.forEach(request => request.reject(new Error('Orchestrator shutting down')));
    }
    this.activeLocks.clear();
    this.waitingRequests.clear();
    console.log('✅ Remote Session Orchestrator stopped');
  }
}
