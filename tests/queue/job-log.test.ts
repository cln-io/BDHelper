/**
 * Per-job console story (JOB_LOG, default verbose): a fake retrieval through the real queue + orchestrator,
 * with a fake console client and a fake Socket.IO socket. Asserts the story lines and that no secret from
 * the fakes (csrf token, cookie, TOTP code, MFA seed, file content) reaches the console.
 */
import { Readable } from 'stream';
import { JobDatabase } from '../../src/queue/job-queue.js';
import { FileRetrievalQueue } from '../../src/queue/file-retrieval-queue.js';
import { RemoteSessionOrchestrator } from '../../src/orchestrator/remote-session-orchestrator.js';
import { describeWsEvent, maskForLog, classifyJobError, showPath } from '../../src/queue/job-log.js';
import { Redactor } from '../../src/diagnostics/redact.js';
import { describeEvent } from '../../src/dashboard/event-log.js';

const CSRF = 'csrf-SECRET-0123456789abcdef';
const COOKIE = 'sess-SECRET-abcdef0123456789';
const TOTP = '864209';
const SEED = 'JBSWY3DPEHPK3PXPSECRETSEED';
const STORAGE_ID = '5f0000000000000000000011';
const CONTENT = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from('SECRET-FILE-CONTENT-XYZ')]);
const ENDPOINT = '5f0000000000000000000015';
const HOST = 'WS-L0000001';
const PATH = 'C:\\Users\\jdoe\\Desktop\\hello.txt';

type Handler = (...args: any[]) => void;
const PROMPT = 'PS C:\\WINDOWS\\system32> ';

class FakeSocket {
  id = 'P0gr-sj4Wydn-r3GAABz';
  connected = true;
  handlers = new Map<string, Handler[]>();
  anyHandlers: Handler[] = [];
  private typed = '';
  streamId = '';
  rpcCalls: any[] = [];
  constructor(private readonly exists: boolean, private readonly rpc: 'ok' | 'none' = 'ok') {}
  on(event: string, h: Handler): this { this.handlers.set(event, [...(this.handlers.get(event) || []), h]); return this; }
  onAny(h: Handler): this { this.anyHandlers.push(h); return this; }
  offAny(): this { this.anyHandlers = []; return this; }
  removeAllListeners(): this { this.handlers.clear(); return this; }
  disconnect(): this { this.connected = false; return this; }
  emit(): this { return this; }
  timeout(): { emitWithAck: (event: string, msg: any) => Promise<any> } {
    return { emitWithAck: (event, msg) => this.ack(event, msg) };
  }
  /** Server → client stream text. */
  text(message: string, streamId: string): void {
    const frame = { streamId, payload: { id: 'x', type: 'data', data: { message } } };
    for (const h of this.anyHandlers) h('stream-message', frame, () => undefined);
    for (const h of this.handlers.get('stream-message') || []) h(frame, () => undefined);
  }
  /** Server → client stream-message with an arbitrary payload. */
  stream(payload: unknown, streamId: string): void {
    const frame = { streamId, payload };
    for (const h of this.anyHandlers) h('stream-message', frame, () => undefined);
    for (const h of this.handlers.get('stream-message') || []) h(frame, () => undefined);
  }
  /** Server → client non-stream event. */
  event(name: string, body: unknown): void {
    for (const h of this.anyHandlers) h(name, body, () => undefined);
  }
  private async ack(event: string, msg: any): Promise<any> {
    if (event === 'authenticate') return { jsonrpc: '2.0', id: msg.id, result: { success: true } };
    if (event === 'rpc-json') {
      this.rpcCalls.push(msg);
      if (this.rpc === 'none') throw new Error('operation has timed out');
      return { jsonrpc: '2.0', id: msg.id, result: { errorCode: this.exists ? 0 : 2 } };
    }
    if (event === 'stream-start') {
      this.streamId = msg.streamId;
      setTimeout(() => this.text(`Windows PowerShell\r\n\r\n${PROMPT}`, msg.streamId), 10);
      return { success: true, streamId: `${this.id}-${msg.streamId}` };
    }
    if (event === 'stream-message') {
      const ch = Buffer.from(msg.payload.data.encodedBuffer, 'base64').toString('utf8');
      if (ch === '\r') {
        setTimeout(() => {
          this.text('\r\n', msg.streamId);
          this.text(`${this.exists ? 'True' : 'False'}\r\n\r\n${PROMPT}`, msg.streamId);
        }, 10);
      } else {
        this.typed += ch;
      }
      return { success: true };
    }
    throw new Error(`unexpected ${event}`);
  }
}

function fakeClient(socketRef: { current: FakeSocket | null }, mode: 'ready' | 'silent') {
  return {
    getEndpointIdFromProtectedEntity: async (id: string) => id,
    getEndpointDetails: async () => ({ _id: 'pe1', name: HOST, companyId: '5f0000000000000000000016', features: { remoteAccess: true }, isManaged: true }),
    checkRemoteAccess: async () => ({ authorized: false }),
    getCentralizedStorageLimit: async () => 2684354560,
    discoverWebSocketUrl: async () => 'https://wbs.example.test:443/',
    getSessionCookies: () => ({ lang: 'en_US', PHPSESSID: COOKIE }),
    getSessionInfo: () => ({ csrfToken: CSRF, sessionId: 's', deviceId: 'd' }),
    getBaseUrl: () => 'https://cloud.example.test',
    generateFreshTOTP: () => TOTP,
    prepareRemoteDownload: async () => {
      const s = socketRef.current!;
      setTimeout(() => {
        // An unrecognised frame (echoes secrets on purpose) and some shell redraw text
        s.event('remote-event', { streamId: `${s.id}-x`, payload: { type: 'remoteAccessUploadFinished', items: [{ storageRef: STORAGE_ID, note: `cookie ${COOKIE}` }], csrfToken: CSRF, code: TOTP } });
        s.text(PROMPT, s.streamId);
        if (mode === 'ready') {
          s.stream({ type: 'remoteAccessUploadFinished', remoteAccessUploadFinished: { status: 'success', items: [{ errorCode: 0, pattern: 'C:\\Users\\jdoe\\Desktop\\hello.txt' }],
            centralizedStorage: { httpResponse: { body: { files: [{ id: STORAGE_ID, name: 'remote_shell_WS-L0000001_1763300000.zip' }] } } } } }, s.streamId);
        }
      }, 20);
      return null;
    },
    openRemoteAccessDownload: async () => Object.assign(Readable.from([CONTENT]), {
      statusCode: 200, headers: { 'content-length': String(CONTENT.length), 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="remote_shell_WS-L0000001_1763300000.zip"' }
    }),
  };
}

describe('job console story (fake retrieval)', () => {
  const saved = { ...process.env };
  let db: JobDatabase;
  let lines: string[];
  let spies: jest.SpyInstance[];
  const socketRef: { current: FakeSocket | null } = { current: null };
  const device = { protectedEntityId: 'pe1', endpointId: ENDPOINT, name: HOST, fqdn: null, ip: null, os: null,
    isOnline: true, lastSync: null, powerState: null, remoteAccessCapable: true, matchedBy: 'exact' as const, source: 'index+live' as const };
  const devices = () => ({ resolve: jest.fn(async () => device), isOnline: jest.fn(async () => true) } as any);

  beforeAll(() => {
    process.env.SHELL_KEYSTROKE_DELAY_MS = '0';
    process.env.SHELL_PROMPT_SETTLE_MS = '30';
    process.env.SHELL_DOWNLOAD_TIMEOUT_MS = '300';
    process.env.BITDEFENDER_MFA_SEED = SEED;
    delete process.env.JOB_LOG;
    delete process.env.JOB_LOG_PATHS;
    delete process.env.LOG_LEVEL;
  });
  afterAll(() => { process.env = saved; });
  beforeEach(async () => {
    db = new JobDatabase(':memory:');
    await db.ready;
    lines = [];
    const sink = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
    spies = [jest.spyOn(console, 'log').mockImplementation(sink), jest.spyOn(console, 'warn').mockImplementation(sink), jest.spyOn(console, 'error').mockImplementation(sink)];
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    jest.restoreAllMocks();
    await db.release();
  });

  async function run(exists: boolean, mode: 'ready' | 'silent', rpc: 'ok' | 'none' = 'ok'): Promise<{ out: string; status: string | undefined }> {
    jest.spyOn(RemoteSessionOrchestrator.prototype as any, 'connectSocket').mockImplementation(async () => {
      socketRef.current = new FakeSocket(exists, rpc);
      return socketRef.current;
    });
    const orch = new RemoteSessionOrchestrator(fakeClient(socketRef, mode) as any);
    const q = new FileRetrievalQueue(devices(), orch, { db, storage: null });
    try {
      const id = await q.submitJob({ deviceId: HOST, filePath: PATH, requestedBy: 'alice' });
      await q.runCycle();
      const job = await q.getJob(id);
      return { out: lines.join('\n'), status: job?.status };
    } finally {
      await orch.close();
    }
  }

  function assertNoSecrets(out: string): void {
    for (const secret of [CSRF, COOKIE, TOTP, SEED, 'SECRET-FILE-CONTENT-XYZ', STORAGE_ID]) expect(out).not.toContain(secret);
  }

  it('success: steps, download-ready, storage GET, sha256 and a ✅ line', async () => {
    const { out, status } = await run(true, 'ready');
    process.stdout.write(`\n----- success -----\n${out}\n`);
    expect(status).toBe('completed');
    expect(out).toMatch(/🎯 \[JOB [0-9a-f]{8} WS-L0000001\] retrieve attempt 1\/\d+ · path "C:\\Users\\jdoe\\Desktop\\hello.txt" · requested by alice/);
    expect(out).toMatch(/host online check .* online yes/);
    expect(out).toMatch(/shell: socket connected to wss:\/\/wbs\.example\.test\/services-v2\/ .* cookies sent: lang, PHPSESSID\(fp [0-9a-f]{8}\)/);
    expect(out).toMatch(/shell: authenticate ack success in \d+ ms \(csrfToken sent yes\)/);
    expect(out).toMatch(/shell: stream-start ack success .*TOTP sent yes, try 1\/2/);
    expect(out).toMatch(/shell: startup prompt seen .* shell flavour powershell/);
    expect(out).toMatch(/rpc-json gzConsoleRemoteShell\/validateDownloadPath: ack in \d+ ms · object · id matches · \{"jsonrpc":"2.0","id":"<id len=36 fp=[0-9a-f]{8}>","result":\{"errorCode":0\}\}/);
    expect(out).toMatch(/precheck \(validateDownloadPath\): errorCode 0 → path OK/);
    expect(out).not.toMatch(/Test-Path/);
    expect(out).toMatch(/prepareDownloadingProcess sent · params \{streamId: <id len=\d+ fp=[0-9a-f]{8}>, path: "C:\\Users\\jdoe\\Desktop\\hello.txt", password: empty \(no console-side archive password\)\}/);
    expect(out).toMatch(/ws event while waiting #1 .*"remote-event" keys \[streamId, payload\] payload.type="remoteAccessUploadFinished"/);
    expect(out).toMatch(/remoteAccessUploadFinished: status success after \d+ ms · frame carries the client stream id · storage id <id len=24 fp=[0-9a-f]{8}> from centralizedStorage.httpResponse.body.files\[0\].id/);
    expect(out).toMatch(/storage: GET https:\/\/cloud\.example\.test\/storage\/remoteAccess\/<id len=24 fp=[0-9a-f]{8}> → HTTP 200/);
    expect(out).toMatch(/storage: 27 B received .* sha256 [0-9a-f]{64}/);
    expect(out).toMatch(/content-disposition name "remote_shell_WS-L0000001_1763300000.zip"/);
    expect(out).toMatch(/package: "remote_shell_WS-L0000001_1763300000.zip" application\/zip \(magic bytes: zip\)/);
    expect(out).toMatch(/✅ \[JOB [0-9a-f]{8} WS-L0000001\] retrieve READY · "remote_shell_WS-L0000001_1763300000.zip" 27 B application\/zip · sha256 [0-9a-f]{64}/);
    assertNoSecrets(out);
  }, 20000);

  it('file not found (validateDownloadPath unavailable → Test-Path fallback): precheck NO, permanent boxed verdict with the command as sent', async () => {
    const { out, status } = await run(false, 'ready', 'none');
    expect(out).toMatch(/precheck: validateDownloadPath unavailable \(rpc-json gzConsoleRemoteShell\/validateDownloadPath: no ack \(timeout\)\): falling back to the shell Test-Path precheck/);
    process.stdout.write(`\n----- file not found -----\n${out}\n`);
    expect(status).toBe('failed');
    expect(out).toMatch(/precheck \(powershell\): Test-Path -LiteralPath 'C:\\Users\\jdoe\\Desktop\\hello.txt' → exists NO/);
    expect(out).toMatch(/🔴 \[JOB [0-9a-f]{8} WS-L0000001\] ┌─ retrieve attempt 1\/\d+ FAILED \(path missing\)/);
    expect(out).toMatch(/│ error +: Path does not exist on endpoint: C:\\Users\\jdoe\\Desktop\\hello.txt \(pathExists: false\)/);
    expect(out).toMatch(/│ dashboard +: failed · "File not found"/);
    expect(out).toMatch(/│ outcome +: PERMANENT/);
    expect(out).toMatch(/│ meaning +: the file is not on the host AS THE REMOTE SHELL SEES IT/);
    expect(out).toMatch(/│ precheck sent +: Test-Path -LiteralPath 'C:\\Users\\jdoe\\Desktop\\hello.txt'/);
    expect(out).not.toMatch(/prepareDownloadingProcess sent/);
    assertNoSecrets(out);
  }, 20000);

  it('download-ready timeout: every websocket event listed, retry verdict with attempts left', async () => {
    const { out, status } = await run(true, 'silent');
    process.stdout.write(`\n----- download-ready timeout -----\n${out}\n`);
    expect(status).toBe('pending');
    expect(out).toMatch(/ws event while waiting #1 .*"remote-event" .*payload keys \[type, items, csrfToken, code\]/);
    expect(out).toMatch(/ws event while waiting #2 .*"stream-message" payload.type=data \(shell output, \d+ chars, not logged\)/);
    expect(out).toMatch(/"storageRef":"<id len=24 fp=[0-9a-f]{8}>"/);
    expect(out).toMatch(/download-ready: NOT received after .* 2 websocket event\(s\) while waiting: remote-event:remoteAccessUploadFinished×1, stream-message:data×1/);
    expect(out).toMatch(/🔄 \[JOB [0-9a-f]{8} WS-L0000001\] ┌─ retrieve attempt 1\/\d+ FAILED \(download ready\)/);
    expect(out).toMatch(/│ error +: Download-ready notification not received from GravityZone: no remoteAccessUploadFinished frame within 0 s/);
    expect(out).toMatch(/│ outcome +: WILL RETRY: next try .* \d+ attempt\(s\) left, expires /);
    expect(out).toMatch(/│ meaning +: .*no remoteAccessUploadFinished frame arrived in time/);
    expect(out).toMatch(/│ ws events while waiting +: 2 \(remote-event:remoteAccessUploadFinished×1, stream-message:data×1/);
    expect(out).toMatch(/│ timeouts in a row +: 1 of 3/);
    assertNoSecrets(out);
  }, 20000);

  it('JOB_LOG=quiet returns to the old one-liners; JOB_LOG_PATHS=hash fingerprints paths', async () => {
    process.env.JOB_LOG = 'quiet';
    try {
      const { out } = await run(false, 'ready', 'none');
      expect(out).not.toMatch(/\[JOB /);
      expect(out).toMatch(/🔴 \[FILE-QUEUE\] Job .* failed: Path does not exist/);
    } finally {
      delete process.env.JOB_LOG;
    }
    expect(showPath(PATH, { JOB_LOG_PATHS: 'hash' })).toMatch(/^<path 31 chars, sha256:[0-9a-f]{12}>$/);
  }, 20000);
});

describe('job-log helpers', () => {
  const r = new Redactor([CSRF]);
  it('describeWsEvent masks ids/tokens by key and value and caps at 300 chars', () => {
    const line = describeWsEvent('x', { payload: { type: 'big', id: '00000000-0000-4000-8000-0000000000a1', token: 'abc', blob: 'y'.repeat(500), url: `/storage/remoteAccess/${STORAGE_ID}`, echo: CSRF } }, r);
    expect(line.length).toBeLessThanOrEqual(320);
    expect(line).not.toContain('a722fa1c');
    expect(line).not.toContain(STORAGE_ID);
    expect(line).not.toContain(CSRF);
    expect(line).toContain('"token":"<redacted:len=3>"');
    expect(line).toMatch(/"url":"\/storage\/remoteAccess\/<id len=24 fp=[0-9a-f]{8}>"/);
  });
  it('never prints free-text values of unknown frames (could be file content or a credential)', () => {
    const line = describeWsEvent('notification', { payload: { type: 'x', data: { content: 'MZ secret line 42 of the file', status: 'gather items failed' } } }, r);
    expect(line).not.toContain('secret line');
    expect(line).toMatch(/"content":"<string len=29 fp=[0-9a-f]{8}>"/);
    expect(line).toContain('"status":"gather items failed"');
    expect(describeWsEvent('evt-a1b2c3d4e5f6a7b8c9d0e1f2', {}, r)).toMatch(/^"<key len=\d+ fp=[0-9a-f]{8}>"/);
  });
  it('keeps camelCase type names readable', () => {
    expect(JSON.stringify(maskForLog({ type: 'remoteAccessUploadFinished' }, r))).toContain('remoteAccessUploadFinished');
  });
  it('classifies the known failures', () => {
    expect(classifyJobError('Path does not exist on endpoint: C:\\x (pathExists: false)')).toBe('path_missing');
    expect(classifyJobError('Device X is offline')).toBe('host_offline');
    expect(classifyJobError('Download-ready notification not received from GravityZone.')).toBe('download_ready');
    expect(classifyJobError('Failed to start remote session: WebSocket authentication rejected by server')).toBe('shell_auth');
    expect(classifyJobError('Downloaded archive exceeds 5 bytes (DOWNLOAD_MAX_BYTES)')).toBe('quota');
  });
  it('dashboard events become one line each', () => {
    const req = { hostname: HOST, filePath: PATH, requestedByUsername: 'alice', queueJobId: 'b1c2d3e4-0000-0000-0000-000000000000', reason: 'IR case 42' };
    expect(describeEvent({ requestId: 'aaaabbbb-1', at: '', actorUsername: 'alice', type: 'created', detail: { endpointId: ENDPOINT, filePath: PATH, queueJobId: 'b1c2', deviceOnline: true } }, req))
      .toMatch(/🆕 \[REQUEST aaaabbbb WS-L0000001\] created by alice .* path "C:\\Users\\jdoe\\Desktop\\hello.txt" · reason "IR case 42"/);
    expect(describeEvent({ requestId: 'aaaabbbb-1', at: '', actorUsername: 'bob', type: 'downloaded', detail: { bytes: 2048 } }, req))
      .toMatch(/downloaded by bob: 2.0 KiB \(2048 B\)/);
    expect(describeEvent({ requestId: 'aaaabbbb-1', at: '', actorUsername: 'system', type: 'status_changed', detail: { from: 'queued', to: 'failed', queueStatus: 'failed', attempts: 1, error: 'Path does not exist' } }, req))
      .toMatch(/status queued → failed \(queue failed, attempts 1\) · error: Path does not exist/);
  });
});
