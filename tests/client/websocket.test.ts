/**
 * Remote shell protocol tests.
 *
 * Frames below are copied from the HAR captures (connect_to_host_and_type_pwd #0):
 *   420["authenticate",...]   -> 430[{jsonrpc,id,result:{success:true}}]
 *   421["stream-start",...]   -> 431[{success:true,streamId:"<sid>-<uuid>"}]
 *   42N["stream-message",...] -> 43N[{"success":true}]   (client acks every server frame)
 *   42N["stream-message",{payload:{type:"data",data:{encodedBuffer}}}] (one char per frame, acked)
 *   42["stream-message",{payload:{type:"streamStop",streamStop:{reason:1}}}] (no ack)
 */

import {
  RemoteSessionOrchestrator,
  encodeCommand,
  stripAnsi,
  renderTerminal,
  extractCommandOutput,
  detectShellFlavor,
  getPromptRegex,
  testPrompt,
  DEFAULT_PROMPT_REGEX
} from '../../src/orchestrator/remote-session-orchestrator.js';
import { Readable } from 'stream';

// Server frames from connect_to_host_and_type_pwd #0 (payload.data.message values)
const STARTUP_FRAMES = [
  '\u001b[0m\u001b[0K',
  '\u001b]0;Administrator:  \u0007Windows PowerShell\u001b[0K\u001b[?25l\r\nCopyright (C) Microsoft Corporation. All rights reserved.\u001b[0K\r\n\u001b[0K\r\n',
  'PS C:\\WINDOWS\\system32>\u001b[0K\u001b[25G'
];
const PWD_ECHO_FRAMES = [
  '\u001b[?25l\rPS C:\\WINDOWS\\system32> \u001b[0;33;93mp\u001b[0m\u001b[0K\u001b[?25h',
  '\u001b[0;33;93mw\u001b[0m\u001b[0K'
];
// Arrive after Enter was sent (note the "d" echo arrives late)
const PWD_AFTER_ENTER_FRAMES = [
  '\u001b[0;33;93md\u001b[0m\u001b[0K',
  '\u001b[?25l\r\n\u001b[0K\u001b[?25h',
  '\u001b[?25l\r\nPath\u001b[0K\r\n----\u001b[0K\r\nC:\\WINDOWS\\system32\u001b[0K\r\n\u001b[0K\r\n\u001b[0K\r\n',
  'PS C:\\WINDOWS\\system32>\u001b[0K\u001b[25G'
];

describe('Keystroke encoding (HAR: one base64 char per frame)', () => {
  it('encodes pwd exactly as the browser did', () => {
    expect(encodeCommand('pwd')).toEqual(['cA==', 'dw==', 'ZA==', 'DQ==']);
  });

  it('encodes ls as in the HAR', () => {
    expect(encodeCommand('ls')).toEqual(['bA==', 'cw==', 'DQ==']);
  });

  it('encodes multi-byte characters per code point', () => {
    const keys = encodeCommand('é');
    expect(Buffer.from(keys[0], 'base64').toString('utf8')).toBe('é');
    expect(keys[keys.length - 1]).toBe('DQ==');
  });
});

describe('Terminal rendering', () => {
  it('strips CSI and OSC sequences', () => {
    expect(stripAnsi('\u001b]0;Title\u0007Hello\u001b[0K\u001b[25G')).toBe('Hello');
    expect(stripAnsi('\u001b[0;33;93mp\u001b[0m')).toBe('p');
  });

  it('applies carriage-return redraws (PSReadLine)', () => {
    const rendered = renderTerminal('PS C:\\>\u001b[25G\u001b[?25l\rPS C:\\> p' + 'w' + 'd\r\n');
    expect(rendered.split('\n')[0]).toBe('PS C:\\> pwd');
  });

  it('extracts pwd output from HAR frames and detects the prompt', () => {
    const { output, promptDetected } = extractCommandOutput(PWD_AFTER_ENTER_FRAMES.join(''), getPromptRegex());
    expect(promptDetected).toBe(true);
    expect(output).toBe('Path\n----\nC:\\WINDOWS\\system32');
  });

  it('does not report the prompt before the command output arrived', () => {
    const partial = PWD_AFTER_ENTER_FRAMES.slice(0, 2).join('');
    expect(extractCommandOutput(partial, getPromptRegex()).promptDetected).toBe(false);
  });

  it('does not treat the echoed command line as a prompt', () => {
    expect(extractCommandOutput(PWD_ECHO_FRAMES.join(''), getPromptRegex()).promptDetected).toBe(false);
  });
});

describe('Prompt regex', () => {
  const re = new RegExp(DEFAULT_PROMPT_REGEX);

  it.each([
    'PS C:\\WINDOWS\\system32>',
    'PS C:\\Users\\admin> ',
    'C:\\Windows\\system32>',
    'root@host:/#',
    'user@host:~$ ',
    'bash-5.1$ '
  ])('matches %p', prompt => {
    expect(re.test(prompt)).toBe(true);
  });

  it.each(['Path', 'C:\\WINDOWS\\system32', 'Copyright (C) Microsoft Corporation.', '$', 'price: 5$', '# comment #'])('does not match %p', line => {
    expect(re.test(line)).toBe(false);
  });

  it('is linear on hostile endpoint output (100 kB of a@b)', () => {
    // Load-tolerant: linear matching takes ~1 ms on 100 kB; a backtracking (quadratic) pattern takes ~20 s there
    // (~0.3 s on 10 kB). A 1 s budget separates the two by orders of magnitude, also on a busy CI runner.
    const hostile = 'a@b'.repeat(34_000) + ':x y';
    const start = Date.now();
    expect(re.test(hostile)).toBe(false);
    expect(testPrompt(re, hostile)).toBe(false);
    expect(extractCommandOutput('x\r\n' + hostile, re).promptDetected).toBe(false);
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it('only tests the tail of the last line', () => {
    expect(testPrompt(re, 'x'.repeat(10000) + 'PS C:\\>')).toBe(false);
    expect(testPrompt(re, 'PS C:\\>')).toBe(true);
  });

  it('can be overridden with SHELL_PROMPT_REGEX', () => {
    process.env.SHELL_PROMPT_REGEX = '^custom>$';
    try {
      expect(getPromptRegex().test('custom>')).toBe(true);
      expect(getPromptRegex().test('PS C:\\>')).toBe(false);
    } finally {
      delete process.env.SHELL_PROMPT_REGEX;
    }
  });

  it('detects the shell flavor from the prompt', () => {
    expect(detectShellFlavor(renderTerminal(STARTUP_FRAMES.join('')))).toBe('powershell');
    expect(detectShellFlavor('C:\\Users\\x>')).toBe('cmd');
    expect(detectShellFlavor('root@box:~#')).toBe('posix');
  });
});

// ---------------------------------------------------------------------------
// Session flow against a fake Socket.IO socket that replays the HAR frames
// ---------------------------------------------------------------------------

type Handler = (...args: any[]) => void;

class FakeSocket {
  id = 'P0gr-sj4Wydn-r3GAABz';
  connected = true;
  handlers = new Map<string, Handler[]>();
  anyHandlers: Handler[] = [];
  sentWithAck: Array<{ event: string; msg: any }> = [];
  sentNoAck: Array<{ event: string; msg: any }> = [];
  serverAcks: any[] = [];
  disconnected = false;
  private typed = '';

  on(event: string, h: Handler): this {
    this.handlers.set(event, [...(this.handlers.get(event) || []), h]);
    return this;
  }
  onAny(h: Handler): this { this.anyHandlers.push(h); return this; }
  offAny(): this { this.anyHandlers = []; return this; }
  removeAllListeners(): this { this.handlers.clear(); return this; }
  disconnect(): this { this.disconnected = true; this.connected = false; return this; }
  emit(event: string, msg: any): this { this.sentNoAck.push({ event, msg }); return this; }
  timeout(_ms: number): { emitWithAck: (event: string, msg: any) => Promise<any> } {
    return { emitWithAck: (event: string, msg: any) => this.handleEmitWithAck(event, msg) };
  }

  // Server -> client frame with an ack id
  serverSend(message: string, streamId: string): void {
    const ack = (resp: any): void => { this.serverAcks.push(resp); };
    const frame = { streamId, payload: { id: 'x', type: 'data', data: { message } } };
    for (const h of this.anyHandlers) h('stream-message', frame, ack);
    for (const h of this.handlers.get('stream-message') || []) h(frame, ack);
  }

  private async handleEmitWithAck(event: string, msg: any): Promise<any> {
    this.sentWithAck.push({ event, msg });
    if (event === 'authenticate') {
      return { jsonrpc: '2.0', id: msg.id, result: { success: true } };
    }
    if (event === 'stream-start') {
      setTimeout(() => STARTUP_FRAMES.forEach(f => this.serverSend(f, msg.streamId)), 30);
      return { success: true, streamId: `${this.id}-${msg.streamId}` };
    }
    if (event === 'stream-message') {
      const ch = Buffer.from(msg.payload.data.encodedBuffer, 'base64').toString('utf8');
      if (ch === '\r') {
        // Output arrives ~80-150 ms after Enter (HAR)
        setTimeout(() => PWD_AFTER_ENTER_FRAMES.forEach(f => this.serverSend(f, msg.streamId)), 90);
      } else {
        this.typed += ch;
        if (this.typed === 'p') this.serverSend(PWD_ECHO_FRAMES[0], msg.streamId);
        if (this.typed === 'pw') this.serverSend(PWD_ECHO_FRAMES[1], msg.streamId);
      }
      return { success: true };
    }
    throw new Error(`unexpected emitWithAck ${event}`);
  }
}

describe('RemoteSessionOrchestrator session flow (fake socket)', () => {
  const fakeClient = {
    generateFreshTOTP: () => '141636',
    getEndpointIdFromProtectedEntity: async (id: string) => id
  };
  let orchestrator: RemoteSessionOrchestrator;

  beforeAll(() => {
    process.env.SHELL_KEYSTROKE_DELAY_MS = '0';
    process.env.SHELL_PROMPT_SETTLE_MS = '50';
  });
  afterAll(() => {
    delete process.env.SHELL_KEYSTROKE_DELAY_MS;
    delete process.env.SHELL_PROMPT_SETTLE_MS;
  });
  beforeEach(() => {
    orchestrator = new RemoteSessionOrchestrator(fakeClient as any);
  });
  afterEach(async () => {
    await orchestrator.close();
  });

  it('sends the session csrfToken in the authenticate frame (current consoles answer code 23 without it)', async () => {
    const socket = new FakeSocket();
    const o = new RemoteSessionOrchestrator({ ...fakeClient, getSessionInfo: () => ({ csrfToken: 'tok-abc', sessionId: 's', deviceId: 'd' }) } as any) as any;
    await o.authenticateWebSocket(socket);
    const sent = socket.sentWithAck.find((m: any) => m.event === 'authenticate')!.msg;
    expect(sent).toMatchObject({ jsonrpc: '2.0', method: 'GzConsoleAuthService/authenticate', params: { csrfToken: 'tok-abc' } });
    // No session yet (or an older client object): the 2025 frame without params
    const bare = new FakeSocket();
    await (orchestrator as any).authenticateWebSocket(bare);
    expect(bare.sentWithAck[0].msg.params).toBeUndefined();
  });

  it('authenticates and starts the stream via acks, waits for the prompt, captures pwd output, stops cleanly', async () => {
    const socket = new FakeSocket();
    const o = orchestrator as any;
    const shell = o.createShell(socket, '5f0000000000000000000015');

    await o.authenticateWebSocket(socket);
    await o.startStream(shell);
    expect(shell.serverStreamId).toBe(`${socket.id}-${shell.streamId}`);

    await o.waitForStartupPrompt(shell);
    expect(shell.flavor).toBe('powershell');

    const result = await o.executeCommand(shell, 'pwd');
    expect(result.success).toBe(true);
    expect(result.promptDetected).toBe(true);
    expect(result.output).toBe('Path\n----\nC:\\WINDOWS\\system32');

    // Every server frame was acked with {success:true}
    const serverFrames = STARTUP_FRAMES.length + PWD_ECHO_FRAMES.length + PWD_AFTER_ENTER_FRAMES.length;
    expect(socket.serverAcks).toHaveLength(serverFrames);
    expect(socket.serverAcks.every(a => a.success === true)).toBe(true);

    // Keystrokes: sent with ack, per character, HAR shape
    const keys = socket.sentWithAck.filter(s => s.event === 'stream-message').map(s => s.msg);
    expect(keys.map(k => k.payload.data.encodedBuffer)).toEqual(['cA==', 'dw==', 'ZA==', 'DQ==']);
    expect(keys[0]).toMatchObject({ payload: { type: 'data' }, streamId: shell.streamId });

    // stream-start carried the TOTP and terminal size
    const start = socket.sentWithAck.find(s => s.event === 'stream-start')!.msg;
    expect(start).toMatchObject({
      method: 'GzConsoleRemoteShell/startRemoteShell',
      payload: { endpointId: '5f0000000000000000000015', authCode: '141636', size: { cols: 112, rows: 39 } }
    });

    await o.terminateSession(shell);
    expect(socket.sentNoAck).toHaveLength(1);
    expect(socket.sentNoAck[0].msg).toMatchObject({
      payload: { type: 'streamStop', streamStop: { reason: 1 } },
      streamId: shell.streamId
    });
    expect(socket.disconnected).toBe(true);

    // Idempotent: a second terminate sends nothing
    await o.terminateSession(shell);
    expect(socket.sentNoAck).toHaveLength(1);
  });

  it('fails authentication when the ack does not report success', async () => {
    const socket = new FakeSocket();
    socket.timeout = () => ({ emitWithAck: async () => ({ jsonrpc: '2.0', result: { success: false } }) });
    await expect((orchestrator as any).authenticateWebSocket(socket)).rejects.toThrow(/rejected/);
  });
});

describe('RemoteSessionOrchestrator locking', () => {
  it('a stale holder cannot release a lock that was re-acquired after expiry', async () => {
    const o = new RemoteSessionOrchestrator({ getEndpointIdFromProtectedEntity: async (id: string) => id } as any) as any;
    try {
      const oldLock = { deviceId: 'ep1', sessionId: 'old', requestType: 'api', requestId: 'a', lockedAt: new Date(), expiresAt: new Date(Date.now() - 1), userId: 'default' };
      o.activeLocks.set('ep1', oldLock);
      o.forceExpireLock('ep1', oldLock);
      expect(o.activeLocks.has('ep1')).toBe(false);

      const newLock = { ...oldLock, sessionId: 'new', expiresAt: new Date(Date.now() + 60000) };
      o.activeLocks.set('ep1', newLock);

      await o.releaseSession('ep1', 'old');
      expect(o.activeLocks.get('ep1')?.sessionId).toBe('new');

      await o.releaseSession('ep1', 'new');
      expect(o.activeLocks.has('ep1')).toBe(false);
    } finally {
      await o.close();
    }
  });

  it('getSessionStatus does not expose the live socket', () => {
    const o = new RemoteSessionOrchestrator({} as any) as any;
    o.activeLocks.set('ep1', { deviceId: 'ep1', sessionId: 's', requestType: 'api', requestId: 'r', lockedAt: new Date(), expiresAt: new Date(Date.now() + 60000), userId: 'default', session: { socket: { connected: false, offAny() {}, removeAllListeners() {}, disconnect() {} } } });
    const status = o.getSessionStatus('ep1');
    expect(status.locked).toBe(true);
    expect(status.lockInfo.session).toBeUndefined();
    expect(() => JSON.stringify(status)).not.toThrow();
    return o.close();
  });
});

// ---------------------------------------------------------------------------
// File transfer protocol (console v15670 webcomponents): rpc-json validate*, remoteAccessUploadFinished /
// remoteAccessDownloadFinished stream frames, storage GET / POST with metadata
// ---------------------------------------------------------------------------

describe('RemoteSessionOrchestrator file transfer protocol (fake socket)', () => {
  const STORAGE_ID = '5f0000000000000000000011';
  const ARCHIVE = Buffer.concat([Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), Buffer.from('7z-body')]);

  class TransferSocket {
    id = 'P0gr-sj4Wydn-r3GAABz';
    connected = true;
    handlers = new Map<string, Handler[]>();
    anyHandlers: Handler[] = [];
    rpc: any[] = [];
    streamId = '';
    constructor(private readonly validate: Record<string, unknown>) {}
    on(event: string, h: Handler): this { this.handlers.set(event, [...(this.handlers.get(event) || []), h]); return this; }
    onAny(h: Handler): this { this.anyHandlers.push(h); return this; }
    offAny(): this { this.anyHandlers = []; return this; }
    removeAllListeners(): this { this.handlers.clear(); return this; }
    disconnect(): this { this.connected = false; return this; }
    emit(): this { return this; }
    timeout(): { emitWithAck: (event: string, msg: any) => Promise<any> } { return { emitWithAck: (e, m) => this.ack(e, m) }; }
    stream(payload: unknown, streamId = this.streamId): void {
      const frame = { streamId, payload };
      for (const h of this.handlers.get('stream-message') || []) h(frame, () => undefined);
    }
    private async ack(event: string, msg: any): Promise<any> {
      if (event === 'authenticate') return { jsonrpc: '2.0', id: msg.id, result: { success: true } };
      if (event === 'stream-start') {
        this.streamId = msg.streamId;
        setTimeout(() => this.stream({ type: 'data', data: { message: 'PS C:\\WINDOWS\\system32> ' } }), 5);
        return { success: true, streamId: `${this.id}-${msg.streamId}` };
      }
      if (event === 'rpc-json') {
        this.rpc.push(msg);
        return { jsonrpc: '2.0', id: msg.id, result: this.validate };
      }
      throw new Error(`unexpected ${event}`);
    }
  }

  const sockets: TransferSocket[] = [];
  const client = (onPrepare: (s: TransferSocket) => void, uploads: any[] = []) => ({
    getEndpointIdFromProtectedEntity: async (id: string) => id,
    getEndpointDetails: async () => ({ _id: 'pe1', name: 'H1', companyId: 'c1', features: { remoteAccess: true }, isManaged: true }),
    checkRemoteAccess: async () => ({ authorized: false }),
    getCentralizedStorageLimit: async () => 10_000_000,
    discoverWebSocketUrl: async () => 'https://wbs.example.test:443/',
    getSessionCookies: () => ({}),
    getBaseUrl: () => 'https://cloud.example.test',
    generateFreshTOTP: () => '141636',
    prepareRemoteDownload: jest.fn(async (_sid: string, _path: string, _pw: string) => { setTimeout(() => onPrepare(sockets[sockets.length - 1]), 10); return null; }),
    openRemoteAccessDownload: jest.fn(async () => Object.assign(Readable.from([ARCHIVE]), {
      statusCode: 200, headers: { 'content-length': String(ARCHIVE.length), 'content-disposition': 'attachment; filename="remote_shell_H1_1763300000.7z"' }
    })),
    uploadToRemoteAccessStorage: jest.fn(async (file: Buffer, name: string, metadata?: unknown) => {
      uploads.push({ file, name, metadata });
      setTimeout(() => onPrepare(sockets[sockets.length - 1]), 10);
      return { success: true, fileId: 'f1f1f1f1f1f1f1f1f1f1f1f1', url: '/storage/remoteAccess/f1', name };
    }),
  });

  beforeAll(() => {
    process.env.SHELL_KEYSTROKE_DELAY_MS = '0';
    process.env.SHELL_PROMPT_SETTLE_MS = '20';
    process.env.SHELL_DOWNLOAD_TIMEOUT_MS = '2000';
  });
  afterAll(() => {
    delete process.env.SHELL_KEYSTROKE_DELAY_MS;
    delete process.env.SHELL_PROMPT_SETTLE_MS;
    delete process.env.SHELL_DOWNLOAD_TIMEOUT_MS;
  });
  let quiet: jest.SpyInstance[];
  beforeEach(() => {
    sockets.length = 0;
    quiet = [jest.spyOn(console, 'log').mockImplementation(() => undefined), jest.spyOn(console, 'warn').mockImplementation(() => undefined), jest.spyOn(console, 'error').mockImplementation(() => undefined)];
  });
  afterEach(() => { quiet.forEach(s => s.mockRestore()); jest.restoreAllMocks(); });

  async function run(validate: Record<string, unknown>, c: ReturnType<typeof client>, op: any): Promise<any> {
    jest.spyOn(RemoteSessionOrchestrator.prototype as any, 'connectSocket').mockImplementation(async () => {
      const s = new TransferSocket(validate);
      sockets.push(s);
      return s;
    });
    const o = new RemoteSessionOrchestrator(c as any);
    try {
      const [r] = await o.executeOperations({ deviceId: '5f0000000000000000000015', requestType: 'queue', requestId: 'j1', operations: [op] });
      return r;
    } finally {
      await o.close();
    }
  }

  it('download: validateDownloadPath ok → prepare with password "" → remoteAccessUploadFinished success → GET files[0].id, archive kept as is', async () => {
    const c = client(s => s.stream({ type: 'remoteAccessUploadFinished', remoteAccessUploadFinished: {
      status: 'success', items: [{ errorCode: 0, pattern: 'C:\\x\\a.txt' }],
      centralizedStorage: { httpResponse: { body: { files: [{ id: STORAGE_ID }] } } } } }, `${s.id}-${s.streamId}`));
    const r = await run({ errorCode: 0 }, c, { type: 'download', data: { filePath: 'C:\\x\\a.txt' } });
    expect(r).toMatchObject({ success: true, storageId: STORAGE_ID, fileName: 'remote_shell_H1_1763300000.7z', contentType: 'application/x-7z-compressed' });
    expect((r.fileContent as Buffer).equals(ARCHIVE)).toBe(true);
    const s = sockets[0];
    expect(s.rpc[0]).toMatchObject({ jsonrpc: '2.0', method: 'gzConsoleRemoteShell/validateDownloadPath', params: { payload: { path: 'C:\\x\\a.txt', streamId: `${s.id}-${s.streamId}` } } });
    expect(c.prepareRemoteDownload).toHaveBeenCalledWith(`${s.id}-${s.streamId}`, 'C:\\x\\a.txt', '');
    expect(c.openRemoteAccessDownload).toHaveBeenCalledWith(STORAGE_ID);
  }, 15000);

  it('download: "gather items failed" with errorCode 2 → path missing, permanent', async () => {
    const c = client(s => s.stream({ type: 'remoteAccessUploadFinished', remoteAccessUploadFinished: { status: 'gather items failed', items: [{ errorCode: 2, pattern: 'C:\\x\\a.txt' }] } }));
    const r = await run({ errorCode: 0 }, c, { type: 'download', data: { filePath: 'C:\\x\\a.txt' } });
    expect(r).toMatchObject({ success: false, permanent: true });
    expect(r.error).toMatch(/^Path does not exist on endpoint: C:\\x\\a.txt \(.*errorCode 2/);
    expect(c.openRemoteAccessDownload).not.toHaveBeenCalled();
  }, 15000);

  it('download: validateDownloadPath errorCode 2 → path missing before anything is packed', async () => {
    const c = client(() => undefined);
    const r = await run({ errorCode: 2 }, c, { type: 'download', data: { filePath: 'C:\\x\\a.txt' } });
    expect(r).toMatchObject({ success: false, permanent: true });
    expect(r.error).toBe('Path does not exist on endpoint: C:\\x\\a.txt (validateDownloadPath errorCode 2)');
    expect(c.prepareRemoteDownload).not.toHaveBeenCalled();
  }, 15000);

  it('upload: validateUploadPath → POST with metadata {streamId, path} → remoteAccessDownloadFinished all 0 = delivered', async () => {
    const uploads: any[] = [];
    const c = client(s => s.stream({ type: 'remoteAccessDownloadFinished', remoteAccessDownloadFinished: { items: [{ errorCode: 0, to: 'C:\\Temp\\tool.exe' }] } }), uploads);
    const r = await run({ valid: true, errorCode: 0 }, c, { type: 'upload', data: { file: Buffer.from('MZ'), fileName: 'tool.exe', destinationPath: 'C:\\Temp' } });
    const s = sockets[0];
    expect(s.rpc[0]).toMatchObject({ method: 'gzConsoleRemoteShell/validateUploadPath', params: { payload: { path: 'C:\\Temp', streamId: `${s.id}-${s.streamId}` } } });
    expect(uploads[0]).toMatchObject({ name: 'tool.exe', metadata: { streamId: `${s.id}-${s.streamId}`, path: 'C:\\Temp' } });
    expect(r).toMatchObject({ success: true, status: 'delivered', endpointDelivered: true, deliveredTo: ['C:\\Temp\\tool.exe'] });
  }, 15000);

  it('upload: an existing file (183) fails permanently', async () => {
    const c = client(s => s.stream({ type: 'remoteAccessDownloadFinished', remoteAccessDownloadFinished: { items: [{ errorCode: 183, to: 'C:\\Temp\\tool.exe' }] } }));
    const r = await run({ valid: true, errorCode: 0 }, c, { type: 'upload', data: { file: Buffer.from('MZ'), fileName: 'tool.exe', destinationPath: 'C:\\Temp' } });
    expect(r).toMatchObject({ success: false, permanent: true });
    expect(r.error).toMatch(/already exists \(errorCode 183\)/);
  }, 15000);

  it('a server streamError closes the shell with the reason recorded', () => {
    const o = new RemoteSessionOrchestrator({} as any) as any;
    const shell = { streamId: 'a', serverStreamId: 'b', buffer: '', base: 0, watchers: new Set(), closed: false } as any;
    o.onStreamMessage(shell, { streamId: 'a', payload: { type: 'streamError', streamError: { code: 7 } } });
    expect(shell.closed).toBe(true);
    expect(shell.closeReason).toMatch(/^server sent streamError/);
    return o.close();
  });
});
