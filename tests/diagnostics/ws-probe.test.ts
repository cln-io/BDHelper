/**
 * runWsProbe against a fake Socket.IO socket that behaves like the HAR (acks only, acked stream-messages).
 */
import { runWsProbe, stripAnsi } from '../../src/diagnostics/ws-probe.js';
import type { IoFactory } from '../../src/diagnostics/ws-probe.js';

type Fn = (...a: any[]) => void;

class FakeSocket {
  id = 'SID123';
  private handlers = new Map<string, Fn[]>();
  private onceHandlers = new Map<string, Fn[]>();
  private anyIn: Fn[] = [];
  private anyOut: Fn[] = [];
  private openFns: Fn[] = [];
  serverAcks: unknown[] = [];
  emitted: Array<{ ev: string; payload: any }> = [];
  typed = '';
  constructor(
    public url: string,
    public opts: any,
    private behaviour: { authOk?: boolean; silent?: boolean } = {}
  ) {}
  io = { on: (ev: string, fn: Fn) => ev === 'open' && this.openFns.push(fn), engine: { id: 'ENG', transport: { name: 'websocket' }, on: () => undefined } };
  on(ev: string, fn: Fn) {
    this.handlers.set(ev, [...(this.handlers.get(ev) ?? []), fn]);
    return this;
  }
  once(ev: string, fn: Fn) {
    this.onceHandlers.set(ev, [...(this.onceHandlers.get(ev) ?? []), fn]);
    return this;
  }
  onAny(fn: Fn) {
    this.anyIn.push(fn);
    return this;
  }
  onAnyOutgoing(fn: Fn) {
    this.anyOut.push(fn);
    return this;
  }
  private fire(ev: string, ...args: any[]) {
    if (!['connect', 'disconnect', 'connect_error'].includes(ev)) this.anyIn.forEach((f) => f(ev, ...args));
    (this.handlers.get(ev) ?? []).forEach((f) => f(...args));
    const once = this.onceHandlers.get(ev) ?? [];
    this.onceHandlers.delete(ev);
    once.forEach((f) => f(...args));
  }
  private serverMessage(text: string) {
    this.fire('stream-message', { streamId: 'x', payload: { id: 'm', type: 'data', data: { message: text } } }, (v: unknown) => this.serverAcks.push(v));
  }
  connect() {
    setTimeout(() => {
      this.openFns.forEach((f) => f());
      this.fire('connect');
    }, 5);
    return this;
  }
  timeout(_ms: number) {
    return {
      emitWithAck: async (ev: string, payload: any) => {
        this.anyOut.forEach((f) => f(ev, payload));
        this.emitted.push({ ev, payload });
        if (ev === 'authenticate') {
          this.fire('rate-limit', { maxBytesPending: 1024000 });
          if (this.behaviour.authOk === false) throw new Error('operation has timed out');
          return { jsonrpc: '2.0', id: payload.id, result: { success: true } };
        }
        if (ev === 'stream-start') {
          if (!this.behaviour.silent) setTimeout(() => this.serverMessage('\u001b[?25lPS C:\\WINDOWS\\system32>\u001b[0K '), 20);
          return { success: true, streamId: `${this.id}-${payload.streamId}` };
        }
        if (ev === 'stream-message') {
          const ch = Buffer.from(payload.payload.data.encodedBuffer, 'base64').toString();
          this.typed += ch;
          if (ch.endsWith('\r')) setTimeout(() => this.serverMessage('\r\nC:\\WINDOWS\\system32\r\n\r\nPS C:\\WINDOWS\\system32> '), 30);
          return { success: true };
        }
        throw new Error('unexpected');
      },
    };
  }
  emit(ev: string, payload: any) {
    this.anyOut.forEach((f) => f(ev, payload));
    this.emitted.push({ ev, payload });
    return this;
  }
  disconnect() {
    this.fire('disconnect', 'io client disconnect');
    return this;
  }
}

function factory(behaviour: { authOk?: boolean; silent?: boolean } = {}) {
  const made: FakeSocket[] = [];
  const f: IoFactory = (url, opts) => {
    const s = new FakeSocket(url, opts, behaviour);
    made.push(s);
    return s as any;
  };
  return { f, made };
}

const base = {
  microservicesUrl: 'https://wbs.example.test:443/',
  consoleBaseUrl: 'https://console.example.test',
  cookies: { lang: 'en_US', PHPSESSID: 'sess', deviceId: 'dev' },
  authCode: () => '123456',
};

describe('runWsProbe', () => {
  it('connects like the browser (path, websocket-only, cookies, Origin)', async () => {
    const { f, made } = factory();
    const r = await runWsProbe({ ...base, startShell: false, ioFactory: f });
    const s = made[0];
    expect(s.url).toBe('https://wbs.example.test');
    expect(s.opts.path).toBe('/services-v2/');
    expect(s.opts.transports).toEqual(['websocket']);
    expect(s.opts.extraHeaders.Cookie).toBe('lang=en_US; PHPSESSID=sess; deviceId=dev');
    expect(s.opts.extraHeaders.Origin).toBe('https://console.example.test');
    expect(r.ok).toBe(true);
    expect(r.authenticate?.ok).toBe(true);
    expect(r.rateLimit).toEqual({ maxBytesPending: 1024000 });
    expect(r.streamStart).toBeNull();
  });

  it('cookieMode=phpsessid forwards only PHPSESSID', async () => {
    const { f, made } = factory();
    await runWsProbe({ ...base, startShell: false, cookieMode: 'phpsessid', ioFactory: f });
    expect(made[0].opts.extraHeaders.Cookie).toBe('PHPSESSID=sess');
  });

  it('starts a stream, acks every stream-message, and stops with reason 1', async () => {
    const { f, made } = factory();
    const r = await runWsProbe({ ...base, startShell: true, endpointId: 'ep1', collectMs: 500, ioFactory: f });
    expect(r.ok).toBe(true);
    expect(r.streamStart?.ok).toBe(true);
    expect(r.streamStart?.combinedStreamIdMatches).toBe(true);
    expect(r.messages.count).toBe(1);
    expect(r.messages.ackedByUs).toBe(1);
    expect(made[0].serverAcks).toEqual([{ success: true }]);
    expect(r.messages.promptSeen).toBe(true);
    expect(r.eventsIn).toMatchObject({ 'rate-limit': 1, 'stream-message': 1 });
    const stop = made[0].emitted.find((e) => e.payload?.payload?.type === 'streamStop');
    expect(stop?.payload.payload.streamStop).toEqual({ reason: 1 });
  });

  it('types a command one char per frame after the prompt and returns its output', async () => {
    const { f, made } = factory();
    const r = await runWsProbe({ ...base, startShell: true, endpointId: 'ep1', command: 'pwd', collectMs: 2000, ioFactory: f });
    expect(made[0].typed).toBe('pwd\r');
    expect(r.command?.chunks).toBe(4);
    expect(r.command?.keystrokeAcks.ok).toBe(4);
    expect(r.command?.promptReturned).toBe(true);
    expect(r.command?.outputText).toContain('C:\\WINDOWS\\system32');
  });

  it('reports a missing authenticate ack as failure', async () => {
    const { f } = factory({ authOk: false });
    const r = await runWsProbe({ ...base, startShell: true, endpointId: 'ep1', ioFactory: f });
    expect(r.ok).toBe(false);
    expect(r.authenticate?.error).toMatch(/timed out/);
    expect(r.streamStart).toBeNull();
    expect(r.verdict.join(' ')).toMatch(/authenticate ack missing/);
  });

  it('stripAnsi removes CSI and OSC sequences', () => {
    expect(stripAnsi('\u001b]0;Admin\u0007\u001b[?25lPS C:\\>\u001b[0K')).toBe('PS C:\\>');
  });
});
