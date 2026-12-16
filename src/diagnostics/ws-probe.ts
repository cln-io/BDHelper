/**
 * Socket.IO probe of the remote-shell channel, replaying the browser's frames from
 * remote_shell_via_chrome.ndjson #0 and recording every frame/event/ack it sees.
 *
 * Key facts it tests (see MASTER-REPORT A1/A2): `authenticate` and `stream-start` are answered
 * ONLY as Socket.IO acks (430/431), and every incoming `stream-message` carries an ack id that
 * the browser answers with {success:true}.
 */
import { randomUUID } from 'crypto';
import { io as ioDefault, ManagerOptions, Socket, SocketOptions } from 'socket.io-client';
import {
  buildKeystroke,
  buildStreamStart,
  buildStreamStop,
  buildWsAuthenticate,
  commandToChunks,
  HAR_TERMINAL_SIZE,
  resolveWsUrls,
  WS_PATH,
} from './payloads.js';
import { BROWSER_UA } from './transport.js';

export type CookieMode = 'all' | 'none' | 'phpsessid';
export type IoFactory = (url: string, opts: Partial<ManagerOptions & SocketOptions>) => Socket;

export interface WsProbeOptions {
  microservicesUrl: string;
  consoleBaseUrl: string;
  cookies: Record<string, string>;
  /** The session's csrfToken: sent as params.csrfToken in the authenticate frame (current console versions require it). */
  csrfToken?: string | null;
  cookieMode?: CookieMode;
  endpointId?: string;
  startShell: boolean;
  /** Returns a fresh TOTP (called right before stream-start). */
  authCode?: () => string | null;
  /** How long to collect stream-messages after the stream-start ack (or after Enter, with a command). */
  collectMs?: number;
  command?: string;
  oneFrame?: boolean;
  hardCapMs?: number;
  tlsVerify?: boolean;
  size?: { cols: number; rows: number };
  ioFactory?: IoFactory;
}

interface FrameLog {
  t: number;
  dir: 'send' | 'recv';
  frame: string;
}

export interface WsProbeReport {
  ok: boolean;
  verdict: string[];
  url: { base: string; path: string; wss: string };
  cookieMode: CookieMode;
  cookieNamesSent: string[];
  tlsVerify: boolean;
  connect: { ok: boolean; ms: number; socketId?: string; engineId?: string; transport?: string; error?: unknown };
  authenticate: { sent: unknown; ok: boolean; ms: number; ack?: unknown; error?: string } | null;
  rateLimit: unknown;
  streamStart: { sent: unknown; ok: boolean; ms: number; ack?: unknown; clientStreamId: string; combinedStreamIdMatches?: boolean; error?: string } | null;
  messages: {
    count: number;
    bytes: number;
    payloadTypes: Record<string, number>;
    firstAfterAckMs?: number;
    firstText?: string;
    promptSeen: boolean;
    promptAfterAckMs?: number;
    ackedByUs: number;
    withoutAckCallback: number;
  };
  command?: {
    command: string;
    oneFrame: boolean;
    chunks: number;
    keystrokeAcks: { ok: number; failed: number; first?: unknown; firstError?: string };
    outputText: string;
    outputRawPreview: string;
    promptReturned: boolean;
  };
  stop: { sent: unknown } | null;
  eventsIn: Record<string, number>;
  eventsOut: Record<string, number>;
  frames: FrameLog[];
  framesDropped: number;
  disconnectReason?: string;
  /** The server's `error` event payload, when it emits one (e.g. GravityZoneNxError "Authentication failed", code 23). */
  serverError?: { name?: string; message?: string; code?: number | string; data?: unknown } | null;
  totalMs: number;
}

const ESC = '\u001b';
const BEL = '\u0007';
const ANSI_RE = new RegExp(`${ESC}\\[[0-9;?]*[ -/]*[@-~]|${ESC}\\][^${BEL}]*${BEL}|${ESC}[@-Z\\\\-_]`, 'g');
const PROMPT_RE = /(PS [^\n>]*>|[$#]) ?$/;

export function stripAnsi(s: string): string {
  return s.replace(ANSI_RE, '');
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, Math.max(0, ms)));
}

function errInfo(e: unknown): Record<string, unknown> {
  if (e instanceof Error) {
    const x = e as Error & { description?: unknown; context?: unknown; type?: unknown; data?: unknown };
    const desc = x.description;
    return {
      name: x.name,
      message: x.message,
      ...(x.type !== undefined ? { type: x.type } : {}),
      ...(desc !== undefined ? { description: desc instanceof Error ? desc.message : typeof desc === 'object' ? JSON.stringify(desc).slice(0, 300) : String(desc) } : {}),
      ...(x.data !== undefined ? { data: x.data } : {}),
    };
  }
  return { message: String(e) };
}

const ENGINE_CODES: Record<string, string> = { open: '0', close: '1', ping: '2', pong: '3', message: '4', upgrade: '5', noop: '6' };

export async function runWsProbe(o: WsProbeOptions): Promise<WsProbeReport> {
  const t0 = Date.now();
  const hardCap = Math.min(o.hardCapMs ?? 20000, 20000);
  const deadline = t0 + hardCap;
  const remaining = (): number => Math.max(0, deadline - Date.now());
  const cookieMode: CookieMode = o.cookieMode ?? 'all';
  const urls = resolveWsUrls(o.microservicesUrl);
  const cookiePairs = Object.entries(o.cookies).filter(([k]) => cookieMode === 'all' || (cookieMode === 'phpsessid' && k === 'PHPSESSID'));
  const cookieHeader = cookiePairs.map(([k, v]) => `${k}=${v}`).join('; ');
  const tlsVerify = o.tlsVerify ?? true;
  const clientStreamId = randomUUID();

  const report: WsProbeReport = {
    ok: false,
    verdict: [],
    url: { base: urls.base, path: WS_PATH, wss: urls.wss },
    cookieMode,
    cookieNamesSent: cookiePairs.map(([k]) => k),
    tlsVerify,
    connect: { ok: false, ms: 0 },
    authenticate: null,
    rateLimit: null,
    streamStart: null,
    messages: { count: 0, bytes: 0, payloadTypes: {}, promptSeen: false, ackedByUs: 0, withoutAckCallback: 0 },
    stop: null,
    eventsIn: {},
    eventsOut: {},
    frames: [],
    framesDropped: 0,
    totalMs: 0,
  };

  const MAX_FRAMES = 250;
  const logFrame = (dir: 'send' | 'recv', frame: string): void => {
    if (report.frames.length >= MAX_FRAMES) {
      report.framesDropped++;
      return;
    }
    const safe = o.csrfToken ? frame.split(o.csrfToken).join('<csrfToken>') : frame;
    report.frames.push({ t: Date.now() - t0, dir, frame: safe.length > 300 ? `${safe.slice(0, 300)}…(+${safe.length - 300})` : safe });
  };

  const extraHeaders: Record<string, string> = { Origin: o.consoleBaseUrl, 'User-Agent': BROWSER_UA };
  if (cookieHeader) extraHeaders.Cookie = cookieHeader;

  const factory: IoFactory = o.ioFactory ?? (ioDefault as unknown as IoFactory);
  const socket = factory(urls.base, {
    path: WS_PATH,
    transports: ['websocket'],
    upgrade: false,
    reconnection: false,
    forceNew: true,
    autoConnect: false,
    timeout: 10000,
    extraHeaders,
    rejectUnauthorized: tlsVerify,
  } as Partial<ManagerOptions & SocketOptions>);

  // Raw engine.io frames (registered before connect() so the CONNECT "40" is captured).
  const mgr = (socket as unknown as { io?: { on?: (ev: string, fn: (...a: unknown[]) => void) => void; engine?: unknown } }).io;
  mgr?.on?.('open', () => {
    const eng = mgr.engine as { on?: (ev: string, fn: (p: { type: string; data?: unknown }) => void) => void; id?: string; transport?: { name?: string } } | undefined;
    report.connect.engineId = eng?.id;
    report.connect.transport = eng?.transport?.name;
    const fmt = (p: { type: string; data?: unknown }): string => `${ENGINE_CODES[p.type] ?? p.type}${typeof p.data === 'string' ? p.data : p.data === undefined ? '' : `<binary>`}`;
    eng?.on?.('packet', (p) => logFrame('recv', fmt(p)));
    eng?.on?.('packetCreate', (p) => logFrame('send', fmt(p)));
  });

  socket.onAny((event: string, ...args: unknown[]) => {
    report.eventsIn[event] = (report.eventsIn[event] ?? 0) + 1;
    if (event === 'rate-limit') report.rateLimit = args[0];
    if (event === 'error' && !report.serverError) {
      const e = (args[0] ?? null) as { name?: string; message?: string; code?: number | string; data?: unknown } | null;
      report.serverError = e && typeof e === 'object' ? { name: e.name, message: e.message, code: e.code, data: e.data } : { message: String(args[0]) };
    }
  });
  socket.onAnyOutgoing((event: string) => {
    report.eventsOut[event] = (report.eventsOut[event] ?? 0) + 1;
  });
  socket.on('disconnect', (reason: string) => {
    report.disconnectReason = reason;
  });

  // Output buffer fed by ONE permanent listener that acks every frame like the browser.
  let output = '';
  let ackAt = 0;
  socket.on('stream-message', (m: unknown, ack?: (v: unknown) => void) => {
    if (typeof ack === 'function') {
      ack({ success: true });
      report.messages.ackedByUs++;
    } else {
      report.messages.withoutAckCallback++;
    }
    const msg = m as { payload?: { type?: string; data?: { message?: unknown } } } | undefined;
    const type = msg?.payload?.type ?? 'unknown';
    report.messages.payloadTypes[type] = (report.messages.payloadTypes[type] ?? 0) + 1;
    report.messages.count++;
    const text = typeof msg?.payload?.data?.message === 'string' ? (msg.payload.data.message as string) : '';
    report.messages.bytes += Buffer.byteLength(text);
    if (report.messages.count === 1 && ackAt) report.messages.firstAfterAckMs = Date.now() - ackAt;
    output += text;
    if (!report.messages.promptSeen && PROMPT_RE.test(stripAnsi(output).trimEnd() + ' ')) {
      report.messages.promptSeen = true;
      if (ackAt) report.messages.promptAfterAckMs = Date.now() - ackAt;
    }
  });

  const finish = (): WsProbeReport => {
    clearTimeout(watchdog);
    report.messages.firstText = stripAnsi(output).slice(0, 300);
    report.totalMs = Date.now() - t0;
    const v = report.verdict;
    if (!report.connect.ok) v.push('connect failed: WS upgrade/handshake rejected (check cookies, Origin, TLS, network to wbs host)');
    if (report.authenticate && !report.authenticate.ok) {
      v.push(report.serverError
        ? `authenticate rejected by the server: ${report.serverError.message ?? 'error'}${report.serverError.code !== undefined ? ` (code ${report.serverError.code})` : ''}`
        : 'authenticate ack missing or not success: the WS is not authenticated by the forwarded cookies');
    }
    if (report.streamStart && !report.streamStart.ok) v.push('stream-start ack missing or not success (bad endpointId, endpoint offline, or authCode rejected)');
    if (report.streamStart?.ok && report.messages.count === 0) v.push('stream started but no stream-message arrived within the collect window');
    if (report.messages.withoutAckCallback > 0) v.push('some stream-messages arrived without an ack callback (unexpected vs HAR)');
    report.ok =
      report.connect.ok &&
      Boolean(report.authenticate?.ok) &&
      (!o.startShell || (Boolean(report.streamStart?.ok) && report.messages.count > 0));
    if (report.ok) v.push('matches HAR: acks 430/431 received' + (o.startShell ? ', stream-messages flowing and acked' : ''));
    return report;
  };

  // Watchdog: whatever is pending at hardCap + 1 s is aborted by disconnecting (pending acks then reject).
  const watchdog = setTimeout(() => {
    report.verdict.push(`hard cap ${hardCap} ms reached; socket force-closed`);
    socket.disconnect();
  }, hardCap + 1000);

  // 1. connect
  const tc = Date.now();
  try {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('connect timeout (10 s)')), Math.min(10000, remaining()));
      socket.once('connect', () => {
        clearTimeout(timer);
        resolve();
      });
      socket.once('connect_error', (e: Error) => {
        clearTimeout(timer);
        reject(e);
      });
      socket.connect();
    });
    report.connect.ok = true;
    report.connect.socketId = socket.id;
  } catch (e) {
    report.connect.error = errInfo(e);
    report.connect.ms = Date.now() - tc;
    socket.disconnect();
    return finish();
  }
  report.connect.ms = Date.now() - tc;

  try {
    // 2. authenticate (ack-based)
    const authPayload = buildWsAuthenticate(randomUUID(), o.csrfToken);
    const ta = Date.now();
    // The report never carries the token itself
    report.authenticate = { sent: o.csrfToken ? { ...authPayload, params: { csrfToken: '<csrfToken>' } } : authPayload, ok: false, ms: 0 };
    try {
      const ack = await socket.timeout(Math.min(10000, remaining())).emitWithAck('authenticate', authPayload);
      report.authenticate.ack = ack;
      const a = ack as { result?: { success?: unknown } } | undefined;
      report.authenticate.ok = a?.result?.success === true;
    } catch (e) {
      report.authenticate.error = e instanceof Error ? e.message : String(e);
    }
    report.authenticate.ms = Date.now() - ta;

    // 3. stream-start (optional)
    if (o.startShell && o.endpointId && report.authenticate.ok) {
      const code = o.authCode ? o.authCode() : null;
      const startPayload = buildStreamStart(o.endpointId, code ?? '', clientStreamId, o.size ?? HAR_TERMINAL_SIZE);
      const ts = Date.now();
      report.streamStart = { sent: startPayload, ok: false, ms: 0, clientStreamId };
      if (!code) {
        report.streamStart.error = 'no TOTP available (client.generateCurrentTOTP missing or MFA seed unset)';
      } else {
        try {
          const ack = await socket.timeout(Math.min(15000, remaining())).emitWithAck('stream-start', startPayload);
          ackAt = Date.now();
          report.streamStart.ack = ack;
          const a = ack as { success?: unknown; streamId?: unknown } | undefined;
          report.streamStart.ok = a?.success === true;
          if (typeof a?.streamId === 'string') report.streamStart.combinedStreamIdMatches = a.streamId === `${socket.id}-${clientStreamId}`;
        } catch (e) {
          report.streamStart.error = e instanceof Error ? e.message : String(e);
        }
      }
      report.streamStart.ms = Date.now() - ts;

      if (report.streamStart.ok) {
        const collectMs = Math.max(500, o.collectMs ?? 3000);
        if (o.command) {
          // Wait for the startup prompt (HAR: 0.17-2.2 s after the ack) before typing.
          const promptDeadline = Date.now() + Math.min(6000, remaining());
          while (!report.messages.promptSeen && Date.now() < promptDeadline) await sleep(100);
          const offset = output.length;
          const chunks = commandToChunks(o.command, o.oneFrame ?? false);
          const cmdReport: NonNullable<WsProbeReport['command']> = {
            command: o.command,
            oneFrame: o.oneFrame ?? false,
            chunks: chunks.length,
            keystrokeAcks: { ok: 0, failed: 0 },
            outputText: '',
            outputRawPreview: '',
            promptReturned: false,
          };
          report.command = cmdReport;
          for (const ch of chunks) {
            if (remaining() < 500) break;
            try {
              const ack = await socket.timeout(Math.min(5000, remaining())).emitWithAck('stream-message', buildKeystroke(ch, clientStreamId, randomUUID()));
              cmdReport.keystrokeAcks.ok++;
              if (cmdReport.keystrokeAcks.first === undefined) cmdReport.keystrokeAcks.first = ack;
            } catch (e) {
              cmdReport.keystrokeAcks.failed++;
              if (!cmdReport.keystrokeAcks.firstError) cmdReport.keystrokeAcks.firstError = e instanceof Error ? e.message : String(e);
            }
          }
          // Collect until the prompt comes back after some output, or the window ends.
          const until = Date.now() + Math.min(collectMs, remaining());
          while (Date.now() < until) {
            const after = stripAnsi(output.slice(offset));
            const lines = after.split(/\r?\n/).filter((l) => l.trim() !== '');
            if (lines.length >= 2 && PROMPT_RE.test(lines[lines.length - 1].trimEnd() + ' ')) {
              cmdReport.promptReturned = true;
              await sleep(Math.min(300, remaining()));
              break;
            }
            await sleep(100);
          }
          const raw = output.slice(offset);
          cmdReport.outputText = stripAnsi(raw).replace(/\r/g, '').slice(0, 16000);
          cmdReport.outputRawPreview = JSON.stringify(raw.slice(0, 600));
        } else {
          await sleep(Math.min(collectMs, remaining()));
        }
      }

      // 4. stop (no ack, no reply in the HAR). Also sent after a failed/timed-out start, in case the server opened it anyway.
      if (code) {
        const stop = buildStreamStop(clientStreamId, randomUUID());
        socket.emit('stream-message', stop);
        report.stop = { sent: stop };
        await sleep(Math.min(300, remaining()));
      }
    } else if (o.startShell && !o.endpointId) {
      report.verdict.push('stream-start skipped: no endpointId');
    }
  } finally {
    socket.disconnect();
  }
  return finish();
}
