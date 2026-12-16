/**
 * Remote-shell readiness gate.
 *
 * File retrieval and upload ride the console's Socket.IO remote shell
 * (wss://<microservices host>/services-v2/). A console login can succeed while the
 * socket service still refuses the session (live: `error` event "Authentication
 * failed", code 23, then a server disconnect), in which case every queued job can
 * only fail. This gate runs a cheap connect + `authenticate` probe (no shell) with the
 * shared session's cookies after each login and on a timer, keeps the last result,
 * and lets the queue routes / dashboard refuse new jobs (HTTP 503
 * `remote_shell_unavailable`) and the workers pause while the socket is unusable.
 *
 * REMOTE_SHELL_GATE=false disables the refusal (the probe still runs for the status
 * pages); REMOTE_SHELL_RECHECK_MIN (default 10) is the re-check interval.
 */
import { runWsProbe, type WsProbeReport } from '../diagnostics/ws-probe.js';
import { Redactor, environmentSecrets } from '../diagnostics/redact.js';
import { describeCookiesSent, loginLogVerbose } from '../client/login-log.js';

export type RemoteShellReason = 'ok' | 'not-logged-in' | 'no-ws-url' | 'connect-failed' | 'auth-rejected' | 'unknown';

export interface RemoteShellReadiness {
  ok: boolean;
  checkedAt: string;
  host: string | null;
  connectMs: number | null;
  reason: RemoteShellReason;
  /** One line for humans ("Authentication failed (code 23)"). */
  error: string | null;
  serverError: { message?: string; code?: number | string } | null;
  /** Milliseconds the probe took. */
  durationMs: number;
}

export interface RemoteShellGateClient {
  isAuthenticated(): boolean;
  getSessionCookies(): Record<string, string>;
  getSessionInfo?(): { csrfToken: string | null };
  getBaseUrl(): string;
  discoverWebSocketUrl(): Promise<string>;
}

export interface RemoteShellGateOptions {
  client: RemoteShellGateClient;
  /** Enforce the gate (refuse jobs while not ok). Default true. */
  enforce?: boolean;
  recheckMs?: number;
  tlsVerify?: boolean;
  probe?: typeof runWsProbe;
  now?: () => number;
  log?: (line: string) => void;
  /** Print the probe's frames, server error and disconnect reason on every state change (default: LOGIN_LOG != quiet). */
  verbose?: boolean;
  /** Pending file/upload jobs the gate holds back or releases (printed on every state change). */
  pendingJobs?: () => Promise<number>;
}

/**
 * The probe as the /setup/ page shows it, for the docker console: cookies by fingerprint, connect / authenticate,
 * the server `error` event, the disconnect reason and the engine.io frames (300 chars each, 40 max). Every line is
 * passed through a Redactor holding the cookie values, so a value echoed in a frame cannot reach the log.
 */
export function probeReportLines(report: WsProbeReport, cookies: Record<string, string>, host: string | null): string[] {
  const redactor = new Redactor(environmentSecrets());
  redactor.addCookies(cookies);
  // Structural pass (csrfToken / password / cookie / authCode / TOTP-looking `code` keys) before any value is printed
  const safe = (v: unknown): string => JSON.stringify(redactor.redact(v ?? null)).slice(0, 300);
  const safeFrame = (frame: string): string => {
    const m = /^(\d+)([[{][\s\S]*)$/.exec(frame);
    if (!m) return frame;
    try { return `${m[1]}${JSON.stringify(redactor.redact(JSON.parse(m[2])))}`; } catch { return frame; }
  };
  const sent = report.cookieNamesSent.map(n => [n, cookies[n] ?? ''] as [string, string]);
  const auth = report.authenticate;
  const lines = [
    `[REMOTE-SHELL] probe wss://${host ?? '?'}${report.url.path} · cookies sent: ${describeCookiesSent(sent)} · connect ${report.connect.ok ? 'ok' : 'FAILED'} ${report.connect.ms} ms${report.connect.transport ? ` (${report.connect.transport})` : ''}${report.connect.error ? ` ${safe(report.connect.error)}` : ''}`,
    `[REMOTE-SHELL]   authenticate: ${auth ? `${auth.ok ? 'ack' : 'no ack'} ${auth.ms} ms${auth.error ? ` (${auth.error})` : ''}${auth.ack !== undefined ? ` ack ${safe(auth.ack)}` : ''}` : 'not sent'}`,
    `[REMOTE-SHELL]   server error event: ${report.serverError ? safe(report.serverError) : 'none'}`,
    `[REMOTE-SHELL]   disconnect reason: ${report.disconnectReason ?? 'none'} · events in: ${Object.keys(report.eventsIn).length ? JSON.stringify(report.eventsIn) : 'none'} · ${report.totalMs} ms total`,
    ...(report.verdict.length ? [`[REMOTE-SHELL]   verdict: ${report.verdict.join(' | ')}`] : []),
    `[REMOTE-SHELL]   frames (${report.frames.length}${report.framesDropped ? ` + ${report.framesDropped} dropped` : ''}):`,
    ...report.frames.slice(0, 40).map(f => `[REMOTE-SHELL]   ${String(f.t).padStart(6)} ms ${f.dir === 'send' ? '>' : '<'} ${(() => { const t = safeFrame(f.frame); return t.length > 300 ? `${t.slice(0, 300)}…` : t; })()}`),
    ...(report.frames.length > 40 ? [`[REMOTE-SHELL]   … ${report.frames.length - 40} more frame(s)`] : [])
  ];
  return lines.map(l => redactor.redactString(l));
}

export class RemoteShellUnavailableError extends Error {
  readonly status = 503;
  readonly code = 'remote_shell_unavailable';
  constructor(readonly readiness: RemoteShellReadiness) {
    super(describe(readiness));
  }
}

export function describe(r: RemoteShellReadiness): string {
  switch (r.reason) {
    case 'ok': return `Remote shell ready (${r.host ?? 'websocket'}, connect ${r.connectMs ?? '?'} ms)`;
    case 'not-logged-in': return 'Remote shell unavailable: no console session (login first)';
    case 'no-ws-url': return `Remote shell unavailable: no WebSocket URL (${r.error ?? 'getProductInfo.microservicesUrl missing; set BITDEFENDER_WS_URL'})`;
    case 'connect-failed': return `Remote shell unavailable: cannot connect to ${r.host ?? 'the websocket host'} (${r.error ?? 'connect failed'})`;
    case 'auth-rejected': return `Remote shell unavailable: the websocket service rejected the session (${r.error ?? 'authenticate rejected'}). The console login works but the socket service does not accept this session.`;
    default: return `Remote shell unavailable: ${r.error ?? 'unknown error'}`;
  }
}

const RECHECK_HINT = 'then re-probe with POST /api/queue/remote-shell/check (or wait for the next automatic check) and retry the request';

/** What the operator should do for a failed probe (null when ready). */
export function operatorAction(r: RemoteShellReadiness | null): string | null {
  if (!r) return 'Run the first probe with POST /api/queue/remote-shell/check, then retry the request.';
  switch (r.reason) {
    case 'ok': return null;
    case 'not-logged-in': return `Check the console login on the Status page (POST /api/auth logs in again), ${RECHECK_HINT}.`;
    case 'no-ws-url': return `Set BITDEFENDER_WS_URL or check that getProductInfo returns a microservicesUrl, ${RECHECK_HINT}.`;
    case 'connect-failed': return `Check that this service can reach ${r.host ?? 'the websocket host'} (firewall, proxy, TLS; network check on the Status page), ${RECHECK_HINT}.`;
    case 'auth-rejected': return `Log in again (POST /api/auth) so the websocket service gets a fresh session and check the [REMOTE-SHELL] probe lines in the service log, ${RECHECK_HINT}.`;
    default: return `See the [REMOTE-SHELL] lines in the service log, ${RECHECK_HINT}.`;
  }
}

export interface RemoteShellUnavailableBody {
  error: string;
  code: 'remote_shell_unavailable';
  remoteShell: RemoteShellReadiness | null;
  action: string | null;
  statusPage: string;
}

/** The 503 body shared by /api and /dashboard/api: why (error), the probe (remoteShell) and what to do (action). */
export function unavailableBody(message: string, readiness: RemoteShellReadiness | null): RemoteShellUnavailableBody {
  return { error: message, code: 'remote_shell_unavailable', remoteShell: readiness, action: operatorAction(readiness), statusPage: '/dashboard/status' };
}

/** Duck-typed (the dashboard port may wrap or re-create the error): a RemoteShellUnavailableError-shaped value. */
export function isRemoteShellUnavailable(e: unknown): e is { status: 503; code: 'remote_shell_unavailable'; message?: string; readiness?: RemoteShellReadiness | null } {
  const g = e as { status?: unknown; code?: unknown } | null;
  return !!g && typeof g === 'object' && g.status === 503 && g.code === 'remote_shell_unavailable';
}

/** One redacted console line per refused request (default log level). */
export function logUnavailable(where: string, body: RemoteShellUnavailableBody): void {
  const r = body.remoteShell;
  const line = `⛔ [REMOTE-SHELL] ${where} refused (503 remote_shell_unavailable): ${body.error}`
    + (r ? ` · reason=${r.reason} · checked ${r.checkedAt}` : ' · no probe result')
    + (body.action ? ` · action: ${body.action}` : '');
  try {
    console.warn(new Redactor(environmentSecrets()).redactString(line));
  } catch {
    console.warn(`⛔ [REMOTE-SHELL] ${where} refused (503 remote_shell_unavailable)`);
  }
}

const hostOf = (u: string): string | null => { try { return new URL(u).host; } catch { return null; } };

export class RemoteShellGate {
  private last: RemoteShellReadiness | null = null;
  private inflight: Promise<RemoteShellReadiness> | null = null;
  private timer: NodeJS.Timeout | null = null;
  private lastLogged: string | null = null;
  private readonly enforce: boolean;
  private readonly recheckMs: number;
  private readonly tlsVerify: boolean;
  private readonly probe: typeof runWsProbe;
  private readonly now: () => number;
  private readonly log: (line: string) => void;
  private readonly verbose: boolean;

  constructor(private readonly opts: RemoteShellGateOptions) {
    this.enforce = opts.enforce ?? true;
    this.recheckMs = opts.recheckMs ?? 10 * 60_000;
    this.tlsVerify = opts.tlsVerify ?? true;
    this.probe = opts.probe ?? runWsProbe;
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? ((l) => console.log(l));
    this.verbose = opts.verbose ?? loginLogVerbose();
  }

  /** Last probe result (null before the first check). */
  get(): RemoteShellReadiness | null {
    return this.last;
  }

  isEnforced(): boolean {
    return this.enforce;
  }

  /** Probe now (single-flight). Never throws: failures become a not-ok result. */
  check(): Promise<RemoteShellReadiness> {
    if (this.inflight) return this.inflight;
    this.inflight = this.run().finally(() => { this.inflight = null; });
    return this.inflight;
  }

  /** Re-check on a timer (unref'd); call after the boot login succeeded. */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => { void this.check(); }, this.recheckMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
  }

  /**
   * Throws RemoteShellUnavailableError when the gate is enforced and the socket is known
   * to be unusable. Runs the first probe lazily when none ran yet.
   */
  async assertReady(): Promise<RemoteShellReadiness | null> {
    if (!this.enforce) return this.last;
    const r = this.last ?? await this.check();
    if (!r.ok) throw new RemoteShellUnavailableError(r);
    return r;
  }

  /** For JobQueue.setPauseCheck: a reason string while jobs should not be attempted, else null. */
  pauseReason(): string | null {
    if (!this.enforce || !this.last || this.last.ok) return null;
    return describe(this.last);
  }

  private async run(): Promise<RemoteShellReadiness> {
    const started = this.now();
    const c = this.opts.client;
    let probed: { report: WsProbeReport; cookies: Record<string, string>; host: string | null } | null = null;
    const finish = async (partial: Omit<RemoteShellReadiness, 'checkedAt' | 'durationMs'>): Promise<RemoteShellReadiness> => {
      const r: RemoteShellReadiness = { ...partial, checkedAt: new Date(this.now()).toISOString(), durationMs: this.now() - started };
      this.last = r;
      const line = r.ok ? `✅ [REMOTE-SHELL] ${describe(r)}` : `⛔ [REMOTE-SHELL] ${describe(r)}${this.enforce ? ' — new file requests are refused until this passes' : ''}`;
      if (line !== this.lastLogged) {
        let affected = '';
        if (this.opts.pendingJobs) {
          const n = await this.opts.pendingJobs().catch(() => null);
          if (n !== null) affected = r.ok ? ` · ${n} pending job(s) can run again` : ` · ${n} pending job(s) ${this.enforce ? 'held (workers paused)' : 'affected (gate not enforced: they keep trying)'}`;
        }
        this.log(line + affected);
        this.lastLogged = line;
        // State change: the frames behind it, the way /setup/ shows them
        if (this.verbose && probed) {
          try { probeReportLines(probed.report, probed.cookies, probed.host).forEach(l => this.log(l)); } catch { /* logging never breaks the gate */ }
        }
      }
      return r;
    };
    if (!c.isAuthenticated()) {
      return finish({ ok: false, host: null, connectMs: null, reason: 'not-logged-in', error: 'no console session', serverError: null });
    }
    let wsUrl: string;
    try {
      wsUrl = await c.discoverWebSocketUrl();
    } catch (e) {
      return finish({ ok: false, host: null, connectMs: null, reason: 'no-ws-url', error: e instanceof Error ? e.message : String(e), serverError: null });
    }
    const host = hostOf(wsUrl);
    let report: WsProbeReport;
    const cookies = c.getSessionCookies();
    try {
      report = await this.probe({
        microservicesUrl: wsUrl,
        consoleBaseUrl: c.getBaseUrl(),
        cookies,
        csrfToken: c.getSessionInfo?.().csrfToken ?? null,
        startShell: false,
        hardCapMs: 8000,
        tlsVerify: this.tlsVerify,
      });
      probed = { report, cookies, host };
    } catch (e) {
      return finish({ ok: false, host, connectMs: null, reason: 'unknown', error: e instanceof Error ? e.message : String(e), serverError: null });
    }
    if (!report.connect.ok) {
      const err = report.connect.error as { message?: string } | undefined;
      return finish({ ok: false, host, connectMs: null, reason: 'connect-failed', error: err?.message ?? 'connect failed', serverError: null });
    }
    if (!report.authenticate?.ok) {
      const se = report.serverError ? { message: report.serverError.message, code: report.serverError.code } : null;
      const error = se ? `${se.message ?? 'rejected'}${se.code !== undefined ? ` (code ${se.code})` : ''}` : (report.authenticate?.error ?? 'authenticate ack missing');
      return finish({ ok: false, host, connectMs: report.connect.ms, reason: 'auth-rejected', error, serverError: se });
    }
    return finish({ ok: true, host, connectMs: report.connect.ms, reason: 'ok', error: null, serverError: null });
  }
}
