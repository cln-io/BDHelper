/**
 * Outbound notification mail (SMTP via nodemailer).
 *
 * Variable names, value formats and defaults follow a widely used SMTP_* convention
 * (SMTP_SERVER, SMTP_PORT, SMTP_AUTHENTICATION,
 * SMTP_USER_NAME, SMTP_PASSWORD, SMTP_ENABLE_STARTTLS_AUTO, SMTP_DOMAIN,
 * SMTP_TLS_INSECURE, EMAIL_FROM_ADDRESS, SMTP_*_TIMEOUT_MS) so an existing
 * SMTP block of another service can be pasted into this stack unchanged:
 *  - booleans: true/1/yes/on (anything else is false); empty = default;
 *  - SMTP_PORT: a whole number (default 25; 465 = implicit TLS);
 *  - SMTP_AUTHENTICATION: none (default); anything else (plain, login, ...) with a
 *    SMTP_USER_NAME authenticates, nodemailer picks the method the relay offers;
 *  - SMTP_ENABLE_STARTTLS_AUTO: default true (upgrade when offered), false = never;
 *  - SMTP_PASSWORD: text, or a path starting with "/" whose file holds it (Docker secret);
 *    a path whose file is missing counts as unset.
 * SMTP_SECURE (implicit TLS on another port than 465) is the only extra SMTP_ name.
 * bdhelper-only switches use the MAIL_ prefix. MAIL_ENABLED unset = notifications
 * are on as soon as SMTP_SERVER is set;
 * MAIL_ENABLED=false keeps the relay for test mails only.
 *
 * Delivery is best-effort: send() never throws, it returns { ok:false, error }.
 * The mailer never logs addresses; only the admin test mail route logs its recipient.
 */
import { existsSync, readFileSync } from 'fs';
import { format } from 'util';
import { createTransport, type Transporter } from 'nodemailer';
import { loadedFromSecretFiles } from '../server/secret-env.js';
import { Redactor, environmentSecrets } from '../diagnostics/redact.js';
import { BRAND_NAME } from '../brand.js';

export interface MailConfig {
  /** Request notifications: MAIL_ENABLED, or when unset, whether SMTP_SERVER is set. */
  enabled: boolean;
  /** The raw MAIL_ENABLED switch: 'true' / 'false', or 'unset' (follows SMTP_SERVER). */
  enabledSetting: 'true' | 'false' | 'unset';
  /** SMTP_SERVER: relay host; empty = mail cannot be sent. */
  host: string;
  /** SMTP_PORT (default 25). */
  port: number;
  /** SMTP_SECURE: implicit TLS (default: true only on port 465). */
  secure: boolean;
  /** SMTP_ENABLE_STARTTLS_AUTO: upgrade with STARTTLS when the relay offers it (default true). */
  startTlsAuto: boolean;
  /** SMTP_AUTHENTICATION: none (default) or a method name; anything but none with a user authenticates. */
  authentication: string;
  user: string;
  password: string;
  /** SMTP_DOMAIN: EHLO/HELO name. */
  domain: string;
  /** SMTP_TLS_INSECURE: skip certificate verification (NODE_EXTRA_CA_CERTS already trusts the internal CA). */
  tlsInsecure: boolean;
  /** EMAIL_FROM_ADDRESS, e.g. "BitDefender Helper tool <bdhelper@example.org>". */
  from: string;
  /** MAIL_BASE_URL: public URL of the service for links (no trailing slash). */
  baseUrl: string;
  /** MAIL_BCC: optional ops copy (comma-separated). */
  bcc: string;
  /** MAIL_SUBJECT_PREFIX (default "[bdhelper]"). */
  subjectPrefix: string;
  /** SMTP_CONNECTION_TIMEOUT_MS / SMTP_GREETING_TIMEOUT_MS / SMTP_SOCKET_TIMEOUT_MS (defaults 15 s / 15 s / 60 s). */
  connectionTimeoutMs: number;
  greetingTimeoutMs: number;
  socketTimeoutMs: number;
  /** MAIL_LOG=verbose: the SMTP conversation of every send goes to the console (test mails always log it). */
  logVerbose: boolean;
  /** Configuration problems found while reading (no secrets), shown on the Status page. */
  warnings: string[];
}

export const DEFAULT_FROM = `${BRAND_NAME} <bdhelper@localhost>`;
export const DEFAULT_SUBJECT_PREFIX = '[bdhelper]';

function bool(v: string | undefined, def: boolean): boolean {
  if (v === undefined || v.trim() === '') return def;
  return /^(1|true|yes|on)$/i.test(v.trim());
}

function str(v: string | undefined): string {
  return (v ?? '').trim();
}

/** A whole number in [min, max]; anything else (empty, "15m", "25.5") is the default plus a warning. */
function int(name: string, v: string | undefined, def: number, min: number, max: number, warnings: string[]): number {
  const t = str(v);
  if (t === '') return def;
  const n = /^\d+$/.test(t) ? Number(t) : NaN;
  if (Number.isSafeInteger(n) && n >= min && n <= max) return n;
  warnings.push(`${name}="${t.slice(0, 40)}" is not a whole number between ${min} and ${max}: using ${def}`);
  return def;
}

/**
 * SMTP_PASSWORD: a value starting with "/" is a file (Docker secret) whose
 * trimmed contents are the password; a missing/unreadable file counts as unset. /run/secrets paths
 * were already replaced at startup (src/server/secret-env.ts); this covers any other location.
 */
function password(v: string | undefined, warnings: string[], readFile: (p: string) => string | null, alreadyRead: boolean): string {
  const raw = v ?? '';
  // Already replaced by the secret file's contents at startup: a password that starts with "/" is not a path.
  if (alreadyRead || !raw.startsWith('/')) return raw;
  const content = readFile(raw);
  if (content === null) {
    warnings.push('SMTP_PASSWORD points at a file that does not exist or cannot be read (was the Docker secret mounted?): treated as unset');
    return '';
  }
  return content.trim();
}

function readFileOrNull(p: string): string | null {
  try {
    return existsSync(p) ? readFileSync(p, 'utf8') : null;
  } catch {
    return null;
  }
}

/** Mail address part of "Name <addr>" or a bare address. */
export function addressOf(s: string): string {
  const m = /<([^<>]*)>\s*$/.exec(s);
  return (m ? m[1] : s).trim();
}

export function readMailConfig(
  env: NodeJS.ProcessEnv = process.env,
  readFile: (p: string) => string | null = readFileOrNull,
  fromSecretFiles: ReadonlySet<string> = loadedFromSecretFiles(),
): MailConfig {
  const warnings: string[] = [];
  const port = int('SMTP_PORT', env.SMTP_PORT, 25, 1, 65535, warnings);
  const user = str(env.SMTP_USER_NAME);
  const host = str(env.SMTP_SERVER);
  const switchRaw = str(env.MAIL_ENABLED);
  const enabledSetting = switchRaw === '' ? 'unset' : bool(switchRaw, false) ? 'true' : 'false';
  const authentication = (str(env.SMTP_AUTHENTICATION) || 'none').toLowerCase();
  const from = str(env.EMAIL_FROM_ADDRESS) || DEFAULT_FROM;
  if (enabledSetting === 'true' && !host) warnings.push('MAIL_ENABLED=true but SMTP_SERVER is not set: no mail is sent');
  if (host && !str(env.EMAIL_FROM_ADDRESS)) warnings.push(`EMAIL_FROM_ADDRESS is not set: mail goes out from ${addressOf(DEFAULT_FROM)}, which a relay that checks sender domains rejects`);
  if (authentication !== 'none' && !user) warnings.push(`SMTP_AUTHENTICATION=${authentication} but SMTP_USER_NAME is empty: sending without authentication`);
  if (authentication === 'none' && user) warnings.push('SMTP_USER_NAME is set but SMTP_AUTHENTICATION is none (the default): sending without authentication');
  return {
    enabled: enabledSetting === 'unset' ? host !== '' : enabledSetting === 'true',
    enabledSetting,
    host,
    port,
    secure: bool(env.SMTP_SECURE, port === 465),
    startTlsAuto: bool(env.SMTP_ENABLE_STARTTLS_AUTO, true),
    authentication,
    user,
    password: password(env.SMTP_PASSWORD, warnings, readFile, fromSecretFiles.has('SMTP_PASSWORD')),
    domain: str(env.SMTP_DOMAIN),
    tlsInsecure: bool(env.SMTP_TLS_INSECURE, false),
    from,
    baseUrl: str(env.MAIL_BASE_URL).replace(/\/+$/, ''),
    bcc: str(env.MAIL_BCC),
    subjectPrefix: env.MAIL_SUBJECT_PREFIX !== undefined ? str(env.MAIL_SUBJECT_PREFIX) : DEFAULT_SUBJECT_PREFIX,
    connectionTimeoutMs: int('SMTP_CONNECTION_TIMEOUT_MS', env.SMTP_CONNECTION_TIMEOUT_MS, 15_000, 1, 600_000, warnings),
    greetingTimeoutMs: int('SMTP_GREETING_TIMEOUT_MS', env.SMTP_GREETING_TIMEOUT_MS, 15_000, 1, 600_000, warnings),
    socketTimeoutMs: int('SMTP_SOCKET_TIMEOUT_MS', env.SMTP_SOCKET_TIMEOUT_MS, 60_000, 1, 3_600_000, warnings),
    logVerbose: /^(verbose|debug|true|1|yes|on)$/i.test(str(env.MAIL_LOG)),
    warnings,
  };
}



/** nodemailer transport options for a config (exported for tests). */
export function transportOptions(cfg: MailConfig): Record<string, unknown> {
  const useAuth = cfg.authentication !== 'none' && cfg.user !== '';
  return {
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    // STARTTLS is opportunistic in nodemailer when secure=false; ignoreTLS forbids it.
    ignoreTLS: !cfg.secure && !cfg.startTlsAuto,
    name: cfg.domain || undefined,
    connectionTimeout: cfg.connectionTimeoutMs,
    greetingTimeout: cfg.greetingTimeoutMs,
    socketTimeout: cfg.socketTimeoutMs,
    // SMTP_AUTHENTICATION only gates auth; nodemailer picks a method the relay offers.
    ...(useAuth ? { auth: { user: cfg.user, pass: cfg.password } } : {}),
    ...(cfg.tlsInsecure ? { tls: { rejectUnauthorized: false } } : {}),
  };
}

/**
 * nodemailer logger that prints the SMTP conversation as `[mail] smtp ...` console lines
 * (connection, greeting, each command and reply, including MAIL FROM / RCPT TO addresses
 * and the AUTH user name; never the password, never the message). Redacted.
 *
 * Used with `transactionLog: true`, NOT `debug: true`: in nodemailer's SMTP connection
 * `debug` also streams the whole encoded message (headers, text, html) as `tnx: 'message'`
 * debug entries. Those are dropped here as well, in case a transport is ever built with
 * `debug`. AUTH commands are masked by nodemailer itself (`/* secret *\/` in the logged
 * form of AUTH PLAIN / LOGIN / CRAM-MD5 / XOAUTH2), and the redactor removes the SMTP
 * password and the BITDEFENDER_* secrets wherever they appear.
 */
export function smtpConsoleLogger(redactor: Redactor, write: (line: string) => void = l => console.log(l)): Record<string, (entry: unknown, message?: unknown, ...args: unknown[]) => void> {
  const at = (level: string) => (entry: unknown, message?: unknown, ...args: unknown[]): void => {
    try {
      const tnx = entry && typeof entry === 'object' ? (entry as { tnx?: unknown }).tnx : undefined;
      // The message itself (debug-level chunks); the info-level byte count summary stays.
      if (tnx === 'message' && (level === 'debug' || level === 'trace')) return;
      const dir = tnx === 'client' ? 'C: ' : tnx === 'server' ? 'S: ' : '';
      const text = redactor.redactString(format(message ?? '', ...args)).replace(/\s+$/, '');
      if (text) write(`[mail] smtp ${level === 'warn' || level === 'error' || level === 'fatal' ? `${level.toUpperCase()} ` : ''}${dir}${text}`.slice(0, 1000));
    } catch {
      /* logging must never break a send */
    }
  };
  return { trace: at('trace'), debug: at('debug'), info: at('info'), warn: at('warn'), error: at('error'), fatal: at('fatal') };
}

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
  /** Add MAIL_BCC (notifications yes, test mails no). */
  bcc?: boolean;
}

export interface SendResult {
  ok: boolean;
  messageId?: string;
  /** The relay's final reply on success, e.g. "250 2.0.0 Ok: queued as 4F1A2". */
  response?: string;
  /** Recipients the relay accepted / refused (RCPT TO). */
  accepted?: string[];
  rejected?: string[];
  error?: string;
  /** nodemailer error code (EDNS, ESOCKET, ETIMEDOUT, ECONNECTION, ETLS, EAUTH, EENVELOPE, ...). */
  code?: string;
  /** The system error under it (ECONNREFUSED, ENOTFOUND, EAI_AGAIN, ...). */
  originalCode?: string;
  /** SMTP step that failed (CONN, EHLO, AUTH, MAIL FROM, RCPT TO, DATA). */
  command?: string;
  /** SMTP reply code of a refusal (e.g. 553). */
  responseCode?: number;
}

export interface LastSend {
  at: string;
  ok: boolean;
  error: string | null;
}

export interface MailStatus {
  enabled: boolean;
  /** MAIL_ENABLED as set: 'true', 'false', or 'unset' (on whenever SMTP_SERVER is set). */
  enabledSetting: 'true' | 'false' | 'unset';
  configured: boolean;
  host: string | null;
  port: number;
  secure: boolean;
  startTlsAuto: boolean;
  tlsInsecure: boolean;
  authentication: string;
  /** SMTP_USER_NAME is set (the name itself is not shown). */
  hasUser: boolean;
  domain: string | null;
  from: string;
  baseUrl: string | null;
  bcc: boolean;
  warnings: string[];
  lastSend: LastSend | null;
}

export class Mailer {
  readonly config: MailConfig;
  private transport: Transporter | null;
  /** A transport that logs the SMTP conversation (test mails, MAIL_LOG=verbose); never used with an injected transport. */
  private verboseTransport: Transporter | null = null;
  private readonly injected: boolean;
  private last: LastSend | null = null;
  private redactor: Redactor;

  /** `transport` is injected by tests (e.g. nodemailer's jsonTransport). */
  constructor(config: MailConfig = readMailConfig(), transport?: Transporter) {
    this.config = config;
    this.transport = transport ?? null;
    this.injected = transport !== undefined;
    this.redactor = new Redactor([...environmentSecrets(), config.password, config.password ? Buffer.from(config.password, 'utf8').toString('base64') : null]);
  }

  /** Notifications are sent: MAIL_ENABLED=true and a relay (or an injected transport). */
  get enabled(): boolean {
    return this.config.enabled && this.configured;
  }

  /** A relay is set (a test mail can be sent even with MAIL_ENABLED=false). */
  get configured(): boolean {
    return this.config.host !== '' || this.transport !== null;
  }

  get lastSend(): LastSend | null {
    return this.last;
  }

  status(): MailStatus {
    const c = this.config;
    const warnings = [...c.warnings];
    if (this.enabled && !c.baseUrl) warnings.push('MAIL_BASE_URL is not set: notification mails carry no dashboard link');
    return {
      enabled: this.enabled,
      enabledSetting: c.enabledSetting,
      configured: this.configured,
      host: c.host || null,
      port: c.port,
      secure: c.secure,
      startTlsAuto: c.startTlsAuto,
      tlsInsecure: c.tlsInsecure,
      authentication: c.authentication,
      hasUser: c.user !== '',
      domain: c.domain || null,
      from: c.from,
      baseUrl: c.baseUrl || null,
      bcc: c.bcc !== '',
      warnings,
      lastSend: this.last,
    };
  }

  private getTransport(verbose: boolean): Transporter {
    if (verbose && !this.injected) {
      if (!this.verboseTransport) {
        this.verboseTransport = createTransport({ ...transportOptions(this.config), logger: smtpConsoleLogger(this.redactor), transactionLog: true } as Parameters<typeof createTransport>[0]);
      }
      return this.verboseTransport;
    }
    if (!this.transport) this.transport = createTransport(transportOptions(this.config));
    return this.transport;
  }

  /** Send one message. Never throws. `verbose` logs the SMTP conversation to the console (always with MAIL_LOG=verbose). */
  async send(msg: MailMessage, opts: { verbose?: boolean } = {}): Promise<SendResult> {
    const at = new Date().toISOString();
    if (!this.configured) {
      const error = 'SMTP_SERVER is not set';
      this.last = { at, ok: false, error };
      return { ok: false, error };
    }
    const c = this.config;
    const subject = c.subjectPrefix ? `${c.subjectPrefix} ${msg.subject}` : msg.subject;
    try {
      const info = await this.getTransport(opts.verbose === true || c.logVerbose).sendMail({
        from: c.from,
        to: msg.to,
        ...(msg.bcc && c.bcc ? { bcc: c.bcc } : {}),
        subject,
        text: msg.text,
        html: msg.html,
        headers: { 'Auto-Submitted': 'auto-generated' },
      });
      this.last = { at, ok: true, error: null };
      const addrs = (v: unknown): string[] | undefined =>
        Array.isArray(v) ? v.map(a => (typeof a === 'string' ? a : String((a as { address?: unknown })?.address ?? ''))) : undefined;
      return {
        ok: true,
        messageId: typeof info?.messageId === 'string' ? info.messageId : undefined,
        response: typeof info?.response === 'string' ? this.redactor.redactString(info.response).slice(0, 500) : undefined,
        accepted: addrs(info?.accepted),
        rejected: addrs(info?.rejected),
      };
    } catch (e) {
      const error = this.redactor.redactString(e instanceof Error ? e.message : String(e)).slice(0, 500);
      this.last = { at, ok: false, error };
      const err = (e ?? {}) as { code?: unknown; originalCode?: unknown; command?: unknown; responseCode?: unknown };
      return {
        ok: false,
        error,
        ...(typeof err.code === 'string' ? { code: err.code } : {}),
        ...(typeof err.originalCode === 'string' ? { originalCode: err.originalCode } : {}),
        ...(typeof err.command === 'string' ? { command: err.command } : {}),
        ...(typeof err.responseCode === 'number' ? { responseCode: err.responseCode } : {}),
      };
    }
  }
}

/** RFC 5321 path limit. */
export const MAX_EMAIL_LENGTH = 254;
/**
 * One plain address (local@domain.tld): no display name, no list, no spaces or angle brackets,
 * a dotted domain of letters/digits/hyphens. Linear: the label pattern cannot overlap itself.
 */
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
export function isPlainEmail(s: string): boolean {
  return s.length <= MAX_EMAIL_LENGTH && EMAIL_RE.test(s) && !s.includes('..') && !/(^|@|\.)-|-(\.|$)/.test(s.split('@')[1] ?? '');
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/**
 * One-line operator hint for a failed send (Status page test mail, console log). Based on
 * nodemailer's error code / SMTP step / reply code; null when nothing specific applies.
 */
export function mailErrorHint(r: SendResult, cfg: Pick<MailConfig, 'host' | 'port' | 'from'>): string | null {
  if (r.ok) return null;
  const sys = r.originalCode ?? '';
  const msg = r.error ?? '';
  if (r.code === 'EDNS' || /^(ENOTFOUND|EAI_AGAIN|EAI_NONAME)$/.test(sys)) {
    return `The relay name "${cfg.host}" does not resolve: attach this service to the relay's overlay network (for a Swarm postfix relay: its external overlay network) and check that the relay stack is running.`;
  }
  if (sys === 'ECONNREFUSED') return `Connection refused by ${cfg.host}:${cfg.port}: the relay is reachable but nothing listens on that port (check SMTP_PORT).`;
  if (r.code === 'ETIMEDOUT' || sys === 'ETIMEDOUT' || sys === 'EHOSTUNREACH' || sys === 'ENETUNREACH') {
    return `No answer from ${cfg.host}:${cfg.port}: the network path is blocked or the service is not on the relay's network.`;
  }
  if (r.code === 'ETLS' || /certificate|self[- ]signed|TLS|SSL/i.test(msg)) {
    return 'TLS failed: for an internal relay without TLS set SMTP_ENABLE_STARTTLS_AUTO=false; for an internal CA keep NODE_EXTRA_CA_CERTS or set SMTP_TLS_INSECURE=true.';
  }
  if (r.code === 'EAUTH' || r.code === 'ENOAUTH' || r.command === 'AUTH' || r.command?.startsWith('AUTH ')) {
    return 'Authentication failed or is not offered: a network-scoped relay (e.g. an internal postfix) needs SMTP_AUTHENTICATION=none; otherwise check SMTP_USER_NAME / SMTP_PASSWORD.';
  }
  if (r.command === 'MAIL FROM') {
    return `Sender rejected: the relay does not accept ${addressOf(cfg.from)} (EMAIL_FROM_ADDRESS). A postfix relay usually accepts only senders in the domains it serves: use an address in one of them.`;
  }
  if (r.command === 'RCPT TO') return 'Recipient rejected by the relay: check the address (the relay may also refuse domains it cannot resolve or will not relay to).';
  if (r.code === 'EENVELOPE' && /sender/i.test(msg)) return 'EMAIL_FROM_ADDRESS is not a valid address.';
  if (r.responseCode && r.responseCode >= 400 && r.responseCode < 500) return 'Temporary refusal (4xx): the relay or its upstream is busy; try again later.';
  if (r.code === 'ECONNECTION' || r.code === 'ESOCKET') return `The connection to ${cfg.host}:${cfg.port} failed or was closed by the relay.`;
  return null;
}
