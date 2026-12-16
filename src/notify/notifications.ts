/**
 * File request notifications: mail the requester when a request becomes
 * `ready`, `failed` or `expired`.
 *
 * - Triggered by DashboardStore.onStatusChange (every status write), sent
 *   asynchronously: the status update never waits for SMTP.
 * - Idempotent: a `notified` event (detail.status) is written after a successful
 *   send; a request/status pair with a `notified` or `mail_failed` event is never
 *   mailed again, so a restart (catchUp) does not resend.
 * - Per-request retry: `attempts` tries with backoff, then a `mail_failed` event.
 * - At-least-once in one narrow case: a crash after the relay accepted the
 *   message but before the `notified` insert resends on restart. The
 *   check-then-send is not a cross-process claim: run ONE replica (the stack
 *   does; the console allows one session anyway).
 * - Logs carry the request id only, never addresses.
 * - The file itself is never attached: the mail links to the dashboard.
 */
import type { DashboardStore, FileRequest, RequestStatus } from '../dashboard/store.js';
import { escapeHtml, type Mailer, type MailMessage } from './mailer.js';
import { BRAND_NAME, mailBrandHeaderHtml } from '../brand.js';
import { jobLogVerbose } from '../queue/job-log.js';
import { errorLog } from '../errorlog/recorder.js';

export const NOTIFY_STATUSES: readonly RequestStatus[] = ['ready', 'failed', 'expired'];
const NOTIFY_SET: ReadonlySet<string> = new Set(NOTIFY_STATUSES);
/** catchUp() looks back this far: a request that finished while the process was down is still mailed. */
export const CATCH_UP_WINDOW_MS = 24 * 3600_000;
const ACTOR = 'system';

export interface NotifierOptions {
  store: DashboardStore;
  mailer: Mailer;
  /** DOWNLOAD_ARCHIVE_PASSWORD (hint in the mail; "" = the ZIP has no password). */
  archivePassword: string;
  /** STORAGE_RETENTION_DAYS (null/0 = no age limit). */
  retentionDays: number | null;
  /** Tries per notification (default 3). */
  attempts?: number;
  /** Wait before try n+1 = backoffMs * 4^(n-1) (default 5 s → 5 s, 20 s). */
  backoffMs?: number;
}

export type NotifyOutcome = 'sent' | 'failed' | 'skipped' | 'already' | 'ignored';

export function fmtBytes(n: number | null): string {
  if (n === null || !Number.isFinite(n)) return 'unknown';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]} (${n} bytes)`;
}

export function fmtTime(iso: string | null): string {
  if (!iso) return 'unknown';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** Deep link to the request (the dashboard answers /dashboard/requests/<id> and opens its details). */
export function requestLink(baseUrl: string, id: string): string {
  return `${baseUrl}/dashboard/requests/${encodeURIComponent(id)}`;
}

function retentionDeadline(fr: FileRequest, retentionDays: number | null): string | null {
  if (fr.contentExpiresAt) return fr.contentExpiresAt;
  if (retentionDays && retentionDays > 0 && fr.completedAt) {
    const t = new Date(fr.completedAt).getTime();
    if (Number.isFinite(t)) return new Date(t + retentionDays * 86400_000).toISOString();
  }
  return null;
}

/** Build the notification mail (plain text + simple inline-styled HTML, no external assets). */
export function buildRequestMail(fr: FileRequest, opts: { baseUrl: string; archivePassword: string; retentionDays: number | null }): Omit<MailMessage, 'to'> {
  const link = opts.baseUrl ? requestLink(opts.baseUrl, fr.id) : null;
  const where = `${fr.hostname}: ${fr.filePath}`;
  const rows: Array<[string, string]> = [['Host', fr.hostname], ['Path', fr.filePath]];
  let subject: string;
  let intro: string;
  const notes: string[] = [];
  if (fr.status === 'ready') {
    subject = `File ready: ${fr.hostname} ${shortPath(fr.filePath)}`;
    intro = 'The file you requested has been retrieved and is ready to download.';
    rows.push(['Size', fmtBytes(fr.fileSize)], ['Retrieved', fmtTime(fr.completedAt)]);
    const deadline = retentionDeadline(fr, opts.retentionDays);
    rows.push(['Available until', deadline ? fmtTime(deadline) : 'no age limit (removed only when storage runs short)']);
    notes.push(opts.archivePassword
      ? `The download is a ZIP archive, password: ${opts.archivePassword}`
      : 'The download is a ZIP archive without a password.');
    notes.push('The file is not attached to this mail; download it from the dashboard.');
  } else {
    const label = fr.status === 'expired' ? 'expired' : 'failed';
    subject = `File request ${label}: ${fr.hostname} ${shortPath(fr.filePath)}`;
    intro = fr.status === 'expired'
      ? 'Your file request expired before the file could be retrieved (the host did not come online in time).'
      : 'Your file request failed.';
    rows.push(['Reason', fr.lastError || (fr.status === 'expired' ? 'retry window elapsed' : 'unknown')], ['Attempts', String(fr.attempts)]);
    notes.push('You can submit a new request from the dashboard.');
  }
  rows.push(['Requested', fmtTime(fr.createdAt)]);
  if (fr.reason) rows.push(['Your reason', fr.reason]);
  rows.push(['Request id', fr.id]);

  const width = Math.max(...rows.map(([k]) => k.length));
  const text = [
    `Hello ${fr.requestedByName || fr.requestedByUsername},`,
    '',
    intro,
    '',
    ...rows.map(([k, v]) => `${(k + ':').padEnd(width + 2)}${v}`),
    '',
    ...notes,
    ...(link ? ['', `Open the request: ${link}`] : []),
    '',
    '-- ',
    `${BRAND_NAME} (automatic message, do not reply)`,
    '',
  ].join('\n');

  const cell = 'padding:4px 12px 4px 0;vertical-align:top';
  const html = `<!DOCTYPE html>
<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#212529;font-size:14px;max-width:720px">
${mailBrandHeaderHtml()}
<p>Hello ${escapeHtml(fr.requestedByName || fr.requestedByUsername)},</p>
<p>${escapeHtml(intro)}</p>
<table style="border-collapse:collapse">
${rows.map(([k, v]) => `<tr><td style="${cell};color:#666;white-space:nowrap">${escapeHtml(k)}</td><td style="${cell};${k === 'Path' ? 'font-family:Consolas,monospace;word-break:break-all' : ''}">${escapeHtml(v)}</td></tr>`).join('\n')}
</table>
${notes.map(n => `<p>${escapeHtml(n)}</p>`).join('\n')}
${link ? `<p><a href="${escapeHtml(link)}" style="color:#009ee0">Open the request in the dashboard</a></p>` : ''}
<p style="color:#888;font-size:12px">${BRAND_NAME} (automatic message, do not reply). ${escapeHtml(where)}</p>
</body></html>
`;
  return { subject, text, html, bcc: true };
}

function shortPath(p: string): string {
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || p;
}

const sleep = (ms: number) => new Promise<void>(resolve => {
  const t = setTimeout(resolve, ms);
  t.unref?.();
});

export class RequestNotifier {
  private readonly attempts: number;
  private readonly backoffMs: number;
  private readonly inFlight = new Map<string, Promise<NotifyOutcome>>();
  private unsubscribe: (() => void) | null = null;

  constructor(private readonly opts: NotifierOptions) {
    this.attempts = Math.max(1, opts.attempts ?? 3);
    this.backoffMs = Math.max(0, opts.backoffMs ?? 5000);
  }

  /** Listen to the store's status writes. */
  attach(): void {
    if (this.unsubscribe) return;
    this.unsubscribe = this.opts.store.onStatusChange((id, status) => {
      if (NOTIFY_SET.has(status)) this.trigger(id, status);
    });
  }

  detach(): void {
    this.unsubscribe?.();
    this.unsubscribe = null;
  }

  /** Fire and forget (never throws, never blocks the caller). */
  trigger(id: string, status: RequestStatus): Promise<NotifyOutcome> {
    const key = `${id}:${status}`;
    const running = this.inFlight.get(key);
    if (running) return running;
    const p = this.process(id, status)
      .catch(e => {
        console.warn(`[mail] notification for request ${id} crashed: ${e instanceof Error ? e.message : String(e)}`);
        return 'failed' as NotifyOutcome;
      })
      .finally(() => this.inFlight.delete(key));
    this.inFlight.set(key, p);
    return p;
  }

  /** Wait for every notification in flight (tests, shutdown); `maxMs` caps the wait. */
  async idle(maxMs?: number): Promise<void> {
    const drain = (async () => {
      while (this.inFlight.size > 0) await Promise.all([...this.inFlight.values()]);
    })();
    if (maxMs === undefined) return drain;
    await Promise.race([drain, sleep(maxMs)]);
  }

  /** After a restart: notify recently finished requests that have no `notified` / `mail_failed` event yet. */
  async catchUp(now: number = Date.now()): Promise<number> {
    const rows = await this.opts.store.listByStatusSince(NOTIFY_STATUSES, new Date(now - CATCH_UP_WINDOW_MS).toISOString());
    let n = 0;
    for (const fr of rows) {
      if ((await this.trigger(fr.id, fr.status)) === 'sent') n++;
    }
    return n;
  }

  private async alreadyHandled(id: string, status: RequestStatus): Promise<boolean> {
    const events = await this.opts.store.listEvents(id);
    return events.some(e => (e.type === 'notified' || e.type === 'mail_failed') && e.detail?.status === status);
  }

  private async process(id: string, status: RequestStatus): Promise<NotifyOutcome> {
    const { store, mailer } = this.opts;
    if (!mailer.enabled) return 'ignored';
    const fr = await store.getRequest(id);
    if (!fr || fr.status !== status || !NOTIFY_SET.has(status)) return 'ignored';
    if (await this.alreadyHandled(id, status)) return 'already';
    const to = (fr.requestedByEmail || '').trim();
    if (!to) {
      console.log(`[mail] request ${id} is ${status}: no requester email, notification skipped`);
      return 'skipped';
    }
    const msg = { ...buildRequestMail(fr, { baseUrl: mailer.config.baseUrl, archivePassword: this.opts.archivePassword, retentionDays: this.opts.retentionDays }), to };
    let lastError = '';
    let lastCode: string | null = null;
    for (let attempt = 1; attempt <= this.attempts; attempt++) {
      const r = await mailer.send(msg);
      if (r.ok) {
        await store.addEvent(id, 'notified', ACTOR, { status, channel: 'mail', attempt, ...(r.messageId ? { messageId: r.messageId } : {}) });
        if (!jobLogVerbose()) console.log(`[mail] request ${id} (${status}) notified${attempt > 1 ? ` on attempt ${attempt}` : ''}`);
        return 'sent';
      }
      lastError = r.error || 'unknown error';
      lastCode = [r.code, r.responseCode].filter(x => x !== undefined && x !== null && x !== '').join('/') || null;
      console.warn(`[mail] request ${id} (${status}) attempt ${attempt}/${this.attempts} failed: ${lastError}`);
      if (attempt < this.attempts) await sleep(this.backoffMs * 4 ** (attempt - 1));
    }
    await store.addEvent(id, 'mail_failed', ACTOR, { status, attempts: this.attempts, error: lastError });
    // Each attempt's warning is a console line (recorded as such); the final outcome is one structured record
    errorLog.record({
      source: 'mail', severity: 'error', kind: 'notification', route: status,
      message: `notification mail for a ${status} request not sent after ${this.attempts} attempt(s): ${lastError}`,
      context: { requestId: id, status, attempts: this.attempts, ...(lastCode ? { code: lastCode } : {}), relay: `${mailer.config.host || 'injected transport'}:${mailer.config.port}` },
    });
    return 'failed';
  }
}
