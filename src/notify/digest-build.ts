/**
 * The daily SOC digest: what it reads from the console and the mail it renders.
 *
 * Reads (read-only, never a login: the lane passes an IncidentPort over makeModelRequestNoLogin that throws on an
 * answer without a data array, so a failed read can never look like "no incidents"):
 *  1. the incidents created in the last 48 h (every status; type as DIGEST_INCLUDE_ORGANIZATION_INCIDENTS), the
 *     list_incidents scan (scanIncidents) in pages of 100 up to SUMMARY_SCAN_MAX_PAGES. The last 24 h are the digest,
 *     the 24 h before them the comparison ("notable changes").
 *  2. the open incidents with a score of 70+ (high and critical) of any age: "still open, high severity".
 * The counting is summarize_incidents' own (src/services/incident-summary.ts). A scan that stopped at its page cap
 * makes the counts lower bounds; the mail says so.
 *
 * Render: plain text + simple inline-styled HTML (no external assets), the request notification's style; incident
 * numbers link to the console (CONSOLE_INCIDENT_URL), hosts to the dashboard and the console (local inventory),
 * the footer to the Status page's Digest card (MAIL_BASE_URL).
 */
import type { IncidentRecord } from '../types/index.js';
import type { IncidentPort } from '../mcp/deps.js';
import { scanIncidents, severityOf, statusNames, closedStatusCodes, sortIncidents, timeOf, clip, SEVERITY_MIN_SCORE } from '../mcp/tools/incidents.js';
import { summarizeRecords, hostLinksFor, SUMMARY_SCAN_MAX_PAGES, HOST_CHARS, NAME_CHARS, type HostIdLookup, type IncidentSummary } from '../services/incident-summary.js';
import { ConsoleSessionUnavailableError } from '../client/edr-client.js';
import { escapeHtml, type MailMessage } from './mailer.js';
import { BRAND_NAME, mailBrandHeaderHtml } from '../brand.js';
import { formatZoned, DIGEST_TIME_ZONE } from './digest-time.js';
import { redactForLog } from '../server/log-safe.js';

/** A digest that could not be built: the console read failed or there is no session. Never sent as a digest. */
export class DigestUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DigestUnavailableError';
  }
}

/**
 * makeModelRequest for IncidentHelpers that refuses to hand an unreadable answer on: UnifiedIncidents.readRecords
 * without a data array throws (IncidentHelpers.readIncidents would turn it into an empty page).
 */
export function strictModelRequest(call: (service: string, action: string, method: string, data?: unknown) => Promise<{ result?: unknown } | null | undefined>) {
  return async (service: string, action: string, method: string, data?: unknown): Promise<{ result?: any }> => {
    const res = await call(service, action, method, data ?? {});
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      const top = (res ?? {}) as { error?: unknown; success?: unknown; result?: { data?: unknown; success?: unknown; error?: unknown } };
      const r = top.result;
      // An explicit failure is a failure even when it carries an (empty) data array
      if (top.error || top.success === false || (r && (r.success === false || r.error))) throw new Error('the console answered the incident list with an error');
      if (!r || !Array.isArray(r.data)) throw new Error('the console answered the incident list without a data array');
    }
    return (res ?? {}) as { result?: any };
  };
}

export interface DigestSources {
  port: IncidentPort;
  hostLookup?: HostIdLookup | null;
  consoleIncidentUrl: (id: unknown) => string | null;
  consoleHostUrl: (protectedEntityId: unknown) => string | null;
  /** MAIL_BASE_URL (no trailing slash; '' = no dashboard links). */
  baseUrl: string;
  includeOrganizationIncidents: boolean;
  /** Console problems of the lookup (host links are extras). */
  warn?: (message: string) => void;
}

export const DIGEST_TOP = 5;
export const DIGEST_OPEN_HIGH_ROWS = 10;
const HOUR = 3_600_000;

export interface OpenHighRow {
  number: unknown; consoleUrl: string | null; severity: string | null; score: number | null; status: string | null;
  host: string | null; hostUrl: string | null; created: string | null; updated: string | null; alertNames: string[]; assigned: boolean;
}

export interface DigestData {
  generatedAt: string;
  window: { since: string; until: string };
  type: 'edr' | 'all';
  current: Omit<IncidentSummary, 'topHosts'> & { topHosts: Array<IncidentSummary['topHosts'][number] & { dashboardUrl: string | null; consoleUrl: string | null }> };
  previous: { total: number; open: number; bySeverity: Record<string, number> };
  /** The 48 h scan read every incident in the window (else every count is a lower bound). */
  windowScanComplete: boolean;
  openHigh: { total: number; critical: number; unassigned: number; updatedInWindow: number; scanComplete: boolean; rows: OpenHighRow[] };
  notable: string[];
  /** The Status page's Digest card, when MAIL_BASE_URL is set. */
  dashboardUrl: string | null;
}

/** The incidents read for the digest (two scans); any failure is a DigestUnavailableError. */
export async function collectDigest(src: DigestSources, nowMs: number): Promise<DigestData> {
  const type = src.includeOrganizationIncidents ? 'all' as const : 'edr' as const;
  const until = nowMs;
  const since = nowMs - 24 * HOUR;
  const prevSince = nowMs - 48 * HOUR;
  let windowScan: Awaited<ReturnType<typeof scanIncidents>>;
  let openScan: Awaited<ReturnType<typeof scanIncidents>>;
  try {
    windowScan = await scanIncidents(src.port, { status: 'any', type, since: prevSince, until }, SUMMARY_SCAN_MAX_PAGES);
    openScan = await scanIncidents(src.port, { status: 'open', type, minScore: SEVERITY_MIN_SCORE.high }, SUMMARY_SCAN_MAX_PAGES);
  } catch (e) {
    if (e instanceof ConsoleSessionUnavailableError) throw new DigestUnavailableError('no console session (the service is not logged in to the console right now)');
    throw new DigestUnavailableError(`the console read failed: ${redactForLog(e instanceof Error ? e.message : String(e)).slice(0, 300)}`);
  }
  const currentRows: IncidentRecord[] = [];
  const previousRows: IncidentRecord[] = [];
  for (const r of windowScan.matches) {
    const t = timeOf(r.created);
    if (t == null) continue;
    (t >= since ? currentRows : previousRows).push(r);
  }
  const current = summarizeRecords(currentRows, src.port, DIGEST_TOP, src.consoleIncidentUrl);
  const prev = summarizeRecords(previousRows, src.port, 1, () => null);
  const dashboardUrl = (p: string): string | null => safeHref(src.baseUrl ? `${src.baseUrl}${p}` : null);
  const warn = src.warn ?? (() => undefined);
  const linkCache = new Map<string, Promise<{ dashboardUrl: string | null; consoleUrl: string | null }>>();
  const links = (endpointId: string | null) => {
    if (!endpointId) return Promise.resolve({ dashboardUrl: null, consoleUrl: null });
    let p = linkCache.get(endpointId);
    if (!p) {
      p = hostLinksFor(src.hostLookup, endpointId, { dashboardUrl, consoleHostUrl: src.consoleHostUrl }, m => warn(`host link lookup failed: ${redactForLog(m).slice(0, 200)}`));
      linkCache.set(endpointId, p);
    }
    return p;
  };
  const topHosts = await Promise.all(current.topHosts.map(async h => ({ ...h, ...(await links(h.endpointId)) })));

  const names = statusNames(src.port);
  const closed = closedStatusCodes(src.port);
  // Open = not closed (scanIncidents already asked the console for the open statuses only)
  const openHighRows = sortIncidents(openScan.matches.filter(r => !closed.has(r.status)), 'severity');
  const rows: OpenHighRow[] = [];
  for (const r of openHighRows.slice(0, DIGEST_OPEN_HIGH_ROWS)) {
    const ep = r.specifics?.endpoint;
    const l = await links(ep?.id ?? null);
    rows.push({
      number: r.number, consoleUrl: src.consoleIncidentUrl(r._id), severity: severityOf(r.score), score: typeof r.score === 'number' ? r.score : null,
      status: names.get(r.status) ?? null, host: ep?.name ? clip(ep.name, HOST_CHARS) : null, hostUrl: l.dashboardUrl,
      created: r.created ?? null, updated: r.lastUpdated ?? null,
      alertNames: Array.isArray(r.specifics?.distinctAlertNames) ? r.specifics.distinctAlertNames.slice(0, 2).map(n => clip(n, NAME_CHARS)) : [],
      assigned: !!r.assignedUser?.id,
    });
  }
  const updatedInWindow = openHighRows.filter(r => { const t = timeOf(r.lastUpdated); return t != null && t >= since; }).length;
  const openHigh = {
    total: openHighRows.length, critical: openHighRows.filter(r => severityOf(r.score) === 'critical').length,
    unassigned: openHighRows.filter(r => !r.assignedUser?.id).length, updatedInWindow, scanComplete: openScan.scanComplete, rows,
  };
  const data: DigestData = {
    generatedAt: new Date(nowMs).toISOString(),
    window: { since: new Date(since).toISOString(), until: new Date(until).toISOString() },
    type,
    current: { ...current, topHosts },
    previous: { total: prev.total, open: prev.open, bySeverity: prev.bySeverity },
    windowScanComplete: windowScan.scanComplete,
    openHigh,
    notable: [],
    dashboardUrl: dashboardUrl('/dashboard/status/digest'),
  };
  data.notable = notableChanges(data);
  return data;
}

function delta(now: number, before: number): string {
  const d = now - before;
  return d === 0 ? 'same as' : d > 0 ? `+${d} vs` : `${d} vs`;
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

/** Short sentences for "Notable changes" (comparison with the 24 h before, hot spots, the open backlog). */
export function notableChanges(d: DigestData): string[] {
  const out: string[] = [];
  const c = d.current; const p = d.previous;
  const atLeast = d.windowScanComplete ? '' : 'at least ';
  out.push(`${atLeast}${plural(c.total, 'new incident')} (${delta(c.total, p.total)} the 24 h before: ${p.total})`);
  for (const sev of ['critical', 'high'] as const) {
    const now = c.bySeverity[sev] ?? 0; const before = p.bySeverity[sev] ?? 0;
    if (now || before) out.push(`${now} new ${sev} (${delta(now, before)} the 24 h before: ${before})`);
  }
  const hot = c.topHosts.filter(h => h.count >= 3);
  for (const h of hot) out.push(`${h.host}: ${plural(h.count, 'incident')} in 24 h${h.maxSeverity ? `, up to ${h.maxSeverity}` : ''}`);
  if (c.unassignedOpen) out.push(`${plural(c.unassignedOpen, 'new incident')} still open and unassigned`);
  if (d.openHigh.unassigned) out.push(`${plural(d.openHigh.unassigned, 'open high-severity incident')} not assigned to anyone`);
  if (d.openHigh.updatedInWindow) out.push(`${plural(d.openHigh.updatedInWindow, 'open high-severity incident')} updated in the last 24 h`);
  if (!d.windowScanComplete) out.push(`the console holds more incidents than one scan reads (${SUMMARY_SCAN_MAX_PAGES * 100}): counts are lower bounds`);
  if (!d.openHigh.scanComplete) out.push('the open high-severity list may miss older incidents (scan cap reached)');
  return out;
}

export interface RenderOptions {
  /** The day the digest is for (subject), in the digest zone. */
  day: string;
  kind: 'daily' | 'manual' | 'preview';
  /** Zone of the times shown (DIGEST_TIMEZONE); default DIGEST_TIME_ZONE (UTC). */
  timeZone?: string;
}

function severityLine(b: Record<string, number>): string {
  return ['critical', 'high', 'medium', 'low', 'unknown'].filter(k => (b[k] ?? 0) > 0 || k !== 'unknown').map(k => `${k} ${b[k] ?? 0}`).join(', ');
}

function statusLine(b: Record<string, number>): string {
  const parts = Object.entries(b).sort((a, z) => z[1] - a[1]).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`);
  return parts.length ? parts.join(', ') : 'none';
}

const SEV_COLOR: Record<string, string> = { critical: '#b3261e', high: '#d9480f', medium: '#b08900', low: '#5c6770' };
const cell = 'padding:4px 12px 4px 0;vertical-align:top';
const th = 'padding:4px 12px 4px 0;text-align:left;color:#666;font-weight:normal;border-bottom:1px solid #ddd';
/** An absolute http(s) URL (MAIL_BASE_URL is only trimmed; console links are checked where they are built), else null. */
export function safeHref(href: string | null): string | null {
  if (!href || !/^https?:\/\//i.test(href)) return null;
  try {
    const u = new URL(href);
    return u.protocol === 'http:' || u.protocol === 'https:' ? href : null;
  } catch {
    return null;
  }
}
const link = (href: string | null, label: string): string => { const h = safeHref(href); return h ? `<a href="${escapeHtml(h)}" style="color:#009ee0">${escapeHtml(label)}</a>` : escapeHtml(label); };
const sevHtml = (s: string | null): string => (s ? `<span style="color:${SEV_COLOR[s] ?? '#333'};font-weight:600">${escapeHtml(s)}</span>` : '');
const timeOrDash = (iso: string | null, zone: string = DIGEST_TIME_ZONE): string => { const t = timeOf(iso); return t == null ? '-' : formatZoned(t, zone); };

/** Subject, plain text and HTML of a digest (MailMessage without `to`; no MAIL_BCC copy). */
export function renderDigest(d: DigestData, opts: RenderOptions): Omit<MailMessage, 'to'> {
  const c = d.current;
  const lb = d.windowScanComplete ? '' : '≥';
  const sevCounts = `${c.bySeverity.critical ?? 0} critical, ${c.bySeverity.high ?? 0} high`;
  const subject = `${opts.kind === 'preview' ? 'Preview: ' : ''}SOC digest ${opts.day}: ${lb}${plural(c.total, 'new incident')} (${sevCounts}), ${d.openHigh.total} open high-severity`;
  const zone = opts.timeZone || DIGEST_TIME_ZONE;
  const windowText = `${formatZoned(Date.parse(d.window.since), zone)} to ${formatZoned(Date.parse(d.window.until), zone)} (${zone})`;
  const scope = d.type === 'all' ? 'endpoint and organization incidents' : 'endpoint incidents (organization incidents excluded)';

  const t: string[] = [];
  t.push(`SOC digest for ${opts.day}`, `Window: ${windowText}; ${scope}.`, '');
  t.push('NEW INCIDENTS (last 24 h)');
  t.push(`  Total:     ${lb}${c.total} (open ${c.open}, unassigned open ${c.unassignedOpen})`);
  t.push(`  Severity:  ${severityLine(c.bySeverity)}`);
  t.push(`  Status:    ${statusLine(c.byStatus)}`);
  if (d.type === 'all') t.push(`  Type:      endpoint ${c.byType.endpoint ?? 0}, organization ${c.byType.organization ?? 0}`);
  t.push('');
  t.push('NOTABLE CHANGES');
  for (const n of d.notable) t.push(`  - ${n}`);
  t.push('');
  t.push('TOP HOSTS');
  if (!c.topHosts.length) t.push('  none');
  for (const h of c.topHosts) t.push(`  ${h.host}: ${plural(h.count, 'incident')} (open ${h.open}${h.maxSeverity ? `, max ${h.maxSeverity}` : ''})${h.dashboardUrl ? ` ${h.dashboardUrl}` : ''}`);
  t.push('');
  t.push('TOP DETECTIONS');
  if (!c.topAlertNames.length) t.push('  none');
  for (const a of c.topAlertNames) t.push(`  ${a.name}: ${plural(a.count, 'incident')}`);
  t.push('');
  t.push(`STILL OPEN, HIGH SEVERITY (score 70+, any age): ${d.openHigh.total}${d.openHigh.scanComplete ? '' : '+'} (critical ${d.openHigh.critical}, unassigned ${d.openHigh.unassigned})`);
  if (!d.openHigh.rows.length) t.push('  none');
  for (const r of d.openHigh.rows) {
    t.push(`  #${r.number} ${r.severity ?? ''} ${r.score ?? ''} ${r.status ?? ''}${r.host ? ` ${r.host}` : ''}, created ${timeOrDash(r.created, zone)}${r.assigned ? '' : ', unassigned'}${r.alertNames.length ? `: ${r.alertNames.join('; ')}` : ''}`.replace(/ +/g, ' '));
    if (r.consoleUrl) t.push(`    ${r.consoleUrl}`);
  }
  if (d.openHigh.total > d.openHigh.rows.length) t.push(`  ... and ${d.openHigh.total - d.openHigh.rows.length} more`);
  if (c.newestCritical.length) {
    t.push('', 'NEWEST CRITICAL (last 24 h)');
    for (const r of c.newestCritical) t.push(`  #${r.number}${r.host ? ` ${r.host}` : ''}${r.alertNames.length ? `: ${r.alertNames.join('; ')}` : ''}${r.consoleUrl ? ` ${r.consoleUrl}` : ''}`);
  }
  t.push('');
  if (d.dashboardUrl) t.push(`Digest settings and preview: ${d.dashboardUrl}`);
  t.push(`Counts use the incidents' creation time; severity bands: critical 90+, high 70+, medium 40+, low below 40.`);
  t.push('', '-- ', `${BRAND_NAME} (automatic message, do not reply)`, '');

  const h: string[] = [];
  h.push(`<!DOCTYPE html>\n<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#212529;font-size:14px;max-width:760px">`);
  h.push(mailBrandHeaderHtml());
  h.push(`<h2 style="font-size:18px;margin:0 0 4px">SOC digest for ${escapeHtml(opts.day)}</h2>`);
  h.push(`<p style="color:#666;margin:0 0 16px">${escapeHtml(windowText)}; ${escapeHtml(scope)}.</p>`);
  h.push(`<table style="border-collapse:collapse;margin-bottom:12px"><tr>`
    + [['New incidents', `${lb}${c.total}`], ['Critical', String(c.bySeverity.critical ?? 0)], ['High', String(c.bySeverity.high ?? 0)], ['Open high-severity', `${d.openHigh.total}${d.openHigh.scanComplete ? '' : '+'}`]]
      .map(([k, v]) => `<td style="padding:8px 16px 8px 0;vertical-align:top"><div style="font-size:22px;font-weight:600">${escapeHtml(v)}</div><div style="color:#666;font-size:12px">${escapeHtml(k)}</div></td>`).join('')
    + `</tr></table>`);
  h.push(`<h3 style="font-size:15px;margin:16px 0 4px">New incidents (last 24 h)</h3><table style="border-collapse:collapse">`);
  const kv: Array<[string, string]> = [['Severity', severityLine(c.bySeverity)], ['Status', statusLine(c.byStatus)], ['Open', `${c.open} (unassigned ${c.unassignedOpen})`]];
  if (d.type === 'all') kv.push(['Type', `endpoint ${c.byType.endpoint ?? 0}, organization ${c.byType.organization ?? 0}`]);
  h.push(kv.map(([k, v]) => `<tr><td style="${cell};color:#666;white-space:nowrap">${escapeHtml(k)}</td><td style="${cell}">${escapeHtml(v)}</td></tr>`).join('\n'), '</table>');
  h.push(`<h3 style="font-size:15px;margin:16px 0 4px">Notable changes</h3><ul style="margin:0;padding-left:20px">${d.notable.map(n => `<li>${escapeHtml(n)}</li>`).join('')}</ul>`);
  h.push(`<h3 style="font-size:15px;margin:16px 0 4px">Top hosts</h3>`);
  h.push(c.topHosts.length
    ? `<table style="border-collapse:collapse"><tr><th style="${th}">Host</th><th style="${th}">Incidents</th><th style="${th}">Open</th><th style="${th}">Max severity</th><th style="${th}">Console</th></tr>${c.topHosts.map(x => `<tr><td style="${cell}">${link(x.dashboardUrl, x.host)}</td><td style="${cell}">${x.count}</td><td style="${cell}">${x.open}</td><td style="${cell}">${sevHtml(x.maxSeverity)}</td><td style="${cell}">${x.consoleUrl ? link(x.consoleUrl, 'open') : ''}</td></tr>`).join('')}</table>`
    : '<p style="color:#666">none</p>');
  h.push(`<h3 style="font-size:15px;margin:16px 0 4px">Top detections</h3>`);
  h.push(c.topAlertNames.length
    ? `<table style="border-collapse:collapse">${c.topAlertNames.map(a => `<tr><td style="${cell}">${escapeHtml(a.name)}</td><td style="${cell}">${plural(a.count, 'incident')}</td></tr>`).join('')}</table>`
    : '<p style="color:#666">none</p>');
  h.push(`<h3 style="font-size:15px;margin:16px 0 4px">Still open, high severity (score 70+, any age)</h3>`);
  h.push(`<p style="color:#666;margin:0 0 4px">${d.openHigh.total}${d.openHigh.scanComplete ? '' : '+'} open (critical ${d.openHigh.critical}, unassigned ${d.openHigh.unassigned})</p>`);
  h.push(d.openHigh.rows.length
    ? `<table style="border-collapse:collapse"><tr><th style="${th}">Incident</th><th style="${th}">Severity</th><th style="${th}">Status</th><th style="${th}">Host</th><th style="${th}">Created</th><th style="${th}">Detections</th></tr>${d.openHigh.rows.map(r => `<tr><td style="${cell};white-space:nowrap">${link(r.consoleUrl, `#${String(r.number ?? '?')}`)}</td><td style="${cell}">${sevHtml(r.severity)} ${r.score ?? ''}</td><td style="${cell}">${escapeHtml(r.status ?? '')}${r.assigned ? '' : ' <span style="color:#888">(unassigned)</span>'}</td><td style="${cell}">${r.host ? link(r.hostUrl, r.host) : ''}</td><td style="${cell};white-space:nowrap">${escapeHtml(timeOrDash(r.created, zone))}</td><td style="${cell}">${escapeHtml(r.alertNames.join('; '))}</td></tr>`).join('')}</table>`
      + (d.openHigh.total > d.openHigh.rows.length ? `<p style="color:#666">... and ${d.openHigh.total - d.openHigh.rows.length} more</p>` : '')
    : '<p style="color:#666">none</p>');
  if (c.newestCritical.length) {
    h.push(`<h3 style="font-size:15px;margin:16px 0 4px">Newest critical (last 24 h)</h3><ul style="margin:0;padding-left:20px">${c.newestCritical.map(r => `<li>${link(r.consoleUrl, `#${String(r.number ?? '?')}`)}${r.host ? ` ${escapeHtml(r.host)}` : ''}${r.alertNames.length ? `: ${escapeHtml(r.alertNames.join('; '))}` : ''}</li>`).join('')}</ul>`);
  }
  if (d.dashboardUrl) h.push(`<p style="margin-top:16px">${link(d.dashboardUrl, 'Digest settings and preview in the dashboard')}</p>`);
  h.push(`<p style="color:#888;font-size:12px">Counts use the incidents' creation time; severity bands: critical 90+, high 70+, medium 40+, low below 40. ${BRAND_NAME} (automatic message, do not reply).</p>`);
  h.push('</body></html>\n');
  return { subject, text: t.join('\n'), html: h.join('\n'), bcc: false };
}

/** The short "digest unavailable" mail (DIGEST_ON_FAILURE=notice): the reason, no counts at all. */
export function renderUnavailable(reason: string, opts: { day: string; attempts: number; dashboardUrl: string | null }): Omit<MailMessage, 'to'> {
  const subject = `SOC digest ${opts.day}: unavailable`;
  const intro = `Today's SOC digest could not be built: ${reason}`;
  const after = `Tried ${plural(opts.attempts, 'time')}. No incident counts are shown because the console could not be read; check the console directly.`;
  const text = [intro, '', after, ...(opts.dashboardUrl ? ['', `Status page: ${opts.dashboardUrl}`] : []), '', '-- ', `${BRAND_NAME} (automatic message, do not reply)`, ''].join('\n');
  const html = `<!DOCTYPE html>
<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#212529;font-size:14px;max-width:720px">
${mailBrandHeaderHtml()}
<p>${escapeHtml(intro)}</p>
<p>${escapeHtml(after)}</p>
${opts.dashboardUrl ? `<p>${link(opts.dashboardUrl, 'Open the Status page')}</p>` : ''}
<p style="color:#888;font-size:12px">${BRAND_NAME} (automatic message, do not reply).</p>
</body></html>
`;
  return { subject, text, html, bcc: false };
}
