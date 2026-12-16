/**
 * Daily SOC digest settings (DIGEST_*). Off by default. Every problem is a warning (shown on the Status page's
 * Digest card and logged once at startup) and the default applies; recipient addresses are never echoed in a
 * warning (only their position in the list).
 *
 *  - DIGEST_ENABLED: true / false (default false): the daily mail.
 *  - DIGEST_TIME: HH:MM wall-clock time in DIGEST_TIMEZONE (default 07:30).
 *  - DIGEST_TIMEZONE: IANA zone of DIGEST_TIME and of the digest's calendar day (default PRESENCE_TIMEZONE, else UTC).
 *  - DIGEST_RECIPIENTS: comma- or semicolon-separated plain addresses; the only recipients a digest ever goes to.
 *  - DIGEST_SKIP_WEEKENDS: true = no digest on Saturday and Sunday (calendar of DIGEST_TIMEZONE; default false).
 *  - DIGEST_INCLUDE_ORGANIZATION_INCIDENTS: organization (XDR) incidents too; default = MCP_INCLUDE_ORGANIZATION_INCIDENTS.
 *  - DIGEST_CATCH_UP_HOURS: how long after DIGEST_TIME a digest is still sent (service down at the time, retries);
 *    later = that day is skipped (default 6, 1-23).
 *  - DIGEST_MAX_ATTEMPTS: tries per day when the console read or the send fails (default 3, 1-10).
 *  - DIGEST_RETRY_MIN: minutes between those tries (default 15, 1-240).
 *  - DIGEST_ON_FAILURE: notice (default) = after the last failed console read, a short "digest unavailable" mail
 *    with the reason; skip = no mail. Either way the failure is logged. A digest is never built from a failed read.
 *  - DIGEST_DB_PATH: the digest's SQLite file (default DATA_DIR/digest.db).
 */
import { isPlainEmail } from './mailer.js';
import { organizationIncidentsSetting } from '../mcp/config.js';
import { DIGEST_TIME_ZONE, formatClock, parseClock } from './digest-time.js';
import { validTimeZone } from '../inventory/presence.js';

export interface DigestConfig {
  enabled: boolean;
  /** DIGEST_TIME as parsed (wall clock in timeZone). */
  time: { hour: number; minute: number };
  timeZone: string;
  /** Valid, de-duplicated (case-insensitive) recipients. */
  recipients: string[];
  skipWeekends: boolean;
  includeOrganizationIncidents: boolean;
  /** Where includeOrganizationIncidents came from (Status card). */
  includeOrganizationSource: 'DIGEST_INCLUDE_ORGANIZATION_INCIDENTS' | 'MCP_INCLUDE_ORGANIZATION_INCIDENTS';
  catchUpHours: number;
  maxAttempts: number;
  retryMinutes: number;
  onFailure: 'notice' | 'skip';
  warnings: string[];
}

export const DIGEST_DEFAULT_TIME = { hour: 7, minute: 30 };
export const MAX_DIGEST_RECIPIENTS = 50;

function bool(name: string, v: string | undefined, def: boolean, warnings: string[]): boolean {
  const t = (v ?? '').trim().toLowerCase();
  if (t === '') return def;
  if (/^(1|true|yes|on)$/.test(t)) return true;
  if (/^(0|false|no|off)$/.test(t)) return false;
  warnings.push(`${name}="${t.slice(0, 20).replace(/[^\x20-\x7e]/g, '?')}" is not true or false: using ${def}`);
  return def;
}

function int(name: string, v: string | undefined, def: number, min: number, max: number, warnings: string[]): number {
  const t = (v ?? '').trim();
  if (t === '') return def;
  const n = /^\d+$/.test(t) ? Number(t) : NaN;
  if (Number.isSafeInteger(n) && n >= min && n <= max) return n;
  warnings.push(`${name}="${t.slice(0, 20).replace(/[^\x20-\x7e]/g, '?')}" is not a whole number between ${min} and ${max}: using ${def}`);
  return def;
}

export function readDigestConfig(env: NodeJS.ProcessEnv = process.env): DigestConfig {
  const warnings: string[] = [];
  const enabled = bool('DIGEST_ENABLED', env.DIGEST_ENABLED, false, warnings);
  const rawTime = (env.DIGEST_TIME ?? '').trim();
  let time = DIGEST_DEFAULT_TIME;
  if (rawTime) {
    const c = parseClock(rawTime);
    if (c) time = c;
    else warnings.push(`DIGEST_TIME="${rawTime.slice(0, 20).replace(/[^\x20-\x7e]/g, '?')}" is not HH:MM (00:00-23:59): using ${formatClock(DIGEST_DEFAULT_TIME)}`);
  }
  // DIGEST_TIMEZONE, else the operators' zone of the presence buckets (PRESENCE_TIMEZONE), else UTC
  let timeZone = DIGEST_TIME_ZONE;
  for (const name of ['DIGEST_TIMEZONE', 'PRESENCE_TIMEZONE'] as const) {
    const raw = (env[name] ?? '').trim();
    if (!raw) continue;
    const z = validTimeZone(raw);
    if (z) { timeZone = z; break; }
    warnings.push(`${name}="${raw.slice(0, 40).replace(/[^\x20-\x7e]/g, '?')}" is not a known time zone: not used for the digest`);
  }
  const recipients: string[] = [];
  const seen = new Set<string>();
  const entries = (env.DIGEST_RECIPIENTS ?? '').split(/[,;]/).map(s => s.trim()).filter(Boolean);
  entries.forEach((e, i) => {
    if (!isPlainEmail(e)) { warnings.push(`DIGEST_RECIPIENTS entry ${i + 1} is not one plain address (name@example.org): left out`); return; }
    if (seen.has(e.toLowerCase())) return;
    if (recipients.length >= MAX_DIGEST_RECIPIENTS) { warnings.push(`DIGEST_RECIPIENTS has more than ${MAX_DIGEST_RECIPIENTS} addresses: the rest are left out (use a list address)`); return; }
    seen.add(e.toLowerCase());
    recipients.push(e);
  });
  if (enabled && recipients.length === 0) warnings.push('DIGEST_ENABLED=true but DIGEST_RECIPIENTS has no valid address: no digest is sent');
  const orgRaw = (env.DIGEST_INCLUDE_ORGANIZATION_INCIDENTS ?? '').trim();
  const includeOrganizationIncidents = orgRaw
    ? bool('DIGEST_INCLUDE_ORGANIZATION_INCIDENTS', orgRaw, organizationIncidentsSetting(env).value, warnings)
    : organizationIncidentsSetting(env).value;
  const onFailureRaw = (env.DIGEST_ON_FAILURE ?? '').trim().toLowerCase();
  let onFailure: DigestConfig['onFailure'] = 'notice';
  if (onFailureRaw === 'skip') onFailure = 'skip';
  else if (onFailureRaw && onFailureRaw !== 'notice') warnings.push(`DIGEST_ON_FAILURE="${onFailureRaw.slice(0, 20).replace(/[^\x20-\x7e]/g, '?')}" is not notice or skip: using notice`);
  return {
    enabled, time, timeZone, recipients,
    skipWeekends: bool('DIGEST_SKIP_WEEKENDS', env.DIGEST_SKIP_WEEKENDS, false, warnings),
    includeOrganizationIncidents,
    includeOrganizationSource: orgRaw ? 'DIGEST_INCLUDE_ORGANIZATION_INCIDENTS' : 'MCP_INCLUDE_ORGANIZATION_INCIDENTS',
    catchUpHours: int('DIGEST_CATCH_UP_HOURS', env.DIGEST_CATCH_UP_HOURS, 6, 1, 23, warnings),
    maxAttempts: int('DIGEST_MAX_ATTEMPTS', env.DIGEST_MAX_ATTEMPTS, 3, 1, 10, warnings),
    retryMinutes: int('DIGEST_RETRY_MIN', env.DIGEST_RETRY_MIN, 15, 1, 240, warnings),
    onFailure,
    warnings,
  };
}
