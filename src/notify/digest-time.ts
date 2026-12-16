/**
 * Wall-clock time in one IANA zone (the digest's DIGEST_TIMEZONE) without a date library: Intl gives the zone's
 * calendar fields of an instant, and a local time is turned into an instant by correcting a UTC guess with the zone
 * offset (twice, so the answer is right on both sides of a DST change).
 *
 * DST: on the spring-forward day a local time inside the missing hour (02:00-02:59 in Central Europe) does not exist and
 * becomes the same wall time one hour later (03:30 for 02:30); on the fall-back day a time in the repeated hour
 * (02:00-02:59) is its first occurrence. Any other time is exact on every day of the year.
 */

/** Default zone of the digest when neither DIGEST_TIMEZONE nor PRESENCE_TIMEZONE is set. */
export const DIGEST_TIME_ZONE = 'UTC';

export interface ZonedParts {
  /** YYYY-MM-DD in the zone. */
  day: string;
  year: number; month: number; dayOfMonth: number;
  hour: number; minute: number;
  /** 0 = Sunday ... 6 = Saturday, in the zone. */
  weekday: number;
}

const WEEKDAYS: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
const formatters = new Map<string, Intl.DateTimeFormat>();

function formatter(zone: string): Intl.DateTimeFormat {
  let f = formatters.get(zone);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', {
      timeZone: zone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', weekday: 'short',
    });
    formatters.set(zone, f);
  }
  return f;
}

const pad = (n: number): string => String(n).padStart(2, '0');

/** The zone's calendar fields of an instant. */
export function zonedParts(ms: number, zone: string = DIGEST_TIME_ZONE): ZonedParts & { second: number } {
  const get: Record<string, string> = {};
  for (const p of formatter(zone).formatToParts(new Date(ms))) get[p.type] = p.value;
  const year = Number(get.year); const month = Number(get.month); const dayOfMonth = Number(get.day);
  return {
    day: `${year}-${pad(month)}-${pad(dayOfMonth)}`, year, month, dayOfMonth,
    hour: Number(get.hour) % 24, minute: Number(get.minute), second: Number(get.second), weekday: WEEKDAYS[get.weekday] ?? 0,
  };
}

/** Offset of the zone from UTC at an instant, in ms (Central Europe: +1 h in winter, +2 h in summer). */
export function zoneOffsetMs(ms: number, zone: string = DIGEST_TIME_ZONE): number {
  const p = zonedParts(ms, zone);
  const asUtc = Date.UTC(p.year, p.month - 1, p.dayOfMonth, p.hour, p.minute, p.second);
  return asUtc - (Math.floor(ms / 1000) * 1000);
}

/** The instant of a local date and time in the zone (see the DST note above). `day` is YYYY-MM-DD. */
export function zonedTimeToUtc(day: string, hour: number, minute: number, zone: string = DIGEST_TIME_ZONE): number {
  const [y, m, d] = day.split('-').map(Number);
  const guess = Date.UTC(y, m - 1, d, hour, minute);
  const first = guess - zoneOffsetMs(guess, zone);
  const second = guess - zoneOffsetMs(first, zone);
  const shows = (t: number) => { const p = zonedParts(t, zone); return p.day === day && p.hour === hour && p.minute === minute; };
  // Two candidates when the offset changes between them: the one that shows the asked wall time; in the
  // spring-forward gap neither does, and the later one (the same wall time one hour on) is used.
  const t = second === first ? first : [Math.min(first, second), Math.max(first, second)].find(shows) ?? Math.max(first, second);
  // The repeated hour of the fall-back day: the first occurrence (one hour earlier shows the same wall time)
  return shows(t - 3_600_000) ? t - 3_600_000 : t;
}

/** "07:30" → { hour: 7, minute: 30 }; null when not HH:MM (00:00-23:59, one-digit hour allowed). */
export function parseClock(v: string): { hour: number; minute: number } | null {
  const m = /^(\d{1,2}):(\d{2})$/.exec(v.trim());
  if (!m) return null;
  const hour = Number(m[1]); const minute = Number(m[2]);
  return hour <= 23 && minute <= 59 ? { hour, minute } : null;
}

export function formatClock(c: { hour: number; minute: number }): string {
  return `${pad(c.hour)}:${pad(c.minute)}`;
}

/** YYYY-MM-DD plus `n` calendar days (no time zone involved: a date, not an instant). */
export function addDays(day: string, n: number): string {
  const [y, m, d] = day.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d + n)).toISOString().slice(0, 10);
}

/** 0 = Sunday ... 6 = Saturday of a calendar date. */
export function weekdayOf(day: string): number {
  const [y, m, d] = day.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d)).getUTCDay();
}

/** "2026-12-10 07:30" in the zone (mail text, status). */
export function formatZoned(ms: number, zone: string = DIGEST_TIME_ZONE): string {
  const p = zonedParts(ms, zone);
  return `${p.day} ${pad(p.hour)}:${pad(p.minute)}`;
}
