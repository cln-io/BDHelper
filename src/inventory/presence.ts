/**
 * Host presence tracker: "when is this host usually online?", so a file request waiting
 * for an offline host can show an ETA.
 *
 * Data (recorded by InventoryStore.upsertRows per sweep page; the state in inventory.db inside the
 * page's transaction, the history (hourly + transitions) in presence.db right after it commits,
 * see ./presence-history.ts and InventoryStore.writeHistory):
 *  - host_presence_hourly: one row per (host, weekday 0-6 [Sun = 0], hour 0-23) with
 *    online_samples / total_samples: every full sweep adds one sample per host that
 *    carried an online flag. ≤ 168 rows per host.
 *  - host_presence_transitions: state changes only (first observation + flips), the
 *    newest PRESENCE_TRANSITIONS_PER_HOST (default 200) per host.
 *  - host_presence_state (inventory.db): one row per host (last state, last online/offline sample,
 *    counters): how a flip is detected without reading the transitions table.
 * Weekday/hour buckets are in PRESENCE_TIMEZONE (IANA zone, the operators' zone; default UTC).
 * The agent's last sync (row lastSync) refines offline observations (lastSyncEffect), never the buckets.
 *
 * Everything below the config block is a pure function of the stored data and `now`.
 */
import type { InventoryStore } from './store.js';

/** Default bucket zone when PRESENCE_TIMEZONE is unset: UTC (set it to the operators' zone, e.g. Europe/Amsterdam). */
export const DEFAULT_PRESENCE_TIMEZONE = 'UTC';

export interface PresenceConfig {
  enabled: boolean;
  transitionsPerHost: number;
  /** IANA zone for the weekday/hour buckets; null = the process's local zone (TZ). */
  timeZone: string | null;
  /**
   * Zone of the console's lastSync strings, which carry no offset ("2025-07-24T13:14:52");
   * absent = timeZone. Set only by PRESENCE_LASTSYNC_TIMEZONE.
   */
  lastSyncTimeZone?: string | null;
}

export function validTimeZone(tz: string | null | undefined): string | null {
  const s = (tz || '').trim();
  if (!s) return null;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: s });
    return s;
  } catch {
    return null;
  }
}

export function readPresenceConfig(env: NodeJS.ProcessEnv = process.env): PresenceConfig {
  const n = parseInt(env.PRESENCE_TRANSITIONS_PER_HOST || '', 10);
  const rawTz = (env.PRESENCE_TIMEZONE || DEFAULT_PRESENCE_TIMEZONE).trim();
  const timeZone = validTimeZone(rawTz);
  if (rawTz && !timeZone) console.warn(`[inventory] PRESENCE_TIMEZONE=${rawTz} is not a known time zone; using the server's local zone`);
  const cfg: PresenceConfig = {
    enabled: (env.PRESENCE_ENABLED || 'true').trim().toLowerCase() !== 'false',
    transitionsPerHost: Number.isFinite(n) ? Math.min(Math.max(n, 2), 10000) : 200,
    timeZone,
  };
  const rawLs = (env.PRESENCE_LASTSYNC_TIMEZONE || '').trim();
  if (rawLs) {
    const z = validTimeZone(rawLs);
    if (z) cfg.lastSyncTimeZone = z;
    else console.warn(`[inventory] PRESENCE_LASTSYNC_TIMEZONE=${rawLs} is not a known time zone; reading agent sync times in PRESENCE_TIMEZONE`);
  }
  return cfg;
}

/** Zone the console's offset-less lastSync strings are read in: PRESENCE_LASTSYNC_TIMEZONE, else PRESENCE_TIMEZONE. */
export function lastSyncZone(cfg: PresenceConfig): string | null {
  return cfg.lastSyncTimeZone !== undefined ? cfg.lastSyncTimeZone : cfg.timeZone;
}

// ---------------------------------------------------------------- data shapes

export interface PresenceBucket {
  dow: number;
  hour: number;
  online: number;
  total: number;
  lastSampleAt: string | null;
}

export interface PresenceTransition {
  at: string;
  online: boolean;
}

export interface PresenceHostState {
  firstSeenAt: string | null;
  lastSampleAt: string | null;
  lastOnlineAt: string | null;
  lastOfflineAt: string | null;
  lastState: boolean | null;
  samples: number;
}

export interface PresenceData {
  buckets: PresenceBucket[];
  /** Newest first. */
  transitions: PresenceTransition[];
  state: PresenceHostState | null;
}

export interface TypicalWindow {
  dow: number;
  /** Inclusive start hour. */
  fromHour: number;
  /** Exclusive end hour (24 = midnight). */
  toHour: number;
  ratio: number;
  /** Hours of the window that qualified through their day-class pool (see poolOf) rather than their own bucket. */
  pooledHours: number;
}

/** bucket = the weekday-hour's own samples; pooled = the same hour over its day class (Mon–Fri or Sat–Sun). */
export type PresenceBasis = 'bucket' | 'pooled' | 'transition' | 'none';

/** Day classes the thin weekday-hour buckets borrow from. */
export type PresencePool = 'workdays' | 'weekend';

export interface NextLikelyOnline {
  at: string | null;
  confidence: number;
  basis: PresenceBasis;
  /** Only for basis pooled: which day class the hour was pooled over. */
  pool?: PresencePool;
}

/** Where the hours of typicalWindows came from: own buckets only, pools only, both, or no windows (null). */
export type TypicalBasis = 'bucket' | 'pooled' | 'mixed' | null;

export interface PresenceStatsResult {
  samples: number;
  firstSeenAt: string | null;
  lastOnlineAt: string | null;
  lastOfflineAt: string | null;
  lastSampleAt: string | null;
  onlineRatio: number | null;
  currentState: 'online' | 'offline' | 'unknown';
  typicalWindows: TypicalWindow[];
  /** "Mon–Fri 08:00–18:00" style summary of typicalWindows (null = no pattern yet). */
  typicalLabel: string | null;
  typicalBasis: TypicalBasis;
  nextLikelyOnline: NextLikelyOnline;
  /** Online ratio per weekday (index 0 = Sunday); 0 where samplesByDow is 0. */
  uptimeByDow: number[];
  samplesByDow: number[];
  /** Zone of the weekday/hour buckets (null = server local). */
  timeZone: string | null;
}

/** What the dashboard rows carry. */
export interface CompactPresence {
  currentState: PresenceStatsResult['currentState'];
  lastOnlineAt: string | null;
  nextLikelyOnline: NextLikelyOnline;
  typicalLabel: string | null;
  typicalBasis: TypicalBasis;
  samples: number;
  onlineRatio: number | null;
  timeZone: string | null;
}

// ---------------------------------------------------------------- tuning

/** A bucket joins a typical window at this online ratio… */
export const WINDOW_MIN_RATIO = 0.6;
/** …with at least this many samples (one sample is no pattern). */
export const WINDOW_MIN_SAMPLES = 2;
/** The ETA takes the first bucket ahead with at least this ratio… */
export const ETA_MIN_RATIO = 0.5;
/** …and at least this many samples. */
export const ETA_MIN_SAMPLES = 3;
/** Hours the ETA walks ahead (7 days). */
export const ETA_HORIZON_HOURS = 168;
/** Online transitions the fallback ETA looks at (newest). */
export const ETA_TRANSITIONS = 20;
/** Transition-based ETAs are weaker evidence: their confidence is scaled by this. */
export const TRANSITION_CONFIDENCE_SCALE = 0.5;
/**
 * Pooled ETAs (the same hour over Mon–Fri or Sat–Sun, used while the weekday-hour bucket itself
 * is too thin) assume the days of a class behave alike, which a host's own bucket does not need
 * to assume: their confidence is the pooled ratio scaled by this, so a pooled 100 % reads 80 %,
 * below a same-ratio own bucket and above the transition fallback's ceiling (0.5).
 */
export const POOLED_CONFIDENCE_SCALE = 0.8;
/**
 * The agent sync time may be at most this far after the moment its row was read (clock skew
 * between the console and this server); later values are ignored as bogus. Accepted values after
 * the sample time are clamped to it (validLastSync).
 */
export const LASTSYNC_MAX_SKEW_MS = 10 * 60_000;
/** Agent sync times before this are placeholders ("0001-01-01T00:00:00" style "never"), ignored. */
const LASTSYNC_MIN_MS = Date.UTC(2000, 0, 1);

const HOUR_MS = 3_600_000;
const DOW_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
/** Label order: the working week first. */
const WEEK_ORDER = [1, 2, 3, 4, 5, 6, 0];

const round2 = (x: number): number => Math.round(x * 100) / 100;

// ---------------------------------------------------------------- buckets

const formatters = new Map<string, Intl.DateTimeFormat>();
const WEEKDAY: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

/** Weekday (0 = Sunday) and hour (0-23) of an instant in `timeZone` (null = local zone). */
export function bucketOf(ms: number, timeZone: string | null = null): { dow: number; hour: number } {
  const key = timeZone ?? '';
  let f = formatters.get(key);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { weekday: 'short', hour: '2-digit', hourCycle: 'h23', ...(timeZone ? { timeZone } : {}) });
    formatters.set(key, f);
  }
  let dow = 0;
  let hour = 0;
  for (const p of f.formatToParts(new Date(ms))) {
    if (p.type === 'weekday') dow = WEEKDAY[p.value] ?? 0;
    else if (p.type === 'hour') hour = parseInt(p.value, 10) % 24;
  }
  return { dow, hour };
}

const minuteFormatters = new Map<string, Intl.DateTimeFormat>();

/**
 * Where local hours start in `timeZone`, as an offset into the UTC hour (ms): 0 for whole-hour
 * zones, 30 min for India (UTC+05:30), 15 min for Nepal (UTC+05:45). Lets the ETA walk local hour boundaries.
 */
export function hourPhaseMs(ms: number, timeZone: string | null = null): number {
  const key = timeZone ?? '';
  let f = minuteFormatters.get(key);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { minute: '2-digit', ...(timeZone ? { timeZone } : {}) });
    minuteFormatters.set(key, f);
  }
  const local = parseInt(f.formatToParts(new Date(ms)).find(p => p.type === 'minute')?.value ?? '0', 10);
  const utc = new Date(ms).getUTCMinutes();
  // local :00 falls at UTC minute (utc − local) mod 60
  return (((utc - local) % 60) + 60) % 60 * 60_000;
}

function bucketIndex(dow: number, hour: number): number {
  return dow * 24 + hour;
}

function bucketGrid(buckets: PresenceBucket[]): Array<{ online: number; total: number }> {
  const grid = Array.from({ length: 168 }, () => ({ online: 0, total: 0 }));
  for (const b of buckets) {
    if (b.dow < 0 || b.dow > 6 || b.hour < 0 || b.hour > 23) continue;
    const g = grid[bucketIndex(b.dow, b.hour)];
    g.online += b.online;
    g.total += b.total;
  }
  return grid;
}

// ---------------------------------------------------------------- day-class pooling

/**
 * Warm-up pooling. With one sweep an hour, a weekday-hour bucket gains one sample a week, so on
 * its own it needs weeks before it says anything. While it is too thin (fewer samples than the
 * rule's minimum), the same hour of its day class stands in: Mon–Fri pooled together, Sat–Sun
 * pooled together (the pool includes the bucket's own samples). Once the bucket has the minimum
 * it alone decides, also when it says NO: a well-sampled bucket with a low ratio vetoes its pool,
 * so the per-weekday pattern takes over as it fills. Computed from the stored buckets; nothing
 * extra is stored.
 */
export function poolOf(dow: number): PresencePool {
  return dow === 0 || dow === 6 ? 'weekend' : 'workdays';
}

interface Cell { online: number; total: number }
interface Evidence extends Cell { basis: 'bucket' | 'pooled' }

/** Pool sums per (pool, hour): index 0..23 workdays, 24..47 weekend. */
function poolGrid(grid: Cell[]): Cell[] {
  const pools = Array.from({ length: 48 }, () => ({ online: 0, total: 0 }));
  for (let dow = 0; dow < 7; dow++) {
    const base = poolOf(dow) === 'weekend' ? 24 : 0;
    for (let hour = 0; hour < 24; hour++) {
      const g = grid[bucketIndex(dow, hour)];
      pools[base + hour].online += g.online;
      pools[base + hour].total += g.total;
    }
  }
  return pools;
}

/** The samples that decide one weekday-hour: its own bucket when it has `minSamples`, else its pool when that has; else null. */
function evidence(grid: Cell[], pools: Cell[], dow: number, hour: number, minSamples: number): Evidence | null {
  const own = grid[bucketIndex(dow, hour)];
  if (own.total >= minSamples) return { online: own.online, total: own.total, basis: 'bucket' };
  const pool = pools[(poolOf(dow) === 'weekend' ? 24 : 0) + hour];
  if (pool.total >= minSamples) return { online: pool.online, total: pool.total, basis: 'pooled' };
  return null;
}

// ---------------------------------------------------------------- typical windows + label

/**
 * Consecutive hours of one weekday whose ratio is ≥ WINDOW_MIN_RATIO, merged. Each hour is judged
 * by its own bucket when that has ≥ minSamples, else by its day-class pool (see poolOf); a window
 * counts its pooled hours in `pooledHours`.
 */
export function typicalWindows(buckets: PresenceBucket[], minRatio: number = WINDOW_MIN_RATIO, minSamples: number = WINDOW_MIN_SAMPLES): TypicalWindow[] {
  const grid = bucketGrid(buckets);
  const pools = poolGrid(grid);
  const out: TypicalWindow[] = [];
  for (let dow = 0; dow < 7; dow++) {
    let start = -1;
    let on = 0;
    let tot = 0;
    let pooledHours = 0;
    for (let hour = 0; hour <= 24; hour++) {
      const e = hour < 24 ? evidence(grid, pools, dow, hour, minSamples) : null;
      if (e && e.online / e.total >= minRatio) {
        if (start < 0) { start = hour; on = 0; tot = 0; pooledHours = 0; }
        on += e.online;
        tot += e.total;
        if (e.basis === 'pooled') pooledHours++;
      } else if (start >= 0) {
        out.push({ dow, fromHour: start, toHour: hour, ratio: round2(on / tot), pooledHours });
        start = -1;
      }
    }
  }
  return out;
}

/** Whether the windows' hours rest on own buckets, pools or both (null = no windows). */
export function typicalBasis(windows: TypicalWindow[]): TypicalBasis {
  if (windows.length === 0) return null;
  const hours = windows.reduce((n, w) => n + (w.toHour - w.fromHour), 0);
  const pooled = windows.reduce((n, w) => n + w.pooledHours, 0);
  return pooled === 0 ? 'bucket' : pooled === hours ? 'pooled' : 'mixed';
}

const hh = (h: number): string => `${String(h).padStart(2, '0')}:00`;

/**
 * "Mon–Fri 08:00–18:00; Sat 10:00–12:00": weekdays (Mon first) with identical windows
 * that follow each other collapse into a range; every day the same → "Every day …".
 */
export function typicalLabel(windows: TypicalWindow[]): string | null {
  if (windows.length === 0) return null;
  const sig = (dow: number): string => windows.filter(w => w.dow === dow).map(w => `${hh(w.fromHour)}–${hh(w.toHour)}`).join(', ');
  const sigs = WEEK_ORDER.map(d => ({ dow: d, sig: sig(d) }));
  if (sigs.every(s => s.sig === sigs[0].sig)) return `Every day ${sigs[0].sig}`;
  const parts: string[] = [];
  let i = 0;
  while (i < sigs.length) {
    let j = i;
    while (j + 1 < sigs.length && sigs[j + 1].sig === sigs[i].sig) j++;
    if (sigs[i].sig) {
      const days = i === j ? DOW_NAMES[sigs[i].dow] : `${DOW_NAMES[sigs[i].dow]}–${DOW_NAMES[sigs[j].dow]}`;
      parts.push(`${days} ${sigs[i].sig}`);
    }
    i = j + 1;
  }
  return parts.join('; ');
}

// ---------------------------------------------------------------- ETA

/**
 * When the host is next likely online, walking forward from `now`:
 *  1. bucket: hour by hour (the current hour first, then up to 7 days ahead), the first
 *     weekday-hour that qualifies with ratio ≥ ETA_MIN_RATIO over ≥ ETA_MIN_SAMPLES samples;
 *     `at` = the start of that hour (`now` for the current hour). Each hour is judged by
 *     its own bucket when that has ≥ ETA_MIN_SAMPLES (basis bucket, confidence = its ratio;
 *     a low ratio there is a NO that its pool cannot overrule), else by the same hour pooled
 *     over its day class, Mon–Fri or Sat–Sun (basis pooled, confidence =
 *     POOLED_CONFIDENCE_SCALE × the pooled ratio). The first hour that qualifies either way
 *     wins, so an earlier pooled hour beats a later own-bucket hour.
 *  2. transition: no hour qualifies but online transitions exist: the median
 *     hour-of-day of the newest ETA_TRANSITIONS online transitions, at its next
 *     occurrence; confidence = TRANSITION_CONFIDENCE_SCALE × the share of those
 *     transitions within ±1 h of the median.
 *  3. none: at null, confidence 0.
 */
export function nextLikelyOnline(data: Pick<PresenceData, 'buckets' | 'transitions'>, now: number, timeZone: string | null = null): NextLikelyOnline {
  const grid = bucketGrid(data.buckets);
  const pools = poolGrid(grid);
  const phase = hourPhaseMs(now, timeZone);
  const hourStart = Math.floor((now - phase) / HOUR_MS) * HOUR_MS + phase;
  for (let k = 0; k < ETA_HORIZON_HOURS; k++) {
    const t = hourStart + k * HOUR_MS;
    const { dow, hour } = bucketOf(t, timeZone);
    const e = evidence(grid, pools, dow, hour, ETA_MIN_SAMPLES);
    if (e && e.online / e.total >= ETA_MIN_RATIO) {
      const at = new Date(k === 0 ? now : t).toISOString();
      const ratio = e.online / e.total;
      return e.basis === 'bucket'
        ? { at, confidence: round2(ratio), basis: 'bucket' }
        : { at, confidence: round2(POOLED_CONFIDENCE_SCALE * ratio), basis: 'pooled', pool: poolOf(dow) };
    }
  }
  const onlineHours = data.transitions
    .filter(t => t.online && Number.isFinite(Date.parse(t.at)))
    .slice(0, ETA_TRANSITIONS)
    .map(t => bucketOf(Date.parse(t.at), timeZone).hour);
  if (onlineHours.length > 0) {
    const sorted = [...onlineHours].sort((a, b) => a - b);
    const median = sorted[Math.floor((sorted.length - 1) / 2)];
    const near = onlineHours.filter(h => Math.min(Math.abs(h - median), 24 - Math.abs(h - median)) <= 1).length;
    for (let k = 0; k < 24; k++) {
      const t = hourStart + k * HOUR_MS;
      if (bucketOf(t, timeZone).hour === median) {
        return { at: new Date(k === 0 ? now : t).toISOString(), confidence: round2(TRANSITION_CONFIDENCE_SCALE * near / onlineHours.length), basis: 'transition' };
      }
    }
  }
  return { at: null, confidence: 0, basis: 'none' };
}

// ---------------------------------------------------------------- agent last sync

const offsetFormatters = new Map<string, Intl.DateTimeFormat>();

/** UTC offset (ms, local − UTC) of `timeZone` at instant `ms`. */
export function zoneOffsetMs(ms: number, timeZone: string): number {
  let f = offsetFormatters.get(timeZone);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { timeZone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    offsetFormatters.set(timeZone, f);
  }
  const o: Record<string, number> = {};
  for (const p of f.formatToParts(new Date(ms))) if (p.type !== 'literal') o[p.type] = parseInt(p.value, 10);
  const wall = Date.UTC(o.year, o.month - 1, o.day, o.hour % 24, o.minute, o.second);
  return wall - Math.floor(ms / 1000) * 1000;
}

const NAIVE_TIME = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3})\d*)?)?$/;

/**
 * A console timestamp as epoch ms. Strings with a zone (Z / ±hh:mm) parse as given; the console's
 * usual offset-less "2025-07-24T13:14:52" is wall-clock time in `timeZone` (null = the process
 * zone). The console reports them in its own local zone (PRESENCE_LASTSYNC_TIMEZONE), not necessarily UTC: read
 * in the wrong zone they can lie after the response's own Date header. null = unparseable.
 */
export function parseConsoleTime(raw: unknown, timeZone: string | null = null): number | null {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return null;
  const m = NAIVE_TIME.exec(s);
  if (!m) {
    if (!/(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(s)) return null;
    const ms = Date.parse(s);
    return Number.isFinite(ms) ? ms : null;
  }
  const [y, mo, d, h, mi, sec, frac] = [m[1], m[2], m[3], m[4], m[5], m[6] ?? '0', (m[7] ?? '0').padEnd(3, '0')].map(v => parseInt(v, 10));
  const wall = Date.UTC(y, mo - 1, d, h, mi, sec, frac);
  const back = new Date(wall);
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || h > 23 || mi > 59 || sec > 59) return null;
  // A wall-clock time maps to 0 instants (skipped by a DST change: rejected, it never happened), 1,
  // or 2 (the repeated autumn hour: the earlier one, since a sync time is only used as a lower
  // bound of "last online"). Candidates: the time minus each offset in force around it, kept when
  // the instant reads back as the same wall clock.
  if (!timeZone) {
    const local = new Date(y, mo - 1, d, h, mi, sec, frac);
    const ok = local.getFullYear() === y && local.getMonth() === mo - 1 && local.getDate() === d && local.getHours() === h && local.getMinutes() === mi;
    return ok && Number.isFinite(local.getTime()) ? local.getTime() : null;
  }
  const hits = [...new Set([zoneOffsetMs(wall - 86_400_000, timeZone), zoneOffsetMs(wall, timeZone), zoneOffsetMs(wall + 86_400_000, timeZone)])]
    .map(off => wall - off)
    .filter(ms => wall - ms === zoneOffsetMs(ms, timeZone));
  return hits.length ? Math.min(...hits) : null;
}

/**
 * The agent's last sync as a usable instant for a sample stamped `sampleMs`: parsed (see
 * parseConsoleTime), ignored when unparseable, a placeholder before 2000 or more than
 * LASTSYNC_MAX_SKEW_MS after `readMs` (when the row was actually read: a sweep stamps every page
 * with its start, later pages are read minutes after; default = sampleMs), and clamped to the
 * sample time otherwise, so derived times stay inside (previous sample, this sample].
 */
export function validLastSync(raw: unknown, sampleMs: number, timeZone: string | null = null, readMs: number = sampleMs): number | null {
  const ms = parseConsoleTime(raw, timeZone);
  if (ms === null || !Number.isFinite(sampleMs) || ms < LASTSYNC_MIN_MS) return null;
  const bound = Number.isFinite(readMs) ? Math.max(readMs, sampleMs) : sampleMs;
  if (ms > bound + LASTSYNC_MAX_SKEW_MS) return null;
  return Math.min(ms, sampleMs);
}

/** What the presence state knew before this observation (epoch ms; null = unknown). */
export interface PresencePrior {
  lastState: boolean | null;
  lastSampleMs: number | null;
  lastOnlineMs: number | null;
}

export interface LastSyncEffect {
  /** New last_online_at (null = keep the stored rule: the sample time when online, else unchanged). */
  lastOnlineMs: number | null;
  /** Time of the offline transition this observation records (null = the sample time, or none when no flip). */
  offlineAtMs: number | null;
  /**
   * Seen offline in this and the previous sample, yet the agent synced in between: an online
   * episode the sweeps missed. Recorded as its END only (an offline transition at offlineAtMs).
   */
  missedEpisode: boolean;
}

const NO_EFFECT: LastSyncEffect = { lastOnlineMs: null, offlineAtMs: null, missedEpisode: false };

/**
 * What the agent's last sync (validLastSync) adds to an observation, without extra console calls.
 * A sync means the host was online at that instant; it is a LOWER bound of when it was last
 * online (the agent syncs periodically: in the captured traffic online hosts showed a lastSync
 * up to ~2 h old), so it never moves anything backwards and is only used when it is news:
 *  - online observation: nothing (the sample time is a later online instant than any lastSync).
 *  - offline, lastSync not after the previous sample or the stored last online: nothing new.
 *  - offline, first observation: last online = lastSync; the first transition stays at the sample time.
 *  - offline after online (flip): last online = lastSync and the offline transition is stamped at
 *    lastSync, which then lies in (previous sample, this sample]; without such a lastSync the flip
 *    keeps the sample time (nothing narrows it).
 *  - offline after offline, lastSync after the previous sample: a missed online episode; last
 *    online = lastSync plus an offline transition at lastSync (its end). Its START is unknown and
 *    is not invented: no online transition is recorded, so the transition-based ETA (which reads
 *    online transitions) stays on observed starts only.
 * Bucket samples are never derived from lastSync (see InventoryStore.recordPresence).
 */
export function lastSyncEffect(prior: PresencePrior | null, online: boolean, sampleMs: number, lastSyncMs: number | null): LastSyncEffect {
  if (online || lastSyncMs === null || !Number.isFinite(lastSyncMs) || lastSyncMs > sampleMs) return NO_EFFECT;
  if (prior?.lastSampleMs != null && lastSyncMs <= prior.lastSampleMs) return NO_EFFECT;
  if (prior?.lastOnlineMs != null && lastSyncMs <= prior.lastOnlineMs) return NO_EFFECT;
  if (!prior || prior.lastState === null) return { lastOnlineMs: lastSyncMs, offlineAtMs: null, missedEpisode: false };
  if (prior.lastState) return { lastOnlineMs: lastSyncMs, offlineAtMs: lastSyncMs, missedEpisode: false };
  return { lastOnlineMs: lastSyncMs, offlineAtMs: lastSyncMs, missedEpisode: true };
}

/** host_presence_state row → PresencePrior (undefined row = null). */
export function priorOf(row: Record<string, unknown> | undefined | null): PresencePrior | null {
  if (!row) return null;
  const ms = (v: unknown): number | null => {
    const t = typeof v === 'string' ? Date.parse(v) : NaN;
    return Number.isFinite(t) ? t : null;
  };
  return {
    lastState: row.last_state === null || row.last_state === undefined ? null : Number(row.last_state) === 1,
    lastSampleMs: ms(row.last_sample_at),
    lastOnlineMs: ms(row.last_online_at),
  };
}

// ---------------------------------------------------------------- stats

export function computePresenceStats(data: PresenceData, now: number | Date, timeZone: string | null = null): PresenceStatsResult {
  const nowMs = typeof now === 'number' ? now : now.getTime();
  let online = 0;
  let total = 0;
  const onByDow = [0, 0, 0, 0, 0, 0, 0];
  const totByDow = [0, 0, 0, 0, 0, 0, 0];
  for (const b of data.buckets) {
    if (b.dow < 0 || b.dow > 6) continue;
    online += b.online;
    total += b.total;
    onByDow[b.dow] += b.online;
    totByDow[b.dow] += b.total;
  }
  const windows = typicalWindows(data.buckets);
  const st = data.state;
  const oldest = data.transitions.length ? data.transitions[data.transitions.length - 1].at : null;
  const newest = data.transitions[0] ?? null;
  const lastState = st ? st.lastState : newest ? newest.online : null;
  return {
    samples: total,
    firstSeenAt: st?.firstSeenAt ?? oldest,
    lastOnlineAt: st?.lastOnlineAt ?? data.transitions.find(t => t.online)?.at ?? null,
    lastOfflineAt: st?.lastOfflineAt ?? data.transitions.find(t => !t.online)?.at ?? null,
    lastSampleAt: st?.lastSampleAt ?? null,
    onlineRatio: total > 0 ? round2(online / total) : null,
    currentState: lastState === true ? 'online' : lastState === false ? 'offline' : 'unknown',
    typicalWindows: windows,
    typicalLabel: typicalLabel(windows),
    typicalBasis: typicalBasis(windows),
    nextLikelyOnline: nextLikelyOnline(data, nowMs, timeZone),
    uptimeByDow: onByDow.map((o, i) => (totByDow[i] > 0 ? round2(o / totByDow[i]) : 0)),
    samplesByDow: totByDow,
    timeZone,
  };
}

export function compactPresence(s: PresenceStatsResult): CompactPresence {
  return {
    currentState: s.currentState,
    lastOnlineAt: s.lastOnlineAt,
    nextLikelyOnline: s.nextLikelyOnline,
    typicalLabel: s.typicalLabel,
    typicalBasis: s.typicalBasis,
    samples: s.samples,
    onlineRatio: s.onlineRatio,
    timeZone: s.timeZone,
  };
}

// ---------------------------------------------------------------- store-backed

/** Batch lookup the dashboard uses: key (protected entity id or endpoint id) → compact presence. */
export type PresenceLookup = (keys: string[]) => Promise<Record<string, CompactPresence>>;

export class PresenceStats {
  constructor(private readonly store: InventoryStore) {}

  get timeZone(): string | null {
    return this.store.presenceConfig.timeZone;
  }

  /** Stats for one host by protected entity id or endpoint id; null when the index has neither the host nor samples. */
  async forHost(id: string, now: number | Date = Date.now()): Promise<(PresenceStatsResult & { protectedEntityId: string }) | null> {
    const ids = await this.store.resolvePresenceIds([id]);
    const pe = ids.get(id) ?? id;
    const data = (await this.store.presenceData([pe], this.store.presenceConfig.transitionsPerHost)).get(pe);
    if (!data || (data.buckets.length === 0 && data.transitions.length === 0 && !data.state)) {
      return ids.has(id) ? { protectedEntityId: pe, ...computePresenceStats({ buckets: [], transitions: [], state: null }, now, this.timeZone) } : null;
    }
    return { protectedEntityId: pe, ...computePresenceStats(data, now, this.timeZone) };
  }

  /** Compact presence for many keys at once (keys without data are left out). */
  async compactFor(keys: string[], now: number | Date = Date.now()): Promise<Record<string, CompactPresence>> {
    const uniq = [...new Set(keys.filter(k => typeof k === 'string' && k.length > 0))].slice(0, 500);
    if (uniq.length === 0) return {};
    const ids = await this.store.resolvePresenceIds(uniq);
    const peIds = [...new Set(uniq.map(k => ids.get(k) ?? k))];
    const data = await this.store.presenceData(peIds, ETA_TRANSITIONS, true);
    const out: Record<string, CompactPresence> = {};
    for (const k of uniq) {
      const d = data.get(ids.get(k) ?? k);
      if (d) out[k] = compactPresence(computePresenceStats(d, now, this.timeZone));
    }
    return out;
  }

  lookup(): PresenceLookup {
    return keys => this.compactFor(keys);
  }
}
