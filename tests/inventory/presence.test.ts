/**
 * Host presence tracker maths (src/inventory/presence.ts): buckets, typical windows, the
 * label, the ETA rule and the stats. Pure functions, fixed `now`, buckets in UTC.
 */
import {
  bucketOf, compactPresence, computePresenceStats, nextLikelyOnline, readPresenceConfig, typicalBasis, typicalLabel, typicalWindows,
  type PresenceBucket, type PresenceTransition,
} from '../../src/inventory/presence.js';

const UTC = 'UTC';
/** Sat 2026-11-07 12:00 UTC (2026-11-09 is a Monday). */
const SAT_NOON = Date.parse('2026-11-07T12:00:00.000Z');

/** Office host: Mon–Fri 08:00–18:00 online 9 of 10 samples, every other bucket 0 of 10. */
function officeBuckets(extra: (dow: number, hour: number) => [number, number] | null = () => null): PresenceBucket[] {
  const out: PresenceBucket[] = [];
  for (let dow = 0; dow < 7; dow++) {
    for (let hour = 0; hour < 24; hour++) {
      const x = extra(dow, hour);
      const office = dow >= 1 && dow <= 5 && hour >= 8 && hour < 18;
      const [online, total] = x ?? (office ? [9, 10] : [0, 10]);
      out.push({ dow, hour, online, total, lastSampleAt: null });
    }
  }
  return out;
}

describe('readPresenceConfig', () => {
  it('defaults, overrides and rejects an unknown zone', () => {
    expect(readPresenceConfig({})).toEqual({ enabled: true, transitionsPerHost: 200, timeZone: 'UTC' });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(readPresenceConfig({ PRESENCE_ENABLED: 'false', PRESENCE_TRANSITIONS_PER_HOST: '50', PRESENCE_TIMEZONE: 'Europe/Amsterdam' }))
        .toEqual({ enabled: false, transitionsPerHost: 50, timeZone: 'Europe/Amsterdam' });
      expect(readPresenceConfig({ PRESENCE_TIMEZONE: 'Mars/Olympus' }).timeZone).toBeNull();
      expect(warn).toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });
});

describe('bucketOf', () => {
  it('maps an instant to weekday (0 = Sunday) and hour in the zone', () => {
    expect(bucketOf(Date.parse('2026-11-09T08:30:00Z'), UTC)).toEqual({ dow: 1, hour: 8 });
    expect(bucketOf(Date.parse('2026-11-08T23:59:59Z'), UTC)).toEqual({ dow: 0, hour: 23 });
    // Europe/Amsterdam is UTC+1 in November: Sunday 23:30 UTC is Monday 00:30 there
    expect(bucketOf(Date.parse('2026-11-08T23:30:00Z'), 'Europe/Amsterdam')).toEqual({ dow: 1, hour: 0 });
  });
});

describe('typicalWindows + typicalLabel', () => {
  it('merges consecutive qualifying hours per weekday and collapses Mon–Fri', () => {
    const w = typicalWindows(officeBuckets());
    expect(w).toHaveLength(5);
    expect(w[0]).toEqual({ dow: 1, fromHour: 8, toHour: 18, ratio: 0.9, pooledHours: 0 });
    expect(typicalLabel(w)).toBe('Mon–Fri 08:00–18:00');
  });

  it('lists differing days separately and keeps several windows of one day', () => {
    const b = officeBuckets((dow, hour) => (dow === 6 && (hour === 10 || hour === 11) ? [7, 10] : dow === 3 && hour === 12 ? [1, 10] : null));
    const w = typicalWindows(b);
    expect(w.filter(x => x.dow === 3)).toEqual([{ dow: 3, fromHour: 8, toHour: 12, ratio: 0.9, pooledHours: 0 }, { dow: 3, fromHour: 13, toHour: 18, ratio: 0.9, pooledHours: 0 }]);
    expect(typicalLabel(w)).toBe('Mon–Tue 08:00–18:00; Wed 08:00–12:00, 13:00–18:00; Thu–Fri 08:00–18:00; Sat 10:00–12:00');
  });

  it('labels an always-on host and ignores single-sample buckets', () => {
    const always = officeBuckets(() => [10, 10]);
    expect(typicalLabel(typicalWindows(always))).toBe('Every day 00:00–24:00');
    const once: PresenceBucket[] = [{ dow: 2, hour: 9, online: 1, total: 1, lastSampleAt: null }];
    expect(typicalWindows(once)).toEqual([]);
    expect(typicalLabel([])).toBeNull();
  });

  it('applies the 0.6 threshold to the bucket ratio', () => {
    const b: PresenceBucket[] = [
      { dow: 1, hour: 8, online: 6, total: 10, lastSampleAt: null },
      { dow: 1, hour: 9, online: 5, total: 10, lastSampleAt: null },
    ];
    expect(typicalWindows(b).filter(w => w.dow === 1)).toEqual([{ dow: 1, fromHour: 8, toHour: 9, ratio: 0.6, pooledHours: 0 }]);
  });
});

describe('nextLikelyOnline', () => {
  it('walks forward to the first bucket with ratio >= 0.5 and >= 3 samples', () => {
    expect(nextLikelyOnline({ buckets: officeBuckets(), transitions: [] }, SAT_NOON, UTC))
      .toEqual({ at: '2026-11-09T08:00:00.000Z', confidence: 0.9, basis: 'bucket' });
  });

  it('answers now inside a qualifying hour and the next hour start otherwise', () => {
    const monMid = Date.parse('2026-11-09T10:30:00.000Z');
    expect(nextLikelyOnline({ buckets: officeBuckets(), transitions: [] }, monMid, UTC))
      .toEqual({ at: '2026-11-09T10:30:00.000Z', confidence: 0.9, basis: 'bucket' });
    const monEvening = Date.parse('2026-11-09T19:10:00.000Z');
    expect(nextLikelyOnline({ buckets: officeBuckets(), transitions: [] }, monEvening, UTC).at).toBe('2026-11-10T08:00:00.000Z');
  });

  it('needs 3 samples and ratio 0.5 (ratio 0.5 qualifies, 2 samples do not)', () => {
    const b: PresenceBucket[] = [
      { dow: 6, hour: 14, online: 2, total: 2, lastSampleAt: null },
      { dow: 6, hour: 15, online: 2, total: 4, lastSampleAt: null },
    ];
    expect(nextLikelyOnline({ buckets: b, transitions: [] }, SAT_NOON, UTC)).toEqual({ at: '2026-11-07T15:00:00.000Z', confidence: 0.5, basis: 'bucket' });
  });

  it('falls back to the median hour of recent online transitions', () => {
    const tr: PresenceTransition[] = [
      { at: '2026-11-06T09:10:00.000Z', online: true },
      { at: '2026-11-05T18:00:00.000Z', online: false },
      { at: '2026-11-05T09:20:00.000Z', online: true },
      { at: '2026-11-04T10:05:00.000Z', online: true },
      { at: '2026-11-03T15:00:00.000Z', online: true },
    ];
    // online hours 9, 9, 10, 15 → lower median 9; 3 of 4 within ±1 h → 0.5 × 0.75
    expect(nextLikelyOnline({ buckets: [], transitions: tr }, SAT_NOON, UTC)).toEqual({ at: '2026-11-08T09:00:00.000Z', confidence: 0.38, basis: 'transition' });
  });

  it('walks local hour boundaries in half- and quarter-hour zones', () => {
    // Kathmandu is UTC+05:45: local Mon 08:00 = Mon 02:15 UTC
    const b: PresenceBucket[] = [{ dow: 1, hour: 8, online: 4, total: 4, lastSampleAt: null }];
    expect(nextLikelyOnline({ buckets: b, transitions: [] }, SAT_NOON, 'Asia/Kathmandu').at).toBe('2026-11-09T02:15:00.000Z');
    expect(nextLikelyOnline({ buckets: b, transitions: [] }, SAT_NOON, 'Asia/Kolkata').at).toBe('2026-11-09T02:30:00.000Z');
  });

  it('returns basis none without data', () => {
    expect(nextLikelyOnline({ buckets: [], transitions: [{ at: '2026-11-06T09:00:00Z', online: false }] }, SAT_NOON, UTC))
      .toEqual({ at: null, confidence: 0, basis: 'none' });
  });
});

describe('day-class pooling (warm-up)', () => {
  const b = (dow: number, hour: number, online: number, total: number): PresenceBucket => ({ dow, hour, online, total, lastSampleAt: null });
  /** One week of hourly sweeps: every bucket 1 sample; online Mon–Fri 08:00–18:00. */
  const firstWeek = (): PresenceBucket[] => officeBuckets((dow, hour) => (dow >= 1 && dow <= 5 && hour >= 8 && hour < 18 ? [1, 1] : [0, 1]));
  const SUN_NOON = Date.parse('2026-11-08T12:00:00.000Z');

  it('gives an ETA and a label after one week, marked pooled and with scaled confidence', () => {
    const s = computePresenceStats({ buckets: firstWeek(), transitions: [], state: null }, SAT_NOON, UTC);
    expect(s.nextLikelyOnline).toEqual({ at: '2026-11-09T08:00:00.000Z', confidence: 0.8, basis: 'pooled', pool: 'workdays' });
    expect(s.typicalLabel).toBe('Mon–Fri 08:00–18:00');
    expect(s.typicalBasis).toBe('pooled');
    expect(s.typicalWindows.every(w => w.pooledHours === w.toHour - w.fromHour)).toBe(true);
    expect(compactPresence(s).typicalBasis).toBe('pooled');
  });

  it('lets a well-sampled bucket veto its pool (a NO from its own samples wins)', () => {
    const buckets: PresenceBucket[] = [b(1, 8, 0, 3), b(1, 9, 1, 1)];
    for (let dow = 2; dow <= 5; dow++) buckets.push(b(dow, 8, 1, 1), b(dow, 9, 1, 1));
    // pooled Mon 08:00 would be 4/7 (qualifies); Mon's own 0/3 says no, so Mon 09:00 (pooled 5/5) is next
    expect(nextLikelyOnline({ buckets, transitions: [] }, SUN_NOON, UTC))
      .toEqual({ at: '2026-11-09T09:00:00.000Z', confidence: 0.8, basis: 'pooled', pool: 'workdays' });
    // the veto also keeps Mon 08:00 out of the windows (2 own samples suffice there)
    expect(typicalWindows(buckets).filter(w => w.dow === 1)).toEqual([{ dow: 1, fromHour: 9, toHour: 10, ratio: 1, pooledHours: 1 }]);
  });

  it('takes the first hour ahead that qualifies either way (earlier pooled beats later own bucket)', () => {
    const buckets = [b(1, 8, 1, 1), b(3, 8, 1, 1), b(4, 8, 1, 1), b(2, 10, 4, 4)];
    expect(nextLikelyOnline({ buckets, transitions: [] }, SUN_NOON, UTC))
      .toEqual({ at: '2026-11-09T08:00:00.000Z', confidence: 0.8, basis: 'pooled', pool: 'workdays' });
    // from Mon 09:00 on, Mon 10:00 (no own samples) borrows Tue 10:00 through the pool, a day before Tue's own bucket
    expect(nextLikelyOnline({ buckets, transitions: [] }, Date.parse('2026-11-09T09:00:00.000Z'), UTC))
      .toEqual({ at: '2026-11-09T10:00:00.000Z', confidence: 0.8, basis: 'pooled', pool: 'workdays' });
    // Mon 10:00 with its own NO (0/3) cannot borrow; then Tue's own bucket answers with its plain ratio
    expect(nextLikelyOnline({ buckets: [b(1, 10, 0, 3), b(2, 10, 4, 4)], transitions: [] }, SUN_NOON, UTC))
      .toEqual({ at: '2026-11-10T10:00:00.000Z', confidence: 1, basis: 'bucket' });
  });

  it('uses the own bucket as soon as it has enough samples', () => {
    const buckets = [b(1, 8, 3, 3), b(2, 8, 0, 1), b(3, 8, 0, 1)];
    expect(nextLikelyOnline({ buckets, transitions: [] }, SUN_NOON, UTC)).toEqual({ at: '2026-11-09T08:00:00.000Z', confidence: 1, basis: 'bucket' });
  });

  it('labels a mixed state: some weekdays from their own buckets, the others pooled', () => {
    const buckets: PresenceBucket[] = [];
    for (let hour = 8; hour < 18; hour++) buckets.push(b(1, hour, hour < 17 ? 2 : 0, 2)); // Mon, two weeks: 08–17
    for (let dow = 2; dow <= 5; dow++) for (let hour = 8; hour < 18; hour++) buckets.push(b(dow, hour, 1, 1)); // Tue–Fri, one week
    // Tue 17:00 pooled = Mon 0/2 + Tue–Fri 4/4 = 4/6 ≥ 0.6
    const w = typicalWindows(buckets);
    expect(typicalLabel(w)).toBe('Mon 08:00–17:00; Tue–Fri 08:00–18:00');
    expect(typicalBasis(w)).toBe('mixed');
  });

  it('counts the basis per hour: a window with an own and a pooled hour is mixed', () => {
    const buckets = [b(1, 8, 2, 2), b(2, 9, 1, 1), b(3, 9, 1, 1)];
    const w = typicalWindows(buckets);
    expect(w.find(x => x.dow === 1)).toEqual({ dow: 1, fromHour: 8, toHour: 10, ratio: 1, pooledHours: 1 });
    expect(typicalBasis(w.filter(x => x.dow === 1))).toBe('mixed');
    expect(typicalBasis(w.filter(x => x.dow === 4))).toBe('pooled');
  });

  it('pools Sat with Sun, apart from the working days, and still needs 3 samples for an ETA', () => {
    const buckets = [b(6, 10, 1, 1), b(0, 10, 1, 1), b(6, 11, 1, 1), b(0, 11, 1, 1), b(1, 10, 0, 1)];
    const s = computePresenceStats({ buckets, transitions: [], state: null }, SAT_NOON, UTC);
    expect(s.typicalLabel).toBe('Sat–Sun 10:00–12:00');
    expect(s.nextLikelyOnline).toEqual({ at: null, confidence: 0, basis: 'none' });
    expect(nextLikelyOnline({ buckets: [...buckets, b(6, 10, 1, 1)], transitions: [] }, SAT_NOON, UTC))
      .toEqual({ at: '2026-11-08T10:00:00.000Z', confidence: 0.8, basis: 'pooled', pool: 'weekend' });
  });
});

describe('computePresenceStats', () => {
  it('summarises samples, ratios, weekday uptime and the current state', () => {
    const s = computePresenceStats({
      buckets: officeBuckets(),
      transitions: [{ at: '2026-11-06T18:00:00.000Z', online: false }, { at: '2026-11-06T08:00:00.000Z', online: true }],
      state: { firstSeenAt: '2026-10-01T00:00:00.000Z', lastSampleAt: '2026-11-07T11:00:00.000Z', lastOnlineAt: '2026-11-06T17:00:00.000Z', lastOfflineAt: '2026-11-07T11:00:00.000Z', lastState: false, samples: 1680 },
    }, new Date(SAT_NOON), UTC);
    expect(s).toMatchObject({
      samples: 1680, firstSeenAt: '2026-10-01T00:00:00.000Z', lastOnlineAt: '2026-11-06T17:00:00.000Z', lastOfflineAt: '2026-11-07T11:00:00.000Z',
      onlineRatio: 0.27, currentState: 'offline', typicalLabel: 'Mon–Fri 08:00–18:00', timeZone: UTC,
      nextLikelyOnline: { at: '2026-11-09T08:00:00.000Z', confidence: 0.9, basis: 'bucket' },
    });
    expect(s.uptimeByDow).toEqual([0, 0.38, 0.38, 0.38, 0.38, 0.38, 0]);
    expect(s.samplesByDow).toEqual([240, 240, 240, 240, 240, 240, 240]);
    expect(compactPresence(s)).toEqual({
      currentState: 'offline', lastOnlineAt: '2026-11-06T17:00:00.000Z', nextLikelyOnline: s.nextLikelyOnline,
      typicalLabel: 'Mon–Fri 08:00–18:00', typicalBasis: 'bucket', samples: 1680, onlineRatio: 0.27, timeZone: UTC,
    });
  });

  it('handles an empty host', () => {
    const s = computePresenceStats({ buckets: [], transitions: [], state: null }, SAT_NOON, UTC);
    expect(s).toMatchObject({ samples: 0, onlineRatio: null, currentState: 'unknown', typicalWindows: [], typicalLabel: null, nextLikelyOnline: { basis: 'none' } });
    expect(s.uptimeByDow).toEqual([0, 0, 0, 0, 0, 0, 0]);
  });
});
