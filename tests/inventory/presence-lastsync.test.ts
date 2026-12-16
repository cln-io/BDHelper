/**
 * The agent's last sync in presence (src/inventory/presence.ts parseConsoleTime / validLastSync /
 * lastSyncEffect, and InventoryStore.recordPresence / recordObservations over an in-memory store):
 * offline observations get a sharper last-online time, flip time and missed online episodes;
 * buckets stay one sample per sweep; online observations never move backwards.
 */
import {
  LASTSYNC_MAX_SKEW_MS, lastSyncEffect, lastSyncZone, parseConsoleTime, readPresenceConfig, validLastSync,
} from '../../src/inventory/presence.js';
import { InventoryStore } from '../../src/inventory/store.js';
import { pe } from './helpers.js';

const MIN = 60_000;
const T0 = Date.parse('2026-11-02T09:00:00.000Z'); // Monday
const iso = (ms: number): string => new Date(ms).toISOString();
/** Offset-less console format of an instant, in UTC (the tests' lastSync zone). */
const naive = (ms: number): string => iso(ms).slice(0, 19);

describe('parseConsoleTime', () => {
  it('reads offset-less console times as wall clock in the zone', () => {
    // Europe/Amsterdam is UTC+2 in July, UTC+1 in November
    expect(iso(parseConsoleTime('2025-07-24T13:14:52', 'Europe/Amsterdam')!)).toBe('2025-07-24T11:14:52.000Z');
    expect(iso(parseConsoleTime('2026-11-16 09:00:00', 'Europe/Amsterdam')!)).toBe('2026-11-16T08:00:00.000Z');
    expect(iso(parseConsoleTime('2026-11-16T09:00:00.25', 'UTC')!)).toBe('2026-11-16T09:00:00.250Z');
    expect(iso(parseConsoleTime('2026-11-16T09:00', 'UTC')!)).toBe('2026-11-16T09:00:00.000Z');
    // the morning after the spring-forward night
    expect(iso(parseConsoleTime('2026-03-29T09:00:00', 'Europe/Amsterdam')!)).toBe('2026-03-29T07:00:00.000Z');
  });

  it('rejects a wall-clock time skipped by DST and takes the earlier instant of a repeated hour', () => {
    expect(parseConsoleTime('2026-03-29T02:30:00', 'Europe/Amsterdam')).toBeNull();
    expect(iso(parseConsoleTime('2026-03-29T01:59:59', 'Europe/Amsterdam')!)).toBe('2026-03-29T00:59:59.000Z');
    expect(iso(parseConsoleTime('2026-03-29T03:00:00', 'Europe/Amsterdam')!)).toBe('2026-03-29T01:00:00.000Z');
    // 02:30 happens twice on 2026-10-25 (CEST, then CET)
    expect(iso(parseConsoleTime('2026-10-25T02:30:00', 'Europe/Amsterdam')!)).toBe('2026-10-25T00:30:00.000Z');
    expect(iso(parseConsoleTime('2026-10-25T03:30:00', 'Europe/Amsterdam')!)).toBe('2026-10-25T02:30:00.000Z');
    expect(iso(parseConsoleTime('2026-11-16T09:00:00.25', 'Asia/Kathmandu')!)).toBe('2026-11-16T03:15:00.250Z');
  });

  it('fits the captured traffic: read in Europe/Amsterdam the sync lies before the response Date, read as UTC after it', () => {
    // browse_to_the_device: response Date Thu, 24 Jul 2025 11:43:11 GMT, host online, lastSync 2025-07-24T13:14:52
    const date = Date.parse('2025-07-24T11:43:11Z');
    expect(parseConsoleTime('2025-07-24T13:14:52', 'Europe/Amsterdam')!).toBeLessThan(date);
    expect(parseConsoleTime('2025-07-24T13:14:52', 'UTC')!).toBeGreaterThan(date);
  });

  it('honours explicit zones and rejects junk', () => {
    expect(iso(parseConsoleTime('2026-11-16T09:00:00Z', 'Europe/Amsterdam')!)).toBe('2026-11-16T09:00:00.000Z');
    expect(iso(parseConsoleTime('2026-11-16T09:00:00+01:00', 'UTC')!)).toBe('2026-11-16T08:00:00.000Z');
    for (const bad of ['', 'yesterday', '2026-02-30T10:00:00', '2026-11-16T25:00:00', '16/11/2026 09:00', null, 1763283600000, {}]) {
      expect(parseConsoleTime(bad, 'UTC')).toBeNull();
    }
  });
});

describe('validLastSync', () => {
  it('clamps small future skew to the sample time, ignores later values and placeholders', () => {
    expect(validLastSync(naive(T0 - 30 * MIN), T0, 'UTC')).toBe(T0 - 30 * MIN);
    expect(validLastSync(naive(T0 + 5 * MIN), T0, 'UTC')).toBe(T0);
    expect(validLastSync(naive(T0 + LASTSYNC_MAX_SKEW_MS + MIN), T0, 'UTC')).toBeNull();
    expect(validLastSync('0001-01-01T00:00:00', T0, 'UTC')).toBeNull();
    expect(validLastSync('garbage', T0, 'UTC')).toBeNull();
    expect(validLastSync(naive(T0), NaN, 'UTC')).toBeNull();
    // a page read 20 min after the sweep start may carry a sync from after the start: accepted, clamped
    expect(validLastSync(naive(T0 + 15 * MIN), T0, 'UTC')).toBeNull();
    expect(validLastSync(naive(T0 + 15 * MIN), T0, 'UTC', T0 + 20 * MIN)).toBe(T0);
  });
});

describe('lastSyncEffect', () => {
  const prev = (lastState: boolean | null, lastSampleMs: number, lastOnlineMs: number | null) => ({ lastState, lastSampleMs, lastOnlineMs });

  it('ignores online observations (a lagging sync must not move anything back)', () => {
    expect(lastSyncEffect(prev(false, T0 - 60 * MIN, null), true, T0, T0 - 10 * MIN)).toEqual({ lastOnlineMs: null, offlineAtMs: null, missedEpisode: false });
  });

  it('stamps an online -> offline flip at the sync when it lies after the previous sample', () => {
    expect(lastSyncEffect(prev(true, T0 - 60 * MIN, T0 - 60 * MIN), false, T0, T0 - 20 * MIN))
      .toEqual({ lastOnlineMs: T0 - 20 * MIN, offlineAtMs: T0 - 20 * MIN, missedEpisode: false });
    // a sync from before the previous (online) sample says nothing new: the flip keeps the sample time
    expect(lastSyncEffect(prev(true, T0 - 60 * MIN, T0 - 60 * MIN), false, T0, T0 - 90 * MIN))
      .toEqual({ lastOnlineMs: null, offlineAtMs: null, missedEpisode: false });
  });

  it('records a missed episode (offline in both samples, synced in between) by its end only', () => {
    expect(lastSyncEffect(prev(false, T0 - 60 * MIN, T0 - 600 * MIN), false, T0, T0 - 25 * MIN))
      .toEqual({ lastOnlineMs: T0 - 25 * MIN, offlineAtMs: T0 - 25 * MIN, missedEpisode: true });
    // the same sync seen again by the next sample is not news
    expect(lastSyncEffect(prev(false, T0, T0 - 25 * MIN), false, T0 + 60 * MIN, T0 - 25 * MIN).missedEpisode).toBe(false);
  });

  it('first observation offline: last online from the sync, transition at the sample time', () => {
    expect(lastSyncEffect(null, false, T0, T0 - 3 * 60 * MIN)).toEqual({ lastOnlineMs: T0 - 3 * 60 * MIN, offlineAtMs: null, missedEpisode: false });
  });

  it('never goes backwards past the stored last online time', () => {
    expect(lastSyncEffect(prev(false, T0 - 120 * MIN, T0 - 10 * MIN), false, T0, T0 - 30 * MIN).lastOnlineMs).toBeNull();
  });
});

describe('lastSync zone config', () => {
  it('defaults to PRESENCE_TIMEZONE and is overridable', () => {
    expect(lastSyncZone(readPresenceConfig({}))).toBe('UTC');
    expect(lastSyncZone(readPresenceConfig({ PRESENCE_TIMEZONE: 'Europe/Amsterdam' }))).toBe('Europe/Amsterdam');
    expect(lastSyncZone(readPresenceConfig({ PRESENCE_LASTSYNC_TIMEZONE: 'UTC' }))).toBe('UTC');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(lastSyncZone(readPresenceConfig({ PRESENCE_LASTSYNC_TIMEZONE: 'Mars/Olympus' }))).toBe('UTC');
    } finally {
      warn.mockRestore();
    }
  });
});

describe('presence storage with the agent last sync', () => {
  let store: InventoryStore;
  // In memory: the rules under test are SQL, not file handling (a temp file made each test wait on disk syncs and
  // time out on a busy machine; the file-backed paths are covered by presence-history.test.ts).
  beforeEach(() => {
    store = new InventoryStore(':memory:', { presence: { timeZone: 'UTC' } });
  });
  afterEach(async () => {
    await store.close();
  });

  const host = pe('LS-A');
  const sweep = (ms: number, isOnline: boolean, lastSync: string | null) =>
    store.upsertRecords([{ ...host, specifics: { ...host.specifics, isOnline, lastSync: lastSync ?? undefined } } as typeof host], iso(ms));
  const data = async () => (await store.presenceData([host._id], 200)).get(host._id)!;

  it('stamps the online -> offline flip and the last online time at the sync', async () => {
    await sweep(T0, true, naive(T0 - 5 * MIN));
    await sweep(T0 + 60 * MIN, false, naive(T0 + 35 * MIN));
    const d = await data();
    expect(d.transitions).toEqual([{ at: iso(T0 + 35 * MIN), online: false }, { at: iso(T0), online: true }]);
    expect(d.state).toMatchObject({ lastOnlineAt: iso(T0 + 35 * MIN), lastOfflineAt: iso(T0 + 60 * MIN), lastSampleAt: iso(T0 + 60 * MIN), lastState: false, samples: 2 });
    // buckets: one sample per sweep, at the sweep hour; nothing from the sync
    expect(d.buckets.map(b => [b.hour, b.online, b.total])).toEqual([[9, 1, 1], [10, 0, 1]]);
  });

  it('clamps a sync slightly after the sweep to the sweep time and ignores one far in the future', async () => {
    await sweep(T0, true, null);
    await sweep(T0 + 60 * MIN, false, naive(T0 + 63 * MIN));
    expect((await data()).transitions[0]).toEqual({ at: iso(T0 + 60 * MIN), online: false });
    expect((await data()).state?.lastOnlineAt).toBe(iso(T0 + 60 * MIN));

    await sweep(T0 + 120 * MIN, true, null);
    await sweep(T0 + 180 * MIN, false, naive(T0 + 180 * MIN + LASTSYNC_MAX_SKEW_MS + 5 * MIN));
    const d = await data();
    expect(d.transitions[0]).toEqual({ at: iso(T0 + 180 * MIN), online: false });
    expect(d.state?.lastOnlineAt).toBe(iso(T0 + 120 * MIN));
  });

  it('bounds the sync by the page read time, not the sweep start, on late pages', async () => {
    await sweep(T0, true, null);
    const rec = { ...host, specifics: { ...host.specifics, isOnline: false, lastSync: naive(T0 + 80 * MIN) } } as typeof host;
    await store.upsertRecords([rec], iso(T0 + 60 * MIN), iso(T0 + 85 * MIN));
    const d = await data();
    // the host synced after the sweep start: offline from the sample time at the earliest, online until then
    expect(d.transitions[0]).toEqual({ at: iso(T0 + 60 * MIN), online: false });
    expect(d.state?.lastOnlineAt).toBe(iso(T0 + 60 * MIN));
  });

  it('keeps the sweep time for a flip whose sync predates the previous sample', async () => {
    await sweep(T0, true, naive(T0 - 30 * MIN));
    await sweep(T0 + 60 * MIN, false, naive(T0 - 30 * MIN));
    const d = await data();
    expect(d.transitions[0]).toEqual({ at: iso(T0 + 60 * MIN), online: false });
    expect(d.state?.lastOnlineAt).toBe(iso(T0));
  });

  it('records the end of an online episode between two offline sweeps, once', async () => {
    await sweep(T0, false, naive(T0 - 24 * 60 * MIN));
    await sweep(T0 + 60 * MIN, false, naive(T0 + 20 * MIN));
    await sweep(T0 + 120 * MIN, false, naive(T0 + 20 * MIN)); // same sync again: not news
    const d = await data();
    expect(d.transitions).toEqual([{ at: iso(T0 + 20 * MIN), online: false }, { at: iso(T0), online: false }]);
    expect(d.transitions.some(t => t.online)).toBe(false); // no invented start
    expect(d.state).toMatchObject({ lastOnlineAt: iso(T0 + 20 * MIN), lastState: false, samples: 3 });
    expect(d.buckets.every(b => b.online === 0)).toBe(true);
    const counts = await store.presenceCounts();
    expect(counts.transitions).toBe(2);
  });

  it('first offline observation takes its last online time from the sync', async () => {
    await sweep(T0, false, naive(T0 - 3 * 60 * MIN));
    const d = await data();
    expect(d.transitions).toEqual([{ at: iso(T0), online: false }]);
    expect(d.state?.lastOnlineAt).toBe(iso(T0 - 3 * 60 * MIN));
  });

  it('online sweeps keep the sweep time even when the sync lags', async () => {
    await sweep(T0, false, null);
    await sweep(T0 + 60 * MIN, true, naive(T0 - 50 * MIN));
    const d = await data();
    expect(d.transitions[0]).toEqual({ at: iso(T0 + 60 * MIN), online: true });
    expect(d.state?.lastOnlineAt).toBe(iso(T0 + 60 * MIN));
  });

  it('the presence lane applies the same rule and still adds no bucket samples', async () => {
    await sweep(T0, true, null);
    // lane: offline at 09:30, synced at 09:20
    await store.recordObservations([{ protectedEntityId: host._id, online: false, lastSync: naive(T0 + 20 * MIN) }], iso(T0 + 30 * MIN));
    // lane: still offline at 10:00 but synced at 09:50 (missed episode)
    await store.recordObservations([{ protectedEntityId: host._id, online: false, lastSync: naive(T0 + 50 * MIN) }], iso(T0 + 60 * MIN));
    // lane: future sync is ignored
    await store.recordObservations([{ protectedEntityId: host._id, online: false, lastSync: naive(T0 + 200 * MIN) }], iso(T0 + 90 * MIN));
    const d = await data();
    expect(d.transitions).toEqual([
      { at: iso(T0 + 50 * MIN), online: false }, { at: iso(T0 + 20 * MIN), online: false }, { at: iso(T0), online: true },
    ]);
    expect(d.state).toMatchObject({ lastOnlineAt: iso(T0 + 50 * MIN), lastOfflineAt: iso(T0 + 90 * MIN), samples: 1 });
    expect(d.buckets).toHaveLength(1);
  });
});
