/**
 * Host presence tracker storage (InventoryStore): samples recorded in the sweep's upsert,
 * transitions (first observation + flips) capped per host, id resolution, cleanup on prune,
 * PRESENCE_ENABLED=false, and the write cost per sweep page.
 */
import { InventoryStore, recordToRow, type EndpointRowInput } from '../../src/inventory/store.js';
import { PresenceStats } from '../../src/inventory/presence.js';
import { pe } from './helpers.js';

const UTC = { timeZone: 'UTC' };
const hourIso = (h: number): string => new Date(Date.parse('2026-11-02T00:00:00.000Z') + h * 3_600_000).toISOString(); // Mon 00:00 + h

function online(rec: ReturnType<typeof pe>, isOnline: boolean | undefined) {
  return { ...rec, specifics: { ...rec.specifics, isOnline } } as ReturnType<typeof pe>;
}

describe('presence storage', () => {
  let store: InventoryStore;
  afterEach(async () => { await store.close(); });

  it('records one sample per host per sweep and transitions only on change', async () => {
    store = new InventoryStore(':memory:', { presence: UTC });
    const a = pe('PRES-A');
    // Mon 09:00, 10:00 online; 11:00 offline; 12:00 online
    await store.upsertRecords([online(a, true)], hourIso(9));
    await store.upsertRecords([online(a, true)], hourIso(10));
    await store.upsertRecords([online(a, false)], hourIso(11));
    await store.upsertRecords([online(a, true)], hourIso(12));
    // the same sweep listing the host again (drifting walk) is not a second sample
    await store.upsertRecords([online(a, false)], hourIso(12));

    const d = (await store.presenceData([a._id], 200)).get(a._id)!;
    expect(d.buckets.map(b => [b.dow, b.hour, b.online, b.total])).toEqual([[1, 9, 1, 1], [1, 10, 1, 1], [1, 11, 0, 1], [1, 12, 1, 1]]);
    expect(d.transitions).toEqual([
      { at: hourIso(12), online: true }, { at: hourIso(11), online: false }, { at: hourIso(9), online: true },
    ]);
    expect(d.state).toEqual({
      firstSeenAt: hourIso(9), lastSampleAt: hourIso(12), lastOnlineAt: hourIso(12), lastOfflineAt: hourIso(11), lastState: true, samples: 4,
    });
  });

  it('accumulates the same weekday-hour across weeks and skips rows without an online flag', async () => {
    store = new InventoryStore(':memory:', { presence: UTC });
    const a = pe('PRES-B');
    const b = pe('PRES-NOFLAG');
    for (let week = 0; week < 3; week++) {
      await store.upsertRecords([online(a, week !== 1), online(b, undefined)], hourIso(week * 168 + 8));
    }
    const data = await store.presenceData([a._id, b._id], 200);
    expect(data.get(a._id)!.buckets).toEqual([{ dow: 1, hour: 8, online: 2, total: 3, lastSampleAt: hourIso(2 * 168 + 8) }]);
    expect(data.has(b._id)).toBe(false);
  });

  it('keeps the newest PRESENCE_TRANSITIONS_PER_HOST transitions', async () => {
    store = new InventoryStore(':memory:', { presence: { ...UTC, transitionsPerHost: 5 } });
    const a = pe('PRES-FLIP');
    for (let h = 0; h < 12; h++) await store.upsertRecords([online(a, h % 2 === 0)], hourIso(h));
    const d = (await store.presenceData([a._id], 200)).get(a._id)!;
    expect(d.transitions.map(t => t.at)).toEqual([hourIso(11), hourIso(10), hourIso(9), hourIso(8), hourIso(7)]);
    expect((await store.presenceCounts()).transitions).toBe(5);
    expect(d.state?.samples).toBe(12);
  });

  it('trims hosts left above a lowered cap on their next sample', async () => {
    store = new InventoryStore(':memory:', { presence: { ...UTC, transitionsPerHost: 10 } });
    const a = pe('PRES-CAP');
    for (let h = 0; h < 8; h++) await store.upsertRecords([online(a, h % 2 === 0)], hourIso(h));
    (store.presenceConfig as { transitionsPerHost: number }).transitionsPerHost = 3;
    await store.upsertRecords([online(a, false)], hourIso(8)); // no flip (h=7 was offline)
    const d = (await store.presenceData([a._id], 200)).get(a._id)!;
    expect(d.transitions.map(t => t.at)).toEqual([hourIso(7), hourIso(6), hourIso(5)]);
  });

  it('resolves endpoint ids, serves stats and compact presence, and is cleaned up with the host', async () => {
    store = new InventoryStore(':memory:', { presence: UTC });
    const a = pe('PRES-C');
    const gone = pe('PRES-GONE');
    for (let week = 0; week < 3; week++) {
      for (let h = 8; h < 18; h++) await store.upsertRecords([online(a, true), online(gone, false)], hourIso(week * 168 + h));
    }
    const endpointId = a.specifics.endpointId as string;
    expect(await store.resolvePresenceIds([endpointId, a._id, 'nope'])).toEqual(new Map([[endpointId, a._id], [a._id, a._id]]));

    const stats = new PresenceStats(store);
    const now = Date.parse('2026-11-21T12:00:00.000Z'); // Saturday
    const s = await stats.forHost(endpointId, now);
    expect(s).toMatchObject({
      protectedEntityId: a._id, samples: 30, currentState: 'online',
      // only Mondays were sampled: Tue–Fri have no buckets of their own and borrow Monday's through the workday pool
      typicalLabel: 'Mon–Fri 08:00–18:00', typicalBasis: 'mixed',
      nextLikelyOnline: { at: '2026-11-23T08:00:00.000Z', confidence: 1, basis: 'bucket' },
    });
    expect(await stats.forHost('unknown-host', now)).toBeNull();
    const compact = await stats.compactFor([endpointId, gone._id, 'unknown-host'], now);
    expect(Object.keys(compact).sort()).toEqual([endpointId, gone._id].sort());
    expect(compact[gone._id]).toMatchObject({ currentState: 'offline', typicalLabel: null, samples: 30, nextLikelyOnline: { basis: 'none' } });

    // the next sweep lists only A: GONE is pruned with its presence rows
    const sweep = hourIso(4 * 168);
    await store.upsertRecords([online(a, true)], sweep);
    await store.deleteNotSeenSince(sweep);
    expect((await store.presenceData([gone._id], 200)).has(gone._id)).toBe(false);
    expect(await store.presenceCounts()).toEqual({ hosts: 1, buckets: 11, transitions: 1 });
  });

  it('PRESENCE_ENABLED=false records nothing', async () => {
    store = new InventoryStore(':memory:', { presence: { ...UTC, enabled: false } });
    await store.upsertRecords([pe('PRES-OFF')], hourIso(1));
    expect(await store.presenceCounts()).toEqual({ hosts: 0, buckets: 0, transitions: 0 });
  });

  it('write cost per sweep page (100 rows) over a few thousand hosts', async () => {
    store = new InventoryStore(':memory:');
    const HOSTS = 3000;
    const PAGE = 100;
    const flipsPerSweep = (HOSTS / PAGE) * Math.ceil(PAGE / 3);
    const fleet: EndpointRowInput[] = Array.from({ length: HOSTS }, (_, i) => recordToRow(pe(`PERF-${i}`))!);
    const sweep = async (s: InventoryStore, at: string, flip: boolean): Promise<number> => {
      const t0 = process.hrtime.bigint();
      for (let i = 0; i < HOSTS; i += PAGE) {
        const page = fleet.slice(i, i + PAGE).map((r, j) => ({ ...r, isOnline: flip && j % 3 === 0 ? 0 : 1 }));
        await s.upsertRows(page, at);
      }
      return Number(process.hrtime.bigint() - t0) / 1e6;
    };
    const measure = async (enabled: boolean): Promise<number[]> => {
      const s = new InventoryStore(':memory:', { presence: { ...UTC, enabled } });
      try {
        // first sweep (inserts), then three more: steady state, a third of the fleet flips, back again
        const out: number[] = [];
        out.push(await sweep(s, hourIso(1), false));
        out.push(await sweep(s, hourIso(2), false));
        out.push(await sweep(s, hourIso(3), true));
        out.push(await sweep(s, hourIso(4), false));
        if (enabled) expect(await s.presenceCounts()).toEqual({ hosts: HOSTS, buckets: HOSTS * 4, transitions: HOSTS + 2 * flipsPerSweep });
        return out;
      } finally {
        await s.close();
      }
    };
    const off = await measure(false);
    const on = await measure(true);
    const pages = HOSTS / PAGE;
    const perPage = (ms: number[]) => ms.slice(1).reduce((a, b) => a + b, 0) / (ms.length - 1) / pages;
    const overhead = perPage(on) - perPage(off);
    process.stdout.write(`[presence perf] ${HOSTS} hosts, ${PAGE}/page: upsert ${perPage(off).toFixed(2)} ms/page without presence, `
      + `${perPage(on).toFixed(2)} ms/page with (+${overhead.toFixed(2)} ms/page, first sweep ${(on[0] / pages).toFixed(2)} vs ${(off[0] / pages).toFixed(2)} ms/page)\n`);
    // The presence write alone (same per-page transaction shape), steady state and with flips.
    const direct = new InventoryStore(':memory:', { presence: { ...UTC, enabled: true } });
    let presenceOnly: number[] = [];
    try {
      const d = direct as unknown as { tx: <T>(fn: () => Promise<T>) => Promise<T>; recordPresence: (rows: EndpointRowInput[], at: string) => Promise<void> };
      await direct.ready;
      for (let sw = 1; sw <= 4; sw++) {
        const t0 = process.hrtime.bigint();
        for (let i = 0; i < HOSTS; i += PAGE) {
          const page = fleet.slice(i, i + PAGE).map((r, j) => ({ ...r, isOnline: sw === 3 && j % 3 === 0 ? 0 : 1 }));
          await d.tx(() => d.recordPresence(page, hourIso(sw)));
        }
        presenceOnly.push(Number(process.hrtime.bigint() - t0) / 1e6 / pages);
      }
    } finally {
      await direct.close();
    }
    process.stdout.write(`[presence perf] presence write alone: ${presenceOnly.map(x => x.toFixed(2)).join(' / ')} ms/page (first sweep / steady / 1/3 flipped / flipped back)\n`);
    presenceOnly = presenceOnly.filter(Number.isFinite);
    expect(presenceOnly).toHaveLength(4);
    // Generous bound (CI noise): the presence writes are a handful of statements per page.
    expect(overhead).toBeLessThan(50);
  }, 120_000);
});
