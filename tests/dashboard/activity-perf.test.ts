/**
 * Console activity at full-history size: 300,000 invented records over ~3 years; the page's reads (list, facets,
 * overview, sessions) stay SQL-side and fast, for the default 30-day period and for the whole range. Bounds are
 * generous (CI machines differ); the measured times are printed.
 */
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { toActivityRow } from '../../src/dashboard/activity.js';
import { DAY, USERS, ZONE, rec } from './activity-fixtures.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');
const N = 300_000;
const SPAN = 3 * 365 * DAY;

jest.setTimeout(600_000);

describe('activity store with 300,000 records', () => {
  let store: ActivityStore;
  const times: Record<string, number> = {};
  const time = async <T>(name: string, fn: () => Promise<T>): Promise<T> => {
    const t0 = process.hrtime.bigint();
    const out = await fn();
    times[name] = Number(process.hrtime.bigint() - t0) / 1e6;
    return out;
  };

  beforeAll(async () => {
    store = new ActivityStore(':memory:');
    await store.ready;
    const models = [0, 0, 32, 32, 32, 1, 3, 96, 4, 41];
    const actions: Record<number, number[]> = { 0: [1, 1, 2, 48], 32: [33, 115], 1: [4, 5, 6], 3: [5], 96: [96, 97], 4: [154], 41: [5] };
    const batch = 10_000;
    const t0 = Date.now();
    for (let b = 0; b < N / batch; b++) {
      const rows = [];
      for (let i = 0; i < batch; i++) {
        const k = b * batch + i;
        const m = models[k % models.length];
        const a = actions[m][k % actions[m].length];
        const r = rec(NOW - SPAN + Math.floor((k / N) * SPAN), {
          model: m, action: a, targets: [{ id: 't'.repeat(24), model: m, name: `Target ${k % 997}`, type: 0 }],
          details: m === 0 ? { newDevice: k % 50 === 0 } : m === 32 ? { status: 1 + (k % 4) } : null,
        }, USERS[k % USERS.length]);
        rows.push(toActivityRow(r, ZONE)!);
      }
      await store.upsertRecords(rows, new Date(NOW).toISOString());
    }
    times.insert = Date.now() - t0;
  });

  afterAll(async () => {
    console.log(`[activity-perf] ${N} rows, ms: ${Object.entries(times).map(([k, v]) => `${k} ${Math.round(v)}`).join(', ')}`);
    await store.close();
  });

  it('holds the rows', async () => {
    expect((await time('counts', () => store.counts())).records).toBe(N);
  });

  const recent = { from: '2026-10-20', to: '2026-11-18' };
  const all = { from: '2023-01-01', to: '2026-11-18' };

  it('default page (last 30 days, newest first) and its facets', async () => {
    const r = await time('list30', () => store.listRecords(recent, 'created', 'desc', 50, 0));
    expect(r.rows).toHaveLength(50);
    expect(r.total).toBeGreaterThan(7000);
    const f = await time('facets30', () => store.facets(recent));
    expect(f.models.length).toBeGreaterThan(3);
    expect(times.list30).toBeLessThan(1500);
    expect(times.facets30).toBeLessThan(1500);
  });

  it('whole range: list page deep in the result, sorted by user, filtered by action, facets', async () => {
    const r = await time('listAllPage100', () => store.listRecords(all, 'created', 'desc', 50, 99 * 50));
    expect(r.total).toBe(N);
    await time('listAllByUser', () => store.listRecords(all, 'user', 'asc', 50, 0));
    await time('listAllAction', () => store.listRecords({ ...all, actions: [2] }, 'created', 'desc', 50, 0));
    await time('facetsAll', () => store.facets(all));
    expect(times.listAllPage100).toBeLessThan(3000);
    expect(times.listAllAction).toBeLessThan(3000);
    expect(times.facetsAll).toBeLessThan(5000);
  });

  it('overview of the last 30 days and of a whole year', async () => {
    const codes = { logins: [1, 48, 42], failed: [2, 190], changeModels: [1, 3, 41], changeActions: [4, 5, 6] };
    const o = await time('overview30', () => store.overview(recent.from, recent.to, codes));
    expect(o.perDay.length).toBeGreaterThan(25);
    await time('overviewYear', () => store.overview('2025-11-18', '2026-11-18', codes));
    expect(times.overview30).toBeLessThan(1500);
    expect(times.overviewYear).toBeLessThan(5000);
  });

  it('text search over the whole range stays bounded', async () => {
    await time('searchAll', () => store.listRecords({ ...all, q: 'target 99' }, 'created', 'desc', 50, 0));
    expect(times.searchAll).toBeLessThan(5000);
  });
});
