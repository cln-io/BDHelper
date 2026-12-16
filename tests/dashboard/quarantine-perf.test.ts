/**
 * Quarantine list at size: 50,000 invented records; a page, a sort, a filter and the facets stay SQL-side and fast.
 * Bounds are generous and load-tolerant (a busy machine or a CI runner is several times slower than an idle
 * laptop, where the slowest of these takes ~80 ms): they catch a query that went quadratic or lost its index, not
 * noise. The measured times are printed.
 */
import { QuarantineStore } from '../../src/dashboard/quarantine-store.js';
import type { ListQuery } from '../../src/dashboard/quarantine.js';
import { Q, WIN, fill, invent } from './quarantine-fixtures.js';

/** Average ms per call (5 calls after a warm-up) that a single list / facets read must stay under. */
const BUDGET_MS = 1500;

jest.setTimeout(120_000);

describe('quarantine store: 50,000 records', () => {
  let store: QuarantineStore;
  const timings: string[] = [];

  beforeAll(async () => {
    store = new QuarantineStore(':memory:');
    await store.ready;
    const t0 = Date.now();
    await fill(store, invent(50_000, 11));
    timings.push(`insert 50,000: ${Date.now() - t0} ms`);
  }, 300_000);
  afterAll(async () => {
    process.stdout.write(`\n[quarantine perf] ${timings.join(' · ')}\n`);
    await store.close();
  });

  async function timed<T>(label: string, fn: () => Promise<T>): Promise<number> {
    await fn(); // warm
    const t0 = process.hrtime.bigint();
    const runs = 5;
    for (let i = 0; i < runs; i++) await fn();
    const ms = Number(process.hrtime.bigint() - t0) / 1e6 / runs;
    timings.push(`${label}: ${ms.toFixed(1)} ms`);
    return ms;
  }

  it('stores them all', async () => {
    expect(await store.countQuarantine()).toBe(50_000);
  });

  it.each([
    ['page 1, newest first', Q()],
    ['page 400, newest first', Q({ page: 400 })],
    ['sort by path', Q({ sort: 'path', dir: 'asc' })],
    ['sort by size, page 50', Q({ sort: 'size', page: 50 })],
    ['host filter', Q({ host: 'host-123' })],
    ['threat filter', Q({ threat: 'worm.fake.c', sort: 'host' })],
    ['status filter', Q({ status: 'failed' })],
    ['text search', Q({ q: 'sample-42' })],
    ['a week, sorted by threat', Q({ window: { from: '2026-11-01', to: '2026-11-07' }, sort: 'threat' })],
  ])('list: %s within the budget', async (label, q) => {
    expect(await timed(label as string, () => store.listQuarantineRecords(q as ListQuery))).toBeLessThan(BUDGET_MS);
  });

  it('facets within the budget', async () => {
    expect(await timed('facets', () => store.quarantineFacets(WIN))).toBeLessThan(BUDGET_MS);
  });

  it('a page and the facets together (one tab request) within the budget', async () => {
    expect(await timed('page + facets + count', () => Promise.all([store.listQuarantineRecords(Q()), store.quarantineFacets(WIN), store.countQuarantine(WIN)]))).toBeLessThan(BUDGET_MS);
  });
});
