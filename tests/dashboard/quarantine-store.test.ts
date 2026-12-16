/**
 * Quarantine store: the SQL list (filters, sort, page, facets) answers exactly what the in-memory queryItems /
 * facets answer for the same records. Its speed over 50,000 records is checked in quarantine-perf.test.ts (generous
 * budgets: a unit test has no hard millisecond limits). Made-up fixtures only.
 */
import { QuarantineStore } from '../../src/dashboard/quarantine-store.js';
import { SORT_KEYS, facets, queryItems, toItem, type ListQuery } from '../../src/dashboard/quarantine.js';
import { Q, WIN, fill, invent } from './quarantine-fixtures.js';

describe('quarantine store: SQL list = in-memory list', () => {
  let store: QuarantineStore;
  const records = invent(1500);
  const items = records.map(toItem);

  beforeAll(async () => {
    store = new QuarantineStore(':memory:');
    await store.ready;
    await fill(store, records);
  });
  afterAll(() => store.close());

  const cases: Array<Partial<ListQuery>> = [
    {}, { page: 3 }, { dir: 'asc' }, { perPage: 100, page: 2 },
    ...SORT_KEYS.flatMap(sort => [{ sort, dir: 'asc' as const, perPage: 60 }, { sort, dir: 'desc' as const, perPage: 60, page: 4 }]),
    { host: 'host-17' }, { host: 'HOST-3', sort: 'size', dir: 'asc' }, { threat: 'worm.fake.c' }, { threat: 'Gen.Fake.B', status: 'retrieved' },
    { status: 'failed' }, { status: 'pending' }, { status: 'retrieving', sort: 'host' }, { status: 'bogus' },
    { q: 'sample-12' }, { q: 'USER4' }, { q: '10.0.2.' }, { q: 'trojan' }, { q: '.dll', sort: 'path', dir: 'asc', perPage: 100 },
    { window: { from: '2026-11-01', to: '2026-11-07' } }, { window: { from: '2026-11-10', to: '2026-11-10' }, sort: 'threat' },
  ];

  it.each(cases.map(c => [JSON.stringify(c), c]))('%s', async (_name, c) => {
    const q = Q(c as Partial<ListQuery>);
    const inWin = items.filter(it => it.quarantinedDate.slice(0, 10) >= q.window.from && it.quarantinedDate.slice(0, 10) <= q.window.to);
    const want = queryItems(inWin, q);
    const got = await store.listQuarantineRecords(q);
    expect(got.total).toBe(want.total);
    expect(got.rows.map(r => r._id)).toEqual(want.rows.map(r => r.id));
  });

  it('facets: the same hosts and threats, most frequent first', async () => {
    const want = facets(items, 200);
    const got = await store.quarantineFacets(WIN, 200);
    expect(got.hosts.slice(0, 50)).toEqual(want.hosts.slice(0, 50));
    expect(got.threats).toEqual(want.threats);
  });
});
