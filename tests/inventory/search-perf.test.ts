/**
 * Cost of a sorted / filtered Hosts page over a fleet-sized synthetic index (20,000 rows with list records and
 * details of a realistic size): every sort key both directions, first and a deep page, with and
 * without filters, and the same without the sort indexes for comparison. Prints the timings.
 * Every host carries ~3 GravityZone tags out of 60 (a tenth none): the tag filters, the Tags overview, the
 * co-occurrence and a re-sweep page (the endpoint_tags diff inside the page transaction) are timed too.
 */
import { HOST_SORT_KEYS, InventoryStore, recordToRow, type EndpointRowInput, type SearchFilter } from '../../src/inventory/store.js';
import { pe } from './helpers.js';

jest.setTimeout(120_000);

const HOSTS = 20_000;
const NOW = Date.parse('2026-11-17T12:00:00.000Z');
const DAY = 86_400_000;
const TAGS = 60;
const tagId = (n: number): string => `7a${String(n).padStart(22, '0')}`;
const OSES = ['Windows 11 Enterprise', 'Windows 10 Enterprise', 'Windows Server 2022', 'Ubuntu 22.04', 'Red Hat Enterprise Linux 9', 'macOS 14', null];

let seeded: EndpointRowInput[] = [];

type Internals = { tx: <T>(fn: () => Promise<T>) => Promise<T>; run: (sql: string, p?: unknown) => Promise<unknown> };

async function seed(store: InventoryStore): Promise<void> {
  const pad = 'x'.repeat(2500); // list records are a few KB of JSON
  const rows: EndpointRowInput[] = [];
  for (let i = 0; i < HOSTS; i++) {
    const rec = pe(`HOST-${String((i * 7919) % HOSTS).padStart(5, '0')}`, {
      ip: i % 50 === 0 ? undefined : `10.${(i >> 8) & 255}.${i & 255}.${(i * 13) % 250}`,
      operatingSystemVersion: OSES[i % OSES.length] ?? undefined,
      isOnline: i % 5 === 0 ? undefined : i % 3 !== 0,
      lastSync: i % 40 === 0 ? undefined : new Date(NOW - ((i * 37) % 60) * DAY - (i % 24) * 3_600_000).toISOString().slice(0, 19),
      hasRemoteAccess: i % 4 !== 0,
      endpointUsers: i % 3 === 0 ? { userNames: [`CORP\\user${i % 900}`] } : undefined,
      gzTagIds: i % 10 === 0 ? [] : [tagId(i % TAGS), tagId((i * 7 + 1) % TAGS), tagId((i * 13 + 2) % TAGS)],
    });
    const row = recordToRow({ ...rec, specifics: { ...rec.specifics, pad } } as typeof rec)!;
    rows.push(row);
  }
  for (let i = 0; i < rows.length; i += 500) await store.upsertRows(rows.slice(i, i + 500), new Date(NOW).toISOString());
  seeded = rows;
  await store.saveTagCatalogue(Array.from({ length: TAGS - 5 }, (_, n) => ({ // 5 ids stay unknown
    id: tagId(n), name: `Tag ${n}`, type: n % 3 === 0 ? 1 : 0, description: null, created: null, lastModified: null,
  })), new Date(NOW).toISOString(), true);
  const d = store as unknown as Internals;
  const details = JSON.stringify({ source: 'getEntityInfo', endpoint: { blob: 'y'.repeat(1200) } });
  await d.tx(async () => {
    for (let i = 0; i < rows.length; i++) {
      if (i % 3 === 2) continue; // a third never fetched
      await d.run(`UPDATE endpoints SET details = ?, details_fetched_at = ?, details_error = ?, group_path = ?, agent_version = ?,
        agent_version_key = ? WHERE protected_entity_id = ?`, [details, new Date(NOW).toISOString(), i % 31 === 0 ? 'HTTP 503' : null,
        `Group ${i % 40}`, `7.${i % 12}.${i % 100}`, `0000000007.00000000${String(i % 12).padStart(2, '0')}.${String(i % 100).padStart(10, '0')}`,
        rows[i].protectedEntityId]);
    }
  });
}

async function timeMs(fn: () => Promise<unknown>, runs = 3): Promise<number> {
  const out: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = process.hrtime.bigint();
    await fn();
    out.push(Number(process.hrtime.bigint() - t0) / 1e6);
  }
  out.sort((a, b) => a - b);
  return out[Math.floor(out.length / 2)];
}

describe('Hosts search cost over 20,000 rows', () => {
  let store: InventoryStore;
  beforeAll(async () => {
    store = new InventoryStore(':memory:', { presence: { enabled: false, timeZone: 'UTC' } });
    await seed(store);
  });
  afterAll(async () => { await store.close(); });

  const cases: Array<[string, Partial<SearchFilter>]> = [
    ['no filter', {}],
    ['offline+windows', { state: 'offline', os: 'windows' }],
    ['not seen 30 d', { notSeenForMs: 30 * DAY }],
    ['q=host-1', { q: 'host-1' }],
    ['name+ip+fqdn', { name: 'ost-1', ip: '10.1', fqdn: 'example' }], // per-column "contains" filters (a scan)
    ['tag', { tags: [tagId(7)] }],
    ['2 tags (AND)', { tags: [tagId(7), tagId(50)] }],
    ['untagged', { untagged: true }],
  ];

  async function measure(): Promise<Record<string, number>> {
    const res: Record<string, number> = {};
    for (const [label, f] of cases) {
      for (const sort of [null, ...HOST_SORT_KEYS]) {
        for (const dir of sort ? (['asc', 'desc'] as const) : (['asc'] as const)) {
          for (const offset of [0, 8000]) {
            res[`${label} | ${sort ?? 'default'} ${sort ? dir : ''} @${offset}`] = await timeMs(() => store.search({ ...f, sort, dir, limit: 50, offset, now: NOW }));
          }
        }
      }
      res[`${label} | facets`] = await timeMs(() => store.facets({ ...f, limit: 0, offset: 0, now: NOW }));
    }
    return res;
  }

  it('answers every sorted page fast enough for a UI (and reports the timings)', async () => {
    expect((await store.search({ limit: 1, offset: 0 })).total).toBe(HOSTS);
    // The derived-key repair pass each sweep runs (nothing to fix: the seed wrote the keys or the repair at start did)
    await store.repairDerivedKeys();
    const repairMs = await timeMs(async () => expect(await store.repairDerivedKeys()).toBe(0));
    process.stdout.write(`[hosts search perf] derived-key repair pass over ${HOSTS} rows (no-op): ${repairMs.toFixed(0)} ms\n`);
    const tagCount = (await store.search({ tags: [tagId(7)], limit: 1, offset: 0 })).total;
    expect(tagCount).toBeGreaterThan(0);
    expect((await store.search({ untagged: true, limit: 1, offset: 0 })).total).toBe(HOSTS / 10);
    const overviewMs = await timeMs(() => store.tagOverview());
    const ov = await store.tagOverview();
    expect(ov.summary).toMatchObject({ hostsTotal: HOSTS, hostsUntagged: HOSTS / 10, catalogue: TAGS - 5, unknownIds: 5 });
    const coMs = await timeMs(() => store.tagCooccurrence(tagId(7)));
    const pageRows = seeded.slice(0, 100);
    const resweepMs = await timeMs(() => store.upsertRows(pageRows, new Date(NOW + 1000).toISOString()));
    const changed = pageRows.map(r => ({ ...r, tagIds: [tagId(1), tagId(2), tagId(3)] }));
    const changedMs = await timeMs(() => store.upsertRows(changed, new Date(NOW + 2000).toISOString()), 1);
    process.stdout.write(`[tags perf] ${HOSTS} hosts x ~3 tags (${ov.summary.assignments} assignments): overview ${overviewMs.toFixed(1)} ms, co-occurrence ${coMs.toFixed(1)} ms,`
      + ` re-sweep page of 100 unchanged ${resweepMs.toFixed(1)} ms, with every host's tags changed ${changedMs.toFixed(1)} ms\n`);
    expect(overviewMs).toBeLessThan(2000);
    const withIdx = await measure();
    // The same queries without the sort indexes this change added
    const d = store as unknown as Internals;
    for (const i of ['idx_inv_ip_key', 'idx_inv_last_sync_ms']) await d.run(`DROP INDEX ${i}`);
    const without = await measure();

    const worst = (r: Record<string, number>, pick: (k: string) => boolean) => Math.max(...Object.entries(r).filter(([k]) => pick(k)).map(([, v]) => v));
    const avg = (r: Record<string, number>, pick: (k: string) => boolean) => {
      const v = Object.entries(r).filter(([k]) => pick(k)).map(([, x]) => x);
      return v.reduce((a, b) => a + b, 0) / v.length;
    };
    const lines = cases.map(([label]) => {
      const sel = (k: string) => k.startsWith(label + ' |') && !k.endsWith('facets');
      return `  ${label.padEnd(16)} sorted page: avg ${avg(withIdx, sel).toFixed(1)} ms, worst ${worst(withIdx, sel).toFixed(1)} ms`
        + ` (without the sort indexes avg ${avg(without, sel).toFixed(1)}, worst ${worst(without, sel).toFixed(1)} ms); facets ${withIdx[`${label} | facets`].toFixed(1)} ms`;
    });
    const slowest = Object.entries(withIdx).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => `${k}: ${v.toFixed(1)} ms`);
    process.stdout.write(`[hosts search perf] ${HOSTS} rows, 50 per page, median of 3 (count + page ids + 50 full rows)\n${lines.join('\n')}\n`
      + `  slowest with indexes: ${slowest.join('; ')}\n`);
    // Generous bound (CI machines vary); the printed numbers are what matters.
    expect(worst(withIdx, () => true)).toBeLessThan(1000);
  });
});
