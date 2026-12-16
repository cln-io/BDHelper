/** Invented quarantine records for the store tests (quarantine-store.test.ts, quarantine-perf.test.ts). */
import type { QuarantineStore } from '../../src/dashboard/quarantine-store.js';
import type { ListQuery } from '../../src/dashboard/quarantine.js';
import type { QuarantineRawRecord } from '../../src/types/index.js';

const ID = (n: number) => n.toString(16).padStart(24, '0');
const THREATS = ['Trojan.Fake.A', 'Gen.Fake.B', 'Worm.Fake.C', 'Adware.Fake.D', 'Exploit.Fake.E'];
const STATUSES = [0, 0, 0, 0, 5, 7, 8, 1, 3];

/** Deterministic pseudo-random records over 2026-10-20 .. 2026-11-18. */
export function invent(n: number, seed = 7): QuarantineRawRecord[] {
  let s = seed;
  const rnd = (m: number) => { s = (s * 1103515245 + 12345) % 2147483648; return s % m; };
  const top = Date.parse('2026-11-18T12:00:00Z');
  return Array.from({ length: n }, (_, i) => {
    const t = top - rnd(29 * 86_400) * 1000;
    const host = `HOST-${rnd(400)}`;
    const two = rnd(10) === 0;
    return {
      _id: ID(i + 1),
      source: {
        endpointId: `e${String(i % 400).padStart(23, '0')}`, fileId: 'x', company: { id: 'c'.repeat(24), name: 'Example Org' },
        filePath: `C:\\Users\\user${rnd(50)}\\Downloads\\sample-${rnd(5000)}.${['exe', 'dll', 'js'][rnd(3)]}`,
        protectedEntity: { eps: { id: `p${String(i % 400).padStart(23, '0')}`, type: 260, name: host }, name: host, ip: `10.0.${rnd(4)}.${rnd(250)}` },
      },
      recordSource: 3,
      threats: two ? [{ name: THREATS[rnd(5)], type: 0 }, { name: THREATS[rnd(5)], type: 1 }] : { name: THREATS[rnd(5)], type: 0 },
      actionStatus: STATUSES[rnd(STATUSES.length)], module: 2,
      quarantinedDate: new Date(t).toISOString().slice(0, 19),
      size: rnd(20) === 0 ? undefined : 1000 + rnd(5_000_000),
      canSubmitToSandbox: false,
    } as QuarantineRawRecord;
  });
}

export async function fill(store: QuarantineStore, records: QuarantineRawRecord[]): Promise<void> {
  for (let i = 0; i < records.length; i += 1000) await store.upsertQuarantineRecords(records.slice(i, i + 1000), 1);
}

export const WIN = { from: '2026-10-20', to: '2026-11-18' };
export const Q = (over: Partial<ListQuery> = {}): ListQuery => ({ window: WIN, sort: 'date', dir: 'desc', page: 1, perPage: 25, ...over });
