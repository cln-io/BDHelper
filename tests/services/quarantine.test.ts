/**
 * Quarantine service: user group, record id check, per-user retrieval rate limit, retrieval states,
 * download authorisation, and one audit event per retrieval / download with actor and via.
 * Invented records only.
 */
import { PassThrough } from 'stream';
import { DashboardStore, QUARANTINE_EVENT_PREFIX } from '../../src/dashboard/store.js';
import { ARCHIVE_PREFIX, type QuarantineConsole } from '../../src/dashboard/quarantine.js';
import { buildZip } from '../../src/queue/password-zip.js';
import { createQuarantineAccess, type QuarantineAccess } from '../../src/services/quarantine.js';
import type { QuarantineFilter, QuarantineRawRecord } from '../../src/types/index.js';
import { groupEnv, mcp, serviceError } from './helpers.js';

const ID = (n: number) => `bb${String(n).padStart(22, '0')}`;
const TODAY = new Date().toISOString().slice(0, 10);

function rec(n: number, over: Partial<QuarantineRawRecord> = {}): QuarantineRawRecord {
  return {
    _id: ID(n),
    source: {
      endpointId: `e${String(n).padStart(23, '0')}`,
      fileId: `0000000${n}-0000-4000-8000-000000000000`,
      company: { id: 'c'.repeat(24), name: 'Example Org' },
      filePath: `C:\\Users\\user${n}\\Downloads\\sample-${n}.exe`,
      protectedEntity: { eps: { id: `p${String(n).padStart(23, '0')}`, type: 260, name: `HOST-${n}` }, name: `HOST-${n}`, ip: `192.0.2.${n}` },
    },
    recordSource: 3,
    threats: { name: 'Trojan.Fake.A', type: 0 },
    actionStatus: 0,
    module: 2,
    quarantinedDate: `${TODAY}T08:00:00`,
    size: 1000 + n,
    canSubmitToSandbox: true,
    ...over,
  } as QuarantineRawRecord;
}

class FakeConsole implements QuarantineConsole {
  retrieved: string[] = [];
  constructor(public records: QuarantineRawRecord[]) {}
  async ensureSession() { /* shared session */ }
  async listQuarantine(f: QuarantineFilter) {
    const all = this.records.filter(r => r.quarantinedDate >= (f.quarantinedDateMin ?? '') && r.quarantinedDate <= (f.quarantinedDateMax ?? '~'));
    const page = f.page ?? 1, limit = f.limit ?? 100;
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }
  async validateQuarantineRetrieval() { return null; }
  async retrieveQuarantineFile(records: QuarantineRawRecord[]) {
    this.retrieved.push(...records.map(r => r._id));
    const ids = new Set(records.map(r => r._id));
    this.records = this.records.map(r => (ids.has(r._id) ? { ...r, actionStatus: 5, archiveSpecifics: undefined } : r));
    return { success: true };
  }
  async validateRetrievedFile() { return null; }
  async openQuarantineArchive() {
    const s = new PassThrough();
    const out = Object.assign(s, { statusCode: 200, headers: { 'content-type': 'application/octet-stream' } });
    setImmediate(() => s.end(buildZip(Buffer.from('fake sample'), 'sample.exe', 'infected')));
    return out;
  }
}

describe('quarantine service', () => {
  groupEnv();
  let store: DashboardStore;
  let c: FakeConsole;
  let svc: QuarantineAccess;
  let spies: jest.SpyInstance[];

  beforeEach(async () => {
    store = new DashboardStore(':memory:');
    await store.ready;
    const ready = { ...rec(3), actionStatus: 7, archiveSpecifics: { fileId: 'f'.repeat(24), url: '/storage/x', expiresAt: '2099-01-01T00:00:00', archiveName: `${ARCHIVE_PREFIX}20261116-120000-abcd.zip` } } as QuarantineRawRecord;
    c = new FakeConsole([rec(1), rec(2), ready]);
    svc = createQuarantineAccess({ store, console: c, password: 'infected', retrieveRateLimit: { max: 1, windowMs: 60_000 } });
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation(() => undefined));
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
  });

  const events = async (n: number) => store.listEvents(QUARANTINE_EVENT_PREFIX + ID(n));

  it('list and get are open to dashboard users, closed outside DASHBOARD_USER_GROUP', async () => {
    const page = await svc.list(mcp('alice'), { perPage: 2 });
    expect(page).toMatchObject({ meta: { total: 3, per_page: 2 }, archivePassword: 'infected' });
    const one = await svc.get(mcp('alice'), { id: ID(1), on: TODAY });
    expect(one.item).toMatchObject({ id: ID(1), endpointName: 'HOST-1' });
    expect((await serviceError(svc.list(mcp('mallory', ['other']), {}))).code).toBe('forbidden');
    expect((await serviceError(svc.get(mcp('alice'), { id: 'nope' }))).code).toBe('invalid_id');
    expect((await serviceError(svc.get(mcp('alice'), { id: ID(9), on: TODAY }))).code).toBe('not_found');
  });

  it('retrieve: one quarantine_retrieve event with actor and via; per-user rate limit with Retry-After', async () => {
    const out = await svc.retrieve(mcp('alice'), { id: ID(1), on: TODAY });
    expect(out.archiveName).toMatch(new RegExp(`^${ARCHIVE_PREFIX}`));
    expect(c.retrieved).toEqual([ID(1)]);
    expect(await events(1)).toEqual([expect.objectContaining({ type: 'quarantine_retrieve', actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', hostname: 'HOST-1' }) })]);
    const limited = await serviceError(svc.retrieve(mcp('alice'), { id: ID(2), on: TODAY }));
    expect(limited).toMatchObject({ code: 'rate_limited', httpStatus: 429, retryable: true });
    expect(limited.retryAfterSec).toBeGreaterThan(0);
    // keyed by user: bob still has his own budget
    await svc.retrieve(mcp('bob'), { id: ID(2), on: TODAY });
    expect(c.retrieved).toEqual([ID(1), ID(2)]);
  });

  it('retrieve refuses a record the console is already retrieving or that has a ready archive (no event)', async () => {
    await svc.retrieve(mcp('alice'), { id: ID(1), on: TODAY });
    expect((await serviceError(svc.retrieve(mcp('bob'), { id: ID(1), on: TODAY }))).code).toBe('retrieval_in_progress');
    expect((await serviceError(svc.retrieve(mcp('carol'), { id: ID(3), on: TODAY }))).code).toBe('already_retrieved');
    expect(await events(1)).toHaveLength(1);
    expect(await events(3)).toHaveLength(0);
  });

  it('download: only a ready archive; one quarantine_download event with sha256 and via', async () => {
    expect((await serviceError(svc.prepareDownload(mcp('alice'), { id: ID(1), on: TODAY }))).code).toBe('not_retrieved');
    const dl = await svc.prepareDownload(mcp('alice'), { id: ID(3), on: TODAY });
    expect(dl.fileName).toMatch(/\.zip$/);
    expect(dl.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(await events(3)).toEqual([expect.objectContaining({ type: 'quarantine_download', actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', sha256: dl.sha256, wrapped: false }) })]);
  });
});
