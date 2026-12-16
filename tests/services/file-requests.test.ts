/**
 * File-request service: the rules the dashboard routes and the MCP tools share (ownership, admin scope,
 * user group, validation caps, remote-shell gate, quota, one audit event per state change with actor and via).
 * Invented hosts and users only.
 */
import { DashboardStore, type EventType } from '../../src/dashboard/store.js';
import type { FileQueuePort, QueueJobSnapshot } from '../../src/dashboard/queue-port.js';
import type { HostSummary } from '../../src/dashboard/hosts.js';
import { RemoteShellUnavailableError } from '../../src/server/remote-shell-readiness.js';
import { createFileRequestService, MAX_REASON_LENGTH, type FileRequestService } from '../../src/services/file-requests.js';
import { dash, direct, groupEnv, mcp, serviceError } from './helpers.js';

const HOSTS: HostSummary[] = [
  { id: 'pe-1', endpointId: 'ep-1', name: 'WS-0001', fqdn: 'ws-0001.corp.example', ip: '192.0.2.10', os: 'Windows 11', isOnline: true, lastSeen: null },
];
const ZIP = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from('zip-body')]);

class FakePort implements FileQueuePort {
  jobs = new Map<string, QueueJobSnapshot>();
  contents = new Map<string, Buffer>();
  submitError: Error | null = null;
  private seq = 0;
  async submit() {
    if (this.submitError) throw this.submitError;
    const jobId = `job-${++this.seq}`;
    this.jobs.set(jobId, { status: 'pending', attempts: 0 });
    return { jobId };
  }
  async get(jobId: string) { return this.jobs.get(jobId) ?? null; }
  async cancel(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j || j.status === 'completed') return false;
    j.status = 'cancelled';
    return true;
  }
  async content(jobId: string) { return this.contents.get(jobId) ?? null; }
  async evict(jobId: string) { return this.contents.delete(jobId); }
}

describe('file-request service', () => {
  groupEnv();
  let store: DashboardStore;
  let port: FakePort;
  let svc: FileRequestService;
  let spies: jest.SpyInstance[];

  beforeEach(async () => {
    store = new DashboardStore(':memory:');
    await store.ready;
    port = new FakePort();
    svc = createFileRequestService({ store, port, lookup: async () => HOSTS, archivePassword: 'infected', baseUrl: () => 'https://bdhelper.example' });
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation(() => undefined));
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
  });

  const events = async (id: string, type?: EventType) => (await store.listEvents(id)).filter(e => !type || e.type === type);
  const create = (actor = mcp('alice')) => svc.createRequest(actor, { hostId: 'pe-1', filePath: 'C:\\Temp\\sample.bin', reason: 'triage' });

  it('create: stores the request for the actor and writes exactly one created event with actor and via', async () => {
    const fr = await create();
    expect(fr).toMatchObject({ requestedByUsername: 'alice', requestedByEmail: 'alice@example.com', hostname: 'WS-0001', endpointId: 'ep-1', status: 'queued' });
    const ev = await events(fr.id);
    expect(ev).toHaveLength(1);
    expect(ev[0]).toMatchObject({ type: 'created', actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', queueJobId: 'job-1' }) });
    const viaDashboard = await create(dash('alice'));
    expect((await events(viaDashboard.id))[0].detail).toMatchObject({ via: 'dashboard' });
  });

  it('validation caps answer validation_failed with per-field messages and queue nothing', async () => {
    const e = await serviceError(svc.createRequest(mcp('alice'), { hostId: 'a b', filePath: 'x\ny', reason: 'r'.repeat(MAX_REASON_LENGTH + 1), hostQuery: 'q'.repeat(257) }));
    expect(e).toMatchObject({ code: 'validation_failed', httpStatus: 400, retryable: false });
    expect(Object.keys(e.fields ?? {}).sort()).toEqual(['filePath', 'hostId', 'hostQuery', 'reason']);
    expect(port.jobs.size).toBe(0);
  });

  it('remote-shell gate: 503 remote_shell_unavailable with the readiness details, nothing stored', async () => {
    port.submitError = new RemoteShellUnavailableError({ ok: false, reason: 'connect-failed', host: 'ws.example', error: 'ECONNREFUSED', checkedAt: new Date().toISOString() } as never);
    const e = await serviceError(create());
    expect(e).toMatchObject({ code: 'remote_shell_unavailable', httpStatus: 503, retryable: true, codeInBody: true });
    expect(e.details).toHaveProperty('remoteShell');
    expect((await store.listRequests({ owner: null, status: null, q: null, limit: 10, offset: 0 })).total).toBe(0);
  });

  it('STORAGE_QUOTA_BYTES=0: quota_disabled (502 without a code in the dashboard body, as before)', async () => {
    port.submitError = new Error('File retrieval is disabled: STORAGE_QUOTA_BYTES is 0, so retrieved content cannot be stored');
    const e = await serviceError(create());
    expect(e).toMatchObject({ code: 'quota_disabled', httpStatus: 502, codeInBody: false, retryable: false });
  });

  it('ownership: another user gets not_found for get, events, cancel, delete content, download info and download; nothing is audited', async () => {
    const fr = await create();
    const bob = mcp('bob');
    for (const call of [
      svc.getRequest(bob, fr.id), svc.listEvents(bob, fr.id), svc.cancelRequest(bob, fr.id), svc.deleteContent(bob, fr.id),
      svc.downloadInfo(bob, fr.id), svc.prepareDownload(bob, fr.id),
    ]) {
      const e = await serviceError(call);
      expect(e).toMatchObject({ code: 'not_found', httpStatus: 404, message: 'Request not found', codeInBody: false });
    }
    expect(await events(fr.id)).toHaveLength(1); // only created
    expect((await svc.getRequest(mcp('bob', ['edr-admins']), fr.id)).id).toBe(fr.id); // admins see every request
  });

  it('list: own requests; all=true only for admins; direct dashboard access counts as admin', async () => {
    await create();
    await create(mcp('bob'));
    expect((await svc.listRequests(mcp('alice'), {})).data.map(r => r.requestedByUsername)).toEqual(['alice']);
    const e = await serviceError(svc.listRequests(mcp('alice'), { all: true }));
    expect(e).toMatchObject({ code: 'forbidden', httpStatus: 403 });
    const all = await svc.listRequests(mcp('root', ['edr-admins']), { all: true, perPage: 1 });
    expect(all).toMatchObject({ meta: { total: 2, page: 1, per_page: 1, total_pages: 2 }, filters: { scope: 'all' } });
    expect((await svc.listRequests(direct, { all: true })).meta.total).toBe(2);
    expect((await serviceError(svc.listRequests(mcp('alice'), { status: 'bogus' }))).code).toBe('invalid_input');
  });

  it('user group: outside DASHBOARD_USER_GROUP is forbidden', async () => {
    const e = await serviceError(create(mcp('mallory', ['someone-else'])));
    expect(e).toMatchObject({ code: 'forbidden', httpStatus: 403 });
    expect(port.jobs.size).toBe(0);
  });

  it('get writes exactly one viewed event; cancel and delete content one event each, with actor and via', async () => {
    const fr = await create();
    await svc.getRequest(mcp('alice'), fr.id);
    expect(await events(fr.id, 'viewed')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: { via: 'mcp' } })]);
    const cancelled = await svc.cancelRequest(mcp('alice'), fr.id);
    expect(cancelled.status).toBe('cancelled');
    expect(await events(fr.id, 'cancelled')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: { from: 'queued', via: 'mcp' } })]);
    expect((await serviceError(svc.cancelRequest(mcp('alice'), fr.id))).code).toBe('invalid_state');

    const ready = await create();
    await store.updateRequest(ready.id, { status: 'ready' });
    port.contents.set(ready.queueJobId as string, ZIP);
    const del = await svc.deleteContent(mcp('alice'), ready.id);
    expect(del).toMatchObject({ status: 'evicted', evictReason: 'manual' });
    expect(await events(ready.id, 'content_deleted')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', reason: 'manual' }) })]);
  });

  it('download info: status, file name, password and link, no bytes and no audit; prepareDownload audits once', async () => {
    const fr = await create();
    const pending = await svc.downloadInfo(mcp('alice'), fr.id);
    expect(pending).toMatchObject({ ready: false, status: 'queued', fileName: 'sample.bin.zip', archivePassword: 'infected', passwordProtected: true, path: `/dashboard/requests/${fr.id}`, url: `https://bdhelper.example/dashboard/requests/${fr.id}` });
    expect((await serviceError(svc.prepareDownload(mcp('alice'), fr.id))).code).toBe('not_ready');
    await store.updateRequest(fr.id, { status: 'ready', fileName: 'sample.bin.zip', contentType: 'application/zip' });
    port.contents.set(fr.queueJobId as string, ZIP);
    expect((await svc.downloadInfo(mcp('alice'), fr.id)).ready).toBe(true);
    expect(await events(fr.id, 'downloaded')).toHaveLength(0);
    const dl = await svc.prepareDownload(mcp('alice'), fr.id);
    expect(dl).toMatchObject({ fileName: 'sample.bin.zip', contentType: 'application/zip' });
    expect(dl.body.length).toBeGreaterThan(ZIP.length);
    expect(await events(fr.id, 'downloaded')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', bytes: ZIP.length, passwordZip: true }) })]);
    expect((await store.getRequest(fr.id))?.downloadCount).toBe(1);
  });

  it('audit list is admin only', async () => {
    await create();
    expect((await serviceError(svc.listAudit(mcp('alice'), {}))).code).toBe('forbidden');
    const a = await svc.listAudit(mcp('root', ['edr-admins']), { perPage: 10 });
    expect(a.meta.total).toBe(1);
    expect(a.data[0]).toMatchObject({ type: 'created', detail: expect.objectContaining({ via: 'mcp' }) });
  });
});
