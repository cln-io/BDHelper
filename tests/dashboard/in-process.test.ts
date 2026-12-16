/**
 * In-process dashboard ports: JobQueue-backed FileQueuePort and DeviceResolver-backed host lookup.
 */
import { createJobQueuePort, createOnlineCache, createResolverDeviceLookup } from '../../src/dashboard/in-process.js';
import { mapJobStatus } from '../../src/dashboard/sync.js';

const summary = (id: string, name: string, isOnline: boolean | null) => ({
  protectedEntityId: id, endpointId: `ep-${id}`, name, fqdn: null, ip: '10.0.0.1', os: 'Windows', isOnline,
  lastSync: '2026-01-01T00:00:00Z', powerState: 1, remoteAccessCapable: true,
});

function job(status: string, extra: Record<string, unknown> = {}) {
  return {
    id: 'j1', kind: 'file_retrieval', deviceId: 'HOST1', endpointId: 'ep1', requestedBy: 'alice', status, attempts: 2,
    maxAttempts: 100, createdAt: new Date(), nextAttempt: new Date('2026-01-01T00:05:00Z'), expiresAt: new Date(),
    payload: { filePath: '/x', protectedEntityId: 'pe1' }, ...extra,
  } as any;
}

describe('createJobQueuePort', () => {
  it('submits, maps jobs with the live online flag, cancels and returns content', async () => {
    const queue = {
      submitJob: jest.fn(async () => 'j1'),
      getJob: jest.fn(async (_id: string, opts?: { includeContent?: boolean }) =>
        job('pending', opts?.includeContent ? { content: Buffer.from('abc') } : { error: 'Device HOST1 is offline' })),
      cancelJob: jest.fn(async () => true),
    };
    const devices = { isOnline: jest.fn(async () => false), resolve: jest.fn() } as any;
    const port = createJobQueuePort(queue, devices);

    expect(await port.submit({ endpointId: 'ep1', filePath: '/x', requestedBy: 'alice' })).toEqual({ jobId: 'j1' });
    expect(queue.submitJob).toHaveBeenCalledWith({ deviceId: 'ep1', filePath: '/x', requestedBy: 'alice' });

    const snap = await port.get('j1');
    expect(snap).toEqual({
      status: 'pending', attempts: 2, nextAttempt: '2026-01-01T00:05:00.000Z', error: 'Device HOST1 is offline', fileSize: null, isHostOnline: false,
      maxAttempts: 100,
    });
    expect(devices.isOnline).toHaveBeenCalledWith('pe1');
    expect(mapJobStatus(snap!)).toBe('waiting_for_host');

    expect(await port.cancel('j1')).toBe(true);
    expect((await port.content('j1'))?.toString()).toBe('abc');
  });

  it('does not look up the host for finished jobs and returns null for unknown ids', async () => {
    const queue = {
      submitJob: jest.fn(),
      getJob: jest.fn(async (id: string) => (id === 'j1' ? job('completed', { result: { fileName: 'x', fileSize: 7 } }) : null)),
      cancelJob: jest.fn(),
    };
    const devices = { isOnline: jest.fn(), resolve: jest.fn() } as any;
    const port = createJobQueuePort(queue as any, devices);
    expect(await port.get('j1')).toMatchObject({ status: 'completed', fileSize: 7, isHostOnline: null });
    expect(devices.isOnline).not.toHaveBeenCalled();
    expect(await port.get('nope')).toBeNull();
  });

  it('caches the online flag and treats lookup errors as unknown', async () => {
    let t = 0;
    const devices = { isOnline: jest.fn(async () => true), resolve: jest.fn(async () => { throw new Error('rpc'); }) } as any;
    const online = createOnlineCache(devices, 1000, () => t);
    expect(await online(job('pending'))).toBe(true);
    expect(await online(job('pending'))).toBe(true);
    expect(devices.isOnline).toHaveBeenCalledTimes(1);
    t = 2000;
    await online(job('pending'));
    expect(devices.isOnline).toHaveBeenCalledTimes(2);
    expect(await online(job('pending', { payload: { filePath: '/x' }, deviceId: 'OTHER', endpointId: undefined }))).toBeNull();
  });

  it('a failing online check is one console warning per device and distinct error, not one per TTL', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      let t = 0;
      const devices = { isOnline: jest.fn(async () => { throw new Error('rpc down'); }), resolve: jest.fn() } as any;
      const online = createOnlineCache(devices, 1000, () => t);
      for (let i = 0; i < 3; i++) { expect(await online(job('pending'))).toBeNull(); t += 2000; }
      expect(devices.isOnline).toHaveBeenCalledTimes(3);
      expect(warn.mock.calls.map(c => String(c[0]))).toEqual(['[dashboard] online check for pe1 failed, host state stays as it was: rpc down']);
    } finally {
      warn.mockRestore();
    }
  });
});

describe('createResolverDeviceLookup', () => {
  it('returns exact matches first, de-duplicated, as HostSummary', async () => {
    const a = summary('pe1', 'WEB01', true);
    const b = summary('pe2', 'WEB01-STAGING', null);
    const resolver = { search: jest.fn(async () => ({ exact: [a], prefix: [a, b] })), resolve: jest.fn() } as any;
    const hosts = await createResolverDeviceLookup(resolver)('web01');
    expect(hosts.map(h => h.id)).toEqual(['pe1', 'pe2']);
    expect(hosts[0]).toEqual({ id: 'pe1', endpointId: 'ep-pe1', name: 'WEB01', fqdn: null, ip: '10.0.0.1', os: 'Windows', isOnline: true, lastSeen: '2026-01-01T00:00:00Z' });
  });

  it('resolves 24-hex ids directly', async () => {
    const resolver = { search: jest.fn(), resolve: jest.fn(async () => ({ ...summary('a'.repeat(24), 'H', false), matchedBy: 'endpointId' })) } as any;
    const hosts = await createResolverDeviceLookup(resolver)('b'.repeat(24));
    expect(hosts).toHaveLength(1);
    expect(resolver.search).not.toHaveBeenCalled();
  });
});
