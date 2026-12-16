/** HTTP queue port: a 503 remote_shell_unavailable from POST /api/queue/files keeps its shape for the dashboard. */
import { createHttpQueuePort } from '../../src/dashboard/queue-port';
import { isRemoteShellUnavailable } from '../../src/server/remote-shell-readiness';

describe('createHttpQueuePort submit', () => {
  const realFetch = global.fetch;
  afterEach(() => { global.fetch = realFetch; });
  const answer = (status: number, body: unknown) => {
    global.fetch = jest.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;
  };
  const input = { endpointId: 'ep1', filePath: 'C:\\x.txt', requestedBy: 'me' };

  it('re-raises the remote-shell 503 with status, code and readiness', async () => {
    const readiness = { ok: false, reason: 'auth-rejected', error: 'Authentication failed (code 23)' };
    answer(503, { error: 'Remote shell unavailable: rejected', code: 'remote_shell_unavailable', remoteShell: readiness, action: 'x' });
    const err = await createHttpQueuePort('http://127.0.0.1:1').submit(input).catch(e => e);
    expect(isRemoteShellUnavailable(err)).toBe(true);
    expect(err).toMatchObject({ message: 'Remote shell unavailable: rejected', readiness });
  });

  it('other failures stay plain errors', async () => {
    answer(503, { error: 'busy' });
    const err = await createHttpQueuePort('http://127.0.0.1:1').submit(input).catch(e => e);
    expect(isRemoteShellUnavailable(err)).toBe(false);
    expect(err.message).toBe('Queue submit failed: busy');
  });

  it('returns the job id on success', async () => {
    answer(201, { jobId: 'j1' });
    await expect(createHttpQueuePort('http://127.0.0.1:1').submit(input)).resolves.toEqual({ jobId: 'j1' });
  });
});
