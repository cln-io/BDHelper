/**
 * EDRClient activity calls: request shapes of Logs.readRecords, RemoteShellAudit.fileExists and the session log
 * download (as in the capture's structure; invented values), the never-login mode of the lane, and the exceeds-limit
 * exception.
 */
import { PassThrough } from 'stream';
import { ConsoleSessionUnavailableError, EDRClient, RPCException, isLogsLimitExceeded } from '../../src/client/edr-client.js';
import { SessionExpiredError } from '../../src/types/index.js';

const STREAM = 'sock0000000000000001-00000001-4000-8000-000000000001';

function client(): EDRClient {
  const c = new EDRClient({ baseUrl: 'https://console.example.invalid', username: 'svc', password: 'pw', mfaSeed: 'JBSWY3DPEHPK3PXP' });
  (c as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'a'.repeat(40) };
  return c;
}

describe('EDRClient console activity', () => {
  it('listActivity: Logs.readRecords on CloudEndpoints/model with companyId, created window, ASC paging', async () => {
    const c = client();
    const sent: Array<{ path: string; data: any; csrf: boolean }> = [];
    jest.spyOn(c as any, 'sendRequest').mockImplementation((...a: unknown[]) => {
      const [path, data, csrf] = a as [string, any, boolean];
      sent.push({ path, data, csrf });
      if (data.method === 'getUserInfo') return Promise.resolve({ result: { userName: 'svc', company: { id: 'c'.repeat(24) } } });
      return Promise.resolve({ type: 'rpc', result: { data: [{ _id: 'r'.repeat(24), created: '2026-11-10T10:00:00' }], total: 1 } });
    });
    const auth = jest.spyOn(c, 'authenticate');
    const res = await c.listActivity({ createdMin: '2026-11-10T00:00:00+01:00', createdMax: '2026-11-10T23:59:59+01:00', page: 2, limit: 100 }, { noLogin: true });
    expect(res).toEqual({ data: [{ _id: 'r'.repeat(24), created: '2026-11-10T10:00:00' }], total: 1 });
    const call = sent.find(s => s.data.method === 'readRecords')!;
    expect(call.path).toBe('/webservice/CloudEndpoints/model');
    expect(call.csrf).toBe(true);
    expect(call.data).toMatchObject({
      action: 'Logs', method: 'readRecords', type: 'rpc',
      data: { companyId: 'c'.repeat(24), limit: 100, page: 2, sort: 'created', dir: 'ASC',
        filter: [{ property: 'created[min]', value: '2026-11-10T00:00:00+01:00' }, { property: 'created[max]', value: '2026-11-10T23:59:59+01:00' }] },
    });
    // companyId is asked once per session
    await c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true });
    expect(sent.filter(s => s.data.method === 'getUserInfo')).toHaveLength(1);
    expect(auth).not.toHaveBeenCalled();
  });

  it('noLogin: no session = ConsoleSessionUnavailableError, nothing sent, no login', async () => {
    const c = client();
    (c as any).session = null;
    const send = jest.spyOn(c as any, 'sendRequest');
    const auth = jest.spyOn(c, 'authenticate');
    await expect(c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
    await expect(c.remoteShellAuditExists(STREAM, { noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
    await expect(c.openRemoteShellAuditLog(STREAM, { noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
    expect(send).not.toHaveBeenCalled();
    expect(auth).not.toHaveBeenCalled();
  });

  it('noLogin: a rejected session is dropped and the error thrown, without a re-login', async () => {
    const c = client();
    (c as any).sessionProfile = { companyId: 'c'.repeat(24) };
    jest.spyOn(c as any, 'sendRequest').mockRejectedValue(new SessionExpiredError('HTTP 401 from Logs.readRecords'));
    const auth = jest.spyOn(c, 'authenticate');
    await expect(c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true })).rejects.toBeInstanceOf(SessionExpiredError);
    expect(c.isAuthenticated()).toBe(false);
    expect(auth).not.toHaveBeenCalled();
  });

  it('the exceeds-limit exception is recognised', async () => {
    const c = client();
    (c as any).sessionProfile = { companyId: 'c'.repeat(24) };
    jest.spyOn(c as any, 'sendRequest').mockRejectedValue(new RPCException({ type: 'exception', code: 0, exceptionType: 'Exceptions\\LogsQueryResultExceedsLimitException', message: 'Query result exceeds maximum limit' } as any, 'Logs.readRecords'));
    const err = await c.listActivity({ createdMin: 'a', createdMax: 'b' }, { noLogin: true }).catch(e => e);
    expect(isLogsLimitExceeded(err)).toBe(true);
    expect(isLogsLimitExceeded(new Error('x'))).toBe(false);
  });

  it('remoteShellAuditExists: RemoteShellAudit.fileExists {streamId} on CCORE/model → boolean; bad ids refused', async () => {
    const c = client();
    const send = jest.spyOn(c as any, 'sendRequest').mockResolvedValue({ type: 'rpc', result: true });
    expect(await c.remoteShellAuditExists(STREAM, { noLogin: true })).toBe(true);
    expect(send.mock.calls[0][0]).toBe('/webservice/CCORE/model');
    expect(send.mock.calls[0][1]).toMatchObject({ action: 'RemoteShellAudit', method: 'fileExists', data: { streamId: STREAM } });
    send.mockResolvedValue({ type: 'rpc', result: false });
    expect(await c.remoteShellAuditExists(STREAM, { noLogin: true })).toBe(false);
    await expect(c.remoteShellAuditExists('../x', { noLogin: true })).rejects.toThrow(/Invalid/);
  });

  it('openRemoteShellAuditLog: form POST to Download/model/RemoteShellAudit/downloadLog with the csrf token; non-ZIP answers refused', async () => {
    const c = client();
    const res = Object.assign(new PassThrough(), { statusCode: 200, headers: { 'content-type': 'application/zip' } });
    const http = jest.spyOn(c as any, 'consoleHttpRequest').mockResolvedValue(res);
    expect(await c.openRemoteShellAuditLog(STREAM, { noLogin: true })).toBe(res);
    const [method, path, body, headers] = http.mock.calls[0] as [string, string, Buffer, Record<string, string>];
    expect(method).toBe('POST');
    expect(path).toBe(`/webservice/Download/model/RemoteShellAudit/downloadLog?csrfToken=${'a'.repeat(40)}`);
    expect(body.toString()).toBe(`streamId=${STREAM}`);
    expect(headers['Content-Type']).toBe('application/x-www-form-urlencoded');
    http.mockResolvedValue(Object.assign(new PassThrough(), { statusCode: 200, headers: { 'content-type': 'text/html' } }));
    await expect(c.openRemoteShellAuditLog(STREAM, { noLogin: true })).rejects.toThrow(/instead of a ZIP/);
    http.mockResolvedValue(Object.assign(new PassThrough(), { statusCode: 403, headers: {} }));
    await expect(c.openRemoteShellAuditLog(STREAM, { noLogin: true })).rejects.toBeInstanceOf(SessionExpiredError);
    expect(c.isAuthenticated()).toBe(false);
  });
});
