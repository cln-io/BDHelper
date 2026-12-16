/**
 * EDRClient tag reads and the resolver's hosts-by-tag read: request shapes as in the tags captures' structure
 * (invented values), the never-login mode the tags lane uses, malformed answers refused.
 */
import { ConsoleSessionUnavailableError, EDRClient } from '../../src/client/edr-client.js';
import { DeviceResolver } from '../../src/server/device-resolver.js';

const COMPANY = 'c'.repeat(24);

function client(): EDRClient {
  const c = new EDRClient({ baseUrl: 'https://console.example.invalid', username: 'svc', password: 'pw', mfaSeed: 'JBSWY3DPEHPK3PXP' });
  (c as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'a'.repeat(40) };
  (c as any).sessionProfile = { companyId: COMPANY };
  return c;
}

describe('EDRClient GzTags (read only)', () => {
  it('listTags: GzTags.readRecords on CloudEndpoints/model {limit, page, extraParams:{companyId:[id]}}', async () => {
    const c = client();
    const send = jest.spyOn(c as any, 'sendRequest').mockResolvedValue({ type: 'rpc', result: {
      data: [{ _id: 't'.repeat(24), name: 'Invented', type: 1, description: '', created: '2026-01-01T00:00:00', lastModified: '2026-01-01T00:00:00', company: { id: COMPANY, name: 'Corp' } }], total: 1,
    } });
    const auth = jest.spyOn(c, 'authenticate');
    const res = await c.listTags(2, 100, { noLogin: true });
    expect(res.total).toBe(1);
    expect(res.data[0].type).toBe(1);
    expect(send.mock.calls[0][0]).toBe('/webservice/CloudEndpoints/model');
    expect(send.mock.calls[0][1]).toMatchObject({ action: 'GzTags', method: 'readRecords', data: { limit: 100, page: 2, extraParams: { companyId: [COMPANY] } } });
    expect(auth).not.toHaveBeenCalled();
    send.mockResolvedValue({ type: 'rpc', result: null });
    await expect(c.listTags(1, 100, { noLogin: true })).rejects.toThrow(/no tag list/);
  });

  it('countTags / maxAllowedTags: CCORE/model with the captured parameter nesting', async () => {
    const c = client();
    const send = jest.spyOn(c as any, 'sendRequest').mockResolvedValue({ type: 'rpc', result: 41 });
    expect(await c.countTags({ noLogin: true })).toBe(41);
    expect(send.mock.calls[0][0]).toBe('/webservice/CCORE/model');
    expect(send.mock.calls[0][1]).toMatchObject({ action: 'GzTags', method: 'getRecordsCount', data: { parameters: { extraParams: { companyId: [COMPANY] } } } });
    send.mockResolvedValue({ type: 'rpc', result: 100 });
    expect(await c.maxAllowedTags({ noLogin: true })).toBe(100);
    expect(send.mock.calls[1][1]).toMatchObject({ action: 'GzTags', method: 'getMaxAllowedCompanyTagsForCompany', data: { parameters: { extraParams: { companyId: COMPANY } } } });
    send.mockResolvedValue({ type: 'rpc', result: 'x' });
    await expect(c.maxAllowedTags({ noLogin: true })).rejects.toThrow(/no number/);
  });

  it('noLogin without a session: nothing sent, no login', async () => {
    const c = client();
    (c as any).session = null;
    const send = jest.spyOn(c as any, 'sendRequest');
    const auth = jest.spyOn(c, 'authenticate');
    await expect(c.listTags(1, 100, { noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
    await expect(c.maxAllowedTags({ noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
    expect(send).not.toHaveBeenCalled();
    expect(auth).not.toHaveBeenCalled();
  });
});

describe('DeviceResolver.hostsByTags (console read-back)', () => {
  it('readRecordsNirvana with filter [{property:"gzTags", value:[ids]}] under the root node', async () => {
    const model = jest.fn(async (_s: string, _a: string, method: string) => (method === 'getRoot'
      ? { result: { _id: 'r'.repeat(24) } }
      : { result: { data: [{ _id: 'p'.repeat(24), name: 'HOST-1', type: 260, specifics: { endpointId: 'e'.repeat(24), gzTagIds: ['t'.repeat(24)] } }], total: 1 } }));
    const resolver = new DeviceResolver({ makeModelRequest: model } as any);
    const res = await resolver.hostsByTags(['t'.repeat(24)], 1, 100);
    expect(res.total).toBe(1);
    const call = model.mock.calls.find(c => c[2] === 'readRecordsNirvana')!;
    expect(call[0]).toBe('CEPS');
    expect(call[3]).toMatchObject({ page: 1, limit: 100, viewType: 10, nodeId: 'r'.repeat(24), paginationType: 0, filter: [{ property: 'gzTags', value: ['t'.repeat(24)] }] });
    await expect(resolver.hostsByTags([])).rejects.toThrow(/tag id/);
  });
});
