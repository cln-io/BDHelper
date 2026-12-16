/**
 * The one tag write payload builder: shapes as in the captures (structure only, invented values) and the guard,
 * property-style: random records / tags, every combination with a non-custom tag or a non-endpoint record refuses.
 */
import {
  assertWritablePayload, buildAssignPayload, buildUnassignPayload, checkTagName, TagPayloadGuardError, TAG_TARGET_TYPES,
  type TagTargetRecord, type TagWriteRef,
} from '../../src/tags/payload.js';
import { ConsoleSessionUnavailableError, EDRClient } from '../../src/client/edr-client.js';

const C = 'c'.repeat(24);
const rec = (n: number, over: Partial<TagTargetRecord> = {}): TagTargetRecord => ({ _id: `a${String(n).padStart(23, '0')}`, name: `HOST-${n}`, type: 260, companyId: C, isManaged: true, ...over });
const tag = (n: number, over: Partial<TagWriteRef> = {}): TagWriteRef => ({ _id: `7a${String(n).padStart(22, '0')}`, name: `Tag ${n}`, type: 0, company: { id: C, name: 'Corp' }, ...over });

/** Deterministic pseudo-random numbers. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

describe('tag payload builder', () => {
  it('assignTags: the captured structure (records, tags with id and _id, newTags phantom rows, fetcherId null)', () => {
    const p = buildAssignPayload([rec(1)], [tag(1)], ['New one']);
    expect(p).toEqual({
      records: [{ _id: rec(1)._id, companyId: C, name: 'HOST-1', type: 260 }],
      tags: [{ id: tag(1)._id, _id: tag(1)._id, name: 'Tag 1', type: 0, company: { id: C, name: 'Corp' }, companyId: C }],
      newTags: [{ _id: '', name: 'New one', type: 0, company: '', companyId: C }],
      fetcherId: null,
      fetcherParameters: {},
    });
    expect(Object.keys(p)).toEqual(['records', 'tags', 'newTags', 'fetcherId', 'fetcherParameters']);
  });

  it('unassignTags: records, tags, fetcherId, fetcherParameters (no newTags)', () => {
    const p = buildUnassignPayload([rec(1), rec(2, { type: 262 })], [tag(1)]);
    expect(Object.keys(p)).toEqual(['records', 'tags', 'fetcherId', 'fetcherParameters']);
    expect(p.records.map(r => r.type)).toEqual([260, 262]);
  });

  it('property: a payload with any non-custom tag or any non-endpoint / unmanaged / appliance record never builds', () => {
    const r = rng(42);
    const badTypes = [1, 2, -100, null, undefined, '0', 0.5, NaN];
    const badRecTypes = [256, 257, 258, 259, 261, 272, 904, 909, 0, NaN];
    for (let i = 0; i < 500; i++) {
      const nRec = 1 + Math.floor(r() * 5);
      const nTag = 1 + Math.floor(r() * 4);
      const recs = Array.from({ length: nRec }, (_, j) => rec(i * 10 + j, { type: TAG_TARGET_TYPES[Math.floor(r() * 3)] }));
      const tags = Array.from({ length: nTag }, (_, j) => tag(i * 10 + j));
      // valid as generated
      expect(() => buildAssignPayload(recs, tags)).not.toThrow();
      expect(() => buildUnassignPayload(recs, tags)).not.toThrow();
      const pick = Math.floor(r() * 4);
      const tags2 = tags.map(t => ({ ...t }));
      const recs2 = recs.map(x => ({ ...x }));
      if (pick === 0) tags2[Math.floor(r() * nTag)].type = badTypes[Math.floor(r() * badTypes.length)] as number;
      else if (pick === 1) recs2[Math.floor(r() * nRec)].type = badRecTypes[Math.floor(r() * badRecTypes.length)];
      else if (pick === 2) recs2[Math.floor(r() * nRec)].isManaged = false;
      else recs2[Math.floor(r() * nRec)][r() < 0.5 ? 'isSva' : 'isNsva'] = true;
      expect(() => buildAssignPayload(recs2, tags2)).toThrow(TagPayloadGuardError);
      expect(() => buildUnassignPayload(recs2, tags2)).toThrow(TagPayloadGuardError);
    }
  });

  it('refuses mixed companies, duplicates, empty and oversized calls, bad names', () => {
    expect(() => buildAssignPayload([rec(1), rec(2, { companyId: 'd'.repeat(24) })], [tag(1)])).toThrow(/more than one company/);
    expect(() => buildAssignPayload([rec(1)], [tag(1, { company: { id: 'd'.repeat(24), name: 'X' } })])).toThrow(/another company/);
    expect(() => buildAssignPayload([rec(1), rec(1)], [tag(1)])).toThrow(/twice/);
    expect(() => buildAssignPayload([], [tag(1)])).toThrow(/no records/);
    expect(() => buildAssignPayload([rec(1)], [])).toThrow(/no tags/);
    expect(() => buildAssignPayload(Array.from({ length: 101 }, (_, i) => rec(i)), [tag(1)])).toThrow(/100/);
    expect(() => buildAssignPayload([rec(1)], [], ['x'.repeat(41)])).toThrow(/1 to 40/);
    expect(() => buildAssignPayload([rec(1)], [], ['Dup', 'dup'])).toThrow(/twice/);
    expect(checkTagName('  padded  ')).toBe('padded');
  });

  it('the client re-checks the payload before sending (a hand-made payload with a type-1 tag is never sent)', async () => {
    const c = new EDRClient({ baseUrl: 'https://console.example.invalid', username: 'svc', password: 'pw', mfaSeed: 'JBSWY3DPEHPK3PXP' });
    (c as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'a'.repeat(40) };
    const send = jest.spyOn(c as any, 'sendRequest').mockResolvedValue({ type: 'rpc', result: { success: true } });
    const good = buildAssignPayload([rec(1)], [tag(1)]);
    await c.assignTags(good, { noLogin: true });
    expect(send.mock.calls[0][0]).toBe('/webservice/CEPS/model');
    expect(send.mock.calls[0][1]).toMatchObject({ action: 'ProtectedEntitiesEPS', method: 'assignTags', data: good });
    const bad = JSON.parse(JSON.stringify(good));
    bad.tags[0].type = 1;
    await expect(c.assignTags(bad, { noLogin: true })).rejects.toThrow(TagPayloadGuardError);
    const badRec = JSON.parse(JSON.stringify(good));
    badRec.records[0].type = 259;
    await expect(c.unassignTags({ ...badRec, newTags: undefined }, { noLogin: true })).rejects.toThrow(TagPayloadGuardError);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it('property: updateTag / removeTag read the tag fresh and refuse anything but type 0 before sending', async () => {
    const c = new EDRClient({ baseUrl: 'https://console.example.invalid', username: 'svc', password: 'pw', mfaSeed: 'JBSWY3DPEHPK3PXP' });
    (c as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'a'.repeat(40) };
    const id = tag(1)._id;
    const types: unknown[] = [0, 1, 2, -100, null, undefined, '0', 0.5, NaN, true, {}];
    const r = rng(7);
    for (let i = 0; i < 200; i++) {
      const type = types[Math.floor(r() * types.length)];
      const missing = r() < 0.1;
      const sent: string[] = [];
      jest.spyOn(c as any, 'sendRequest').mockImplementation(async (_p: unknown, req: any) => {
        sent.push(req.method);
        if (req.method === 'getTagById') return { type: 'rpc', result: missing ? { success: false } : { success: true, data: { _id: id, name: 'T', ...(type === undefined ? {} : { type }) } } };
        return { type: 'rpc', result: { success: true } };
      });
      const write = r() < 0.5 ? c.updateTag({ _id: id, name: 'T', description: null }, { noLogin: true }) : c.removeTag(id, { noLogin: true });
      if (type === 0 && !missing) {
        await write;
        expect(sent).toEqual(['getTagById', expect.stringMatching(/^(updateRecords|removeRecords)$/)]);
      } else {
        const err = await write.then(() => null, e => e);
        expect(err).toBeInstanceOf(TagPayloadGuardError);
        expect(err.code).toBe(missing ? 'unknown_tag' : 'automatic_tag_readonly');
        expect(sent).toEqual(['getTagById']);
      }
      jest.restoreAllMocks();
    }
  });

  it('client writes: captured shapes, success:true required, noLogin without a session sends nothing', async () => {
    const c = new EDRClient({ baseUrl: 'https://console.example.invalid', username: 'svc', password: 'pw', mfaSeed: 'JBSWY3DPEHPK3PXP' });
    (c as any).session = { phpsessid: 'p', deviceId: 'd', csrfToken: 'a'.repeat(40) };
    (c as any).sessionProfile = { companyId: C };
    const send = jest.spyOn(c as any, 'sendRequest').mockImplementation(async (_p: unknown, req: any) => (req.method === 'getTagById'
      ? { type: 'rpc', result: { success: true, data: { _id: tag(1)._id, name: 'T', type: 0 } } } : { type: 'rpc', result: { success: true } }));
    const calls = () => send.mock.calls.map(x => x[1]).filter((x: any) => x.method !== 'getTagById');
    await c.unassignTags(buildUnassignPayload([rec(1)], [tag(1)]), { noLogin: true });
    expect(calls()[0]).toMatchObject({ action: 'ProtectedEntitiesEPS', method: 'unassignTags' });
    await c.updateTag({ _id: tag(1)._id, name: 'Renamed', description: 'd' }, { noLogin: true });
    expect(send.mock.calls.find(x => (x[1] as any).method === 'updateRecords')![0]).toBe('/webservice/CloudEndpoints/model');
    expect(calls()[1]).toMatchObject({ action: 'GzTags', method: 'updateRecords', data: { records: [{ _id: tag(1)._id, name: 'Renamed', description: 'd', type: 0 }] } });
    await c.removeTag(tag(1)._id, { noLogin: true });
    expect(calls()[2]).toMatchObject({ action: 'GzTags', method: 'removeRecords', data: { records: [{ _id: tag(1)._id }] } });
    expect(await c.checkTagNameUnique('X', null, { noLogin: true })).toBe(true);
    expect(calls()[3]).toMatchObject({ action: 'GzTags', method: 'checkIfTagNameIsUnique', data: { tagName: 'X', companyId: C, tagId: null } });
    send.mockResolvedValueOnce({ type: 'rpc', result: { success: true, data: { _id: tag(1)._id, name: 'T', type: 0, ownerFullName: 'Jane Doe', lastEditedByFullName: 'Jane Doe', ownerId: 'o', lastEditedById: 'l' } } });
    const t = await c.getTagById(tag(1)._id, { noLogin: true });
    expect(t).toEqual({ _id: tag(1)._id, name: 'T', type: 0 });
    send.mockResolvedValueOnce({ type: 'rpc', result: { success: true, data: { _id: tag(1)._id, name: 'T', type: 0 } } }).mockResolvedValueOnce({ type: 'rpc', result: { success: false } });
    await expect(c.removeTag(tag(1)._id, { noLogin: true })).rejects.toThrow(/success:true/);
    (c as any).session = null;
    await expect(c.removeTag(tag(1)._id, { noLogin: true })).rejects.toBeInstanceOf(ConsoleSessionUnavailableError);
  });
});
