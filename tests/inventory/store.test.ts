/**
 * Hostname index store: upsert, delete-not-seen, ranked search, lookup, user tokens.
 */
import { InventoryStore, osFamily, userTokens, recordToRow } from '../../src/inventory/store.js';
import { pe } from './helpers.js';

describe('derivation helpers', () => {
  it('maps OS strings to a family', () => {
    expect(osFamily('Windows 10 Enterprise')).toBe('windows');
    expect(osFamily('Windows Server 2019 Standard')).toBe('windows');
    expect(osFamily('Ubuntu 22.04.3 LTS')).toBe('linux');
    expect(osFamily('Red Hat Enterprise Linux 9')).toBe('linux');
    expect(osFamily('macOS Sonoma (14.5)')).toBe('mac');
    expect(osFamily('OS X 10.15')).toBe('mac');
    expect(osFamily('FreeBSD 13')).toBe('other');
    expect(osFamily(null)).toBeNull();
  });

  it('derives lowercased user tokens', () => {
    expect(userTokens(['LA-TESTUSER2@example.com'])).toEqual(expect.arrayContaining(['la-testuser2@example.com', 'la-testuser2', 'testuser2']));
    expect(userTokens(['CORP\\John.Doe'])).toEqual(expect.arrayContaining(['corp\\john.doe', 'john.doe', 'john', 'doe']));
    expect(userTokens(['', '  '])).toEqual([]);
  });

  it('skips rows without an id or a name', () => {
    expect(recordToRow({ ...pe('X'), _id: '' })).toBeNull();
    expect(recordToRow({ ...pe('X'), name: '', specifics: { endpointId: 'e' } } as any)).toBeNull();
    expect(recordToRow(pe('WEB01'))).toMatchObject({ name: 'WEB01', fqdn: 'web01.corp.example', osFamily: 'windows', isOnline: 1 });
  });
});

describe('InventoryStore', () => {
  let store: InventoryStore;
  beforeEach(() => { store = new InventoryStore(':memory:'); });
  afterEach(async () => { await store.close(); });

  it('upserts, keeps first_seen, and deletes rows not seen since a sweep', async () => {
    const a = pe('ALPHA');
    const b = pe('BRAVO');
    await store.upsertRecords([a, b], '2026-01-01T00:00:00.000Z');
    await store.upsertRecords([{ ...a, specifics: { ...a.specifics, isOnline: false } }], '2026-01-01T01:00:00.000Z');
    const full = await store.getFull(a._id);
    expect(full).toMatchObject({ name: 'ALPHA', isOnline: false, firstSeen: '2026-01-01T00:00:00.000Z', lastSeen: '2026-01-01T01:00:00.000Z' });
    expect(full?.raw).toMatchObject({ _id: a._id, specifics: { fqdn: 'alpha.corp.example' } });

    expect(await store.deleteNotSeenSince('2026-01-01T01:00:00.000Z')).toBe(1);
    expect(await store.getFull(b._id)).toBeNull();
    expect((await store.counts()).total).toBe(1);
  });

  it('ranks exact name > prefix > substring > fqdn > ip > user token', async () => {
    await store.upsertRecords([
      pe('WEB', { fqdn: 'web.corp.example', ip: '10.1.1.1' }),
      pe('WEB01', { fqdn: 'web01.corp.example', ip: '10.1.1.2' }),
      pe('XWEBX', { fqdn: 'xwebx.corp.example', ip: '10.1.1.3' }),
      pe('SRV1', { fqdn: 'srv1.web.example', ip: '10.1.1.4' }),
      pe('SRV2', { fqdn: 'srv2.corp.example', ip: '10.1.1.5', endpointUsers: { userNames: ['CORP\\webmaster'] } }),
      pe('OTHER', { fqdn: 'other.corp.example', ip: '10.1.1.6' }),
    ], '2026-01-01T00:00:00.000Z');
    const { rows, total } = await store.search({ q: 'web', limit: 50, offset: 0 });
    expect(total).toBe(5);
    expect(rows.map(r => [r.name, r.matchedBy])).toEqual([
      ['WEB', 'exact'], ['WEB01', 'prefix'], ['XWEBX', 'substring'], ['SRV1', 'fqdn'], ['SRV2', 'user'],
    ]);

    const ip = await store.search({ q: '10.1.1.4', limit: 50, offset: 0 });
    expect(ip.rows.map(r => [r.name, r.matchedBy])).toEqual([['SRV1', 'ip']]);
    const ipPrefix = await store.search({ q: '10.1.1.', limit: 50, offset: 0 });
    expect(ipPrefix.total).toBe(6);
    expect(ipPrefix.rows[0].matchedBy).toBe('ip');
  });

  it('filters by online state and OS family, paginates', async () => {
    await store.upsertRecords([
      pe('W1', { isOnline: true }), pe('W2', { isOnline: false }),
      pe('L1', { isOnline: true, operatingSystemVersion: 'Ubuntu 22.04' }),
      pe('M1', { isOnline: false, operatingSystemVersion: 'macOS 14' }),
    ], '2026-01-01T00:00:00.000Z');
    expect((await store.search({ online: true, limit: 50, offset: 0 })).rows.map(r => r.name)).toEqual(['L1', 'W1']);
    expect((await store.search({ online: false, os: 'windows', limit: 50, offset: 0 })).rows.map(r => r.name)).toEqual(['W2']);
    const page2 = await store.search({ limit: 2, offset: 2 });
    expect(page2.total).toBe(4);
    expect(page2.rows.map(r => r.name)).toEqual(['M1', 'W2']); // online first, then by name
    expect(await store.counts()).toMatchObject({ total: 4, online: 2, offline: 2, byOsFamily: { windows: 2, linux: 1, mac: 1, other: 0 } });
  });

  it('lookup classifies id / exact / ip / prefix matches', async () => {
    const web = pe('WEB01', { ip: '10.9.9.9' });
    await store.upsertRecords([web, pe('WEB01-STAGING'), pe('DB01')], '2026-01-01T00:00:00.000Z');
    expect((await store.lookup(web._id)).byId.map(h => h.name)).toEqual(['WEB01']);
    expect((await store.lookup(web.specifics.endpointId)).byId.map(h => h.name)).toEqual(['WEB01']);
    expect((await store.lookup('web01')).exact.map(h => h.name)).toEqual(['WEB01']);
    expect((await store.lookup('WEB01.corp.example')).exact.map(h => h.name)).toEqual(['WEB01']);
    expect((await store.lookup('10.9.9.9')).ip.map(h => h.name)).toEqual(['WEB01']);
    expect((await store.lookup('web01')).prefix.map(h => h.name)).toEqual(['WEB01-STAGING']);
    expect((await store.lookup('nope')).prefix).toEqual([]);
  });

  it('lookup: 200 prefix matches never hide a second exact match (an ambiguous IP stays ambiguous)', async () => {
    const many = Array.from({ length: 201 }, (_, i) => pe(`10.0.0.1${String(i).padStart(3, '0')}`));
    await store.upsertRecords([...many, pe('A-MATCH', { ip: '10.0.0.1' }), pe('Z-MATCH', { ip: '10.0.0.1' })], '2026-01-01T00:00:00.000Z');
    const found = await store.lookup('10.0.0.1');
    expect(found.ip.map(h => h.name).sort()).toEqual(['A-MATCH', 'Z-MATCH']);
    expect(found.prefix.length).toBe(200);
  });

  it('details replace the list users and feed the reverse index', async () => {
    const h = pe('LAPTOP1', { endpointUsers: { userNames: ['old.user@corp.example'] } });
    await store.upsertRecords([h], '2026-01-01T00:00:00.000Z');
    expect(await store.findByUserToken('old.user')).toEqual([h._id]);
    await store.saveDetails(h._id, { users: ['Jane.Roe@corp.example'], groupPath: 'Laptops', data: { agentVersion: '7.9' } }, '2026-01-01T00:05:00.000Z');
    expect(await store.findByUserToken('old.user')).toEqual([]);
    expect(await store.findByUserToken('jane.roe')).toEqual([h._id]);
    // A later sweep must not overwrite the details-derived users
    await store.upsertRecords([h], '2026-01-01T01:00:00.000Z');
    const full = await store.getFull(h._id);
    expect(full).toMatchObject({ lastUser: 'Jane.Roe@corp.example', users: ['Jane.Roe@corp.example'], groupPath: 'Laptops', details: { agentVersion: '7.9' } });
    expect((await store.search({ q: 'roe', limit: 10, offset: 0 })).rows.map(r => r.matchedBy)).toEqual(['user']);
    expect((await store.counts()).withDetails).toBe(1);
  });

  it('dueForDetails orders never-fetched first, then oldest', async () => {
    const [a, b, c] = [pe('A1'), pe('B1'), pe('C1')];
    await store.upsertRecords([a, b, c], '2026-01-01T00:00:00.000Z');
    await store.saveDetails(a._id, { users: [], groupPath: null, data: {} }, '2026-01-01T00:00:00.000Z');
    await store.saveDetails(b._id, { users: [], groupPath: null, data: {} }, '2026-01-02T00:00:00.000Z');
    expect((await store.dueForDetails(10, '2026-01-03T00:00:00.000Z')).map(r => r.name)).toEqual(['C1', 'A1', 'B1']);
    expect((await store.dueForDetails(10, '2026-01-01T12:00:00.000Z')).map(r => r.name)).toEqual(['C1', 'A1']);
  });

  it('activePolicies: the policies stored on hosts, one row per id and name, most used first', async () => {
    const [a, b, c, d] = [pe('A1'), pe('B1'), pe('C1'), pe('D1')];
    await store.upsertRecords([a, b, c, d], '2026-01-01T00:00:00.000Z');
    const pol = { id: 'aaaaaaaaaaaaaaaaaaaaaa01', name: 'Example policy' };
    await store.saveDetails(a._id, { users: [], groupPath: null, data: { policy: pol } }, '2026-01-01T00:00:00.000Z');
    await store.saveDetails(b._id, { users: [], groupPath: null, data: { policy: pol } }, '2026-01-01T00:00:00.000Z');
    await store.saveDetails(c._id, { users: [], groupPath: null, data: { policy: { id: 'aaaaaaaaaaaaaaaaaaaaaa02', name: 'Other' } } }, '2026-01-01T00:00:00.000Z');
    await store.saveDetails(d._id, { users: [], groupPath: null, data: { policy: { name: 'No id' } } }, '2026-01-01T00:00:00.000Z');
    expect(await store.activePolicies()).toEqual([
      { id: 'aaaaaaaaaaaaaaaaaaaaaa01', name: 'Example policy', hosts: 2 },
      { id: 'aaaaaaaaaaaaaaaaaaaaaa02', name: 'Other', hosts: 1 },
    ]);
  });

  it('claim is single-flight, fenced, and stealable when stale', async () => {
    expect(await store.claim('endpoints', 'p1', '2026-01-01T00:00:00.000Z', '2025-12-31T23:55:00.000Z')).toBe(true);
    expect(await store.claim('endpoints', 'p2', '2026-01-01T00:01:00.000Z', '2025-12-31T23:56:00.000Z')).toBe(false);
    expect(await store.heartbeat('endpoints', 'p2', '2026-01-01T00:01:00.000Z')).toBe(false);
    expect(await store.heartbeat('endpoints', 'p1', '2026-01-01T00:01:00.000Z')).toBe(true);
    // p1 stops heart-beating: after the stale window p2 takes over, and p1's release is a no-op
    expect(await store.claim('endpoints', 'p2', '2026-01-01T00:10:00.000Z', '2026-01-01T00:05:00.000Z')).toBe(true);
    expect(await store.release('endpoints', 'p1', { ok: true, at: '2026-01-01T00:11:00.000Z' })).toBe(false);
    expect(await store.release('endpoints', 'p2', { ok: false, at: '2026-01-01T00:12:00.000Z', error: 'boom' })).toBe(true);
    expect(await store.getState('endpoints')).toMatchObject({ claimOwner: null, lastOkAt: null, lastError: 'boom' });
  });
});
