/**
 * Hostname index search: every sort key in both directions (nulls last, name tie-break), every
 * filter alone and combined, facets, the derived sort keys (IP, version, last sync) and their
 * one-off backfill for rows written before those columns existed.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import sqlite3 from 'sqlite3';
import { HOST_SORT_KEYS, InventoryStore, ipSortKey, versionSortKey, type HostSortKey, type SearchFilter } from '../../src/inventory/store.js';
import { pe } from './helpers.js';

const UTC = { timeZone: 'UTC', enabled: false };
const NOW = Date.parse('2026-11-17T12:00:00.000Z');
const DAY = 86_400_000;
const naive = (ms: number): string => new Date(ms).toISOString().slice(0, 19); // console style, no offset

describe('derived sort keys', () => {
  it('orders IPv4 numerically, then IPv6, then anything else', () => {
    const ips = ['10.0.0.10', 'fe80::1', '10.0.0.9', 'not-an-ip', '9.255.255.255', '::ffff:10.0.0.1', '192.168.1.1', '2001:db8::1'];
    const sorted = [...ips].sort((a, b) => ipSortKey(a)!.localeCompare(ipSortKey(b)!));
    expect(sorted).toEqual(['9.255.255.255', '10.0.0.9', '10.0.0.10', '192.168.1.1', '::ffff:10.0.0.1', '2001:db8::1', 'fe80::1', 'not-an-ip']);
    expect(ipSortKey('10.0.0.9')).toBe('40a000009');
    expect(ipSortKey('2001:db8::1')).toBe('6' + '20010db8' + '0'.repeat(23) + '1');
    expect(ipSortKey('10.0.0.2, 10.0.0.1')).toBe(ipSortKey('10.0.0.2')); // first address of a list
    expect(ipSortKey('[fe80::1%eth0]')).toBe(ipSortKey('fe80::1'));
    expect(ipSortKey(null)).toBeNull();
    expect(ipSortKey('  ')).toBeNull();
  });

  it('orders versions by their numeric parts', () => {
    const v = ['7.10.1', '7.9.20', '7.9.3', '10.0', '7.9.3-beta'];
    expect([...v].sort((a, b) => versionSortKey(a)!.localeCompare(versionSortKey(b)!))).toEqual(['7.9.3', '7.9.3-beta', '7.9.20', '7.10.1', '10.0']);
    expect(versionSortKey('007.1')).toBe(versionSortKey('7.1'));
    expect(versionSortKey('')).toBeNull();
  });
});

describe('InventoryStore.search sort + filters', () => {
  let store: InventoryStore;
  const ids: Record<string, string> = {};

  beforeAll(async () => {
    store = new InventoryStore(':memory:', { presence: UTC });
    const rows = [
      // name, ip, os, online, lastSync age (days; null = none), user
      pe('alpha', { ip: '10.0.0.10', operatingSystemVersion: 'Windows 11 Enterprise', isOnline: true, lastSync: naive(NOW - 1 * 3_600_000), endpointUsers: { userNames: ['CORP\\jdoe'] } }),
      pe('Bravo', { ip: '10.0.0.9', operatingSystemVersion: 'Ubuntu 22.04', isOnline: false, lastSync: naive(NOW - 3 * DAY) }),
      pe('charlie', { ip: '2001:db8::1', operatingSystemVersion: 'macOS 14', isOnline: undefined, lastSync: naive(NOW - 40 * DAY), endpointUsers: { userNames: ['CORP\\asmith'] } }),
      pe('delta', { ip: undefined, fqdn: undefined, operatingSystemVersion: undefined, isOnline: true, lastSync: undefined, hasRemoteAccess: false }),
      pe('echo', { ip: '9.1.1.1', operatingSystemVersion: 'FreeBSD 13', isOnline: false, lastSync: '2026-11-10T11:00:00Z', endpointUsers: { userNames: ['jdoe.admin'] } }),
    ];
    for (const r of rows) ids[r.name] = r._id;
    await store.upsertRecords(rows, new Date(NOW).toISOString());
    await store.saveDetails(ids.alpha, { users: ['CORP\\jdoe'], groupPath: 'Servers/Web', data: { agentVersion: '7.9.20' } }, '2026-11-17T00:00:00.000Z');
    await store.saveDetails(ids.Bravo, { users: [], groupPath: 'Laptops', data: { agentVersion: '7.10.1' } }, '2026-11-17T00:00:00.000Z');
    await store.saveDetails(ids.echo, { users: ['jdoe.admin'], groupPath: 'servers/db', data: {} }, '2026-11-17T00:00:00.000Z');
    await store.markDetailsFailed(ids.charlie, 'HTTP 503', '2026-11-17T00:00:00.000Z');
  });
  afterAll(async () => { await store.close(); });

  const names = async (f: Partial<SearchFilter>): Promise<string[]> =>
    (await store.search({ limit: 50, offset: 0, now: NOW, ...f })).rows.map(r => r.name);

  it('keeps the historical order without sort: online first, then by name', async () => {
    expect(await names({})).toEqual(['alpha', 'delta', 'Bravo', 'echo', 'charlie']);
  });

  const expected: Record<HostSortKey, string[]> = {
    name: ['alpha', 'Bravo', 'charlie', 'delta', 'echo'],
    fqdn: ['alpha', 'Bravo', 'charlie', 'echo', 'delta'],
    ip: ['echo', 'Bravo', 'alpha', 'charlie', 'delta'], // 9.x, 10.0.0.9, 10.0.0.10, IPv6, none
    os: ['echo', 'charlie', 'Bravo', 'alpha', 'delta'], // FreeBSD, macOS, Ubuntu, Windows, none
    group: ['Bravo', 'echo', 'alpha', 'charlie', 'delta'], // Laptops, servers/db, Servers/Web (case-insensitive), none
    user: ['charlie', 'alpha', 'echo', 'Bravo', 'delta'], // CORP\asmith, CORP\jdoe, jdoe.admin, none
    online: ['Bravo', 'echo', 'alpha', 'delta', 'charlie'], // offline, online, unknown
    last_seen: ['charlie', 'echo', 'Bravo', 'alpha', 'delta'], // oldest sync first, none last
    agent: ['alpha', 'Bravo', 'charlie', 'delta', 'echo'], // 7.9.20 < 7.10.1, then none (by name)
    remote: ['delta', 'alpha', 'Bravo', 'charlie', 'echo'], // no, yes
  };

  it.each(HOST_SORT_KEYS.map(k => [k]))('sorts by %s both directions, nulls last, ties by name', async key => {
    const asc = await names({ sort: key, dir: 'asc' });
    expect(asc).toEqual(expected[key]);
    const desc = await names({ sort: key, dir: 'desc' });
    if (key === 'name') {
      expect(desc).toEqual([...expected.name].reverse());
      return;
    }
    // Descending: the non-null groups reversed, ties still by name, nulls still last
    const all = (await store.search({ limit: 50, offset: 0, now: NOW })).rows;
    const value = (n: string): unknown => {
      const h = all.find(r => r.name === n)!;
      return ({ fqdn: h.fqdn, ip: ipSortKey(h.ip), os: h.os?.toLowerCase(), group: h.groupPath?.toLowerCase(), user: h.lastUser?.toLowerCase(),
        online: h.isOnline, last_seen: h.lastSync, agent: h.agentVersion, remote: h.remoteAccessCapable } as Record<string, unknown>)[key] ?? null;
    };
    const nulls = desc.filter(n => value(n) === null);
    expect(desc.slice(desc.length - nulls.length)).toEqual(nulls);
    expect(nulls).toEqual([...nulls].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase())));
    const nonNullAsc = asc.filter(n => value(n) !== null);
    const nonNullDesc = desc.filter(n => value(n) !== null);
    expect(nonNullDesc.map(value)).toEqual([...nonNullAsc].reverse().map(value));
  });

  it('an explicit sort with q replaces the relevance order; ties break on name', async () => {
    expect(await names({ q: 'jdoe' })).toEqual(['alpha', 'echo']);
    expect(await names({ q: 'jdoe', sort: 'name', dir: 'desc' })).toEqual(['echo', 'alpha']);
    const tie = new InventoryStore(':memory:', { presence: UTC });
    try {
      await tie.upsertRecords([pe('zz', { ip: '1.1.1.1' }), pe('aa', { ip: '1.1.1.1' }), pe('mm', { ip: '1.1.1.1' })], new Date(NOW).toISOString());
      for (const dir of ['asc', 'desc'] as const) {
        expect((await tie.search({ sort: 'ip', dir, limit: 10, offset: 0 })).rows.map(r => r.name)).toEqual(['aa', 'mm', 'zz']);
      }
    } finally {
      await tie.close();
    }
  });

  it('paginates a sorted list without gaps or repeats', async () => {
    const pages = [];
    for (let off = 0; off < 5; off += 2) pages.push(...await names({ sort: 'ip', dir: 'desc', limit: 2, offset: off }));
    expect(pages).toEqual(await names({ sort: 'ip', dir: 'desc' }));
  });

  it('filters by state online / offline / unknown', async () => {
    expect(await names({ state: 'online', sort: 'name' })).toEqual(['alpha', 'delta']);
    expect(await names({ state: 'offline', sort: 'name' })).toEqual(['Bravo', 'echo']);
    expect(await names({ state: 'unknown', sort: 'name' })).toEqual(['charlie']);
    expect(await names({ state: 'unknown', online: true })).toEqual([]); // AND
  });

  it('filters by OS family (other includes no OS)', async () => {
    expect(await names({ os: 'linux' })).toEqual(['Bravo']);
    expect(await names({ os: 'other', sort: 'name' })).toEqual(['delta', 'echo']);
  });

  it('filters by last seen within / not seen for (hosts without a last sync match neither)', async () => {
    expect(await names({ seenWithinMs: DAY, sort: 'name' })).toEqual(['alpha']);
    expect(await names({ seenWithinMs: 7 * DAY, sort: 'name' })).toEqual(['alpha', 'Bravo']);
    expect(await names({ notSeenForMs: 7 * DAY, sort: 'name' })).toEqual(['charlie', 'echo']); // echo: zoned "Z" time, 7 d old
    expect(await names({ notSeenForMs: 30 * DAY })).toEqual(['charlie']);
    expect(await names({ seenWithinMs: 30 * DAY, notSeenForMs: 2 * DAY, sort: 'name' })).toEqual(['Bravo', 'echo']);
  });

  it('filters by details state', async () => {
    expect(await names({ details: 'ok', sort: 'name' })).toEqual(['alpha', 'Bravo', 'echo']);
    expect(await names({ details: 'failed' })).toEqual(['charlie']);
    expect(await names({ details: 'pending' })).toEqual(['delta']);
  });

  it('filters by group prefix and user token prefix, case-insensitive', async () => {
    expect(await names({ group: 'SERVERS', sort: 'name' })).toEqual(['alpha', 'echo']);
    expect(await names({ group: 'servers/w' })).toEqual(['alpha']);
    expect(await names({ group: '%' })).toEqual([]); // no LIKE wildcards
    expect(await names({ user: 'JDOE', sort: 'name' })).toEqual(['alpha', 'echo']);
    expect(await names({ user: 'asm' })).toEqual(['charlie']);
    expect(await names({ user: 'nobody' })).toEqual([]);
  });

  it('filters by remote access (no stored value matches neither) and exact agent version', async () => {
    expect(await names({ remote: false })).toEqual(['delta']);
    expect(await names({ remote: true, sort: 'name' })).toEqual(['alpha', 'Bravo', 'charlie', 'echo']);
    expect(await names({ agent: '7.10.1' })).toEqual(['Bravo']);
    expect(await names({ agent: ' 7.9.20 ' })).toEqual(['alpha']);
    expect(await names({ agent: '7.9' })).toEqual([]); // exact, not a prefix
    expect(await names({ agent: "7' OR 1=1 --" })).toEqual([]);
    expect(await names({ agent: '7.9.20', remote: false })).toEqual([]); // AND
    const s = new InventoryStore(':memory:', { presence: UTC });
    try {
      await s.upsertRecords([pe('yes', { hasRemoteAccess: true }), pe('no', { hasRemoteAccess: false }), pe('null', { hasRemoteAccess: undefined })], new Date(NOW).toISOString());
      expect((await s.search({ remote: true, limit: 9, offset: 0 })).rows.map(r => r.name)).toEqual(['yes']);
      expect((await s.search({ remote: false, limit: 9, offset: 0 })).rows.map(r => r.name)).toEqual(['no']);
      expect((await s.search({ limit: 9, offset: 0 })).rows.find(r => r.name === 'null')!.remoteAccessCapable).toBeNull();
      expect((await s.facets({ limit: 0, offset: 0 })).remote).toEqual({ yes: 1, no: 1, unknown: 1 });
    } finally {
      await s.close();
    }
  });

  it('filters by name / FQDN / IP contains, case-insensitive, % and _ literal, AND with q', async () => {
    expect(await names({ name: 'LT', sort: 'name' })).toEqual(['delta']);
    expect(await names({ name: 'a', sort: 'name' })).toEqual(['alpha', 'Bravo', 'charlie', 'delta']);
    expect(await names({ name: 'RAV' })).toEqual(['Bravo']);
    expect(await names({ fqdn: '.CORP.', sort: 'name' })).toEqual(['alpha', 'Bravo', 'charlie', 'echo']); // delta has no FQDN
    expect(await names({ ip: '10.0.0.', sort: 'name' })).toEqual(['alpha', 'Bravo']);
    expect(await names({ ip: 'DB8' })).toEqual(['charlie']);
    expect(await names({ ip: '10.0.0.1' })).toEqual(['alpha']); // 10.0.0.10
    expect(await names({ name: '%' })).toEqual([]);
    expect(await names({ name: '_' })).toEqual([]);
    expect(await names({ name: '\\' })).toEqual([]);
    expect(await names({ name: "a' OR 1=1 --" })).toEqual([]);
    expect(await names({ q: 'jdoe', name: 'ech' })).toEqual(['echo']); // AND with the search
    expect(await names({ name: 'a', ip: '10.', state: 'offline' })).toEqual(['Bravo']);
    const s = new InventoryStore(':memory:', { presence: UTC });
    try {
      await s.upsertRecords([pe('web_01', {}), pe('web-01', {}), pe('100%-host', {})], new Date(NOW).toISOString());
      expect((await s.search({ name: 'web_', limit: 9, offset: 0 })).rows.map(r => r.name)).toEqual(['web_01']);
      expect((await s.search({ name: '0%', limit: 9, offset: 0 })).rows.map(r => r.name)).toEqual(['100%-host']);
      expect((await s.facets({ name: 'web', limit: 0, offset: 0 })).state).toEqual({ online: 2, offline: 0, unknown: 0 }); // facets follow it
    } finally {
      await s.close();
    }
  });

  it('filters by a key list (ids, endpoint ids, names); [] matches nothing', async () => {
    const charlie = (await store.getFull(ids.charlie))!;
    expect(await names({ keys: [ids.alpha, charlie.endpointId!, 'ECHO'], sort: 'name' })).toEqual(['alpha', 'charlie', 'echo']);
    expect(await names({ keys: [] })).toEqual([]);
    expect(await names({ keys: ["x') OR 1=1 --"] })).toEqual([]);
  });

  it('combines filters with AND and counts the total', async () => {
    const r = await store.search({ state: 'offline', group: 'servers', user: 'jdoe', details: 'ok', limit: 1, offset: 0, now: NOW });
    expect(r.rows.map(h => h.name)).toEqual(['echo']);
    expect(r.total).toBe(1);
    expect((await store.search({ q: 'a', os: 'windows', seenWithinMs: DAY, limit: 50, offset: 0, now: NOW })).rows.map(h => h.name)).toEqual(['alpha']);
  });

  it('facets count each dimension under the other filters', async () => {
    expect(await store.facets({ limit: 0, offset: 0, now: NOW })).toMatchObject({
      state: { online: 2, offline: 2, unknown: 1 }, os: { windows: 1, linux: 1, mac: 1, other: 2 },
      remote: { yes: 4, no: 1, unknown: 0 }, agent: [{ version: '7.10.1', count: 1 }, { version: '7.9.20', count: 1 }], // newest first
    });
    // state=offline narrows the other facets but not its own
    expect(await store.facets({ state: 'offline', limit: 0, offset: 0, now: NOW })).toMatchObject({
      state: { online: 2, offline: 2, unknown: 1 }, os: { windows: 0, linux: 1, mac: 0, other: 1 },
      remote: { yes: 2, no: 0, unknown: 0 }, agent: [{ version: '7.10.1', count: 1 }],
    });
    expect(await store.facets({ os: 'windows', group: 'servers', limit: 0, offset: 0, now: NOW })).toMatchObject({
      state: { online: 1, offline: 0, unknown: 0 }, os: { windows: 1, linux: 0, mac: 0, other: 1 },
      remote: { yes: 1, no: 0, unknown: 0 }, agent: [{ version: '7.9.20', count: 1 }],
    });
    // remote and agent ignore their own dimension, narrow the others
    const f = await store.facets({ remote: false, agent: '7.9.20', limit: 0, offset: 0, now: NOW });
    expect(f.remote).toEqual({ yes: 1, no: 0, unknown: 0 }); // the 7.9.20 host (alpha) is remote-capable
    expect(f.agent).toEqual([]); // delta (the only "no") has no agent version
    expect(f.state).toEqual({ online: 0, offline: 0, unknown: 0 });
  });

  it('keeps the derived keys in step with later writes (sweep, observation, details)', async () => {
    const s = new InventoryStore(':memory:', { presence: UTC });
    try {
      const h = pe('HOST', { ip: '10.0.0.1', lastSync: naive(NOW - DAY) });
      await s.upsertRecords([h], new Date(NOW).toISOString());
      await s.upsertRecords([{ ...h, specifics: { ...h.specifics, ip: '10.0.0.200' } }], new Date(NOW).toISOString());
      expect((await s.search({ sort: 'ip', limit: 1, offset: 0, seenWithinMs: 2 * DAY, now: NOW })).rows[0].ip).toBe('10.0.0.200');
      await s.recordObservations([{ protectedEntityId: h._id, online: true, lastSync: naive(NOW - 60_000) }], new Date(NOW).toISOString());
      expect((await s.search({ seenWithinMs: 3_600_000, limit: 1, offset: 0, now: NOW })).total).toBe(1);
      await s.saveDetails(h._id, { users: [], groupPath: null, data: { agentVersion: '7.1' }, live: { ip: '172.16.0.1', lastSync: naive(NOW - 10 * DAY) } }, new Date(NOW).toISOString());
      expect((await s.search({ notSeenForMs: 9 * DAY, limit: 1, offset: 0, now: NOW })).rows.map(r => [r.ip, r.agentVersion])).toEqual([['172.16.0.1', '7.1']]);
      // A preserveLiveState row (Public API list) without IP / last sync keeps both keys
      await s.upsertRows([{ protectedEntityId: h._id, endpointId: null, name: 'HOST', fqdn: null, ip: null, os: null, osFamily: null, isOnline: null,
        lastSync: null, powerState: null, hasRemoteAccess: null, isManaged: null, users: [], raw: '{}', preserveLiveState: true }], new Date(NOW).toISOString());
      expect((await s.search({ notSeenForMs: 9 * DAY, sort: 'ip', limit: 1, offset: 0, now: NOW })).rows.map(r => r.ip)).toEqual(['172.16.0.1']);
    } finally {
      await s.close();
    }
  });
});

describe('derived key backfill (rows written before the columns existed)', () => {
  it('adds the columns, fills them and sorts the old rows; repairs rows an older replica wrote', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'inv-migrate-'));
    const file = path.join(dir, 'inventory.db');
    try {
      // An index file of an earlier build: no ip_key / last_sync_ms / agent_version columns
      const s1 = new InventoryStore(file, { presence: UTC });
      await s1.upsertRecords([pe('OLD-B', { ip: '10.0.0.10', lastSync: naive(NOW - DAY) }), pe('OLD-A', { ip: '10.0.0.9', lastSync: naive(NOW - 2 * DAY) })], new Date(NOW).toISOString());
      const [b] = (await s1.search({ q: 'old-b', limit: 1, offset: 0 })).rows;
      await s1.saveDetails(b.protectedEntityId, { users: [], groupPath: null, data: { agentVersion: '7.2' } }, new Date(NOW).toISOString());
      await s1.close();
      const raw = new sqlite3.Database(file);
      const exec = (sql: string) => new Promise<void>((res, rej) => raw.exec(sql, e => (e ? rej(e) : res())));
      await exec(`DROP INDEX idx_inv_ip_key; DROP INDEX idx_inv_last_sync_ms;
        ALTER TABLE endpoints DROP COLUMN ip_key; ALTER TABLE endpoints DROP COLUMN last_sync_ms;
        ALTER TABLE endpoints DROP COLUMN agent_version; ALTER TABLE endpoints DROP COLUMN agent_version_key; `);
      await new Promise<void>(res => raw.close(() => res()));

      const s2 = new InventoryStore(file, { presence: UTC });
      try {
        expect((await s2.search({ sort: 'ip', limit: 5, offset: 0 })).rows.map(r => r.name)).toEqual(['OLD-A', 'OLD-B']);
        expect((await s2.search({ sort: 'last_seen', dir: 'desc', limit: 5, offset: 0 })).rows.map(r => r.name)).toEqual(['OLD-B', 'OLD-A']);
        expect((await s2.search({ sort: 'agent', limit: 5, offset: 0 })).rows.map(r => [r.name, r.agentVersion])).toEqual([['OLD-B', '7.2'], ['OLD-A', null]]);
        expect((await s2.search({ seenWithinMs: 1.5 * DAY, limit: 5, offset: 0, now: NOW })).rows.map(r => r.name)).toEqual(['OLD-B']);
        expect(await s2.repairDerivedKeys()).toBe(0); // nothing left to fix
      } finally {
        await s2.close();
      }

      // A replica still on the earlier build updates only ip / last_sync / details: the next repair (start or
      // sweep) brings the keys back in line.
      const old = new sqlite3.Database(file);
      await new Promise<void>((res, rej) => old.exec(`UPDATE endpoints SET ip = '10.0.0.200', last_sync = '${naive(NOW - 5 * DAY)}',
        details = '{"agentVersion":"9.0"}' WHERE name = 'OLD-A'`, e => (e ? rej(e) : res())));
      await new Promise<void>(res => old.close(() => res()));
      const s3 = new InventoryStore(file, { presence: UTC });
      try {
        await s3.ready;
        expect(await s3.repairDerivedKeys()).toBe(0); // the start-up pass already fixed OLD-A
        expect((await s3.search({ sort: 'ip', limit: 5, offset: 0 })).rows.map(r => r.name)).toEqual(['OLD-B', 'OLD-A']);
        expect((await s3.search({ sort: 'agent', dir: 'desc', limit: 5, offset: 0 })).rows.map(r => [r.name, r.agentVersion])).toEqual([['OLD-A', '9.0'], ['OLD-B', '7.2']]);
        expect((await s3.search({ notSeenForMs: 3 * DAY, limit: 5, offset: 0, now: NOW })).rows.map(r => r.name)).toEqual(['OLD-A']);
        const d = s3 as unknown as { run: (sql: string) => Promise<unknown> };
        await d.run("UPDATE endpoints SET ip = '10.0.0.1' WHERE name = 'OLD-B'");
        expect(await s3.repairDerivedKeys()).toBe(1);
        expect((await s3.search({ sort: 'ip', limit: 5, offset: 0 })).rows.map(r => r.name)).toEqual(['OLD-B', 'OLD-A']);
      } finally {
        await s3.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
