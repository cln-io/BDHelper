/**
 * "Paste a host list" (src/tags/hostlist.ts): the forgiving parser, entry classification, the limits, and the
 * resolution on a real in-memory index: exact name / FQDN (case-insensitive), FQDN <-> short name only when
 * unambiguous, IP, ambiguous names, duplicates (same text or same host), the engine's skip reasons, the
 * candidate cap and the operation cap. Invented hosts only.
 */
import { InventoryStore } from '../../src/inventory/store.js';
import type { ProtectedEntityRecord } from '../../src/types/index.js';
import {
  classifyEntry, HOSTLIST_CANDIDATES_MAX, HOSTLIST_TEXT_MAX, hostListEntryMax, parseHostList, parseValidateBody, stripQuotes, validateHostList,
} from '../../src/tags/hostlist.js';
import { PreviewError } from '../../src/tags/preview.js';
import { host, hostId } from './helpers.js';

const named = (n: number, name: string, specifics: Record<string, unknown> = {}, over: Partial<ProtectedEntityRecord> = {}) => host(n, [], { name, specifics, ...over });

async function index(hosts: ProtectedEntityRecord[]): Promise<InventoryStore> {
  const inv = new InventoryStore(':memory:', { presence: { enabled: false } });
  await inv.ready;
  await inv.upsertRecords(hosts, '2026-11-19T10:00:00.000Z');
  return inv;
}

const run = async (inv: InventoryStore, text: string, maxHosts = 2000) => validateHostList(inv, parseValidateBody({ text }, maxHosts), maxHosts);

describe('parseHostList', () => {
  it('one host per line, also split on commas, semicolons and tabs; trimmed, unquoted; blank and # lines left out', () => {
    const p = parseHostList(['﻿ws-01', '  ws-02  ', '', '   ', '# a comment', '"ws-03", \'ws-04\' ; ws-05\tws-06', '“ws-07”', ',,;', 'ws-08 ,# trailing']);
    expect(p.entries.map(e => e.input)).toEqual(['ws-01', 'ws-02', 'ws-03', 'ws-04', 'ws-05', 'ws-06', 'ws-07', 'ws-08']);
    expect(p.entries.map(e => e.line)).toEqual([1, 2, 6, 6, 6, 6, 7, 9]);
    expect(p.ignoredLines).toBe(4); // blank, blank, comment, ',,;'
    expect(p.lines).toBe(9);
  });

  it('strips nested surrounding quotes but keeps inner ones', () => {
    expect(stripQuotes(' "\'ws-01\'" ')).toBe('ws-01');
    expect(stripQuotes('ws"01')).toBe('ws"01');
    expect(stripQuotes('"')).toBe('"');
  });
});

describe('classifyEntry', () => {
  it('names (lower case, root dot dropped), IPv4 / IPv6, MAC addresses (not indexed), invalid entries', () => {
    expect(classifyEntry('WS-01.Corp.Example.')).toEqual({ kind: 'name', key: 'ws-01.corp.example' });
    expect(classifyEntry('10.20.30.40')).toEqual({ kind: 'ip', key: '10.20.30.40' });
    expect(classifyEntry('10.20.30.400').kind).toBe('name'); // not an address: looked up as a name
    expect(classifyEntry('FD00::1:2')).toEqual({ kind: 'ip', key: 'fd00::1:2' });
    for (const m of ['00:11:22:AA:BB:CC', '00-11-22-aa-bb-cc', '0011.22aa.bbcc']) expect(classifyEntry(m)).toMatchObject({ kind: 'mac', reason: 'mac_address' });
    expect(classifyEntry('x'.repeat(256))).toMatchObject({ kind: 'invalid', reason: 'too_long' });
    expect(classifyEntry('ws\u000101')).toMatchObject({ kind: 'invalid', reason: 'control_characters' });
    expect(classifyEntry('.corp.example')).toMatchObject({ kind: 'invalid', reason: 'not_a_name' });
  });
});

describe('parseValidateBody limits', () => {
  const err = (f: () => unknown): PreviewError => { try { f(); } catch (e) { return e as PreviewError; } throw new Error('no error'); };

  it('lines or text; shape errors are 400', () => {
    expect(parseValidateBody({ lines: ['a', 'b'] }, 10).entries).toHaveLength(2);
    expect(parseValidateBody({ text: 'a\r\nb\rc' }, 10).entries).toHaveLength(3);
    for (const b of [null, [], {}, { lines: 'a' }, { lines: [1] }, { text: 5 }]) expect(err(() => parseValidateBody(b, 10))).toMatchObject({ status: 400, code: 'invalid_request' });
    expect(err(() => parseValidateBody({ lines: ['x'.repeat(4097)] }, 10))).toMatchObject({ status: 400 });
  });

  it('size, entry count (max(5000, 2 x maxHosts)) and an empty list', () => {
    expect(hostListEntryMax(2000)).toBe(5000);
    expect(hostListEntryMax(4000)).toBe(8000);
    expect(err(() => parseValidateBody({ text: 'a'.repeat(HOSTLIST_TEXT_MAX + 1) }, 10))).toMatchObject({ status: 413, code: 'host_list_too_large' });
    // 5,001 entries, ten per line (commas)
    const rows = (n: number) => Array.from({ length: Math.ceil(n / 10) }, (_, r) => Array.from({ length: Math.min(10, n - r * 10) }, (_, i) => `h${r * 10 + i}`).join(',')).join('\n');
    expect(err(() => parseValidateBody({ text: rows(5001) }, 10))).toMatchObject({ status: 413, code: 'host_list_too_large', extra: { maxEntries: 5000, entries: 5001 } });
    expect(parseValidateBody({ text: rows(5000) }, 10).entries).toHaveLength(5000);
    expect(err(() => parseValidateBody({ text: '\n# only a comment\n  \n' }, 10))).toMatchObject({ status: 422, code: 'nothing_selected' });
  });
});

describe('validateHostList', () => {
  let inv: InventoryStore;
  beforeAll(async () => {
    inv = await index([
      named(1, 'WS-0001', { fqdn: 'ws-0001.corp.example', ip: '10.0.0.1' }),
      named(2, 'WS-0002', { ip: '10.0.0.2' }), // no FQDN: an FQDN typed for it matches by the short name
      named(3, 'srv-db.corp.example', { ip: '10.0.0.3' }), // stored by its FQDN: the short name matches it
      named(4, 'KIOSK', { ip: '10.0.0.9' }), named(5, 'kiosk', { ip: '10.0.0.9' }), // same name twice, same IP twice
      named(6, 'WS-0006', { isManaged: false }), named(7, 'GROUP-A', {}, { type: 259 }), named(8, 'SVA-01', { isSva: true }),
      named(9, 'APP-01', { fqdn: 'app-01.east.example' }), named(10, 'APP-01', { fqdn: 'app-01.west.example' }),
      named(11, 'WS-0011', { fqdn: 'ws-0011.other.example' }), // a different FQDN: an FQDN of another domain must not match it
      named(12, 'V6-HOST', { ip: 'fD00::aB:12' }), // the console's spelling of an IPv6 address may mix cases
    ]);
  });
  afterAll(() => inv.close());

  it('matches name and FQDN exactly, without case; FQDN <-> short name only when that is unambiguous; IP', async () => {
    const v = await run(inv, ['ws-0001', 'WS-0001.CORP.EXAMPLE', 'ws-0002.corp.example', 'srv-db', '10.0.0.2', 'app-01.west.example', 'ws-0011.corp.example', 'nope'].join('\n'));
    const by = (line: number) => v.results.find(r => r.line === line)!;
    expect(by(1)).toMatchObject({ status: 'matched', via: 'name', host: { protectedEntityId: hostId(1), name: 'WS-0001', fqdn: 'ws-0001.corp.example', skipReason: null } });
    expect(by(2)).toMatchObject({ status: 'duplicate', via: 'fqdn', duplicateOf: 1 }); // the same host by its FQDN
    expect(by(3)).toMatchObject({ status: 'matched', via: 'short_name', host: { protectedEntityId: hostId(2) } });
    expect(by(4)).toMatchObject({ status: 'matched', via: 'domain_name', host: { protectedEntityId: hostId(3) } });
    expect(by(5)).toMatchObject({ status: 'duplicate', via: 'ip', duplicateOf: 3 });
    expect(by(6)).toMatchObject({ status: 'matched', via: 'fqdn', host: { protectedEntityId: hostId(10) } });
    expect(by(7)).toMatchObject({ status: 'not_found' }); // ws-0011 is in another domain
    expect(by(8)).toMatchObject({ status: 'not_found', reason: null });
    expect(v.hostIds).toEqual([hostId(1), hostId(2), hostId(3), hostId(10)]);
    expect(v.summary).toMatchObject({ entries: 8, matched: 4, duplicates: 2, notFound: 2, ambiguous: 0, notEligible: 0, invalid: 0, hosts: 4 });
    expect(v.tooMany).toBe(false);
  });

  it('ambiguous: several hosts for one name (or IP or short name) are listed to pick from, never one picked', async () => {
    const v = await run(inv, 'kiosk\napp-01\n10.0.0.9\nKIOSK\n');
    expect(v.results[0]).toMatchObject({ status: 'ambiguous', via: 'name', host: null, moreCandidates: false });
    expect(v.results[0].candidates!.map(c => c.protectedEntityId).sort()).toEqual([hostId(4), hostId(5)]);
    expect(v.results[1]).toMatchObject({ status: 'ambiguous', via: 'name' });
    expect(v.results[1].candidates!.map(c => c.fqdn).sort()).toEqual(['app-01.east.example', 'app-01.west.example']);
    expect(v.results[2]).toMatchObject({ status: 'ambiguous', via: 'ip' });
    expect(v.results[3]).toMatchObject({ status: 'duplicate', duplicateOf: 1 }); // same text without case
    expect(v.hostIds).toEqual([]);
    expect(v.summary).toMatchObject({ ambiguous: 3, duplicates: 1, hosts: 0 });
  });

  it('a candidate another line matched on its own is marked as listed', async () => {
    const v = await run(inv, 'app-01\napp-01.east.example');
    expect(v.results[1]).toMatchObject({ status: 'matched', host: { protectedEntityId: hostId(9) } });
    const c = v.results[0].candidates!;
    expect(c.find(x => x.protectedEntityId === hostId(9))!.listedOnLine).toBe(2);
    expect(c.find(x => x.protectedEntityId === hostId(10))!.listedOnLine).toBeNull();
  });

  it('not eligible: the engine\'s own skip reasons (unmanaged, wrong type, appliance); invalid and MAC entries', async () => {
    const v = await run(inv, 'ws-0006,group-a;sva-01\n00:11:22:33:44:55\n10.9.9.9');
    expect(v.results.map(r => [r.status, r.reason])).toEqual([
      ['not_eligible', 'unmanaged'], ['not_eligible', 'wrong_type'], ['not_eligible', 'appliance'], ['invalid', 'mac_address'], ['not_found', 'ip_not_found'],
    ]);
    expect(v.results[0].host).toMatchObject({ protectedEntityId: hostId(6), skipReason: 'unmanaged' });
    expect(v.hostIds).toEqual([]);
    expect(v.summary).toMatchObject({ notEligible: 3, invalid: 1, notFound: 1 });
  });

  it('IPv6 addresses match in any case', async () => {
    for (const typed of ['fd00::ab:12', 'FD00::AB:12', 'fD00::aB:12']) {
      expect((await run(inv, typed)).results[0]).toMatchObject({ status: 'matched', via: 'ip', host: { protectedEntityId: hostId(12) } });
    }
  });

  it('more matched hosts than one operation may hold: tooMany', async () => {
    const v = await run(inv, 'ws-0001\nws-0002\nsrv-db', 2);
    expect(v.hostIds).toHaveLength(3);
    expect(v.tooMany).toBe(true);
    expect(v.limits).toEqual({ maxHosts: 2, maxEntries: 5000, maxChars: HOSTLIST_TEXT_MAX });
  });
});

describe('validateHostList at scale', () => {
  it('caps the candidates of one entry and resolves thousands of entries in one go', async () => {
    const hosts: ProtectedEntityRecord[] = [];
    for (let i = 1; i <= 30; i++) hosts.push(named(100 + i, 'TWIN'));
    for (let i = 1; i <= 3000; i++) hosts.push(named(1000 + i, `PC-${String(i).padStart(5, '0')}`, { fqdn: `pc-${String(i).padStart(5, '0')}.corp.example` }));
    const inv = await index(hosts);
    try {
      const v = await run(inv, 'twin');
      expect(v.results[0].candidates).toHaveLength(HOSTLIST_CANDIDATES_MAX);
      expect(v.results[0].moreCandidates).toBe(true);
      const lines = Array.from({ length: 3000 }, (_, i) => (i % 2 ? `pc-${String(i + 1).padStart(5, '0')}` : `PC-${String(i + 1).padStart(5, '0')}.corp.example`));
      const t0 = Date.now();
      const big = await run(inv, [...lines, 'missing-1', 'missing-2'].join('\n'));
      expect(Date.now() - t0).toBeLessThan(10_000);
      expect(big.summary).toMatchObject({ entries: 3002, matched: 3000, notFound: 2, hosts: 3000 });
      expect(big.tooMany).toBe(true);
    } finally { await inv.close(); }
  });
});
