/**
 * Quarantine tab: item mapping, date window, filter/sort/page, the list cache, the archive checks and the
 * /dashboard/api/quarantine routes (gates, audit trail, password ZIP only, console error mapping).
 * Made-up fixtures only.
 */
import express from 'express';
import request from 'supertest';
import fs from 'fs';
import crypto from 'crypto';
import path from 'path';
import { PassThrough } from 'stream';
import { DashboardStore, QUARANTINE_EVENT_PREFIX } from '../../src/dashboard/store.js';
import {
  ARCHIVE_PREFIX, QuarantineService, archiveDownloadName, facets, newArchiveName, verifyPasswordZip, queryItems, resolveWindow, toItem,
  type ListQuery, type QuarantineConsole,
} from '../../src/dashboard/quarantine.js';
import { createQuarantineRouter, quarantineArchivePassword } from '../../src/dashboard/quarantine-routes.js';
import { PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';
import { describeEvent } from '../../src/dashboard/event-log.js';
import { buildZip, readZip } from '../../src/queue/password-zip.js';
import { ConsoleNotConfiguredError } from '../../src/client/edr-client.js';
import type { QuarantineFilter, QuarantineRawRecord } from '../../src/types/index.js';

const ID = (n: number) => `aa${String(n).padStart(22, '0')}`;

function rec(n: number, over: Partial<QuarantineRawRecord> = {}): QuarantineRawRecord {
  return {
    _id: ID(n),
    source: {
      endpointId: `e${String(n % 3).padStart(23, '0')}`,
      fileId: `0000000${n}-0000-4000-8000-000000000000`,
      company: { id: 'c'.repeat(24), name: 'Example Org' },
      filePath: `C:\\Users\\user${n}\\Downloads\\sample-${n}.exe`,
      protectedEntity: { eps: { id: `p${String(n % 3).padStart(23, '0')}`, type: 260, name: `HOST-${n % 3}` }, name: `HOST-${n % 3}`, ip: `10.0.0.${n % 3}` },
    },
    recordSource: 3,
    threats: { name: n % 2 ? 'Trojan.Fake.A' : 'Gen:Variant.Fake.B', type: 0 },
    actionStatus: 0,
    module: 2,
    quarantinedDate: `2026-11-${String(10 + (n % 5)).padStart(2, '0')}T0${n % 10}:00:00`,
    size: 1000 + n,
    canSubmitToSandbox: true,
    ...over,
  };
}

function archive(r: QuarantineRawRecord, name = `${ARCHIVE_PREFIX}20261116-120000-abcd.zip`): QuarantineRawRecord {
  return { ...r, actionStatus: 7, archiveSpecifics: { fileId: 'f'.repeat(24), url: '/storage/quarantine/x', expiresAt: '2026-11-17T12:00:00', archiveName: name } };
}

/** A console with an in-memory quarantine; every call is counted. */
class FakeConsole implements QuarantineConsole {
  records: QuarantineRawRecord[];
  lists: QuarantineFilter[] = [];
  sessions = 0;
  retrieved: Array<{ ids: string[]; name: string; password: string }> = [];
  validateError: Error | null = null;
  validateFileError: Error | null = null;
  listError: Error | null = null;
  storage: { status: number; type: string; body: Buffer } = { status: 200, type: 'application/octet-stream', body: buildZip(Buffer.from('fake sample'), 'sample.exe', 'infected') };
  total: 'exact' | 'none' = 'exact';

  constructor(records: QuarantineRawRecord[]) { this.records = records; }
  async ensureSession() { this.sessions++; }
  async listQuarantine(f: QuarantineFilter) {
    this.lists.push(f);
    if (this.listError) throw this.listError;
    const all = this.records.filter(r => r.quarantinedDate >= (f.quarantinedDateMin ?? '') && r.quarantinedDate <= (f.quarantinedDateMax ?? '~'));
    const page = f.page ?? 1, limit = f.limit ?? 100;
    return { data: all.slice((page - 1) * limit, page * limit), total: this.total === 'exact' ? all.length : undefined };
  }
  async validateQuarantineRetrieval(_endpointId: string) { if (this.validateError) throw this.validateError; return null; }
  async retrieveQuarantineFile(records: QuarantineRawRecord[], name: string, password: string) {
    this.retrieved.push({ ids: records.map(r => r._id), name, password });
    // as in the HAR: the record answers actionStatus 5 (no archive) right after the request
    const ids = new Set(records.map(r => r._id));
    this.records = this.records.map(r => (ids.has(r._id) ? { ...r, actionStatus: 5, archiveSpecifics: undefined } : r));
    return { success: true };
  }
  async validateRetrievedFile(_fileId: string) { if (this.validateFileError) throw this.validateFileError; return null; }
  async openQuarantineArchive(_fileId: string) {
    const s = new PassThrough();
    const out = Object.assign(s, { statusCode: this.storage.status, headers: { 'content-type': this.storage.type } });
    setImmediate(() => s.end(this.storage.body));
    return out;
  }
}

const rpc = (message: string) => Object.assign(new Error(message), { name: 'RPCException', rpcException: true, exceptionType: 'Fake' });

// ---------------------------------------------------------------- pure helpers

describe('quarantine item mapping', () => {
  it('flattens a console record and hides the archive URL and storage id', () => {
    const it = toItem(archive(rec(3)));
    expect(it).toMatchObject({
      id: ID(3), endpointName: 'HOST-0', endpointIp: '10.0.0.0', fileName: 'sample-3.exe', threatName: 'Trojan.Fake.A',
      statusGroup: 'retrieved', statusLabel: 'Retrieved', moduleLabel: 'On-access scan', size: 1003,
      retrieval: { state: 'ready', archiveName: `${ARCHIVE_PREFIX}20261116-120000-abcd.zip`, expiresAt: '2026-11-17T12:00:00' },
    });
    expect(JSON.stringify(it)).not.toContain('/storage/quarantine');
    expect(JSON.stringify(it)).not.toContain('f'.repeat(24));
  });

  it('maps every action status to a retrieval state', () => {
    expect(toItem(rec(1)).retrieval.state).toBe('none');
    expect(toItem(rec(1, { actionStatus: 5 })).retrieval.state).toBe('in_progress');
    expect(toItem(rec(1, { actionStatus: 6 })).retrieval.state).toBe('in_progress');
    expect(toItem(rec(1, { actionStatus: 8 })).retrieval.state).toBe('failed');
    expect(toItem(rec(1, { actionStatus: 2 })).retrieval.state).toBe('blocked');
    expect(toItem(archive(rec(1), 'made-in-the-console.zip')).retrieval.state).toBe('foreign');
    expect(toItem(rec(1, { actionStatus: 7 })).retrieval.state).toBe('none'); // 7 without archiveSpecifics
    expect(toItem(rec(1, { actionStatus: 42 })).statusLabel).toBe('Status 42');
  });

  it('accepts threats as an array and POSIX paths', () => {
    const it = toItem(rec(2, { threats: [{ name: 'A', type: 1 }, { name: 'B', type: 2 }], source: { ...rec(2).source, filePath: '/home/u/.cache/x.bin' } }));
    expect(it.threats.map(t => t.name)).toEqual(['A', 'B']);
    expect(it.fileName).toBe('x.bin');
  });
});

describe('date window', () => {
  const now = Date.parse('2026-11-17T10:00:00Z');
  it('defaults to the last 30 days up to tomorrow', () => {
    expect(resolveWindow(undefined, undefined, now)).toEqual({ from: '2026-10-19', to: '2026-11-18' });
  });
  it('takes valid days, swaps reversed ones, caps at 365 days and ignores junk', () => {
    expect(resolveWindow('2026-11-01', '2026-11-05', now)).toEqual({ from: '2026-11-01', to: '2026-11-05' });
    expect(resolveWindow('2026-11-05', '2026-11-01', now)).toEqual({ from: '2026-11-01', to: '2026-11-05' });
    expect(resolveWindow('2020-01-01', '2026-11-05', now).from).toBe('2025-11-05');
    expect(resolveWindow("2026-11-01' OR 1=1", '2026-02-30', now)).toEqual({ from: '2026-10-19', to: '2026-11-18' });
  });
});

describe('filter, sort and page', () => {
  const items = Array.from({ length: 30 }, (_, i) => toItem(rec(i)));
  const q = (over: Partial<ListQuery>): ListQuery => ({ window: { from: 'a', to: 'b' }, sort: 'date', dir: 'desc', page: 1, perPage: 10, ...over });

  it('pages newest first', () => {
    const { rows, total } = queryItems(items, q({}));
    expect(total).toBe(30);
    expect(rows).toHaveLength(10);
    for (let i = 1; i < rows.length; i++) expect(rows[i - 1].quarantinedDate >= rows[i].quarantinedDate).toBe(true);
    expect(queryItems(items, q({ page: 3 })).rows).toHaveLength(10);
    expect(queryItems(items, q({ page: 4 })).rows).toHaveLength(0);
  });

  it('filters by text, host, threat and status group', () => {
    expect(queryItems(items, q({ q: 'SAMPLE-12.EXE' })).total).toBe(1);
    expect(queryItems(items, q({ q: '10.0.0.1' })).total).toBe(10);
    expect(queryItems(items, q({ host: 'host-2' })).total).toBe(10);
    expect(queryItems(items, q({ threat: 'trojan.fake.a' })).total).toBe(15);
    expect(queryItems(items, q({ status: 'retrieved' })).total).toBe(0);
    expect(queryItems(items, q({ status: 'quarantined' })).total).toBe(30);
    expect(queryItems(items, q({ status: 'bogus' })).total).toBe(30); // unknown group = no filter
  });

  it('sorts by size and host in both directions, stable across pages', () => {
    const asc = queryItems(items, q({ sort: 'size', dir: 'asc', perPage: 30 })).rows.map(r => r.size);
    expect(asc).toEqual([...asc].sort((a, b) => (a ?? 0) - (b ?? 0)));
    const host = queryItems(items, q({ sort: 'host', dir: 'asc', perPage: 30 })).rows.map(r => r.endpointName);
    expect(host[0]).toBe('HOST-0');
    expect(host[29]).toBe('HOST-2');
    const ids = [1, 2, 3].flatMap(page => queryItems(items, q({ sort: 'host', page })).rows.map(r => r.id));
    expect(new Set(ids).size).toBe(30);
  });

  it('lists the hosts and threats of the window, most frequent first', () => {
    const f = facets([...items, toItem(rec(31))]);
    expect(f.hosts[0]).toBe('HOST-1');
    expect(f.threats.sort()).toEqual(['Gen:Variant.Fake.B', 'Trojan.Fake.A']);
  });
});

describe('archive checks', () => {
  const ok = (z: Buffer, pw = 'pw') => verifyPasswordZip(z, pw).ok;
  const reason = (z: Buffer, pw = 'pw') => verifyPasswordZip(z, pw).reason;

  it('accepts a ZipCrypto ZIP only when it opens with the password', () => {
    const z = buildZip(Buffer.from('fake sample'), 'a.exe', 'pw');
    expect(verifyPasswordZip(z, 'pw')).toEqual({ ok: true, reason: 'ok', entries: 1 });
    expect(reason(z, 'other')).toMatch(/does not open with the password|CRC-32/);
    expect(ok(z, '')).toBe(false);
  });

  it('rejects anything not provably encrypted: plain ZIP, raw bytes, truncated, trailing or leading bytes', () => {
    expect(reason(buildZip(Buffer.from('x'), 'a.exe', ''))).toMatch(/not encrypted/);
    expect(ok(Buffer.from('MZ not a zip at all, an executable'))).toBe(false);
    expect(ok(Buffer.alloc(0))).toBe(false);
    const z = buildZip(Buffer.from('x'), 'a.exe', 'pw');
    expect(ok(z.subarray(0, z.length - 10))).toBe(false);
    expect(ok(Buffer.concat([z, Buffer.from('trailing plaintext')]))).toBe(false);
  });

  it('rejects a plaintext entry that only claims to be encrypted (flag set, data in clear)', () => {
    const z = Buffer.from(buildZip(Buffer.from('MZ plaintext malware bytes'), 'a.exe', ''));
    z.writeUInt16LE(z.readUInt16LE(6) | 1, 6); // local header flag
    const cd = z.readUInt32LE(z.length - 22 + 16);
    z.writeUInt16LE(z.readUInt16LE(cd + 8) | 1, cd + 8); // directory flag
    expect(ok(z)).toBe(false);
  });

  it('rejects a local header that differs from the directory, and hidden bytes between entries', () => {
    const z = Buffer.from(buildZip(Buffer.from('x'), 'a.exe', 'pw'));
    const bad = Buffer.from(z);
    bad.writeUInt16LE(8, 8); // local method deflate, directory says stored
    expect(reason(bad)).toMatch(/local header differs/);
    // shift the archive by a plaintext prefix: offsets in the directory no longer point at the header
    const cdOff = z.readUInt32LE(z.length - 22 + 16);
    const prefix = Buffer.from('PLAINTEXT');
    const moved = Buffer.concat([z.subarray(0, 0), prefix, z]);
    expect(ok(moved)).toBe(false);
    const fixed = Buffer.from(moved);
    fixed.writeUInt32LE(cdOff + prefix.length, fixed.length - 22 + 16);
    expect(ok(fixed)).toBe(false); // directory now at the right place, but its entry offset is not
  });

  it('rejects a second unencrypted entry next to an encrypted one', () => {
    const enc = buildZip(Buffer.from('a'), 'a', 'pw');
    const plain = buildZip(Buffer.from('b'), 'b', '');
    const cdOf = (z: Buffer) => { const eocd = z.length - 22; return z.subarray(z.readUInt32LE(eocd + 16), eocd); };
    const localOf = (z: Buffer) => z.subarray(0, z.readUInt32LE(z.length - 22 + 16));
    const l1 = localOf(enc), l2 = localOf(plain);
    const c1 = Buffer.from(cdOf(enc)), c2 = Buffer.from(cdOf(plain));
    c2.writeUInt32LE(l1.length, 42);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(2, 8); end.writeUInt16LE(2, 10);
    end.writeUInt32LE(c1.length + c2.length, 12); end.writeUInt32LE(l1.length + l2.length, 16);
    const two = Buffer.concat([l1, l2, c1, c2, end]);
    expect(reason(two)).toMatch(/entry 2 is not encrypted/);
    // the same two entries, both encrypted: ok
    const enc2 = buildZip(Buffer.from('b'), 'b', 'pw');
    const l3 = localOf(enc2), c3 = Buffer.from(cdOf(enc2));
    c3.writeUInt32LE(l1.length, 42);
    end.writeUInt32LE(c1.length + c3.length, 12); end.writeUInt32LE(l1.length + l3.length, 16);
    expect(verifyPasswordZip(Buffer.concat([l1, l3, c1, c3, end]), 'pw')).toEqual({ ok: true, reason: 'ok', entries: 2 });
  });

  it('checks WinZip AES entries by password verifier and HMAC', () => {
    const aesZip = (pw: string, tamper = false): Buffer => {
      const salt = crypto.randomBytes(16);
      const keys = crypto.pbkdf2Sync(Buffer.from(pw), salt, 1000, 66, 'sha1');
      const cipher = crypto.randomBytes(40); // stands in for AES-CTR output; only its authentication is checked
      const mac = crypto.createHmac('sha1', keys.subarray(32, 64)).update(cipher).digest().subarray(0, 10);
      if (tamper) cipher[0] ^= 1;
      const data = Buffer.concat([salt, keys.subarray(64), cipher, mac]);
      const name = Buffer.from('a.exe');
      const extra = Buffer.from([0x01, 0x99, 7, 0, 2, 0, 0x41, 0x45, 3, 8, 0]);
      const local = Buffer.alloc(30);
      local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(51, 4); local.writeUInt16LE(1, 6); local.writeUInt16LE(99, 8);
      local.writeUInt32LE(data.length, 18); local.writeUInt32LE(40, 22); local.writeUInt16LE(name.length, 26); local.writeUInt16LE(extra.length, 28);
      const central = Buffer.alloc(46);
      central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(51, 4); central.writeUInt16LE(51, 6); central.writeUInt16LE(1, 8); central.writeUInt16LE(99, 10);
      central.writeUInt32LE(data.length, 20); central.writeUInt32LE(40, 24); central.writeUInt16LE(name.length, 28); central.writeUInt16LE(extra.length, 30);
      const head = Buffer.concat([local, name, extra, data]);
      const dir = Buffer.concat([central, name, extra]);
      const end = Buffer.alloc(22);
      end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10); end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(head.length, 16);
      return Buffer.concat([head, dir, end]);
    };
    expect(verifyPasswordZip(aesZip('infected'), 'infected').ok).toBe(true);
    expect(verifyPasswordZip(aesZip('infected'), 'other').reason).toMatch(/does not open|authentication/);
    expect(verifyPasswordZip(aesZip('infected', true), 'infected').reason).toMatch(/authentication code/);
  });

  it('builds safe names', () => {
    expect(archiveDownloadName({ endpointName: 'HOST-1', fileName: 'evil"; filename=x.exe', id: ID(1) })).toBe('HOST-1_evil_filename_x.exe.quarantine.zip');
    expect(archiveDownloadName({ endpointName: null, fileName: '', id: ID(1) })).toBe(`quarantine-${ID(1)}.quarantine.zip`);
    expect(archiveDownloadName({ endpointName: 'H', fileName: '../../.bashrc', id: ID(1) })).toBe('H_bashrc.quarantine.zip');
    expect(newArchiveName(Date.parse('2026-11-16T12:34:56Z'), () => 'ab12')).toBe(`${ARCHIVE_PREFIX}20261116-123456-ab12`);
    expect(newArchiveName(0, () => '../')).toMatch(/^bdh-19700101-000000-x$/);
  });

  it('never sends an empty archive password', () => {
    expect(quarantineArchivePassword('', {})).toBe('infected');
    expect(quarantineArchivePassword('S3cret-For-Samples!', {})).toBe('S3cret-For-Samples!');
    expect(quarantineArchivePassword('infected', { QUARANTINE_ARCHIVE_PASSWORD: 'Longer-Pass-42!' })).toBe('Longer-Pass-42!');
    expect(quarantineArchivePassword('infected', { QUARANTINE_ARCHIVE_PASSWORD: '  ' })).toBe('infected');
  });
});

// ---------------------------------------------------------------- the list cache

describe('QuarantineService', () => {
  const W = { from: '2026-11-01', to: '2026-11-30' };

  it('reads a window once (pages until the console total) and shares concurrent reads', async () => {
    const c = new FakeConsole(Array.from({ length: 250 }, (_, i) => rec(i)));
    let t = 1000;
    const svc = new QuarantineService(c, { cacheMs: 60_000, now: () => t });
    const [a, b] = await Promise.all([svc.window(W), svc.window(W)]);
    expect(a.records).toHaveLength(250);
    expect(b.records).toHaveLength(250);
    expect(c.lists.map(l => l.page)).toEqual([1, 2, 3]);
    expect(c.lists[0]).toMatchObject({ limit: 100, quarantinedDateMin: '2026-11-01T00:00:00', quarantinedDateMax: '2026-11-30T23:59:59', sort: 'quarantinedDate', dir: 'DESC' });
    t += 30_000;
    await svc.window(W);
    expect(c.lists).toHaveLength(3); // cached
    await svc.window(W, true); // refresh within 20 s of... the copy is 30 s old: re-read
    expect(c.lists).toHaveLength(6);
    await svc.window(W, true); // refresh again immediately: the copy is fresh
    expect(c.lists).toHaveLength(6);
    t += 61_000;
    await svc.window(W);
    expect(c.lists).toHaveLength(9);
  });

  it('stops at the page limit and says so', async () => {
    const c = new FakeConsole(Array.from({ length: 350 }, (_, i) => rec(i)));
    const svc = new QuarantineService(c, { maxPages: 2 });
    const s = await svc.window(W);
    expect(s.records).toHaveLength(200);
    expect(s.truncated).toBe(true);
    expect(s.consoleTotal).toBe(350);
  });

  it('works without a console total (stops on a short page)', async () => {
    const c = new FakeConsole(Array.from({ length: 150 }, (_, i) => rec(i)));
    c.total = 'none';
    const s = await new QuarantineService(c).window(W);
    expect(s.records).toHaveLength(150);
    expect(s.consoleTotal).toBeNull();
    expect(s.truncated).toBe(false);
  });

  it('keeps a change made while a list read was running (the read is older than the change)', async () => {
    const r = rec(7);
    const c = new FakeConsole([r]);
    let t = 1000;
    let release!: () => void;
    const gate = new Promise<void>(res => { release = res; });
    const slow = { ...c, ensureSession: async () => { await gate; }, listQuarantine: c.listQuarantine.bind(c) } as unknown as QuarantineConsole;
    const svc2 = new QuarantineService(slow, { now: () => t });
    const pending = svc2.window(W); // starts at t = 1000, console still says actionStatus 0
    t = 2000;
    svc2.noteChanged({ ...r, actionStatus: 5 });
    t = 3000;
    release();
    expect((await pending).records[0].actionStatus).toBe(5);
  });

  it('caps its maps however many distinct windows and records are asked for', async () => {
    const c = new FakeConsole([rec(1)]);
    const svc = new QuarantineService(c);
    for (let d = 1; d <= 40; d++) await svc.window({ from: `2026-01-${String(d % 28 + 1).padStart(2, '0')}`, to: `2026-12-${String(d % 28 + 1).padStart(2, '0')}` });
    for (let i = 0; i < 600; i++) await svc.lookup(ID(1000 + i), '2026-11-12');
    const inner = svc as unknown as { cache: Map<string, unknown>; items: Map<string, unknown> };
    expect(inner.cache.size).toBeLessThanOrEqual(16);
    expect(inner.items.size).toBeLessThanOrEqual(500);
  });

  it('does not cache a failure', async () => {
    const c = new FakeConsole([rec(1)]);
    const svc = new QuarantineService(c);
    c.listError = new Error('boom');
    await expect(svc.window(W)).rejects.toThrow('boom');
    c.listError = null;
    expect((await svc.window(W)).records).toHaveLength(1);
  });

  it('looks a record up around its day, shares the read, and a newer copy overrides the cached list', async () => {
    const r = rec(7); // 2026-11-12
    const c = new FakeConsole([r, rec(2)]);
    let t = 1000;
    const svc = new QuarantineService(c, { now: () => t, itemCacheMs: 10_000 });
    await svc.window(W);
    const before = c.lists.length;
    expect((await svc.lookup(r._id, '2026-11-12'))?._id).toBe(r._id);
    expect(c.lists[before]).toMatchObject({ quarantinedDateMin: '2026-11-11T00:00:00', quarantinedDateMax: '2026-11-13T23:59:59' });
    await svc.lookup(r._id, '2026-11-12');
    expect(c.lists.length).toBe(before + 1); // shared for 10 s
    t += 1;
    svc.noteChanged({ ...r, actionStatus: 5 });
    const s = await svc.window(W);
    expect(s.records.find(x => x._id === r._id)?.actionStatus).toBe(5);
    expect(svc.cached(r._id)?.actionStatus).toBe(5);
    expect(await svc.lookup(ID(99), '2026-11-12')).toBeNull();
  });
});

// ---------------------------------------------------------------- routes

const ENV_KEYS = ['DASHBOARD_REQUIRE_AUTH', 'DASHBOARD_USER_GROUP', 'DASHBOARD_ADMIN_GROUP', 'JOB_LOG'];
const saved: Record<string, string | undefined> = {};
const analyst = { 'X-Authentik-Username': 'alice', 'X-Authentik-Name': 'Alice', 'X-Authentik-Email': 'alice@example.com', 'X-Authentik-Groups': 'edr-users', 'X-Authentik-Uid': 'u1' };

function binary(resp: NodeJS.ReadableStream, cb: (err: Error | null, body: Buffer) => void) {
  const chunks: Buffer[] = [];
  resp.on('data', (ch: Buffer) => chunks.push(ch));
  resp.on('end', () => cb(null, Buffer.concat(chunks)));
}

describe('/dashboard/api/quarantine', () => {
  let store: DashboardStore;
  let c: FakeConsole;
  let app: express.Express;
  let logs: string[];
  let spies: jest.SpyInstance[];

  beforeEach(async () => {
    for (const k of ENV_KEYS) saved[k] = process.env[k];
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
    delete process.env.DASHBOARD_REQUIRE_AUTH;
    store = new DashboardStore(':memory:');
    await store.ready;
    c = new FakeConsole([rec(1), rec(2), archive(rec(3)), archive(rec(4), 'from-the-console.zip'), rec(5, { actionStatus: 5 }), rec(6, { actionStatus: 1 })]);
    app = express();
    app.use('/dashboard/api/quarantine', createQuarantineRouter({ store, console: c, archivePassword: 'infected', service: new QuarantineService(c, { itemCacheMs: 0 }) }));
    logs = [];
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); }));
  });

  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
    for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });

  const on = '2026-11-12';
  const window = 'from=2026-11-01&to=2026-11-30';

  it('lists with paging, facets and the archive password; no audit event for a listing', async () => {
    const res = await request(app).get(`/dashboard/api/quarantine?${window}&per_page=2&sort=size&dir=asc`).set(analyst);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body.meta).toEqual({ total: 6, page: 1, per_page: 2, total_pages: 3 });
    expect(res.body.data.map((i: { id: string }) => i.id)).toEqual([ID(1), ID(2)]);
    expect(res.body.archivePassword).toBe('infected');
    expect(res.body.window).toMatchObject({ from: '2026-11-01', to: '2026-11-30', records: 6, consoleTotal: 6, truncated: false });
    expect(res.body.facets.hosts).toEqual(expect.arrayContaining(['HOST-0', 'HOST-1', 'HOST-2']));
    const st = await request(app).get(`/dashboard/api/quarantine?${window}&status=retrieving`).set(analyst);
    expect(st.body.data.map((i: { id: string }) => i.id)).toEqual([ID(5)]);
    expect((await store.listAudit(50, 0)).total).toBe(0);
  });

  it('is gated: user group, same origin', async () => {
    expect((await request(app).get('/dashboard/api/quarantine').set({ ...analyst, 'X-Authentik-Groups': 'someone-else' })).status).toBe(403);
    expect((await request(app).get('/dashboard/api/quarantine').set({ ...analyst, 'Sec-Fetch-Site': 'cross-site' })).status).toBe(403);
    expect((await request(app).post(`/dashboard/api/quarantine/${ID(1)}/retrieve`).set({ ...analyst, Origin: 'https://evil.example' })).status).toBe(403);
    expect(c.retrieved).toHaveLength(0);
  });

  it('rejects ids that are not 24 hex characters before any console call', async () => {
    for (const bad of ['123', `${ID(1)}x`, 'zz'.repeat(12), '..%2F..%2Fetc']) {
      const res = await request(app).get(`/dashboard/api/quarantine/${bad}`).set(analyst);
      expect([400, 404]).toContain(res.status);
    }
    expect(c.lists).toHaveLength(0);
  });

  it('shows one record with its history, 404 when the console no longer lists it', async () => {
    const res = await request(app).get(`/dashboard/api/quarantine/${ID(2)}?on=2026-11-12`).set(analyst);
    expect(res.status).toBe(200);
    expect(res.body.item.id).toBe(ID(2));
    expect(res.body.history).toEqual([]);
    const missing = await request(app).get(`/dashboard/api/quarantine/${ID(42)}?on=${on}`).set(analyst);
    expect(missing.status).toBe(404);
    expect(missing.body.code).toBe('not_found');
  });

  it('retrieves: validates the endpoint, sends the console record, our archive name and password, audits it', async () => {
    const res = await request(app).post(`/dashboard/api/quarantine/${ID(2)}/retrieve?on=2026-11-12`).set(analyst).send({});
    expect(res.status).toBe(202);
    expect(res.body.item.retrieval.state).toBe('in_progress');
    expect(res.body.archivePassword).toBe('infected');
    expect(c.retrieved).toHaveLength(1);
    expect(c.retrieved[0].ids).toEqual([ID(2)]);
    expect(c.retrieved[0].password).toBe('infected');
    expect(c.retrieved[0].name.startsWith(ARCHIVE_PREFIX)).toBe(true);
    expect(c.retrieved[0].name).not.toMatch(/\.zip$/);
    const audit = await store.listAudit(50, 0);
    expect(audit.rows[0]).toMatchObject({ requestId: QUARANTINE_EVENT_PREFIX + ID(2), type: 'quarantine_retrieve', actorUsername: 'alice', hostname: 'HOST-2', filePath: 'C:\\Users\\user2\\Downloads\\sample-2.exe' });
    expect(audit.rows[0].detail).toMatchObject({ quarantineId: ID(2), threat: 'Gen:Variant.Fake.B', archiveName: c.retrieved[0].name });
    // the list shows the newer state at once
    const list = await request(app).get(`/dashboard/api/quarantine?${window}&q=sample-2.exe`).set(analyst);
    expect(list.body.data[0].retrieval.state).toBe('in_progress');
    const one = await request(app).get(`/dashboard/api/quarantine/${ID(2)}?on=2026-11-12`).set(analyst);
    expect(one.body.history.map((e: { type: string }) => e.type)).toEqual(['quarantine_retrieve']);
  });

  it('refuses a retrieval that is running, pending another action, or already ready (unless forced)', async () => {
    const busy = await request(app).post(`/dashboard/api/quarantine/${ID(5)}/retrieve?on=2026-11-10`).set(analyst);
    expect(busy.status).toBe(409);
    expect(busy.body.code).toBe('retrieval_in_progress');
    expect(busy.body.item.id).toBe(ID(5));
    expect((await request(app).post(`/dashboard/api/quarantine/${ID(6)}/retrieve?on=2026-11-11`).set(analyst)).body.code).toBe('record_busy');
    expect((await request(app).post(`/dashboard/api/quarantine/${ID(3)}/retrieve?on=2026-11-13`).set(analyst)).body.code).toBe('already_retrieved');
    expect(c.retrieved).toHaveLength(0);
    expect((await request(app).post(`/dashboard/api/quarantine/${ID(3)}/retrieve?on=2026-11-13`).set(analyst).send({ force: true })).status).toBe(202);
    // an archive made elsewhere: retrieve again without force
    expect((await request(app).post(`/dashboard/api/quarantine/${ID(4)}/retrieve?on=2026-11-14`).set(analyst)).status).toBe(202);
  });

  it('maps a console refusal of the endpoint to 403 retrieval_not_allowed (and logs it)', async () => {
    c.validateError = rpc('Retrieve not allowed for this endpoint');
    const res = await request(app).post(`/dashboard/api/quarantine/${ID(1)}/retrieve?on=2026-11-11`).set(analyst);
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ code: 'retrieval_not_allowed', reason: 'Retrieve not allowed for this endpoint' });
    expect(c.retrieved).toHaveLength(0);
    expect(logs.join('\n')).toMatch(/refused by the console/);
    expect((await store.listAudit(50, 0)).total).toBe(0);
  });

  it('rate-limits retrievals per user', async () => {
    const limited = express();
    limited.use('/q', createQuarantineRouter({ store, console: c, service: new QuarantineService(c, { itemCacheMs: 0 }), retrieveRateLimit: { max: 1, windowMs: 60_000 } }));
    expect((await request(limited).post(`/q/${ID(1)}/retrieve?on=2026-11-11`).set(analyst)).status).toBe(202);
    const second = await request(limited).post(`/q/${ID(2)}/retrieve?on=2026-11-12`).set(analyst);
    expect(second.status).toBe(429);
    expect(second.headers['retry-after']).toBeDefined();
  });

  it('downloads our archive as-is when it is fully encrypted: attachment, zip, nosniff, audit with sha256', async () => {
    const res = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst).buffer(true).parse(binary);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/zip');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="HOST-0_sample-3\.exe\.quarantine\.zip"/);
    expect(Buffer.compare(res.body as Buffer, c.storage.body)).toBe(0);
    expect(readZip(res.body as Buffer, 'infected').content.toString()).toBe('fake sample');
    const e = (await store.listAudit(50, 0)).rows[0];
    expect(e).toMatchObject({ type: 'quarantine_download', actorUsername: 'alice', hostname: 'HOST-0' });
    expect(e.detail).toMatchObject({ quarantineId: ID(3), wrapped: false, bytes: c.storage.body.length });
    expect(String(e.detail?.sha256)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('wraps anything that is not a fully encrypted ZIP in our password ZIP (a raw sample never leaves)', async () => {
    c.storage.body = Buffer.from('MZ raw fake sample bytes');
    const res = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst).buffer(true).parse(binary);
    expect(res.status).toBe(200);
    expect(verifyPasswordZip(res.body as Buffer, 'infected').ok).toBe(true);
    const inner = readZip(res.body as Buffer, 'infected');
    expect(inner.name).toBe('sample-3.exe');
    expect(inner.content.toString()).toBe('MZ raw fake sample bytes');
    expect((await store.listAudit(50, 0)).rows[0].detail).toMatchObject({ wrapped: true });
    expect(logs.join('\n')).toMatch(/not a fully encrypted ZIP/);
    c.storage.body = buildZip(Buffer.from('inner'), 'x.exe', ''); // an unencrypted ZIP is wrapped too
    const res2 = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst).buffer(true).parse(binary);
    expect(verifyPasswordZip(res2.body as Buffer, 'infected').ok).toBe(true);
    // the console used another password (ignored ours): wrapped as well, and the log says why
    c.storage.body = buildZip(Buffer.from('inner'), 'x.exe', 'Console-Chosen-1!');
    const res3 = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst).buffer(true).parse(binary);
    expect(readZip(res3.body as Buffer, 'infected').name).toBe(`${ARCHIVE_PREFIX}20261116-120000-abcd.zip`);
    expect(logs.join('\n')).toMatch(/does not open with the password|CRC-32/);
  });

  it('refuses downloads of records without our archive', async () => {
    const none = await request(app).get(`/dashboard/api/quarantine/${ID(1)}/download?on=2026-11-11`).set(analyst);
    expect(none.status).toBe(409);
    expect(none.body.code).toBe('not_retrieved');
    const foreign = await request(app).get(`/dashboard/api/quarantine/${ID(4)}/download?on=2026-11-14`).set(analyst);
    expect(foreign.status).toBe(409);
    expect(foreign.body.code).toBe('archive_password_unknown');
    expect((await store.listAudit(50, 0)).total).toBe(0);
  });

  it('maps an expired or refused archive to 410 and an HTML answer to 502, without an audit event', async () => {
    c.storage = { status: 404, type: 'application/json', body: Buffer.from('{}') };
    expect((await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst)).body.code).toBe('archive_unavailable');
    c.storage = { status: 200, type: 'text/html; charset=utf-8', body: Buffer.from('<html>login</html>') };
    const html = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst);
    expect(html.status).toBe(502);
    expect(html.body.code).toBe('console_storage_failed');
    c.validateFileError = rpc('File expired');
    const gone = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13`).set(analyst);
    expect(gone.status).toBe(410);
    expect((await store.listAudit(50, 0)).total).toBe(0);
  });

  it('refuses an archive above the size limit', async () => {
    const small = express();
    small.use('/q', createQuarantineRouter({ store, console: c, service: new QuarantineService(c), maxArchiveBytes: 10 }));
    const res = await request(small).get(`/q/${ID(3)}/download?on=2026-11-13`).set(analyst);
    expect(res.status).toBe(502);
    expect(res.body.code).toBe('archive_too_large');
  });

  it('sets the download signal cookie for the dashboard iframe, also on errors', async () => {
    const headers = { ...analyst, 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Dest': 'iframe' };
    const ok = await request(app).get(`/dashboard/api/quarantine/${ID(3)}/download?on=2026-11-13&dl=abcdefabcdefabcdef12`).set(headers).buffer(true).parse(binary);
    expect(String(ok.headers['set-cookie'])).toMatch(/bdh_dl_0=abcdefabcdefabcdef12\.ok/);
    const bad = await request(app).get(`/dashboard/api/quarantine/${ID(1)}/download?on=2026-11-11&dl=abcdefabcdefabcdef12`).set(headers);
    expect(String(bad.headers['set-cookie'])).toMatch(/bdh_dl_0=abcdefabcdefabcdef12\.409:/);
  });

  it('maps console failures like the /api routes: not configured 503, login failure 502, RPC 502, other 500 (logged)', async () => {
    c.listError = new ConsoleNotConfiguredError(['BITDEFENDER_BASE_URL']);
    const nc = await request(app).get('/dashboard/api/quarantine').set(analyst);
    expect(nc.status).toBe(503);
    expect(nc.body.missing).toEqual(['BITDEFENDER_BASE_URL']);
    c.listError = Object.assign(new Error('EDR Authentication failed: rejected'), { cause: Object.assign(new Error('Invalid login'), { loginFailure: { rejected: true } }) });
    const lf = await request(app).get('/dashboard/api/quarantine').set(analyst);
    expect(lf.status).toBe(502);
    expect(lf.body.code).toBe('login_rejected');
    c.listError = rpc('Internal console error');
    const r = await request(app).get('/dashboard/api/quarantine').set(analyst);
    expect(r.status).toBe(502);
    expect(r.body.code).toBe('rpc_failed');
    c.listError = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
    const un = await request(app).get('/dashboard/api/quarantine').set(analyst);
    expect(un.status).toBe(503);
    expect(un.headers['retry-after']).toBe('30');
    c.listError = new Error('something odd');
    const odd = await request(app).get('/dashboard/api/quarantine').set(analyst);
    expect(odd.status).toBe(500);
    expect(odd.body).toEqual({ error: 'Internal error' });
    expect(logs.filter(l => l.startsWith('[quarantine] GET /dashboard/api/quarantine failed'))).toHaveLength(5);
  });

  it('hashes remote paths in its log lines with JOB_LOG_PATHS=hash', async () => {
    const savedPaths = process.env.JOB_LOG_PATHS;
    process.env.JOB_LOG_PATHS = 'hash';
    process.env.JOB_LOG = 'quiet'; // the route's own line (verbose: the event log prints the event instead)
    try {
      await request(app).post(`/dashboard/api/quarantine/${ID(2)}/retrieve?on=2026-11-12`).set(analyst);
      const line = logs.find(l => l.startsWith('[quarantine] retrieval of'));
      expect(line).toBeDefined();
      expect(line).not.toContain('sample-2.exe');
      expect(line).toMatch(/<path /);
      const [e] = await store.listEvents(QUARANTINE_EVENT_PREFIX + ID(2));
      const verbose = describeEvent(e, null);
      expect(verbose).toMatch(/^🛡️ {2}\[QUARANTINE aa000000 HOST-2\] retrieval requested by alice/);
      expect(verbose).not.toContain('sample-2.exe');
    } finally {
      if (savedPaths === undefined) delete process.env.JOB_LOG_PATHS; else process.env.JOB_LOG_PATHS = savedPaths;
    }
  });
});

describe('Quarantine page wiring', () => {
  const PUB = path.join(__dirname, '../../src/dashboard/public');
  const read = (f: string) => fs.readFileSync(path.join(PUB, f), 'utf8');

  it('serves the view paths and nothing malformed', () => {
    expect(PAGE_ROUTE.test('/dashboard/quarantine')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/quarantine/')).toBe(true);
    expect(PAGE_ROUTE.test(`/dashboard/quarantine/${ID(1)}`)).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/quarantine/123')).toBe(false);
    expect(PAGE_ROUTE.test(`/dashboard/quarantine/${ID(1)}/x`)).toBe(false);
  });

  it('loads quarantine.js and its stylesheet, has a navbar item, and builds text with textContent only', () => {
    const html = read('index.html');
    expect(html).toContain('<script src="/dashboard/quarantine.js" defer></script>');
    expect(html).toContain('href="/dashboard/quarantine.css"');
    expect(html).toContain('id="quarantine-page"');
    const nav = loadNav();
    expect(activeOf(nav, '/dashboard/quarantine')).toBe('quarantine');
    expect(nav.navMatch('/dashboard/quarantine')!.href).toBe('/dashboard/quarantine');
    const js = read('quarantine.js');
    expect(js).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML|document\.write|eval\(/);
    expect(js).not.toMatch(/\.style\./); // CSP: no inline styles
    expect(js).not.toMatch(/createR(emove|estore)Task|addExclusion/); // listing and downloading only
  });
});

describe('Quarantine routes in app.js', () => {
  const app = fs.readFileSync(path.join(__dirname, '../../src/dashboard/public/app.js'), 'utf8');
  const start = app.indexOf('  var REQ_ID = ');
  const end = app.indexOf('  function currentRoute()');
  type R = { view: string; item?: string | null };
  const router = new Function('console', "var BASE = '/dashboard/';\n" + app.slice(start, end)
    + '\nreturn { parseRoute: parseRoute, routePath: routePath, isRoutePath: isRoutePath };')(console) as {
      parseRoute: (p: string) => R; routePath: (r: R) => string; isRoutePath: (p: string) => boolean;
    };

  it('parses, prints and recognises /dashboard/quarantine[/<id>]', () => {
    const id = 'AB' + '0'.repeat(22);
    expect(router.parseRoute('/dashboard/quarantine')).toEqual({ view: 'quarantine', item: null });
    expect(router.parseRoute(`/dashboard/quarantine/${id}/`)).toEqual({ view: 'quarantine', item: id.toLowerCase() });
    expect(router.parseRoute('/dashboard/quarantine/123').view).toBe('requests'); // malformed: the server answers 404 anyway
    expect(router.routePath({ view: 'quarantine', item: id.toLowerCase() })).toBe(`/dashboard/quarantine/${id.toLowerCase()}`);
    expect(router.isRoutePath('/dashboard/quarantine')).toBe(true);
    expect(router.isRoutePath(`/dashboard/quarantine/${id}`)).toBe(true);
    expect(router.isRoutePath('/dashboard/quarantine/x')).toBe(false);
  });
});
