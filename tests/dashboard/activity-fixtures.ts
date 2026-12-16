/**
 * Invented fixtures for the console activity tests: records shaped like the capture's Logs.readRecords rows (no
 * captured values), a fake console with the console's window / paging / exceeds-limit behaviour, and ZIP builders.
 */
import zlib from 'zlib';
import { PassThrough } from 'stream';
import { wallTime, type ActivityConsole } from '../../src/dashboard/activity.js';
import type { ActivityFilter, ActivityRawRecord } from '../../src/types/index.js';

export const ZONE = 'Europe/Amsterdam';
export const DAY = 86_400_000;

export const USERS = [
  { userName: 'alice.admin', email: 'alice.admin@example.com', ip: '10.0.0.1', role: 'Company Administrator' },
  { userName: 'bob.ops', email: 'bob.ops@example.com', ip: '10.0.0.2', role: 'Network Administrator' },
];

let seq = 0;
export function rid(n?: number): string {
  return (n ?? ++seq).toString(16).padStart(24, '0');
}

export function sid(n: number): string {
  return `sock${String(n).padStart(16, '0')}-0000000${n % 10}-4000-8000-${String(n).padStart(12, '0')}`;
}

/** One record created at `ms` (wall time in Europe/Amsterdam, no offset, like the console). */
export function rec(ms: number, over: Partial<ActivityRawRecord> = {}, u = USERS[0]): ActivityRawRecord {
  return {
    _id: rid(),
    user: { id: 'u'.repeat(24), email: u.email, userName: u.userName, role: { roleId: null, name: u.role }, companyId: 'c'.repeat(24), ip: u.ip, host: 'console.example.invalid' },
    recordSource: 0, model: 0, action: 1,
    targets: [{ id: 'u'.repeat(24), model: 1, name: u.userName, type: 0 }],
    created: wallTime(ms, ZONE),
    details: { newDevice: false },
    ...over,
  };
}

export function sessionRecords(n: number, startMs: number, endMs: number | null, u = USERS[0], files = { down: 1, up: 0 }): ActivityRawRecord[] {
  const base = { endpointName: `LAB-${String(n).padStart(4, '0')}`, userName: 'shell-user', started: wallTime(startMs, ZONE), streamId: sid(n) };
  const target = [{ id: 'e'.repeat(24), model: 2, name: base.endpointName, type: 260 }];
  const out = [rec(startMs, { model: 96, action: 96, targets: target, details: base }, u)];
  if (endMs !== null) {
    out.push(rec(endMs, {
      model: 96, action: 97, targets: target,
      details: {
        ...base, ended: wallTime(endMs, ZONE),
        downloadedFiles: Array.from({ length: files.down }, (_, i) => ({ path: `C:\\Temp\\file${i}.log`, name: `file${i}.log` })),
        uploadedFiles: Array.from({ length: files.up }, (_, i) => ({ path: `C:\\Temp\\up${i}.ps1`, name: `up${i}.ps1` })),
      },
    }, u));
  }
  return out;
}

export function limitError(): Error {
  return Object.assign(new Error('RPC exception in Logs.readRecords: Exceptions\\LogsQueryResultExceedsLimitException - Query result exceeds maximum limit'), {
    name: 'RPCException', code: 0, exceptionType: 'Exceptions\\LogsQueryResultExceedsLimitException',
  });
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) { c ^= buf[i]; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; }
  return (c ^ 0xffffffff) >>> 0;
}

/** A ZIP of the given entries (deflated unless stored; flags / crc / declared size overridable for broken archives). */
export function zip(entries: Array<{ name: string; content: Buffer; stored?: boolean; flags?: number; crc?: number; usize?: number }>): Buffer {
  const locals: Buffer[] = [];
  const cds: Buffer[] = [];
  let off = 0;
  for (const e of entries) {
    const data = e.stored ? e.content : zlib.deflateRawSync(e.content);
    const name = Buffer.from(e.name, 'utf8');
    const crc = e.crc ?? crc32(e.content);
    const usize = e.usize ?? e.content.length;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(e.flags ?? 0, 6); lh.writeUInt16LE(e.stored ? 0 : 8, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(usize, 22); lh.writeUInt16LE(name.length, 26);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(e.flags ?? 0, 8); cd.writeUInt16LE(e.stored ? 0 : 8, 10);
    cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(data.length, 20); cd.writeUInt32LE(usize, 24); cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(off, 42);
    locals.push(lh, name, data);
    cds.push(cd, name);
    off += 30 + name.length + data.length;
  }
  const cdBuf = Buffer.concat(cds);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cdBuf.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cdBuf, end]);
}

export const ESC = '\x1b';
export const TRANSCRIPT = `${ESC}]0;LAB-0001${String.fromCharCode(7)}${ESC}[1;32malice@LAB-0001${ESC}[0m:~$ whoami\r\nalice\r\n<img src=x onerror=alert(1)>\r\nstep 1\rstep 22\r\n${ESC}[?2004l`;

/** A console with an in-memory activity log: created[min]/[max] inclusive, pages ASC, refuses windows above `limit`. */
export class FakeActivity implements ActivityConsole {
  records: ActivityRawRecord[] = [];
  calls: ActivityFilter[] = [];
  session = true;
  limit = Infinity;
  listError: Error | null = null;
  exists = new Map<string, boolean | (() => boolean)>();
  zips = new Map<string, Buffer>();
  existsCalls: string[] = [];
  downloads: string[] = [];

  hasSession(): boolean { return this.session; }

  async listActivity(f: ActivityFilter): Promise<{ data: ActivityRawRecord[]; total: number }> {
    this.calls.push(f);
    if (this.listError) throw this.listError;
    const min = wallTime(Date.parse(f.createdMin), ZONE), max = wallTime(Date.parse(f.createdMax), ZONE);
    const all = this.records.filter(r => String(r.created) >= min && String(r.created) <= max).sort((a, b) => String(a.created).localeCompare(String(b.created)) || a._id.localeCompare(b._id));
    if (all.length > this.limit) throw limitError();
    const page = f.page ?? 1, limit = f.limit ?? 100;
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }

  async remoteShellAuditExists(streamId: string): Promise<boolean> {
    this.existsCalls.push(streamId);
    const v = this.exists.get(streamId);
    return typeof v === 'function' ? v() : v === true;
  }

  async openRemoteShellAuditLog(streamId: string): Promise<PassThrough> {
    this.downloads.push(streamId);
    const s = new PassThrough();
    Object.assign(s, { statusCode: 200, headers: { 'content-type': 'application/zip' } });
    s.end(this.zips.get(streamId) ?? zip([{ name: 'LAB-0001_session.txt', content: Buffer.from(TRANSCRIPT) }]));
    return s;
  }
}
