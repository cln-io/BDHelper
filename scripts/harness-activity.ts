/**
 * LOCAL UI HARNESS: a fake console user-activity log for the console activity page (dashboard-harness.ts).
 * Invented data only: ~400 records over 30 days by invented users (alice.admin, bob.ops, carol.sec, dave.helpdesk,
 * erin.audit), every detail variant of the capture's structure (logins with / without a new device, failed logins,
 * identity-provider logins, password recovery, incident status changes and notes, accounts created / edited, an
 * authentication-settings edit, a quarantine retrieval, policy edits, unknown codes) and ~24 remote-shell sessions.
 *
 * Console behaviour imitated: Logs.readRecords filters created[min]/[max] (with offset) and pages ASC; a window
 * holding more than LIMIT records answers LogsQueryResultExceedsLimitException (one dense day makes the lane halve
 * its windows). Session logs, by session number: n % 6 == 0 never exist (fileExists false: recent sessions are
 * retried, older ones end "unavailable"), n % 6 == 1 appear 40 s after the harness started (false, then true),
 * n % 6 == 2 come back as a broken ZIP (the lane gives up after 3 tries: "failed"), the rest exist at once. The
 * newest session has no end record (still open). Transcripts carry ANSI sequences and a line of HTML.
 * Older history for the full-history read: two years back, a few records most weeks with whole quiet months, and
 * old remote-shell sessions whose logs are gone (fileExists false).
 */
import zlib from 'zlib';
import { PassThrough } from 'stream';
import type { ActivityConsole } from '../src/dashboard/activity.js';
import { wallTime } from '../src/dashboard/activity.js';
import type { ActivityFilter, ActivityRawRecord } from '../src/types/index.js';

const ZONE = 'Europe/Amsterdam';
const DAY = 86_400_000;
const LIMIT = 60;
const USERS = [
  { userName: 'alice.admin', email: 'alice.admin@example.com', role: 'Company Administrator', ip: '10.0.0.11' },
  { userName: 'bob.ops', email: 'bob.ops@example.com', role: 'Network Administrator', ip: '10.0.0.12' },
  { userName: 'carol.sec', email: 'carol.sec@example.com', role: 'Security Analyst', ip: '10.0.0.13' },
  { userName: 'dave.helpdesk', email: 'dave.helpdesk@example.com', role: 'Reporter', ip: '10.0.0.14' },
  { userName: 'erin.audit', email: 'erin.audit@example.com', role: 'Security Analyst', ip: '10.0.0.15' },
];
const HOSTS = ['LAB-0001', 'LAB-0002', 'LAB-0003', 'WS-0104', 'SRV-APP01', 'SRV-DB02'];

function hex(n: number, len = 24): string {
  return n.toString(16).padStart(len, '0').slice(-len);
}

/** Small deterministic PRNG (the same data on every start). */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** A ZIP with one deflated entry, like the console's session log. */
export function zipOne(name: string, content: Buffer): Buffer {
  const data = zlib.deflateRawSync(content);
  const nameBuf = Buffer.from(name, 'utf8');
  const crc = crc32(content);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0, 6); local.writeUInt16LE(8, 8);
  local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(content.length, 22); local.writeUInt16LE(nameBuf.length, 26);
  const cd = Buffer.alloc(46);
  cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(0, 8); cd.writeUInt16LE(8, 10);
  cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(data.length, 20); cd.writeUInt32LE(content.length, 24); cd.writeUInt16LE(nameBuf.length, 28);
  const cdOff = 30 + nameBuf.length + data.length;
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10); end.writeUInt32LE(46 + nameBuf.length, 12); end.writeUInt32LE(cdOff, 16);
  return Buffer.concat([local, nameBuf, data, cd, nameBuf, end]);
}

function transcript(host: string, user: string, n: number): string {
  const esc = '\x1b';
  const prompt = `${esc}[1;32m${user}@${host}${esc}[0m:${esc}[1;34m~${esc}[0m$ `;
  const lines = [
    `${esc}]0;${host}: remote shell${String.fromCharCode(7)}${esc}[?2004h${prompt}hostname\r`,
    `${host}\r`,
    `${prompt}ipconfig | findstr IPv4\r`,
    `   IPv4 Address. . . . . . . . . . . : 10.0.0.${100 + n}\r`,
    `${prompt}dir C:\\Temp\r`,
    ` Volume in drive C has no label.\r`,
    `${esc}[33m11/12/2026  09:14    <DIR>          .${esc}[0m\r`,
    `11/12/2026  09:14             1,024 sample-${n}.log\r`,
    `${prompt}echo "<script>alert('not html')</script> <b>bold?</b>"\r`,
    `<script>alert('not html')</script> <b>bold?</b>\r`,
    `${prompt}type sample-${n}.log${esc}[K\r`,
    `progress 10%\rprogress 55%\rprogress 100%\r`,
    `${prompt}exit\r`,
    `${esc}[?2004l`,
  ];
  return lines.join('\n') + '\n';
}

export class FakeActivityConsole implements ActivityConsole {
  readonly records: ActivityRawRecord[] = [];
  private readonly sessionNo = new Map<string, number>();
  private readonly startedAt = Date.now();
  calls = 0;

  constructor(now: number = Date.now()) {
    const rand = rng(424242);
    let id = 1;
    const push = (ms: number, u: typeof USERS[number], model: number, action: number, targets: ActivityRawRecord['targets'], details: Record<string, unknown> | null, recordSource = 0): void => {
      this.records.push({
        _id: hex(0xac000000 + id++), recordSource, model, action, targets, created: wallTime(ms, ZONE),
        user: { id: hex(0xbb00 + USERS.indexOf(u)), email: u.email, userName: u.userName, role: { roleId: null, name: u.role }, companyId: 'c'.repeat(24), ip: u.ip, host: 'console.example.invalid' },
        ...(details ? { details } : {}),
      });
    };
    const authTarget = (u: typeof USERS[number]) => [{ id: hex(0xbb00 + USERS.indexOf(u)), model: 1, name: u.userName, type: 0 }];
    const start = now - 30 * DAY;
    for (let i = 0; i < 360; i++) {
      // Spread over 30 days, working hours, one dense day (day 12) with ~90 records: the lane has to halve that window
      const dayIdx = i < 90 ? 12 : Math.floor(rand() * 30);
      const ms = start + dayIdx * DAY + (7 + rand() * 11) * 3_600_000 + Math.floor(rand() * 60) * 1000;
      if (ms > now) continue;
      const u = USERS[Math.floor(rand() * USERS.length)];
      const k = rand();
      if (k < 0.22) push(ms, u, 0, 1, authTarget(u), { newDevice: rand() < 0.12 });
      else if (k < 0.27) push(ms, u, 0, 2, authTarget(u), null);
      else if (k < 0.30) push(ms, u, 0, 48, authTarget(u), { newDevice: false });
      else if (k < 0.31) push(ms, u, 0, 52, authTarget(u), null);
      else if (k < 0.33) push(ms, u, 0, 3, authTarget(u), null);
      else if (k < 0.55) push(ms, u, 32, 33, [{ id: hex(0xee000 + i), model: 32, name: `Incident ${1800 + (i % 90)}`, type: 0, isEdrIncident: true }], { status: 1 + Math.floor(rand() * 4) });
      else if (k < 0.72) push(ms, u, 32, 115, [{ id: hex(0xee000 + i), model: 32, name: `Incident ${1800 + (i % 90)}`, type: 0 }], null);
      else if (k < 0.75) push(ms, u, 1, 4, [{ id: hex(0xcc000 + i), model: 1, name: `new.user${i}`, type: 0 }], { userName: `new.user${i}`, email: `new.user${i}@example.com`, role: { roleId: null, name: 'Reporter', rights: { manageUsers: false, manageReports: true } }, active: true, profile: { fullName: `New User ${i}`, timezone: 'Europe/Amsterdam', language: 'en_US' } });
      else if (k < 0.80) push(ms, u, 1, 5, [{ id: hex(0xcc000 + i), model: 1, name: USERS[i % USERS.length].userName, type: 0 }], rand() < 0.5 ? { role: { roleId: hex(0xdd00 + (i % 4)), name: 'Security Analyst' } } : { accountLockdown: { enabled: rand() < 0.5 } });
      else if (k < 0.81) push(ms, u, 41, 5, [{ id: 'c'.repeat(24), model: 41, name: 'Example Org', type: 0 }], { identityProvider: { specifics: { metadata: '<EntityDescriptor …/>', idpProxyMetadata: '' } }, companyName: 'Example Org' });
      else if (k < 0.88) push(ms, u, 3, 5, [{ id: hex(0xf0000 + (i % 7)), model: 3, name: `Policy ${['Default', 'Servers', 'Laptops', 'Lab'][i % 4]}`, type: 0 }], { settings: { antimalware: { onAccess: true }, firewall: { enabled: rand() < 0.5 } } });
      else if (k < 0.90) push(ms, u, 4, 154, [{ id: hex(0xa1000 + i), model: 4, name: HOSTS[i % HOSTS.length], type: 0 }], { items: [{ source: { filePath: `C:\\Users\\user${i}\\Downloads\\sample-${i}.exe`, protectedEntity: { name: HOSTS[i % HOSTS.length] } } }] }, 4);
      else if (k < 0.92) push(ms, u, 99, 999, [{ id: hex(0x99000 + i), model: 99, name: 'Something new', type: 0 }], { newSetting: 'on' });
      else push(ms, u, 0, 1, authTarget(u), { newDevice: false });
    }
    // Remote-shell sessions: a start and an end record each (the newest one still open)
    for (let n = 0; n < 24; n++) {
      const u = USERS[n % 3];
      const host = HOSTS[n % HOSTS.length];
      const st = n === 23 ? now - 10 * 60_000 : start + (n + 0.5) * (29 * DAY / 23) + 9 * 3_600_000;
      const dur = 60_000 + Math.floor(rand() * 40 * 60_000);
      const streamId = `${hex(0x5e55 + n, 20)}-${hex(n, 8)}-4000-8000-${hex(0x1234 + n, 12)}`;
      this.sessionNo.set(streamId, n);
      const target = [{ id: hex(0x7e000 + n), model: 2, name: host, type: 260 }];
      const base = { endpointName: host, userName: `${u.userName.split('.')[0]}-shell`, started: wallTime(st, ZONE), streamId };
      if (st <= now) push(st, u, 96, 96, target, base);
      if (n !== 23 && st + dur <= now) {
        const downloaded = n % 4 === 0 ? [{ path: `C:\\Temp\\sample-${n}.log`, name: `sample-${n}.log` }, { path: 'C:\\Windows\\Temp\\setup.log', name: 'setup.log' }] : n % 4 === 1 ? [{ path: `C:\\Temp\\dump-${n}.txt`, name: `dump-${n}.txt` }] : [];
        const uploaded = n % 5 === 0 ? [{ path: 'C:\\Temp\\tool.ps1', name: 'tool.ps1' }] : [];
        push(st + dur, u, 96, 97, target, { ...base, ended: wallTime(st + dur, ZONE), uploadedFiles: uploaded, downloadedFiles: downloaded });
      }
    }
    // Older history for the full-history read: two years back, a few records most weeks, whole months without any
    // (gaps), and some old remote-shell sessions whose logs the console no longer has
    const quiet = new Set([3, 4, 9, 14, 15, 16, 20]); // months back without activity
    for (let w = 5; w < 104; w++) {
      if (quiet.has(Math.floor(w / 4.35))) continue;
      const base = now - w * 7 * DAY;
      const k = 1 + Math.floor(rand() * 5);
      for (let j = 0; j < k; j++) {
        const u = USERS[Math.floor(rand() * USERS.length)];
        const ms = base + Math.floor(rand() * 5) * DAY + (8 + rand() * 9) * 3_600_000;
        if (rand() < 0.6) push(ms, u, 0, rand() < 0.15 ? 2 : 1, authTarget(u), { newDevice: rand() < 0.05 });
        else push(ms, u, 32, 33, [{ id: hex(0xef000 + w), model: 32, name: `Incident ${900 + w}`, type: 0, isEdrIncident: true }], { status: 1 + Math.floor(rand() * 4) });
      }
      if (w % 9 === 0) {
        const n = 100 + w;
        const u = USERS[w % 3];
        const host = HOSTS[w % HOSTS.length];
        const st = base + 10 * 3_600_000;
        const streamId = `${hex(0x01d5e55 + n, 20)}-${hex(n, 8)}-4000-8000-${hex(0x4321 + n, 12)}`;
        this.sessionNo.set(streamId, n);
        const target = [{ id: hex(0x7f000 + n), model: 2, name: host, type: 260 }];
        const b0 = { endpointName: host, userName: `${u.userName.split('.')[0]}-shell`, started: wallTime(st, ZONE), streamId };
        push(st, u, 96, 96, target, b0);
        push(st + 900_000, u, 96, 97, target, { ...b0, ended: wallTime(st + 900_000, ZONE), uploadedFiles: [], downloadedFiles: [] });
      }
    }
    this.records.sort((a, b) => String(a.created).localeCompare(String(b.created)));
  }

  hasSession(): boolean { return true; }

  async listActivity(f: ActivityFilter): Promise<{ data: ActivityRawRecord[]; total: number }> {
    this.calls++;
    const min = Date.parse(f.createdMin), max = Date.parse(f.createdMax);
    const minW = wallTime(min, ZONE), maxW = wallTime(max, ZONE);
    const all = this.records.filter(r => String(r.created) >= minW && String(r.created) <= maxW);
    if (f.dir === 'DESC') all.reverse();
    if (all.length > LIMIT) {
      throw Object.assign(new Error('RPC exception in Logs.readRecords: Exceptions\\LogsQueryResultExceedsLimitException - Query result exceeds maximum limit'), {
        name: 'RPCException', code: 0, exceptionType: 'Exceptions\\LogsQueryResultExceedsLimitException', rpcMessage: 'Query result exceeds maximum limit',
      });
    }
    const page = f.page ?? 1, limit = f.limit ?? 100;
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }

  async remoteShellAuditExists(streamId: string): Promise<boolean> {
    this.calls++;
    const n = this.sessionNo.get(streamId);
    if (n === undefined || n >= 100 || n % 6 === 0) return false; // n >= 100: old sessions, logs long gone
    if (n % 6 === 1) return Date.now() - this.startedAt > 40_000;
    return true;
  }

  async openRemoteShellAuditLog(streamId: string): Promise<PassThrough> {
    this.calls++;
    const n = this.sessionNo.get(streamId) ?? 0;
    const host = HOSTS[n % HOSTS.length], user = USERS[n % 3].userName;
    const body = n % 6 === 2 ? Buffer.from('this is not a zip archive') : zipOne(`${host}_session_${n}.txt`, Buffer.from(transcript(host, user.split('.')[0], n), 'utf8'));
    const s = new PassThrough();
    Object.assign(s, { statusCode: 200, headers: { 'content-type': 'application/zip' } });
    s.end(body);
    return s;
  }
}
