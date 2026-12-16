/**
 * LOCAL UI HARNESS WITH FAKE DATA. Not part of the service.
 *
 * Serves the dashboard (registerDashboard) and the hostname index routes
 * (registerInventoryRoutes) on 127.0.0.1 with in-memory fakes only: a fake file
 * queue whose jobs move queued -> waiting_for_host -> retrieving -> ready over
 * about 20 s, ~330 fake hosts in an in-memory hostname index (the real InventoryStore,
 * so the Hosts list's sort and filters run the real queries; the first ~30 with a week of
 * presence samples, the rest a varied fleet: OS families, online / offline / unknown, agent
 * syncs over 60 days, groups, users, agent versions, details failures, IPv4 / IPv6 / no IP),
 * fake status sources, no mail relay, and a firewall check whose network
 * primitives all refuse. It never reads credentials or .env files and never
 * contacts anything but localhost (outgoing fetch is blocked for other hosts).
 *
 *   npx tsx scripts/dashboard-harness.ts            # free port, printed on start
 *   HARNESS_PORT=4310 npx tsx scripts/dashboard-harness.ts
 *   HARNESS_ROLE=user  ...                          # analyst without admin group
 *   HARNESS_ANON=1     ...                          # no Authentik headers (direct access = admin)
 *   DASHBOARD_THEME=brick ...                       # the alternative theme
 *   HARNESS_DOCS=1 ...                              # also the API docs pages (/api-docs/scalar|swagger|redoc)
 *   HARNESS_NETWORK=fake ...                        # the firewall check answers with invented hosts (one blocked)
 *   HARNESS_MAIL=1 ...                              # a configured mail relay (invented host, in-memory transport)
 *   HARNESS_LOGOUT_MODE=redirect|401|html ...       # how the "proxy" answers once the SSO session has ended
 *   HARNESS_SESSION_TTL_SEC=60 ...                  # the SSO session ends 60 s after every sign-in
 *
 * Signed-out simulation (the session-ended dialog): GET /harness/session/end ends the SSO session,
 * GET /harness/session/start restores it; the stand-in sign-in page does too (see installSignOutSimulation).
 * Outage simulation (a redeploy, for the background refresh policy): GET /harness/outage/start?sec=20&mode=drop
 * (or 502 / 503 / 504 / hang) fails every other request for that long; GET /harness/outage/stop ends it early.
 *
 * File paths containing "missing" fail with "File not found" at the retrieving stage.
 * Download of a ready request (to see the Download button's timing and error paths):
 *   path containing "slow"  -> the download answers after 3 s
 *   path containing "stall" -> the download answers after 40 s (past the button's 30 s timeout)
 *   path containing "gone"  -> the content is missing: the download answers 410 (JSON error)
 * Quarantine tab: ~45 hand-made fake records plus HARNESS_QUARANTINE_RECORDS (default 7400) invented bulk ones in a
 * fake console quarantine (FakeQuarantine): the lane's first pass takes four ticks (about a minute), so the tab first
 * shows "Showing 2,000 of about 7,445 — still loading the rest". Retrieve moves a record
 * 0 -> 5 -> 6 -> 7 over ~12 s; file names containing "nofetch" fail the retrieval (actionStatus 8), "expired"
 * answer the download with 404 (410 for the page), "slowzip" hold the download for 3 s, "rawzip" come back as an
 * unencrypted archive (the route wraps it); one record has an archive made elsewhere, one a restore pending.
 * Console activity (/dashboard/console-activity, navbar Console activity): a fake user-activity log of ~400 invented records
 * and 24 remote-shell sessions in every session-log state (scripts/harness-activity.ts); the lane backfills it in
 * the first minute (one dense day makes it halve its windows: the console's exceeds-limit answer).
 * Rules (/dashboard/rules, navbar Rules): 14 invented custom detection rules and ~140 incidents linked by rule id,
 * by alert name, by the per-rule filter, one deleted rule and one broken criteria value (scripts/harness-rules.ts).
 * The error log (Status page > Errors) is an in-memory store seeded with a few groups; errors of
 * the harness itself (HTTP error responses, console warnings, browser reports) are added live.
 */
import express from 'express';
import type { AddressInfo } from 'net';
import { registerDashboard } from '../src/dashboard/index.js';
import type { FileQueuePort, QueueJobSnapshot } from '../src/dashboard/queue-port.js';
import type { HostSummary } from '../src/dashboard/hosts.js';
import { InventoryStore } from '../src/inventory/store.js';
import { InventorySync, type InventorySource } from '../src/inventory/sync.js';
import { registerInventoryRoutes } from '../src/inventory/routes.js';
import { PresenceStats } from '../src/inventory/presence.js';
import { Mailer, readMailConfig } from '../src/notify/mailer.js';
import { createTransport } from 'nodemailer';
import { buildInfo } from '../src/server/build-info.js';
import type { ProtectedEntityRecord } from '../src/types/index.js';
import { ErrorLogStore } from '../src/errorlog/store.js';
import { errorLog } from '../src/errorlog/recorder.js';
import { installConsoleSink } from '../src/errorlog/index.js';
import { installConsoleRing } from '../src/diagnose/log-ring.js';
import { errorResponseLogger } from '../src/server/error-log.js';
import { loadSwaggerSpec } from '../src/server/swagger-config.js';
import { registerApiDocs } from '../src/server/api-docs.js';
import { PassThrough } from 'stream';
import { buildZip } from '../src/queue/password-zip.js';
import type { QuarantineConsole } from '../src/dashboard/quarantine.js';
import { FakeActivityConsole } from './harness-activity.js';
import { FakeRulesConsole } from './harness-rules.js';
// Bulk tag editor: fake console + engine (HARNESS_TAGS_* switches), kept in its own module
import { createHarnessTags } from './harness-tags-console.js';
import type { QuarantineFilter, QuarantineRawRecord } from '../src/types/index.js';

// ---------------------------------------------------------------- safety: localhost only
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
  if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(url.hostname)) {
    throw new Error(`harness: outgoing request to ${url.hostname} blocked`);
  }
  return realFetch(input, { ...init, redirect: 'error' }); // a redirect could leave localhost
}) as typeof fetch;

// Nothing credential-like reaches the code below, even when the shell exports it (redactors read these).
for (const k of Object.keys(process.env)) {
  if (/^(BITDEFENDER_|ENRICHER_|SMTP_|MAIL_|EMAIL_|AUTHENTIK_|SECRETS_DIR$|HTTPS?_PROXY$|NO_PROXY$)/i.test(k)) delete process.env[k];
}

process.env.NODE_ENV = 'development';
process.env.DASHBOARD_USER_GROUP = 'edr-users';
process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
delete process.env.DASHBOARD_REQUIRE_AUTH;
delete process.env.INTERNAL_API_BASE;

const SEC = 1000;
const HOUR = 3_600_000;

// ---------------------------------------------------------------- fake hosts
interface FakeHost {
  name: string; fqdn: string | null; online: boolean; os: string; user: string | null;
  /** Generated fleet: no online flag (unknown), IP (null = none), last sync age, group / agent / details outcome. */
  unknown?: boolean; ip?: string | null; syncAgeMs?: number | null; group?: string | null; agent?: string | null; detailsError?: string | null;
}
const HOST_DEFS: FakeHost[] = [
  { name: 'WEB01', fqdn: null, online: true, os: 'Windows Server 2022', user: 'CORP\\svc-web' },
  { name: 'WEB01-STAGING', fqdn: null, online: false, os: 'Windows Server 2022', user: null },
  { name: 'SRV-DC01', fqdn: 'srv-dc01.corp.example.com', online: true, os: 'Windows Server 2019', user: 'CORP\\admin' },
  // Two hosts with the same name: typing it must not pick one
  { name: 'KIOSK-01', fqdn: null, online: true, os: 'Windows 10 Enterprise', user: null },
  { name: 'KIOSK-01', fqdn: null, online: false, os: 'Windows 10 Enterprise', user: null },
];
const OS_LIST = ['Windows 11 Enterprise', 'Windows 10 Enterprise', 'Ubuntu 22.04', 'macOS 14'];
for (let i = 1; i <= 27; i++) {
  const n = String(i).padStart(3, '0');
  HOST_DEFS.push({
    name: i % 3 === 0 ? `LAPTOP-${n}` : `DESKTOP-${n}`,
    fqdn: null,
    online: i % 4 !== 0,
    os: OS_LIST[i % OS_LIST.length],
    user: `CORP\\user${n}`,
  });
}
/** Hosts with a week of hourly presence samples (the hand-made ones above); the fleet below is listed once. */
const PRESENCE_HOSTS = HOST_DEFS.length;
// A few hundred more for the Hosts list's sort and filters: mixed OS families, online / offline / unknown,
// agent syncs spread over 60 days, some with users / groups / agent versions, some details failures,
// IPv4 out of text order (10.0.0.9 vs 10.0.0.10), a few IPv6 and hosts without an IP.
const FLEET_OS = ['Windows 11 Enterprise', 'Windows 10 Enterprise', 'Windows Server 2022 Standard', 'Windows Server 2019 Datacenter',
  'Ubuntu 22.04.4 LTS', 'Red Hat Enterprise Linux 9.3', 'Debian GNU/Linux 12', 'macOS Sonoma (14.5)', 'macOS Ventura (13.6)', 'FreeBSD 13.2'];
const FLEET_GROUPS = ['Servers/Web', 'Servers/Database', 'Servers/Domain controllers', 'Workstations/Head office', 'Workstations/Branch office',
  'Workstations/Remote', 'Laptops', 'Kiosks', 'Lab'];
const FLEET_PREFIX = ['WS-HQ', 'WS-BR', 'LT', 'SRV-APP', 'SRV-DB', 'VDI', 'LAB'];
const FLEET = 300;
for (let i = 0; i < FLEET; i++) {
  const n = String(i + 1).padStart(4, '0');
  const kind = i % 23 === 0 ? 'unknown' : (i * 7) % 10 < 6 ? 'online' : 'offline';
  const os = FLEET_OS[(i * 3) % FLEET_OS.length];
  const ip = i % 37 === 5 ? null
    : i % 41 === 7 ? `fd00:20::${(i * 13).toString(16)}`
      : i < 40 ? `10.0.0.${i + 1}` // 10.0.0.1 .. 10.0.0.40: text order would put 10.0.0.10 before 10.0.0.9
        : `10.${20 + (i % 3)}.${(i * 7) % 256}.${(i * 31) % 254 + 1}`;
  const ageMin = kind === 'online' ? (i % 15) + 1 : ((i * 173) % (60 * 24 * 60)) + 30; // up to 60 days back
  HOST_DEFS.push({
    name: `${FLEET_PREFIX[i % FLEET_PREFIX.length]}-${n}`,
    fqdn: i % 4 === 0 ? null : `${FLEET_PREFIX[i % FLEET_PREFIX.length].toLowerCase()}-${n}.corp.example.com`,
    online: kind === 'online', unknown: kind === 'unknown', os, ip,
    syncAgeMs: i % 29 === 3 ? null : ageMin * 60 * SEC,
    user: i % 3 === 0 ? null : `CORP\\${['jdoe', 'asmith', 'mmiller', 'kpetrov', 'lgarcia', 'svc-backup'][i % 6]}${i % 5 === 0 ? '' : String(i % 40)}`,
    group: i % 5 === 4 ? null : FLEET_GROUPS[(i * 5) % FLEET_GROUPS.length],
    agent: i % 6 === 5 ? null : ['7.9.12.301', '7.9.20.110', '7.10.1.42', '7.10.3.15', '8.0.0.7'][i % 5],
    detailsError: i % 17 === 9 ? 'getEntityInfo answered HTTP 503' : null,
  });
}

/**
 * Invented GravityZone tags: custom (type 0) and automatic (type 1) ones, one never used, and one id hosts
 * carry that the catalogue lacks (a tag deleted on the console since the last sweep).
 */
const HARNESS_TAGS: Array<{ name: string; type: number; description: string | null }> = [
  { name: 'Finance', type: 0, description: 'Finance department workstations' },
  { name: 'VIP', type: 0, description: 'Executive devices: handle with care' },
  { name: 'Kiosk', type: 0, description: null },
  { name: 'Pilot ring', type: 0, description: 'Early update ring' },
  { name: 'Lab', type: 0, description: 'Test and lab machines' },
  { name: 'Decommission', type: 0, description: 'Scheduled for removal' },
  { name: 'Unused tag', type: 0, description: 'No host carries this one' },
  { name: 'Windows servers', type: 1, description: 'Rule: OS is Windows Server' },
  { name: 'Linux', type: 1, description: 'Rule: OS is Linux' },
  { name: 'Workstations', type: 1, description: 'Rule: endpoint type is workstation' },
  { name: 'Subnet 10.20', type: 1, description: 'Rule: IP in 10.20.0.0/16' },
];
const harnessTagId = (n: number): string => `7a${String(n + 1).padStart(22, '0')}`;
const GONE_TAG_ID = '7affffffffffffffffffffff';

/** Tag ids of fleet host `idx` (automatic tags follow its OS, custom ones a pattern; a few hosts have none). */
function hostTagIds(h: FakeHost, idx: number): string[] {
  if (idx % 13 === 6) return [];
  const out: number[] = [];
  const os = String(h.os || '').toLowerCase();
  if (os.includes('server')) out.push(7);
  else if (os.includes('windows') || os.includes('mac')) out.push(9);
  if (/ubuntu|linux|red hat|debian/.test(os)) out.push(8);
  if ((h.ip ?? `10.20.0.${idx + 10}`)?.startsWith('10.20.')) out.push(10);
  if (idx % 4 === 0) out.push(0);
  if (idx % 17 === 3) out.push(1);
  if (idx % 23 === 5) out.push(2);
  if (idx % 6 === 1) out.push(3);
  if (idx % 9 === 2) out.push(4);
  if (idx % 31 === 7) out.push(5);
  const ids = out.map(harnessTagId);
  if (idx % 37 === 11) ids.push(GONE_TAG_ID);
  return ids;
}

function hostIp(h: FakeHost, idx: number): string | null {
  return h.ip !== undefined ? h.ip : `10.20.0.${idx + 10}`;
}

function record(h: FakeHost, idx: number, online: boolean): ProtectedEntityRecord {
  const id = `a${String(idx + 1).padStart(23, '0')}`;
  const syncAge = h.syncAgeMs !== undefined ? h.syncAgeMs : (online ? 60 : 3 * 3600) * SEC;
  return {
    _id: id,
    name: h.name,
    upperName: h.name.toUpperCase(),
    type: 260,
    path: '/root/Computers/',
    specifics: {
      endpointId: `e${id.slice(1)}`,
      fqdn: h.fqdn,
      ip: hostIp(h, idx),
      operatingSystemVersion: h.os,
      isOnline: h.unknown ? undefined : online,
      lastSync: syncAge === null ? undefined : new Date(Date.now() - syncAge).toISOString().slice(0, 19),
      powerState: online ? 1 : 0,
      hasRemoteAccess: idx % 9 !== 4,
      isManaged: true,
      ...(h.user ? { endpointUsers: { userNames: [h.user] } } : {}),
      gzTagIds: hostTagIds(h, idx),
      gzTags: hostTagIds(h, idx).map(t => ({ id: t, name: t === GONE_TAG_ID ? 'Old project' : HARNESS_TAGS[Number(t.slice(2)) - 1].name })),
    },
  } as unknown as ProtectedEntityRecord;
}

const HOSTS: HostSummary[] = HOST_DEFS.map((h, i) => {
  const r = record(h, i, h.online);
  return {
    id: r._id, endpointId: (r.specifics as { endpointId: string }).endpointId, name: h.name, fqdn: h.fqdn,
    ip: hostIp(h, i), os: h.os, isOnline: h.unknown ? null : h.online, lastSeen: new Date().toISOString(), lastUser: h.user,
  };
});
const hostByEndpoint = new Map(HOSTS.map(h => [h.endpointId, h]));

// ---------------------------------------------------------------- fake queue
interface FakeJob {
  endpointId: string;
  filePath: string;
  createdAt: number;
  /** Fixed snapshot (seeded jobs) instead of the timeline. */
  fixed?: QueueJobSnapshot;
}
const FILE = Buffer.from('Harness sample file: fake content served by scripts/dashboard-harness.ts\n');

class FakeQueue implements FileQueuePort {
  jobs = new Map<string, FakeJob>();
  private seq = 0;

  add(job: FakeJob): string {
    const id = `job-${++this.seq}`;
    this.jobs.set(id, job);
    return id;
  }

  async submit(input: { endpointId: string; filePath: string; requestedBy: string }) {
    console.log(`[harness] submit ${input.filePath} on ${hostByEndpoint.get(input.endpointId)?.name ?? input.endpointId}`);
    return { jobId: this.add({ endpointId: input.endpointId, filePath: input.filePath, createdAt: Date.now() }) };
  }

  async get(jobId: string): Promise<QueueJobSnapshot | null> {
    const j = this.jobs.get(jobId);
    if (!j) return null;
    if (j.fixed) return j.fixed;
    const t = Date.now() - j.createdAt;
    const failing = /missing/i.test(j.filePath);
    if (t < 4 * SEC) return { status: 'pending', attempts: 0 };
    if (t < 9 * SEC) return { status: 'pending', attempts: 1, isHostOnline: false, error: 'Device is offline', nextAttempt: new Date(j.createdAt + 9 * SEC).toISOString() };
    if (t < 18 * SEC) {
      const total = 4 * 1024 * 1024;
      return {
        status: 'processing', attempts: 2, isHostOnline: true,
        progress: { receivedBytes: Math.round(total * Math.min(1, (t - 9 * SEC) / (9 * SEC))), totalBytes: total, updatedAt: new Date().toISOString() },
      };
    }
    if (failing) return { status: 'failed', attempts: 2, error: 'File not found', isHostOnline: true };
    return { status: 'completed', attempts: 2, fileSize: FILE.length, isHostOnline: true };
  }

  async cancel(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j) return false;
    j.fixed = { status: 'cancelled', attempts: 0 };
    return true;
  }

  async content(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j) return null;
    const s = await this.get(jobId);
    return s && s.status === 'completed' && !s.contentEvictedAt && !/gone/i.test(j.filePath) ? FILE : null;
  }

  async evict(jobId: string) {
    const j = this.jobs.get(jobId);
    if (!j) return false;
    j.fixed = { status: 'completed', attempts: 1, fileSize: FILE.length, contentEvictedAt: new Date().toISOString(), evictReason: 'manual' };
    return true;
  }
}

// ---------------------------------------------------------------- fake console quarantine
const THREATS = ['Trojan.GenericKD.71234567', 'Gen:Variant.Razy.98765', 'EICAR-Test-File (not a virus)', 'Trojan.Agent.FAKE',
  'Exploit.CVE-2026-0001.Gen', 'Generic.Ransom.Fake.ABC123', 'Adware.Generic.4711', 'HackTool.Mimikatz.Fake'];
const Q_FILES = ['invoice_2026.pdf.exe', 'setup_patch.tmp', 'payload.dll', 'eicar.com', 'macro_doc.docm', 'update.ps1', 'keygen.exe',
  'readme.js', 'nofetch_sample.exe', 'expired_sample.dll', 'slowzip_sample.bin', 'rawzip_sample.vbs', 'a very long file name of a dropper that keeps going (copy 2).scr'];
const Q_DIRS = ['C:\\Users\\user0NN\\Downloads', 'C:\\Users\\user0NN\\AppData\\Local\\Temp\\7zS4A2B', 'C:\\ProgramData\\Vendor\\cache',
  'D:\\Shares\\Projects\\2026\\Quarterly review\\attachments\\from mail', '/home/user0NN/.cache/tmp', 'C:\\Windows\\Temp'];

function consoleTime(t: number): string { return new Date(t + HOUR).toISOString().slice(0, 19); } // a console clock one hour ahead of UTC

class FakeQuarantine implements QuarantineConsole {
  records: QuarantineRawRecord[] = [];
  private retrievals = new Map<string, { at: number; archiveName: string; password: string }>();
  calls = 0;

  constructor() {
    const now = Date.now();
    for (let i = 0; i < 45; i++) {
      const host = HOSTS[(i * 7) % HOSTS.length];
      const n = String((i % 27) + 1).padStart(3, '0');
      const file = Q_FILES[i % Q_FILES.length];
      const dir = Q_DIRS[i % Q_DIRS.length].replace('0NN', n);
      const sep = dir.startsWith('/') ? '/' : '\\';
      const id = (0x68af0000 + i).toString(16).padStart(8, '0') + 'cb23cd6d6384' + String(i).padStart(4, '0');
      const t = now - (i * 17 + (i % 5) * 3) * HOUR;
      const rec: QuarantineRawRecord = {
        _id: id,
        source: {
          endpointId: host.endpointId, fileId: `${id.slice(0, 8)}-0000-4000-8000-${id.slice(12)}`, company: { id: 'c'.repeat(24), name: 'Example Org' },
          filePath: `${dir}${sep}${file}`,
          protectedEntity: { eps: { id: host.id, type: 260, name: host.name }, name: host.name, ip: host.ip ?? undefined },
        },
        recordSource: 3,
        threats: i % 9 === 4 ? [{ name: THREATS[i % THREATS.length], type: 0 }, { name: THREATS[(i + 3) % THREATS.length], type: 0 }] : { name: THREATS[i % THREATS.length], type: 0 },
        actionStatus: 0, module: [2, 1, 4, 2][i % 4], quarantinedDate: consoleTime(t), size: 1244 + i * 3301, canSubmitToSandbox: i % 3 !== 0,
      };
      if (i === 5) { rec.actionStatus = 7; rec.archiveSpecifics = { fileId: 'f'.repeat(24), url: '/storage/quarantine/x', expiresAt: consoleTime(now + 20 * HOUR), archiveName: 'from-the-console.zip' }; }
      if (i === 6) rec.actionStatus = 2; // restore pending
      if (i === 8) rec.actionStatus = 8; // an earlier retrieval failed
      this.records.push(rec);
    }
    // Bulk: several thousand invented records over the last 29 days (HARNESS_QUARANTINE_RECORDS, default 7400), so
    // the lane's first pass takes a few ticks (20 pages of 100 per 15 s tick) and the tab shows "still loading"
    const bulk = Number(process.env.HARNESS_QUARANTINE_RECORDS ?? 7400);
    let seed = 42;
    const rnd = (m: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor((seed / 2147483648) * m); }; // high bits: the low bits of this LCG repeat with a short period
    for (let i = 0; i < (Number.isFinite(bulk) ? Math.min(Math.max(bulk, 0), 60_000) : 0); i++) {
      const host = HOSTS[rnd(HOSTS.length)];
      const dir = Q_DIRS[rnd(Q_DIRS.length)].replace('0NN', String(rnd(27) + 1).padStart(3, '0'));
      const sep = dir.startsWith('/') ? '/' : '\\';
      const id = (0x70000000 + i).toString(16).padStart(8, '0') + 'ab12cd34ef56' + (i % 65536).toString(16).padStart(4, '0');
      const status = [0, 0, 0, 0, 0, 0, 0, 0, 7, 8, 3][rnd(11)];
      this.records.push({
        _id: id,
        source: {
          endpointId: host.endpointId, fileId: `${id.slice(0, 8)}-0000-4000-8000-${id.slice(12)}`, company: { id: 'c'.repeat(24), name: 'Example Org' },
          filePath: `${dir}${sep}bulk_${String(rnd(9000)).padStart(4, '0')}_${['sample.exe', 'dropper.dll', 'script.js', 'macro.docm', 'tool.ps1'][rnd(5)]}`,
          protectedEntity: { eps: { id: host.id, type: 260, name: host.name }, name: host.name, ip: host.ip ?? undefined },
        },
        recordSource: 3,
        threats: { name: THREATS[rnd(THREATS.length)], type: 0 },
        actionStatus: status, module: [2, 1, 4, 2][rnd(4)], quarantinedDate: consoleTime(now - 2 * HOUR - rnd(29 * 24 * 3600) * SEC), size: 900 + rnd(4_000_000), canSubmitToSandbox: rnd(3) !== 0,
        ...(status === 7 ? { archiveSpecifics: { fileId: 'f'.repeat(24), url: '/storage/quarantine/x', expiresAt: consoleTime(now + 20 * HOUR), archiveName: 'from-the-console.zip' } } : {}),
      });
    }
    // The console answers newest first
    this.records.sort((a, b) => (a.quarantinedDate < b.quarantinedDate ? 1 : a.quarantinedDate > b.quarantinedDate ? -1 : a._id < b._id ? -1 : 1));
  }

  async ensureSession(): Promise<void> { /* the harness console is always signed in */ }

  private current(r: QuarantineRawRecord): QuarantineRawRecord {
    const ret = this.retrievals.get(r._id);
    if (!ret) return r;
    const t = Date.now() - ret.at;
    const fails = /nofetch/i.test(r.source.filePath);
    if (t < 4 * SEC) return { ...r, actionStatus: 5, archiveSpecifics: undefined };
    if (t < 12 * SEC) return { ...r, actionStatus: fails && t > 8 * SEC ? 8 : 6, archiveSpecifics: undefined };
    if (fails) return { ...r, actionStatus: 8, archiveSpecifics: undefined };
    return { ...r, actionStatus: 7, archiveSpecifics: { fileId: r._id, url: `/storage/quarantine/${r._id}`, expiresAt: consoleTime(ret.at + 24 * HOUR), archiveName: `${ret.archiveName}.zip` } };
  }

  async listQuarantine(f: QuarantineFilter) {
    this.calls++;
    const min = f.quarantinedDateMin ?? '', max = f.quarantinedDateMax ?? '~';
    const all = this.records.filter(r => r.quarantinedDate >= min && r.quarantinedDate <= max).map(r => this.current(r));
    const page = f.page ?? 1, limit = f.limit ?? 100;
    await new Promise(r => setTimeout(r, 250)); // a console round trip
    return { data: all.slice((page - 1) * limit, page * limit), total: all.length };
  }

  async validateQuarantineRetrieval(endpointId: string): Promise<null> {
    if (endpointId === HOSTS[3].endpointId) throw Object.assign(new Error('Retrieve action is not allowed for this endpoint (harness)'), { name: 'RPCException', exceptionType: 'NotAllowed' });
    return null;
  }

  async retrieveQuarantineFile(records: QuarantineRawRecord[], archiveName: string, archivePassword: string) {
    for (const r of records) this.retrievals.set(r._id, { at: Date.now(), archiveName, password: archivePassword });
    console.log(`[harness] quarantine retrieval of ${records.map(r => r._id).join(', ')} as ${archiveName}`);
    return { success: true };
  }

  async validateRetrievedFile(_fileId: string): Promise<null> { return null; }

  async openQuarantineArchive(fileId: string) {
    const rec = this.records.find(r => r._id === fileId);
    const ret = this.retrievals.get(fileId);
    const out = Object.assign(new PassThrough(), { statusCode: 200, headers: { 'content-type': 'application/octet-stream' } as Record<string, string> });
    if (!rec || !ret || /expired/i.test(rec.source.filePath)) {
      out.statusCode = 404;
      out.end();
      return out;
    }
    const sample = Buffer.from(`Harness quarantine sample for ${rec.source.filePath}: harmless fake content.\n`);
    const name = rec.source.filePath.split(/[\\/]/).pop() || 'sample';
    const body = /rawzip/i.test(rec.source.filePath) ? buildZip(sample, name, '') : buildZip(sample, name, ret.password);
    setTimeout(() => out.end(body), /slowzip/i.test(rec.source.filePath) ? 3 * SEC : 0);
    return out;
  }
}

// ---------------------------------------------------------------- main
async function main(): Promise<void> {
  // Hostname index with a week of hourly presence samples
  const inv = new InventoryStore(':memory:');
  const end = Math.floor(Date.now() / HOUR) * HOUR;
  for (let t = end - 7 * 24 * HOUR; t <= end; t += HOUR) {
    const d = new Date(t);
    const office = d.getDay() >= 1 && d.getDay() <= 5 && d.getHours() >= 8 && d.getHours() < 18;
    const last = t === end;
    const listed = last ? HOST_DEFS : HOST_DEFS.slice(0, PRESENCE_HOSTS);
    await inv.upsertRecords(listed.map((h, i) => record(h, i, last ? h.online : (i % 4 === 0 ? false : office || i % 5 === 0))), d.toISOString());
  }
  const nowIso = new Date().toISOString();
  // Details lane results for the generated fleet (group, users, agent version; some failures, some never fetched)
  for (let i = PRESENCE_HOSTS; i < HOST_DEFS.length; i++) {
    const h = HOST_DEFS[i];
    const id = record(h, i, h.online)._id;
    if (h.detailsError) await inv.markDetailsFailed(id, h.detailsError, nowIso);
    else if (i % 11 !== 2) await inv.saveDetails(id, { users: h.user ? [h.user] : [], groupPath: h.group ?? null, data: { source: 'harness', agentVersion: h.agent ?? null } }, nowIso);
  }
  await inv.saveTagCatalogue(HARNESS_TAGS.map((t, n) => ({
    id: harnessTagId(n), name: t.name, type: t.type, description: t.description,
    created: '2026-03-02T09:15:00', lastModified: new Date(Date.now() - (n + 1) * 5 * 86_400_000 + HOUR).toISOString().slice(0, 19),
  })), nowIso, true);
  await inv.claim('tags', 'harness', nowIso, nowIso);
  await inv.release('tags', 'harness', { ok: true, at: nowIso, rowsSeen: HARNESS_TAGS.length, pages: 1,
    stats: { complete: true, removed: 0, maxAllowed: 100, byType: { 0: HARNESS_TAGS.filter(t => t.type === 0).length, 1: HARNESS_TAGS.filter(t => t.type === 1).length } } });
  await inv.claim('endpoints', 'harness', nowIso, nowIso);
  await inv.release('endpoints', 'harness', { ok: true, at: nowIso, rowsSeen: HOST_DEFS.length, pages: 1, fullSweepAt: nowIso });
  const noopSource: InventorySource = {
    listPage: async () => ({ data: [], total: 0 }), entityInfo: async () => null,
    // the tags lane is on (Refresh on the Tags page works) and answers the same invented catalogue
    listTags: async () => ({ data: HARNESS_TAGS.map((t, n) => ({ _id: harnessTagId(n), name: t.name, type: t.type, description: t.description ?? '' })), total: HARNESS_TAGS.length }),
    maxAllowedTags: async () => 100,
    hasSession: () => true,
  };
  const sync = new InventorySync(inv, noopSource, { config: { pageDelayMs: 0 }, log: () => undefined });
  const presence = new PresenceStats(inv);

  const queue = new FakeQueue();
  // Hosts list "Waiting requests" filter: the hosts of the queue's pending jobs (the server wires its queues the same way)
  sync.setWatchedHosts(async () => {
    const ids = [...queue.jobs.keys()];
    const snaps = await Promise.all(ids.map(id => queue.get(id)));
    return ids.filter((_, i) => snaps[i]?.status === 'pending').map(id => queue.jobs.get(id)!.endpointId);
  });
  const app = express();
  app.disable('x-powered-by');

  // Error log: in-memory store, the same HTTP / console hooks as the server, a few seeded groups
  const errorStore = new ErrorLogStore(':memory:', { maxGroups: 2000, maxSamples: 5, retentionDays: 90 });
  await errorStore.ready;
  errorLog.attach(errorStore);
  installConsoleRing();
  installConsoleSink(errorLog);
  await seedErrors(errorStore);
  installOutageSimulation(app);
  installSignOutSimulation(app);
  app.use(errorResponseLogger());

  // Authentik forward-auth headers, as Traefik would send them
  const role = (process.env.HARNESS_ROLE || 'admin').toLowerCase();
  if (!process.env.HARNESS_ANON) {
    app.use((req, _res, next) => {
      const username = role === 'user' ? 'jdoe' : 'analyst';
      req.headers['x-authentik-username'] = username;
      req.headers['x-authentik-name'] = role === 'user' ? 'Jane Doe' : 'Alex Analyst';
      req.headers['x-authentik-email'] = `${username}@example.com`;
      req.headers['x-authentik-groups'] = role === 'user' ? 'edr-users' : 'edr-users|edr-admins';
      req.headers['x-authentik-uid'] = `uid-${username}`;
      next();
    });
  }
  app.use(express.json());
  app.get('/', (_req, res) => res.redirect('/dashboard/'));
  app.get('/health', (_req, res) => res.json({ status: 'healthy', build: buildInfo(), timestamp: new Date().toISOString() }));
  registerInventoryRoutes(app, { store: inv, sync, presence });
  if (process.env.HARNESS_DOCS) {
    // The API docs pages over the spec generated from the sources (no console, no network)
    app.get('/api-docs.json', (req, res) => {
      res.json({ ...loadSwaggerSpec(), servers: [{ url: `${req.protocol}://${req.headers.host}`, description: 'harness' }] });
    });
    registerApiDocs(app);
  }

  // Slow downloads by path keyword (see the header); the store is set once the dashboard is registered.
  let dashStore: { getRequest(id: string): Promise<{ filePath: string } | null> } | null = null;
  app.get('/dashboard/api/requests/:id/download', (req, _res, next) => {
    if (!dashStore) { next(); return; }
    dashStore.getRequest(String(req.params.id)).then(fr => {
      const ms = !fr ? 0 : /stall/i.test(fr.filePath) ? 40 * SEC : /slow/i.test(fr.filePath) ? 3 * SEC : 0;
      if (ms) console.log(`[harness] download of ${req.params.id} held for ${ms / SEC} s`);
      setTimeout(next, ms);
    }, e => { console.error('[harness] download delay lookup failed:', e); next(); });
  });

  const refuse = async (): Promise<never> => { throw new Error('harness: network disabled'); };
  const startedAt = new Date();
  const harnessTags = await createHarnessTags(inv);
  const handle = registerDashboard(app, {
    port: 0,
    tags: harnessTags.deps,
    queuePort: queue,
    quarantine: { console: new FakeQuarantine(), dbPath: process.env.QUARANTINE_DB_PATH || ':memory:' },
    // Console activity page (/dashboard/console-activity): a fake user-activity log (scripts/harness-activity.ts)
    activity: (() => {
      const fake = new FakeActivityConsole();
      return { lane: fake, console: fake, dbPath: process.env.ACTIVITY_DB_PATH || ':memory:', syncIntervalSec: 60 };
    })(),
    // Rules page (/dashboard/rules): invented custom detection rules and incidents linked in every way the lane knows
    // (scripts/harness-rules.ts); the per-rule incident filter is on by default
    rules: (() => {
      const fake = new FakeRulesConsole(HOSTS.slice(0, 40).map(h => h.name));
      return { lane: fake, dbPath: process.env.RULES_DB_PATH || ':memory:', syncIntervalSec: 60 };
    })(),
    deviceLookup: async q => {
      const s = q.trim().toLowerCase();
      return HOSTS.filter(h => h.name.toLowerCase().includes(s) || (h.fqdn ?? '').toLowerCase().includes(s)).slice(0, 25);
    },
    dbPath: ':memory:',
    syncIntervalMs: 1000,
    startSync: true,
    archivePassword: 'infected',
    retentionDays: 14,
    presence: presence.lookup(),
    // HARNESS_MAIL=1: a configured relay on an invented host (the Status page's mail card as it looks live); the
    // transport is nodemailer's in-memory JSON transport, so nothing is resolved or delivered
    mailer: new Mailer(readMailConfig({
      EMAIL_FROM_ADDRESS: 'bdhelper@example.com',
      ...(process.env.HARNESS_MAIL === '1' ? { SMTP_SERVER: 'mail.example.invalid', SMTP_PORT: '25', MAIL_BASE_URL: 'https://bdhelper.example.com' } : {}),
    }, () => null, new Set()), process.env.HARNESS_MAIL === '1' ? createTransport({ jsonTransport: true }) : undefined),
    network: process.env.HARNESS_NETWORK === 'fake' ? fakeNetwork() : {
      env: {},
      deps: { lookup: refuse, tcpConnect: refuse, tlsProbe: refuse, transport: refuse as never, clientFactory: refuse as never, env: {} },
      hostname: 'harness',
    },
    // Verification report (GET /dashboard/api/verify, the Status page card): invented queue failures that carry a
    // host name, a user profile path and an address, so the card shows them scrubbed
    verify: {
      loginMode: () => 'encrypted',
      identities: () => inv.identityValues(),
      recorderStats: () => errorLog.stats(),
      queue: {
        async getStats() { return { pendingJobs: 2, processingJobs: 1, completedJobs: 14, storedInConsoleJobs: 0, failedJobs: 3, expiredJobs: 1, cancelledJobs: 2 }; },
        getWorkerState() { const last = new Date(Math.floor(Date.now() / 5000) * 5000); return { running: true, lastCycleAt: last, nextCycleAt: new Date(last.getTime() + 5000), intervalMs: 5000, cycleInProgress: false, paused: null }; },
        async getActivity() {
          const ago = (m: number) => new Date(Date.now() - m * 60 * SEC).toISOString();
          return {
            oldestPendingAt: ago(30 * 60), nextAttemptAt: ago(-2), oldestProcessingClaimAt: ago(1), lastCompletedAt: ago(4), lastFailedAt: ago(20),
            recentErrors: [
              { status: 'failed', error: 'Path does not exist on endpoint: C:\\Users\\user002\\Desktop\\report.docx', at: ago(20) },
              { status: 'failed', error: 'Path does not exist on endpoint: C:\\Users\\user003\\Documents\\notes.txt', at: ago(50) },
              { status: 'expired', error: 'Host DESKTOP-004 did not come online within 72 h (requested by jdoe@example.com)', at: ago(300) },
              { status: 'pending', error: 'Device is offline', at: ago(2) },
            ],
          };
        },
      },
    },
    status: {
      version: 'harness',
      startedAt,
      console: {
        baseUrl: 'https://console.example.invalid',
        isConfigured: () => true,
        loginBlock: () => null,
        bootLogin: () => ({ at: startedAt.toISOString(), ok: true, error: null, trigger: 'boot', backgroundStarted: true }),
        probeSession: async () => 'ok',
        isAuthenticated: () => true,
        lastAuthAt: () => startedAt,
      },
      queue: {
        async getStats() {
          const snaps = await Promise.all([...queue.jobs.keys()].map(id => queue.get(id)));
          const c = (s: string) => snaps.filter(x => x?.status === s).length;
          return {
            pendingJobs: c('pending'), processingJobs: c('processing'), completedJobs: c('completed'), storedInConsoleJobs: 0,
            failedJobs: c('failed'), expiredJobs: c('expired'), cancelledJobs: c('cancelled'),
          };
        },
        getWorkerState() {
          const last = new Date(Math.floor(Date.now() / 5000) * 5000);
          return { running: true, lastCycleAt: last, nextCycleAt: new Date(last.getTime() + 5000), intervalMs: 5000, cycleInProgress: false, paused: null };
        },
      },
      storage: async () => ({
        usedBytes: 380 * 1024 * 1024, quotaBytes: 2 * 1024 ** 3, percent: 18.6, retentionDays: 14, jobsWithContent: 3,
        oldestContentAt: new Date(Date.now() - 5 * 24 * HOUR).toISOString(), evictedCount: { quota: 0, retention: 2, manual: 1 },
        lastSweepAt: new Date(Date.now() - 4 * 60 * SEC).toISOString(),
      }),
      inventory: () => sync.getStatus(),
      remoteShell: () => ({
        ok: true, checkedAt: new Date(Date.now() - 90 * SEC).toISOString(), host: 'ws.example.invalid', connectMs: 42,
        reason: 'ok', error: null, serverError: null, durationMs: 120, enforced: true,
      }),
    },
  });
  await handle.ready;
  // The quarantine lane (background read into the dashboard database), as the server starts it after its boot login
  handle.quarantine?.startSync();
  handle.activity?.startSync();
  handle.rules?.startSync();

  // Seed one request per status
  const store = handle.store;
  dashStore = store;
  const h = (name: string) => HOSTS.find(x => x.name === name)!;
  const seeds: Array<{ host: string; path: string; snap: QueueJobSnapshot; user?: string; name?: string; ageMin: number }> = [
    { host: 'DESKTOP-001', path: 'C:\\Users\\user001\\Downloads\\invoice_2026.pdf.exe', snap: { status: 'pending', attempts: 0 }, ageMin: 2 },
    { host: 'LAPTOP-012', path: 'C:\\Users\\user012\\AppData\\Local\\Temp\\setup.tmp', snap: { status: 'pending', attempts: 3, isHostOnline: false, error: 'Device is offline', nextAttempt: new Date(Date.now() + 120 * SEC).toISOString() }, ageMin: 35 },
    { host: 'WEB01', path: 'C:\\inetpub\\wwwroot\\uploads\\shell.aspx', snap: { status: 'processing', attempts: 1, isHostOnline: true, progress: { receivedBytes: 1_200_000, totalBytes: 3_000_000, updatedAt: new Date().toISOString() } }, ageMin: 6 },
    { host: 'SRV-DC01', path: 'C:\\Windows\\System32\\drivers\\etc\\hosts', snap: { status: 'completed', attempts: 1, fileSize: FILE.length }, ageMin: 50 },
    { host: 'DESKTOP-002', path: 'C:\\Users\\user002\\Desktop\\a very long folder name that keeps going\\and another nested level\\quarterly report final v2 (copy).docx', snap: { status: 'failed', attempts: 2, error: 'File not found' }, ageMin: 90, user: 'jdoe' },
    { host: 'DESKTOP-004', path: '/home/user004/.cache/payload.bin', snap: { status: 'expired', attempts: 10, error: 'Host did not come online within 72 h' }, ageMin: 4000 },
    { host: 'WEB01-STAGING', path: 'D:\\logs\\app.log', snap: { status: 'completed', attempts: 1, fileSize: 2_400_000, contentEvictedAt: new Date(Date.now() - 3600 * SEC).toISOString(), evictReason: 'retention' }, ageMin: 3000, user: 'jdoe' },
    { host: 'LAPTOP-003', path: 'C:\\Users\\user003\\Documents\\notes.txt', snap: { status: 'cancelled', attempts: 0 }, ageMin: 200 },
    // Table polish cases: a long UNC path, a long requester display name, a precheck "File not found",
    // a ready request whose queue job still carries an old next-attempt time.
    { host: 'DESKTOP-005', path: '\\\\fileserver01.corp.example.com\\share\\home\\user005\\Documents\\Projects\\2026\\Quarterly review\\Testing data set.txt', snap: { status: 'failed', attempts: 1, error: 'Path does not exist on the endpoint' }, ageMin: 3, user: 'tester', name: 'Test User (Security team)' },
    { host: 'DESKTOP-007', path: 'C:\\DumpStack.log', snap: { status: 'completed', attempts: 1, fileSize: 1331, nextAttempt: new Date(Date.now() - 2 * HOUR).toISOString() }, ageMin: 5, user: 'tester', name: 'Test User (Security team)' },
    { host: 'LAPTOP-009', path: '/Users/user009/Library/Application Support/SomeVendor/Agent/logs/agent-2026-11-16T22-44-12.log', snap: { status: 'pending', attempts: 4, isHostOnline: false, error: 'Device is offline', nextAttempt: new Date(Date.now() + 14 * 60 * SEC).toISOString() }, ageMin: 180 },
  ];
  // Enough history for a second page of the requests list (25 per page); created first, so it sorts last
  const history: typeof seeds = [];
  for (let i = 0; i < 22; i++) {
    const n = String(10 + i).padStart(3, '0');
    history.push({
      host: ['LAPTOP-015', 'DESKTOP-010', 'DESKTOP-011', 'LAPTOP-018', 'DESKTOP-013', 'DESKTOP-014'][i % 6],
      path: i % 2 ? `C:\\Users\\user${n}\\Downloads\\attachment_${i}.zip` : `C:\\ProgramData\\Vendor\\cache\\item-${n}.dat`,
      snap: i % 4 === 0 ? { status: 'failed', attempts: 3, error: 'Transfer interrupted' } : { status: 'cancelled', attempts: 0 },
      ageMin: 6000 + i * 90,
    });
  }
  seeds.unshift(...history);
  for (const s of seeds) {
    const host = h(s.host);
    const jobId = queue.add({ endpointId: host.endpointId, filePath: s.path, createdAt: Date.now() - s.ageMin * 60 * SEC, fixed: s.snap });
    const user = s.user ?? 'analyst';
    const fr = await store.createRequest({
      hostQuery: host.name, hostname: host.name, endpointId: host.endpointId, deviceOnlineAtSubmit: host.isOnline,
      filePath: s.path, reason: 'INC-4711', requestedByUsername: user, requestedByName: s.name ?? (user === 'jdoe' ? 'Jane Doe' : 'Alex Analyst'),
      requestedByEmail: `${user}@example.com`, status: host.isOnline ? 'queued' : 'waiting_for_host', queueJobId: jobId,
    });
    await store.addEvent(fr.id, 'created', user, { hostname: host.name, endpointId: host.endpointId, filePath: s.path, queueJobId: jobId, deviceOnline: host.isOnline });
    if (s.snap.status === 'completed' && !s.snap.contentEvictedAt) { // a ready request's usual history, for the timeline
      await store.addEvent(fr.id, 'status_changed', 'system', { from: 'queued', to: 'retrieving', queueStatus: 'pending', attempts: 0 });
      await store.addEvent(fr.id, 'status_changed', 'system', { from: 'retrieving', to: 'ready', queueStatus: 'completed', attempts: s.snap.attempts });
      await store.addEvent(fr.id, 'notified', 'system', { status: 'ready', channel: 'mail', attempt: 1, messageId: `<${jobId}@harness.invalid>` });
    }
    // A seeded ready request turned ready long ago (the sync would stamp completedAt = now): no row wash on load.
    if (s.snap.status === 'completed' && !s.snap.contentEvictedAt) {
      await store.updateRequest(fr.id, { status: 'ready', fileSize: s.snap.fileSize ?? null, completedAt: new Date(Date.now() - (s.ageMin - 1) * 60 * SEC).toISOString() });
    }
  }

  const server = app.listen(Number(process.env.HARNESS_PORT || 0), '127.0.0.1', () => {
    const { port } = server.address() as AddressInfo;
    console.log(`[harness] dashboard (fake data) at http://127.0.0.1:${port}/dashboard/  role=${process.env.HARNESS_ANON ? 'anonymous' : role} theme=${process.env.DASHBOARD_THEME || 'gravityzone'}`);
  });
  const stop = async () => {
    server.close();
    await harnessTags.stop().catch(e => console.error('[harness] tag engine stop failed:', e));
    await handle.stop().catch(e => console.error('[harness] dashboard stop failed:', e));
    await errorLog.detach(errorStore);
    await errorStore.close();
    await inv.close().catch(e => console.error('[harness] inventory store close failed:', e));
    process.exit(0);
  };
  process.on('SIGINT', () => { void stop(); });
  process.on('SIGTERM', () => { void stop(); });
}

// ---------------------------------------------------------------- fake firewall check (HARNESS_NETWORK=fake)
/**
 * Invented hosts under example.invalid with documentation addresses (192.0.2.0/24): the console, SSO and
 * websocket hosts answer, the Public API host times out (a "blocked" row), the proxy accepts TCP. Nothing leaves
 * the process: every primitive is an in-memory stand-in.
 */
function fakeNetwork() {
  const env = {
    BITDEFENDER_BASE_URL: 'https://console.example.invalid', BITDEFENDER_WS_URL: 'wss://ws.example.invalid',
    BITDEFENDER_API_URL: 'https://api.example.invalid/api', NO_PROXY: '.example.invalid', HTTPS_PROXY: 'http://proxy.example.invalid:8080',
  };
  const ips: Record<string, string> = { 'console.example.invalid': '192.0.2.10', 'sso.example.invalid': '192.0.2.11', 'ws.example.invalid': '192.0.2.12', 'api.example.invalid': '192.0.2.13', 'proxy.example.invalid': '192.0.2.20' };
  const wait = (ms: number) => new Promise(r => setTimeout(r, ms));
  return {
    env,
    hostname: 'harness',
    deps: {
      env,
      lookup: async (host: string) => {
        await wait(5);
        if (!ips[host]) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: 'ENOTFOUND' });
        return [{ address: ips[host], family: 4 }];
      },
      tcpConnect: async (o: { host: string; port: number }) => {
        if (o.host === ips['api.example.invalid']) { await wait(400); throw Object.assign(new Error(`connect ETIMEDOUT ${o.host}:${o.port}`), { code: 'ETIMEDOUT' }); }
        await wait(12 + (Number(o.host.split('.').pop()) % 7) * 5);
      },
      tlsProbe: async (o: { host: string }) => ({ authorized: true, authorizationError: null, hostnameError: null, protocol: 'TLSv1.3', subjectCN: o.host, issuer: 'Example Test CA', validTo: '2027-06-30T00:00:00Z', altNames: 1 }),
      transport: (async (req: { method: string; url: string; body?: string }) => {
        await wait(8);
        if (req.method === 'POST') {
          const m = /"method":"(\w+)"/.exec(req.body ?? '')?.[1];
          const tid = Number(/"tid":(\d+)/.exec(req.body ?? '')?.[1] ?? 1);
          const result = m === 'getSsoDomain' ? { domain: 'sso.example.invalid' } : m === 'getProductInfo' ? { microservicesUrl: 'wss://ws.example.invalid' } : null;
          return { status: 200, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify({ type: 'rpc', tid, action: 'SecurityManager', method: m, result }) };
        }
        return { status: 302, headers: { server: 'nginx' }, bodyText: '' };
      }) as never,
      clientFactory: (() => { throw new Error('harness: no console client'); }) as never,
    },
  };
}

// ---------------------------------------------------------------- simulated outage (a redeploy)
/**
 * The service restarting behind the proxy, for the background refresh policy (public/refresh.js):
 * GET /harness/outage/start?sec=20&mode=drop|503|502|504|hang makes every other request fail for `sec`
 * seconds (default 20; at most 3600), GET /harness/outage/stop ends it early, GET /harness/outage tells the state.
 *   drop (default)  the connection is closed without an answer (the browser's "Failed to fetch")
 *   503 / 502 / 504 the proxy's gateway error page (HTML, as Traefik answers while no replica is up)
 *   hang            no answer at all until the outage ends (then the connection is closed)
 */
function installOutageSimulation(app: express.Express): void {
  let until = 0;
  let mode = 'drop';
  const hung = new Set<express.Response>();
  const active = () => Date.now() < until;
  const release = () => { for (const r of hung) r.socket?.destroy(); hung.clear(); };
  app.get('/harness/outage/start', (req, res) => {
    const sec = Math.min(Math.max(Number(req.query.sec) || 20, 1), 3600);
    const m = String(req.query.mode || 'drop').toLowerCase();
    mode = ['drop', '502', '503', '504', 'hang'].includes(m) ? m : 'drop';
    until = Date.now() + sec * SEC;
    setTimeout(() => { if (!active()) { release(); console.log('[harness] outage over'); } }, sec * SEC + 50).unref();
    console.log(`[harness] outage for ${sec} s (GET /harness/outage/start, mode ${mode})`);
    res.json({ outage: true, mode, sec, until: new Date(until).toISOString() });
  });
  app.get('/harness/outage/stop', (_req, res) => {
    until = 0;
    release();
    console.log('[harness] outage stopped (GET /harness/outage/stop)');
    res.json({ outage: false });
  });
  app.get('/harness/outage', (_req, res) => {
    res.json({ outage: active(), mode, remainingSec: active() ? Math.ceil((until - Date.now()) / SEC) : 0 });
  });
  app.use((req, res, next) => {
    if (!active() || req.path.startsWith('/harness/')) { next(); return; }
    if (mode === 'drop') { req.socket.destroy(); return; }
    if (mode === 'hang') { hung.add(res); res.on('close', () => hung.delete(res)); return; }
    const text = mode === '502' ? 'Bad Gateway' : mode === '504' ? 'Gateway Timeout' : 'Service Unavailable';
    res.status(Number(mode)).type('text/plain').send(text);
  });
}

// ---------------------------------------------------------------- simulated sign-out
/**
 * The forward-auth session behind the proxy ending, for the session-ended dialog (public/session.js).
 * GET /harness/session/end ends it, GET /harness/session/start brings it back (curl, another tab, or
 * fetch() from the page's devtools); HARNESS_SESSION_TTL_SEC=n ends it n s after every sign-in. While it is
 * ended, every other request gets what the proxy would answer, by HARNESS_LOGOUT_MODE:
 *   redirect (default)  302 to a stand-in identity provider on the OTHER loopback origin (127.0.0.1 <->
 *                       localhost), so a followed fetch fails with a CORS error exactly as it does live
 *   401                 a bare 401 (outposts that answer XHR that way)
 *   html                the sign-in page itself, inline (200, text/html) where JSON was expected
 * The stand-in sign-in page's button starts the session again and returns to the URL that was asked for.
 */
function installSignOutSimulation(app: express.Express): void {
  const mode = (process.env.HARNESS_LOGOUT_MODE || 'redirect').toLowerCase();
  const ttlSec = Number(process.env.HARNESS_SESSION_TTL_SEC || 0);
  let ended = false;
  let timer: NodeJS.Timeout | null = null;
  const start = (why: string) => {
    ended = false;
    if (timer) clearTimeout(timer);
    timer = null;
    if (ttlSec > 0) {
      timer = setTimeout(() => { ended = true; console.log(`[harness] SSO session ended (HARNESS_SESSION_TTL_SEC=${ttlSec})`); }, ttlSec * SEC);
      timer.unref();
    }
    console.log(`[harness] SSO session started (${why})`);
  };
  start('harness start');
  const esc = (s: string) => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
  const otherOrigin = (req: express.Request) => {
    const port = req.socket.localPort;
    return /^localhost(:|$)/i.test(String(req.headers.host || '')) ? `http://127.0.0.1:${port}` : `http://localhost:${port}`;
  };
  /** Only back to this harness (either loopback name, its own port): never an open redirect. */
  const safeReturn = (req: express.Request, rd: unknown) => {
    const port = req.socket.localPort;
    try {
      const u = new URL(String(rd || ''));
      if (u.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(u.hostname) && Number(u.port) === port) return u.href;
    } catch { /* not a URL */ }
    return '/dashboard/';
  };
  const signInPage = (rd: string, action: string) => `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="generator" content="authentik (harness stand-in)"><title>Sign in (harness stand-in for authentik)</title></head>
<body style="font-family:system-ui,sans-serif;background:#1c1e21;color:#eee;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0">
<form method="post" action="${esc(action)}" style="background:#2a2d31;padding:2rem;border-radius:6px;max-width:360px">
<h1 style="font-size:1.2rem;margin:0 0 .5rem">Sign in</h1>
<p style="color:#aaa;font-size:.9rem">Harness stand-in for the identity provider: the SSO session has ended.</p>
<input type="hidden" name="rd" value="${esc(rd)}">
<button type="submit" style="width:100%;padding:.6rem;border:0;border-radius:4px;background:#fd4b2d;color:#fff;font-weight:600;cursor:pointer">Sign in</button>
</form></body></html>`;

  app.get('/harness/session/end', (_req, res) => {
    ended = true;
    console.log(`[harness] SSO session ended (GET /harness/session/end, proxy answers: ${mode})`);
    res.json({ session: 'ended', mode });
  });
  app.get('/harness/session/start', (_req, res) => { start('GET /harness/session/start'); res.json({ session: 'active' }); });
  app.get('/harness/idp/sign-in', (req, res) => {
    res.type('html').send(signInPage(String(req.query.rd || '/dashboard/'), '/harness/idp/sign-in'));
  });
  app.post('/harness/idp/sign-in', express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
    start('stand-in sign-in page');
    res.redirect(302, safeReturn(req, req.body && req.body.rd));
  });
  app.use((req, res, next) => {
    if (!ended || req.path.startsWith('/harness/')) { next(); return; }
    const rd = `http://${req.headers.host}${req.originalUrl}`;
    if (mode === '401') { res.status(401).type('text').send('Unauthorized'); return; }
    if (mode === 'html') { res.status(200).type('html').send(signInPage(rd, `${otherOrigin(req)}/harness/idp/sign-in`)); return; }
    res.redirect(302, `${otherOrigin(req)}/harness/idp/sign-in?rd=${encodeURIComponent(rd)}`);
  });
}

// ---------------------------------------------------------------- seeded error log
async function seedErrors(store: ErrorLogStore): Promise<void> {
  const ago = (min: number) => Date.now() - min * 60 * SEC;
  const times = (n: number, from: number, to: number) => Array.from({ length: n }, (_, i) => ago(from - ((from - to) * i) / Math.max(n - 1, 1)));
  for (const at of times(17, 9 * 24 * 60, 12)) {
    errorLog.record({ source: 'http', severity: 'error', kind: 'POST', route: '/dashboard/api/requests', status: 502, at,
      message: `Could not queue the retrieval: connect ECONNREFUSED 10.20.0.${5 + (at % 7)}:443`,
      context: { method: 'POST', path: '/dashboard/api/requests', status: 502, user: 'analyst', durationMs: 31 + (at % 50) } });
  }
  for (const [i, at] of times(9, 6 * 24 * 60, 95).entries()) {
    errorLog.record({ source: 'job', severity: i === 8 ? 'error' : 'warn', kind: 'path_missing', route: 'retrieve', at,
      message: `retrieve attempt failed (path missing): Path does not exist on endpoint: C:\\Users\\user00${i}\\Downloads\\invoice_${2020 + i}.pdf.exe`,
      context: { jobId: `job-${100 + i}`, jobKind: 'retrieve', host: `DESKTOP-00${i}`, errorClass: 'path_missing', outcome: i === 8 ? 'failed' : 'pending', attempt: i + 1, maxAttempts: 341, path: `"C:\\Users\\user00${i}\\Downloads\\invoice_${2020 + i}.pdf.exe"` } });
  }
  for (const at of times(5, 3 * 24 * 60, 600)) {
    errorLog.record({ source: 'console', severity: 'warn', kind: 'mail', at,
      message: `[mail] request 6f1c2a9e-${String(at % 10000).padStart(4, '0')}-4c1e-9d7a-1b2c3d4e5f60 (ready) attempt 1/3 failed: connect ETIMEDOUT 10.1.2.3:25` });
  }
  errorLog.record({ source: 'process', severity: 'error', kind: 'unhandledRejection', at: ago(2 * 24 * 60),
    message: 'AbortError: This operation was aborted',
    stack: 'AbortError: This operation was aborted\n    at new DOMException (node:internal/per_context/domexception:53:5)\n    at AbortController.abort (node:internal/abort_controller:403:18)\n    at Timeout._onTimeout (/app/dist/diagnose/runner.js:211:23)',
    context: { type: 'DOMException' } });
  errorLog.record({ source: 'inventory', severity: 'error', kind: 'details', route: 'console', at: ago(300),
    message: 'inventory details run failed: getManagedEndpointDetails answered HTTP 503', context: { lane: 'details', source: 'console', fetched: 0, failed: 2 } });
  errorLog.record({ source: 'login', severity: 'error', kind: 'rejected', at: ago(4 * 24 * 60),
    message: 'Console login failed: Invalid username or password (code 9)', context: { trigger: 'boot', rejected: true, locked: false, steps: 7, mode: 'plaintext', durationMs: 4120 } });
  errorLog.record({ source: 'client', severity: 'warn', kind: 'error', route: '/dashboard/status', at: ago(45),
    message: "TypeError: Cannot read properties of null (reading 'textContent')",
    stack: "TypeError: Cannot read properties of null (reading 'textContent')\n    at renderConfig (/dashboard/mail.js:62:21)",
    context: { user: 'analyst', page: '/dashboard/status', script: '/dashboard/mail.js', line: 62, col: 21 } });
  for (const at of times(40, 7 * 24 * 60, 3)) {
    errorLog.record({ source: 'http', severity: 'info', kind: 'GET', route: '/wp-login.php', status: 404, at, message: 'Route not found', context: { method: 'GET', path: '/wp-login.php', status: 404 } });
  }
  // A resolved error that came back in a later build (reopened)
  errorLog.record({ source: 'console', severity: 'error', kind: 'QUEUE', at: ago(8 * 24 * 60), message: '❌ [QUEUE] Worker cycle error: SQLITE_BUSY: database is locked' });
  await errorLog.flush();
  const [busy] = (await store.list({ q: 'SQLITE_BUSY' })).rows;
  if (busy) await store.setState(busy.id, 'resolved', 'analyst', '1.0.0+0ld5ha1');
  errorLog.record({ source: 'console', severity: 'error', kind: 'QUEUE', at: ago(20), message: '❌ [QUEUE] Worker cycle error: SQLITE_BUSY: database is locked' });
  await errorLog.flush();
  const [mail] = (await store.list({ q: 'ETIMEDOUT' })).rows;
  if (mail) await store.setState(mail.id, 'acknowledged', 'analyst', '1.0.0', 'relay maintenance window');
}

main().catch(e => {
  console.error('[harness] failed to start:', e);
  process.exit(1);
});
