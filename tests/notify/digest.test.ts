/**
 * Daily SOC digest: Amsterdam wall-clock schedule (DST), DIGEST_* parsing, the send-once claim (replicas, restarts,
 * a crash mid-send), retries and the "unavailable" path (never a zero digest from a failed read), the content
 * (counts, comparison, links), and the admin routes (preview / send now through digest.db). Console and mail are fakes.
 */
import express from 'express';
import request from 'supertest';
import { IncidentHelpers } from '../../src/server/routes/incidents';
import { zonedTimeToUtc, zonedParts, parseClock } from '../../src/notify/digest-time';
import { readDigestConfig, type DigestConfig } from '../../src/notify/digest-config';

/** A zone with DST for the schedule tests (CET/CEST); the code's default is UTC. */
const ZONE = 'Europe/Amsterdam';
import { DigestStore } from '../../src/notify/digest-store';
import { DigestLane, daySchedule, nextDigestAt, digestStatus } from '../../src/notify/digest-lane';
import { collectDigest, renderDigest, strictModelRequest, type DigestSources } from '../../src/notify/digest-build';
import { createDigestRouter, PREVIEW_CSP } from '../../src/dashboard/digest-routes';
import { PAGE_ROUTE } from '../../src/dashboard/index';
import type { SendResult } from '../../src/notify/mailer';

const H = 3_600_000;
const hex = (n: number) => n.toString(16).padStart(24, '0');
/** Thursday 2026-12-10 07:31 in Amsterdam (CET, UTC+1). */
const NOW = Date.parse('2026-12-10T06:31:00Z');

let lines: string[] = [];
const spies: jest.SpyInstance[] = [];
beforeEach(() => {
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(`${m}: ${a.map(String).join(' ')}`); }));
  }
  delete process.env.INCIDENT_STATUS_MAP;
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

const incident = (over: Record<string, unknown> = {}) => ({
  _id: hex(1), number: 4711, status: 1, priority: 2, score: 73, type: 2,
  created: new Date(NOW - 2 * H).toISOString(), lastUpdated: new Date(NOW - H).toISOString(),
  assignedUser: { id: null, companyId: null }, alerts: 3, entities: [{ label: 'WS-0001', type: 1 }],
  specifics: { endpoint: { id: 'ep-0001', name: 'WS-0001' }, distinctAlertNames: ['Suspicious PowerShell'] },
  ...over,
});

/** A console over the given incidents that honours page / limit and the status and type filters. */
function consoleOver(all: any[], opts: { broken?: boolean; throws?: boolean } = {}) {
  const calls: any[] = [];
  const raw = jest.fn(async (_svc: string, action: string, method: string, data: any) => {
    calls.push({ action, method, data });
    if (opts.throws) throw new Error('socket hang up');
    if (action === 'UnifiedIncidents' && method === 'readRecords') {
      if (opts.broken) return { result: { message: 'session expired' } };
      const types = (data.filter as any[]).find(f => f.property === 'type')?.value ?? [1, 2];
      const statuses = (data.filter as any[]).find(f => f.property === 'status')?.value ?? [1, 2, 3, 4];
      const rows = all.filter(r => types.includes(r.type) && statuses.includes(r.status));
      return { result: { data: rows.slice((data.page - 1) * data.limit, data.page * data.limit), total: rows.length } };
    }
    throw new Error(`unexpected ${action}.${method}`);
  });
  const port = new IncidentHelpers({ edrClient: { makeModelRequest: strictModelRequest(raw) } } as any);
  return { port, calls, raw };
}

function sources(all: any[], opts: { broken?: boolean; throws?: boolean; org?: boolean } = {}): DigestSources {
  const { port } = consoleOver(all, opts);
  return {
    port,
    hostLookup: async (id: string) => ({ byId: id === 'ep-0001' ? [{ protectedEntityId: hex(0xaa) }] : [] }),
    consoleIncidentUrl: id => (typeof id === 'string' ? `https://console.example.test/#!/incidents/${id}` : null),
    consoleHostUrl: id => `https://console.example.test/#!/network/endpoint/${String(id)}`,
    baseUrl: 'https://bdhelper.example.test',
    includeOrganizationIncidents: !!opts.org,
  };
}

const RECIPIENTS = 'soc-team@example.com, lead@example.com';
function config(env: Record<string, string> = {}): DigestConfig {
  return readDigestConfig({ DIGEST_ENABLED: 'true', DIGEST_RECIPIENTS: RECIPIENTS, DIGEST_TIMEZONE: ZONE, ...env });
}

function fakeMailer(results: Array<Partial<SendResult>> = []) {
  const sent: any[] = [];
  return {
    sent,
    configured: true,
    send: jest.fn(async (m: any) => { sent.push(m); const r = results.shift() ?? { ok: true, messageId: '<x@example.com>' }; return { ok: true, ...r } as SendResult; }),
  };
}

const sessionOk = { hasSession: () => true, unavailableReason: () => 'n/a' };
const noSession = { hasSession: () => false, unavailableReason: () => 'console logins are blocked after a rejected login' };

async function storeOpen(): Promise<DigestStore> {
  const s = new DigestStore(':memory:');
  await s.ready;
  return s;
}

// ------------------------------------------------------------------ time

describe('Amsterdam wall clock', () => {
  test('07:30 is 06:30 UTC in winter and 05:30 UTC in summer, across both DST changes', () => {
    expect(new Date(zonedTimeToUtc('2026-03-28', 7, 30, ZONE)).toISOString()).toBe('2026-03-28T06:30:00.000Z');
    expect(new Date(zonedTimeToUtc('2026-03-29', 7, 30, ZONE)).toISOString()).toBe('2026-03-29T05:30:00.000Z');
    expect(new Date(zonedTimeToUtc('2026-10-24', 7, 30, ZONE)).toISOString()).toBe('2026-10-24T05:30:00.000Z');
    expect(new Date(zonedTimeToUtc('2026-10-25', 7, 30, ZONE)).toISOString()).toBe('2026-10-25T06:30:00.000Z');
    expect(new Date(zonedTimeToUtc('2026-12-10', 0, 0, ZONE)).toISOString()).toBe('2026-12-09T23:00:00.000Z');
  });

  test('a time in the missing spring hour moves one hour on; the repeated autumn hour is its first occurrence', () => {
    expect(new Date(zonedTimeToUtc('2026-03-29', 2, 30, ZONE)).toISOString()).toBe('2026-03-29T01:30:00.000Z'); // 03:30 CEST
    expect(new Date(zonedTimeToUtc('2026-10-25', 2, 30, ZONE)).toISOString()).toBe('2026-10-25T00:30:00.000Z'); // 02:30 CEST
  });

  test('the Amsterdam day and weekday, not the UTC ones', () => {
    const p = zonedParts(Date.parse('2026-12-10T23:30:00Z'), ZONE); // 00:30 on Friday the 11th in Amsterdam
    expect(p.day).toBe('2026-12-11');
    expect(p.weekday).toBe(5);
    expect(parseClock('7:05')).toEqual({ hour: 7, minute: 5 });
    expect(parseClock('24:00')).toBeNull();
    expect(parseClock('0730')).toBeNull();
  });

  test('next digest walks calendar days: the short spring Sunday is not skipped', () => {
    const satLate = Date.parse('2026-03-28T22:45:00Z'); // Saturday 23:45 CET
    expect(nextDigestAt(satLate, config())).toBe('2026-03-29T05:30:00.000Z'); // Sunday 07:30 CEST
  });

  test('next digest skips the weekend when asked', () => {
    const fri = Date.parse('2026-12-11T08:00:00Z');
    expect(nextDigestAt(fri, config())).toBe('2026-12-12T06:30:00.000Z');
    expect(nextDigestAt(fri, config({ DIGEST_SKIP_WEEKENDS: 'true' }))).toBe('2026-12-14T06:30:00.000Z');
  });
});

// ------------------------------------------------------------------ config

describe('DIGEST_* settings', () => {
  test('defaults: off, 07:30 UTC, no recipients, organization incidents follow MCP_INCLUDE_ORGANIZATION_INCIDENTS', () => {
    const c = readDigestConfig({});
    expect(c).toMatchObject({ enabled: false, time: { hour: 7, minute: 30 }, timeZone: 'UTC', recipients: [], skipWeekends: false,
      includeOrganizationIncidents: false, catchUpHours: 6, maxAttempts: 3, retryMinutes: 15, onFailure: 'notice', warnings: [] });
    expect(readDigestConfig({ MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'true' }).includeOrganizationIncidents).toBe(true);
    expect(readDigestConfig({ MCP_INCLUDE_ORGANIZATION_INCIDENTS: 'true', DIGEST_INCLUDE_ORGANIZATION_INCIDENTS: 'false' }).includeOrganizationIncidents).toBe(false);
  });

  test('zone: DIGEST_TIMEZONE, else PRESENCE_TIMEZONE, else UTC; an unknown zone is warned about and skipped', () => {
    expect(readDigestConfig({ PRESENCE_TIMEZONE: 'Europe/Amsterdam' }).timeZone).toBe('Europe/Amsterdam');
    expect(readDigestConfig({ PRESENCE_TIMEZONE: 'Europe/Amsterdam', DIGEST_TIMEZONE: 'America/New_York' }).timeZone).toBe('America/New_York');
    const bad = readDigestConfig({ DIGEST_TIMEZONE: 'Mars/Olympus', PRESENCE_TIMEZONE: 'Europe/Amsterdam' });
    expect(bad.timeZone).toBe('Europe/Amsterdam');
    expect(bad.warnings).toEqual(['DIGEST_TIMEZONE="Mars/Olympus" is not a known time zone: not used for the digest']);
    expect(readDigestConfig({ DIGEST_TIMEZONE: 'Mars/Olympus' }).timeZone).toBe('UTC');
  });

  test('recipients are validated and de-duplicated; a bad entry is named by position only', () => {
    const c = readDigestConfig({ DIGEST_ENABLED: 'true', DIGEST_RECIPIENTS: 'a@example.com; Bob <b@example.com>, A@example.com,not-an-address,c@example.com' });
    expect(c.recipients).toEqual(['a@example.com', 'c@example.com']);
    expect(c.warnings).toEqual([
      'DIGEST_RECIPIENTS entry 2 is not one plain address (name@example.org): left out',
      'DIGEST_RECIPIENTS entry 4 is not one plain address (name@example.org): left out',
    ]);
    expect(c.warnings.join(' ')).not.toMatch(/b@example|not-an-address/);
    expect(readDigestConfig({ DIGEST_ENABLED: 'true' }).warnings).toEqual(['DIGEST_ENABLED=true but DIGEST_RECIPIENTS has no valid address: no digest is sent']);
  });

  test('bad values fall back with a warning', () => {
    const c = readDigestConfig({ DIGEST_TIME: '7.30', DIGEST_CATCH_UP_HOURS: '48', DIGEST_ON_FAILURE: 'shout', DIGEST_SKIP_WEEKENDS: 'maybe' });
    expect(c.time).toEqual({ hour: 7, minute: 30 });
    expect(c.catchUpHours).toBe(6);
    expect(c.onFailure).toBe('notice');
    expect(c.warnings).toHaveLength(4);
  });
});

// ------------------------------------------------------------------ content

describe('digest content', () => {
  const rows = [
    incident({ _id: hex(1), number: 105, score: 95, created: new Date(NOW - 1 * H).toISOString() }),
    incident({ _id: hex(2), number: 104, score: 73, created: new Date(NOW - 3 * H).toISOString() }),
    incident({ _id: hex(3), number: 103, score: 20, status: 3, created: new Date(NOW - 5 * H).toISOString(), specifics: { endpoint: { id: 'ep-0002', name: 'WS-0002' }, distinctAlertNames: ['Adware'] } }),
    incident({ _id: hex(4), number: 102, score: 80, created: new Date(NOW - 30 * H).toISOString() }), // the 24 h before
    incident({ _id: hex(5), number: 90, score: 75, created: new Date(NOW - 200 * H).toISOString(), lastUpdated: new Date(NOW - 2 * H).toISOString(), assignedUser: { id: 'u1' } }), // old, open, high
    incident({ _id: hex(6), number: 106, score: 99, type: 1, created: new Date(NOW - H).toISOString() }), // organization incident
  ];

  test('counts of the last 24 h, the comparison, the open high-severity list, links', async () => {
    const d = await collectDigest(sources(rows), NOW);
    expect(d.type).toBe('edr');
    expect(d.current.total).toBe(3);
    expect(d.current.bySeverity).toMatchObject({ critical: 1, high: 1, low: 1 });
    expect(d.previous.total).toBe(1);
    expect(d.windowScanComplete).toBe(true);
    expect(d.current.topHosts[0]).toMatchObject({ host: 'WS-0001', count: 2, dashboardUrl: `https://bdhelper.example.test/dashboard/hosts/${hex(0xaa)}`, consoleUrl: `https://console.example.test/#!/network/endpoint/${hex(0xaa)}` });
    expect(d.openHigh.rows.map(r => r.number)).toEqual([105, 102, 90, 104]);
    expect(d.openHigh).toMatchObject({ total: 4, critical: 1, unassigned: 3 });
    expect(d.notable[0]).toBe('3 new incidents (+2 vs the 24 h before: 1)');
    const m = renderDigest(d, { day: '2026-12-10', kind: 'daily' });
    expect(m.subject).toBe('SOC digest 2026-12-10: 3 new incidents (1 critical, 1 high), 4 open high-severity');
    expect(m.text).toContain(`https://console.example.test/#!/incidents/${hex(1)}`);
    expect(m.text).toContain('Suspicious PowerShell: 2 incidents');
    expect(m.html).toContain(`href="https://console.example.test/#!/incidents/${hex(1)}"`);
    expect(m.html).toContain('https://bdhelper.example.test/dashboard/status/digest');
    expect(m.bcc).toBe(false);
  });

  test('organization incidents only with the setting', async () => {
    expect((await collectDigest(sources(rows, { org: true }), NOW)).current.total).toBe(4);
  });

  test('an unreadable console answer is a failure, never "0 incidents"', async () => {
    await expect(collectDigest(sources(rows, { broken: true }), NOW)).rejects.toThrow(/without a data array/);
    const failed = strictModelRequest(async () => ({ result: { success: false, data: [] } }));
    await expect(failed('CCORE', 'UnifiedIncidents', 'readRecords', {})).rejects.toThrow(/with an error/);
    const empty = strictModelRequest(async () => ({ result: { data: [], total: 0 } }));
    await expect(empty('CCORE', 'UnifiedIncidents', 'readRecords', {})).resolves.toEqual({ result: { data: [], total: 0 } });
    await expect(collectDigest(sources(rows, { throws: true }), NOW)).rejects.toThrow(/console read failed: socket hang up/);
  });

  test('HTML escapes console text', async () => {
    const d = await collectDigest(sources([incident({ specifics: { endpoint: { id: 'ep-9', name: '<b>x</b>' }, distinctAlertNames: ['<script>alert(1)</script>'] } })]), NOW);
    const m = renderDigest(d, { day: '2026-12-10', kind: 'daily' });
    expect(m.html).not.toContain('<script>alert(1)');
    expect(m.html).toContain('&lt;script&gt;');
  });
});

// ------------------------------------------------------------------ lane

describe('daily digest lane', () => {
  const rows = [incident()];
  function lane(store: DigestStore, o: { now?: number; cfg?: DigestConfig; mailer?: ReturnType<typeof fakeMailer>; console?: typeof sessionOk; src?: DigestSources | null; owner?: string } = {}) {
    let now = o.now ?? NOW;
    const mailer = o.mailer ?? fakeMailer();
    const l = new DigestLane({
      store, mailer, config: o.cfg ?? config(), console: o.console ?? sessionOk,
      sources: () => (o.src === undefined ? sources(rows) : o.src), now: () => now, owner: o.owner,
    });
    return { l, mailer, setNow: (t: number) => { now = t; } };
  }

  test('nothing before DIGEST_TIME; once at/after it; never twice that day, also after a restart', async () => {
    const store = await storeOpen();
    const a = lane(store, { now: Date.parse('2026-12-10T06:29:00Z') });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    a.setNow(NOW);
    await a.l.runOnce();
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    expect(a.mailer.sent[0].to).toBe('soc-team@example.com, lead@example.com');
    expect(a.mailer.sent[0].subject).toMatch(/^SOC digest 2026-12-10: 1 new incident/);
    // a restart: a new lane, another owner, same database
    const b = lane(store, { now: NOW + H });
    await b.l.runOnce();
    expect(b.mailer.send).not.toHaveBeenCalled();
    expect((await store.getDay('2026-12-10'))).toMatchObject({ state: 'sent', attempts: 1, recipients: 2 });
    expect(lines.join('\n')).not.toMatch(/soc-team@|lead@/);
  });

  test('two replicas at the same moment: exactly one sends', async () => {
    const store = await storeOpen();
    const lanes = [1, 2, 3].map(i => lane(store, { owner: `replica-${i}` }));
    await Promise.all(lanes.map(x => x.l.runOnce()));
    expect(lanes.reduce((n, x) => n + x.mailer.send.mock.calls.length, 0)).toBe(1);
  });

  test('down at the time: sent late within the catch-up window, skipped after it', async () => {
    const late = await storeOpen();
    const a = lane(late, { now: Date.parse('2026-12-10T11:00:00Z') }); // 12:00 Amsterdam, 4.5 h late
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    const missed = await storeOpen();
    const b = lane(missed, { now: Date.parse('2026-12-10T13:00:00Z') }); // 14:00 Amsterdam, 6.5 h late
    await b.l.runOnce();
    expect(b.mailer.send).not.toHaveBeenCalled();
    expect(await missed.getDay('2026-12-10')).toMatchObject({ state: 'skipped' });
    expect(lines.some(l => l.startsWith('error: [digest] 2026-12-10: the digest was due at 07:30'))).toBe(true);
  });

  test('weekend skipped with DIGEST_SKIP_WEEKENDS', async () => {
    const store = await storeOpen();
    const a = lane(store, { now: Date.parse('2026-12-12T06:31:00Z'), cfg: config({ DIGEST_SKIP_WEEKENDS: 'true' }) });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    expect(await store.getDay('2026-12-12')).toMatchObject({ state: 'skipped', reason: expect.stringMatching(/weekend/) });
  });

  test('no console session: retried, then a short "unavailable" notice without counts', async () => {
    const store = await storeOpen();
    const a = lane(store, { console: noSession, cfg: config({ DIGEST_MAX_ATTEMPTS: '2', DIGEST_RETRY_MIN: '10' }) });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'failed', attempts: 1 });
    expect(lines.some(l => l.startsWith('warn: [digest] 2026-12-10: digest not built (attempt 1/2): no console session'))).toBe(true);
    await a.l.runOnce(); // before the retry time
    expect(a.mailer.send).not.toHaveBeenCalled();
    a.setNow(NOW + 11 * 60_000);
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    const notice = a.mailer.sent[0];
    expect(notice.subject).toBe('SOC digest 2026-12-10: unavailable');
    expect(notice.text).toContain('console logins are blocked');
    expect(notice.text).not.toMatch(/new incident|0 incidents/);
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'notice_sent', attempts: 2 });
    expect(lines.some(l => l.startsWith('error: [digest] 2026-12-10: digest unavailable (attempt 2/2)'))).toBe(true);
  });

  test('a failed read never becomes a digest; DIGEST_ON_FAILURE=skip sends nothing', async () => {
    const store = await storeOpen();
    const a = lane(store, { src: sources(rows, { broken: true }), cfg: config({ DIGEST_MAX_ATTEMPTS: '1', DIGEST_ON_FAILURE: 'skip' }) });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'gave_up', reason: expect.stringMatching(/without a data array.*DIGEST_ON_FAILURE=skip/) });
  });

  test('a refused send is retried, then given up', async () => {
    const store = await storeOpen();
    const refused = { ok: false, error: 'connect ECONNREFUSED', code: 'ESOCKET', originalCode: 'ECONNREFUSED', command: 'CONN' };
    const a = lane(store, { mailer: fakeMailer([refused, refused]), cfg: config({ DIGEST_MAX_ATTEMPTS: '2', DIGEST_RETRY_MIN: '5' }) });
    await a.l.runOnce();
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'failed', reason: expect.stringMatching(/ECONNREFUSED/) });
    a.setNow(NOW + 6 * 60_000);
    await a.l.runOnce();
    a.setNow(NOW + 12 * 60_000);
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(2);
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'gave_up', attempts: 2 });
  });

  test('a connection lost while the mail was in transit is never retried (it may have been delivered)', async () => {
    const store = await storeOpen();
    const a = lane(store, { mailer: fakeMailer([{ ok: false, error: 'Connection closed unexpectedly', code: 'ECONNECTION', command: 'DATA' }]) });
    await a.l.runOnce();
    a.setNow(NOW + H);
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'interrupted', reason: expect.stringMatching(/may already have it/) });
    // a refusal with a reply code after DATA is certain: retried
    const other = await storeOpen();
    const b = lane(other, { mailer: fakeMailer([{ ok: false, error: '554 rejected', code: 'EMESSAGE', command: 'DATA', responseCode: 554 }]) });
    await b.l.runOnce();
    expect(await other.getDay('2026-12-10')).toMatchObject({ state: 'failed' });
  });

  test('relay refusing some recipients: the accepted count is recorded, nobody gets a second copy', async () => {
    const store = await storeOpen();
    const a = lane(store, { mailer: fakeMailer([{ ok: true, accepted: ['soc-team@example.com'], rejected: ['lead@example.com'] }]) });
    await a.l.runOnce();
    a.setNow(NOW + H);
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'sent', recipients: 1, reason: '1 recipient(s) refused by the relay' });
  });

  test('a late DIGEST_TIME whose window crosses midnight is still sent after 00:00, for the previous day', async () => {
    const store = await storeOpen();
    const cfg = config({ DIGEST_TIME: '23:30', DIGEST_CATCH_UP_HOURS: '2' });
    const a = lane(store, { now: Date.parse('2026-12-10T23:15:00Z'), cfg }); // 00:15 on the 11th in Amsterdam
    await a.l.runOnce();
    expect(a.mailer.send).toHaveBeenCalledTimes(1);
    expect(a.mailer.sent[0].subject).toMatch(/^SOC digest 2026-12-10:/);
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'sent' });
    expect(await store.getDay('2026-12-11')).toBeNull();
  });

  test('a crash while sending: interrupted, never sent again; a crash before sending: retried', async () => {
    const store = await storeOpen();
    // a process claimed the day and marked it sending, then died
    expect(await store.claimDay('2026-12-10', 'dead', new Date(NOW).toISOString(), new Date(NOW + 60_000).toISOString(), 3)).toBe(true);
    expect(await store.markSending('2026-12-10', 'dead', new Date(NOW).toISOString(), new Date(NOW + 60_000).toISOString())).toBe(true);
    const a = lane(store, { now: NOW + 2 * 60_000 });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    expect(await store.getDay('2026-12-10')).toMatchObject({ state: 'interrupted' });

    const other = await storeOpen();
    expect(await other.claimDay('2026-12-10', 'dead', new Date(NOW).toISOString(), new Date(NOW + 60_000).toISOString(), 3)).toBe(true);
    const b = lane(other, { now: NOW + 30_000 });
    await b.l.runOnce(); // lease still held
    expect(b.mailer.send).not.toHaveBeenCalled();
    b.setNow(NOW + 2 * 60_000);
    await b.l.runOnce();
    expect(b.mailer.send).toHaveBeenCalledTimes(1);
    expect(await other.getDay('2026-12-10')).toMatchObject({ state: 'sent', attempts: 2 });
  });

  test('off: no daily mail; status reports the stored state', async () => {
    const store = await storeOpen();
    const a = lane(store, { cfg: readDigestConfig({ DIGEST_RECIPIENTS: RECIPIENTS }) });
    await a.l.runOnce();
    expect(a.mailer.send).not.toHaveBeenCalled();
    const st = await digestStatus(store, readDigestConfig({ DIGEST_RECIPIENTS: RECIPIENTS }), true, NOW);
    expect(st).toMatchObject({ enabled: false, recipients: 2, lane: { active: true }, nextAt: null, today: null });
    expect(JSON.stringify(st)).not.toMatch(/@example\.com/);
  });

  test('daySchedule: due and window in UTC from the Amsterdam day', () => {
    const s = daySchedule(NOW, config());
    expect(s.day).toBe('2026-12-10');
    expect(new Date(s.dueAt).toISOString()).toBe('2026-12-10T06:30:00.000Z');
    expect(new Date(s.windowEnd).toISOString()).toBe('2026-12-10T12:30:00.000Z');
  });
});

// ------------------------------------------------------------------ routes

describe('/dashboard/api/digest', () => {
  const env = { ...process.env };
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { process.env = env; });
  const ADMIN = { 'X-Authentik-Username': 'digest-admin', 'X-Authentik-Groups': 'edr-users|edr-admins' };
  const USER = { 'X-Authentik-Username': 'plain-user', 'X-Authentik-Groups': 'edr-users' };

  async function setup(cfg = config()) {
    const store = await storeOpen();
    const app = express();
    app.use('/dashboard/api/digest', createDigestRouter({ store, config: cfg, mailConfigured: () => true, now: () => NOW }));
    const mailer = fakeMailer();
    const l = new DigestLane({ store, mailer, config: cfg, console: sessionOk, sources: () => sources([incident()]), now: () => NOW - 2 * H });
    return { app, store, mailer, l };
  }

  test('admins only', async () => {
    const { app } = await setup();
    expect((await request(app).get('/dashboard/api/digest').set(USER)).status).toBe(403);
    expect((await request(app).post('/dashboard/api/digest/run').set(USER).send({ mode: 'preview' })).status).toBe(403);
    const ok = await request(app).get('/dashboard/api/digest').set(ADMIN);
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ enabled: true, time: '07:30', timeZone: 'Europe/Amsterdam', recipients: 2 });
  });

  test('preview: stored request, built by the lane, HTML served with its own policy; nothing sent', async () => {
    const { app, l, mailer } = await setup();
    const r = await request(app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'preview' });
    expect(r.status).toBe(202);
    const id = r.body.request.id;
    expect((await request(app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'send' })).body.code).toBe('busy');
    await l.runOnce(); // before 07:30 for the lane: only the request runs
    expect(mailer.send).not.toHaveBeenCalled();
    const done = await request(app).get(`/dashboard/api/digest/requests/${id}`).set(ADMIN);
    expect(done.body.request).toMatchObject({ state: 'done', mode: 'preview', hasHtml: true, subject: expect.stringMatching(/^Preview: SOC digest/) });
    expect(done.body.request.html).toBeUndefined();
    const html = await request(app).get(`/dashboard/api/digest/requests/${id}/preview.html`).set(ADMIN);
    expect(html.status).toBe(200);
    expect(html.headers['content-security-policy']).toBe(PREVIEW_CSP);
    expect(html.text).toContain('SOC digest for');
  });

  test('send now goes to DIGEST_RECIPIENTS only; refused without recipients; limited per hour', async () => {
    const { app, l, mailer } = await setup();
    const r = await request(app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'send', to: 'attacker@example.net' });
    expect(r.status).toBe(202);
    await l.runOnce();
    expect(mailer.sent.map(m => m.to)).toEqual(['soc-team@example.com, lead@example.com']);
    for (let i = 0; i < 2; i++) {
      await request(app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'send' });
      await l.runOnce();
    }
    const limited = await request(app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'send' });
    expect(limited.status).toBe(429);
    const none = await setup(readDigestConfig({}));
    expect((await request(none.app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'send' })).body.code).toBe('no_recipients');
    expect((await request(none.app).post('/dashboard/api/digest/run').set(ADMIN).send({ mode: 'nope' })).status).toBe(400);
    expect(lines.some(l => l.startsWith('warn: [digest] send request by digest-admin refused (no_recipients)'))).toBe(true);
  });

  test('a request nobody runs expires instead of running late; the send limit holds in the database', async () => {
    const store = await storeOpen();
    const old = await store.createRequest('send', 'digest-admin', new Date(NOW - 20 * 60_000).toISOString());
    const mailer = fakeMailer();
    // the daily mail off: only the requests run
    const l2 = new DigestLane({ store, mailer, config: readDigestConfig({ DIGEST_RECIPIENTS: RECIPIENTS }), console: sessionOk, sources: () => sources([]), now: () => NOW });
    await l2.runOnce();
    expect(mailer.send).not.toHaveBeenCalled();
    expect(await store.getRequest(old!.id)).toMatchObject({ state: 'failed', error: expect.stringMatching(/^expired/) });
    const since = new Date(NOW - H).toISOString();
    for (let i = 0; i < 2; i++) {
      const r = await store.createRequest('send', 'digest-admin', new Date(NOW).toISOString(), { max: 1, sinceIso: since });
      if (i === 0) { expect(r).not.toBeNull(); await l2.runOnce(); } else expect(r).toBeNull();
    }
    expect(mailer.send).toHaveBeenCalledTimes(1);
  });

  test('a preview without a console session fails with the reason', async () => {
    const store = await storeOpen();
    const mailer = fakeMailer();
    const l = new DigestLane({ store, mailer, config: config(), console: noSession, sources: () => sources([]), now: () => NOW - 2 * H });
    const req = await store.createRequest('preview', 'digest-admin', new Date(NOW).toISOString());
    await l.runOnce();
    expect(await store.getRequest(req!.id)).toMatchObject({ state: 'failed', error: expect.stringMatching(/no console session: console logins are blocked/) });
  });

  test('the Status page path is a dashboard view', () => {
    expect(PAGE_ROUTE.test('/dashboard/status/digest')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/status/digestx')).toBe(false);
  });
});
