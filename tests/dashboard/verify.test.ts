/**
 * Verification report (src/dashboard/verify.ts, GET /dashboard/api/verify): status rules, facts per area from
 * seeded stores, the privacy guarantee (invented personal data in every store never reaches either format), the admin
 * gate, the text format's key lines, and that the route never touches the console (no session probe, no login).
 * Invented data only.
 */
import express from 'express';
import request from 'supertest';
import { registerDashboard } from '../../src/dashboard/index';
import type { FileQueuePort } from '../../src/dashboard/queue-port';
import { ActivityStore } from '../../src/dashboard/activity-store';
import { ActivitySync, activityLaneStatus, isAccessRefused } from '../../src/dashboard/activity-sync';
import { DashboardStore } from '../../src/dashboard/store';
import { Redactor } from '../../src/diagnostics/redact';
import {
  FAIL_STREAK, LANE_GRACE_MS, Scrubber, buildVerifyReport, formatVerifyText, laneStatus, verdictOf, type VerifySources,
} from '../../src/dashboard/verify';
import { DAY, FakeActivity, ZONE, rec, sessionRecords } from './activity-fixtures';
import { makeLog } from '../errorlog/helpers';

const NOW = Date.parse('2026-11-18T10:00:00Z');
const MIN = 60_000;
const ADMIN = { 'X-Authentik-Username': 'verify-admin-zq', 'X-Authentik-Groups': 'edr-users|edr-admins', 'X-Authentik-Email': 'verify-admin-zq@example.org' };
const USER = { 'X-Authentik-Username': 'plain-user-zq', 'X-Authentik-Groups': 'edr-users' };
const port: FileQueuePort = { submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null };

/** Every personal value seeded below: none may appear in the report. */
const PERSONAL = [
  'alice.admin', 'alice.admin@example.com', '10.0.0.1', 'bob.ops', '10.0.0.2', 'LAB-0001', 'LAB-0002', 'shell-user', 'whoami',
  'Quentin Quarterly', 'Quentin', 'Quarterly', 'qq-requester', 'qq@example.org', 'WKS-ZETA-17', 'zeta-host.corp.example.com',
  'C:\\Users\\zetauser\\secret-plan.docx', 'zetauser', 'secret-plan', '192.168.77.5', 'hunter2-SECRET-pw', 'verify-admin-zq',
  'SRV-OMEGA-9', 'omega-op',
];

function expectClean(out: string): void {
  const lc = out.toLowerCase();
  for (const p of PERSONAL) expect([p, lc.includes(p.toLowerCase())]).toEqual([p, false]);
}

function baseSources(over: Partial<VerifySources> = {}): VerifySources {
  return {
    now: () => NOW, startedAt: new Date(NOW - 60 * MIN), env: { NODE_ENV: 'test' },
    build: () => ({ version: '1.2.3', gitSha: 'abcdef1234567', gitShort: 'abcdef1', buildDate: '2026-11-18T08:00:00Z', imageTag: 'main-abcdef1', nodeVersion: 'v26.0.0' }),
    console: {
      baseUrl: 'https://console.invalid', isConfigured: () => true, loginBlock: () => null, lastAuthAt: () => new Date(NOW - 59 * MIN),
      bootLogin: () => ({ at: new Date(NOW - 59 * MIN).toISOString(), ok: true, error: null, trigger: 'boot', backgroundStarted: true }),
    },
    remoteShell: () => ({ checked: true, ok: true, enforced: true, reason: 'ok', checkedAt: new Date(NOW - MIN).toISOString() }),
    ...over,
  };
}

const byId = (r: { checks: Array<{ id: string }> }, id: string) => r.checks.find(c => c.id === id) as { id: string; status: string; summary: string; facts: Record<string, unknown>; hint: string | null };

describe('status rules', () => {
  const base = { enabled: true, lastOkAt: null, consecutiveFailures: 0, lastError: null, intervalMs: 5 * MIN, sinceMs: NOW - MIN, now: NOW, consoleReady: true };
  it('off / pending inside the first interval / fail after it / warn on a failure / fail on a streak', () => {
    expect(laneStatus({ ...base, enabled: false }).status).toBe('off');
    expect(laneStatus(base).status).toBe('pending');
    expect(laneStatus({ ...base, sinceMs: NOW - 5 * MIN - LANE_GRACE_MS - 1000 }).status).toBe('fail');
    expect(laneStatus({ ...base, consoleReady: false, sinceMs: NOW - DAY }).status).toBe('pending');
    expect(laneStatus({ ...base, lastOkAt: new Date(NOW).toISOString() }).status).toBe('ok');
    expect(laneStatus({ ...base, lastOkAt: new Date(NOW).toISOString(), consecutiveFailures: 1 }).status).toBe('warn');
    expect(laneStatus({ ...base, lastOkAt: new Date(NOW).toISOString(), consecutiveFailures: FAIL_STREAK }).status).toBe('fail');
  });
  it('verdict is the worst status; off never counts', () => {
    expect(verdictOf([{ status: 'ok' }, { status: 'off' }])).toBe('ok');
    expect(verdictOf([{ status: 'ok' }, { status: 'pending' }])).toBe('pending');
    expect(verdictOf([{ status: 'pending' }, { status: 'warn' }])).toBe('warn');
    expect(verdictOf([{ status: 'warn' }, { status: 'fail' }])).toBe('fail');
  });
  it('recognises a refused access in the stored lane error', () => {
    expect(isAccessRefused('RPC exception: You do not have permission to access this resource')).toBe(true);
    expect(isAccessRefused('Access denied')).toBe(true);
    expect(isAccessRefused('connect ECONNREFUSED')).toBe(false);
    expect(isAccessRefused(null)).toBe(false);
  });
});

describe('Scrubber', () => {
  const s = new Scrubber(new Redactor(['hunter2-SECRET-pw']), ['Quentin Quarterly', 'qq-requester', 'WKS-ZETA-17', 'C:\\Users\\zetauser\\secret-plan.docx', 'CORP\\omega-op']);
  it('removes secrets, known values, addresses, paths, host names and quoted text', () => {
    const out = s.text('login as qq-requester with hunter2-SECRET-pw failed for Quentin Quarterly on WKS-ZETA-17 (192.168.77.5, zeta-host.corp.example.com) path C:\\Users\\zetauser\\secret-plan.docx /home/zetauser/x.txt mail qq@example.org "Quentin" omega-op see https://h.example.invalid/x');
    expectClean(out);
    expect(out).toContain('<ip>');
    expect(out).toContain('<path>');
    expect(out).toContain('<email>');
    expect(out).toContain('<url>');
  });
  it('a stopword only counts when it is the whole token after by / user / owner / from', () => {
    const bare = new Scrubber();
    for (const [input, leak] of [
      ['done by a.peeters', 'a.peeters'], ['user an-smith failed', 'an-smith'], ['owner to.x', 'to.x'], ['from in_ops', 'in_ops'],
      ['By A.Peeters', 'A.Peeters'], ['USER AN-SMITH', 'AN-SMITH'], ['Owner TO.X', 'TO.X'], ['FROM IN_OPS', 'IN_OPS'],
      ['requested by on:call', 'call'], ['username=a', 'username=a'], ['user: in.ops', 'in.ops'],
    ]) {
      const out = bare.text(input);
      expect([input, out.includes(leak)]).toEqual([input, false]);
    }
    expect(bare.text('Invalid username or password')).toBe('Invalid username or password');
    expect(bare.text('read from the console')).toBe('read from the console');
    // a known value with a separator in it is replaced whole
    expect(new Scrubber(new Redactor(), ['ops:team-zq']).known('queue owned by ops:team-zq')).toBe('queue owned by <name>');
  });

  it('a tag name with a report word in it does not garble the tags summary', () => {
    // identityValues() includes the console's tag names; "Unused tag" used to turn every "tag" of the report into <name>
    const tags = new Scrubber(new Redactor(), ['Unused tag', 'Tags of operations', 'Finance', 'tag', 'tag.example.test']);
    expect(tags.known('11 tag(s) of 100 allowed, 298 host(s) tagged, catalogue read 4 min ago')).toBe('11 tag(s) of 100 allowed, 298 host(s) tagged, catalogue read 4 min ago');
    expect(tags.known('tag writes enabled, 0 operation(s)')).toBe('tag writes enabled, 0 operation(s)');
    // the tag names themselves are still scrubbed
    expect(tags.known('tagged Unused tag and Finance')).toBe('tagged <name> and <name>');
    expect(tags.known('unused')).toBe('<name>');
    // only the report's own phrases are kept: the same word elsewhere (a host named "tag") is still scrubbed
    expect(tags.known('Connection failed (tag)')).toBe('Connection failed (<name>)');
    expect(tags.text('Connection to tag.example.test failed')).not.toMatch(/\btag\b/);
  });

  it('keeps the report words a path or a display name share with it', () => {
    expect(s.known('data queue users windows desktop')).toBe('data queue users windows desktop');
    expect(s.known('Desktop of zetauser')).toBe('Desktop of <name>');
  });
});

describe('buildVerifyReport areas', () => {
  it('build check shows the release version (commit count) and the -dev fallback, nothing else', async () => {
    const b = { gitSha: 'f0ebd60123456', gitShort: 'f0ebd60', buildDate: '2026-11-18T14:37:10+01:00', imageTag: 'main', nodeVersion: 'v26.13.1' };
    const rel = byId(await buildVerifyReport(baseSources({ build: () => ({ ...b, version: '1.0.412' }) })), 'build');
    expect(rel).toMatchObject({ status: 'ok', facts: { version: '1.0.412', gitSha: 'f0ebd60', imageTag: 'main' } });
    expect(rel.summary).toContain('bdhelper 1.0.412 git f0ebd60 image main');
    const dev = byId(await buildVerifyReport(baseSources({ build: () => ({ ...b, gitSha: null, gitShort: null, imageTag: null, version: '1.0.0-dev' }) })), 'build');
    expect(dev).toMatchObject({ status: 'warn', facts: { version: '1.0.0-dev', gitSha: null } });
    const odd = byId(await buildVerifyReport(baseSources({ build: () => ({ ...b, version: '1.0.0 <script>' }) })), 'build');
    expect(odd.facts.version).toBe('unexpected value');
  });

  it('a healthy process: ok checks with the build, console and lane facts', async () => {
    const r = await buildVerifyReport(baseSources({
      quarantine: async () => ({ enabled: true, intervalSec: 300, active: true, running: false, lastOkAt: new Date(NOW - 2 * MIN).toISOString(), nextRunAt: null, consecutiveFailures: 0, records: 12, truncated: false, consoleTotal: 12 }),
      storage: async () => ({ usedBytes: 1024 ** 2, quotaBytes: 2 * 1024 ** 3, percent: 0.1, retentionDays: 31, jobsWithContent: 1, oldestContentAt: null, evictedCount: { quota: 0, retention: 0, manual: 0 }, lastSweepAt: new Date(NOW).toISOString() }),
    }));
    expect(byId(r, 'build')).toMatchObject({ status: 'ok', facts: { gitSha: 'abcdef1', imageTag: 'main-abcdef1', uptime: '60 min' } });
    expect(byId(r, 'console')).toMatchObject({ status: 'ok', facts: { consoleHost: 'configured', bootLogin: 'ok', loginMode: 'encrypted' } });
    expect(byId(r, 'remote-shell').status).toBe('ok');
    expect(byId(r, 'quarantine')).toMatchObject({ status: 'ok', facts: { records: 12, truncated: false } });
    expect(byId(r, 'storage')).toMatchObject({ status: 'ok', facts: { retentionDays: 31, quota: '2.0 GiB' } });
    expect(byId(r, 'activity').status).toBe('off');
    expect(byId(r, 'mail').status).toBe('off');
    expect(JSON.stringify(r)).not.toContain('console.invalid');
  });

  it('console: blocked, held back by the restart guard, boot pending, not recorded long after start', async () => {
    const at = new Date(NOW - 50 * MIN).toISOString();
    const con = (over: Record<string, unknown>) => baseSources({ console: { isConfigured: () => true, loginBlock: () => null, ...over } as VerifySources['console'] });
    expect(byId(await buildVerifyReport(con({ loginBlock: () => ({ since: new Date(NOW), reason: 'rejected' }) })), 'console').status).toBe('fail');
    const guard = byId(await buildVerifyReport(con({ bootLogin: () => ({ at, ok: false, error: 'skipped', trigger: 'boot', skipped: true, backgroundStarted: false, consecutiveRejects: { count: 3, since: at, max: 3 } }) })), 'console');
    expect(guard).toMatchObject({ status: 'fail', facts: { bootLogin: 'held back', restartGuard: '3/3' } });
    expect(byId(await buildVerifyReport(con({ bootLogin: () => ({ at, ok: false, error: null, trigger: 'boot', pending: true, backgroundStarted: false }) })), 'console').status).toBe('pending');
    expect(byId(await buildVerifyReport(con({ bootLogin: () => null })), 'console').status).toBe('fail');
    const fresh = baseSources({ startedAt: new Date(NOW - MIN), console: { isConfigured: () => true, bootLogin: () => null } });
    expect(byId(await buildVerifyReport(fresh), 'console').status).toBe('pending');
    expect(byId(await buildVerifyReport(con({ isConfigured: () => false })), 'console').status).toBe('fail');
  });

  it('inventory and the presence-history move', async () => {
    const inv = (ph: Record<string, unknown>, ep: Record<string, unknown> = { lastOkAt: new Date(NOW - 5 * MIN).toISOString(), consecutiveFailures: 0 }) => baseSources({
      inventory: async () => ({ enabled: true, source: 'console', stale: false, counts: { total: 40, online: 30, withDetails: 30, detailsCoveragePct: 75 }, lanes: { endpoints: ep, details: {}, presence: { enabled: true } }, presenceHistory: ph, config: { refreshMin: 60 } }),
    });
    let r = await buildVerifyReport(inv({ dbPath: ':memory:', available: true, migration: 'done', migrated: { at: 'x', buckets: 7, transitions: 3, ms: 12 }, counts: { hosts: 2, buckets: 9, transitions: 4 } }));
    expect(byId(r, 'inventory')).toMatchObject({ status: 'ok', facts: { hosts: 40, detailsCoveragePct: 75 } });
    expect(byId(r, 'presence-history')).toMatchObject({ status: 'ok', facts: { migration: 'done', migratedBuckets: 7, buckets: 9 } });
    r = await buildVerifyReport(inv({ available: true, migration: 'pending' }));
    expect(byId(r, 'presence-history').status).toBe('pending');
    r = await buildVerifyReport(inv({ available: true, migration: 'failed', migrationError: 'disk full' }));
    expect(byId(r, 'presence-history').status).toBe('fail');
    r = await buildVerifyReport(inv({ available: true, migration: 'none' }, { lastOkAt: null, consecutiveFailures: 0 }));
    expect(byId(r, 'inventory').status).toBe('pending'); // inside the first interval after the boot login
  });

  it('tag sync: counts only; off, pending, failing, rows without the tag field', async () => {
    const inv = (tags: Record<string, unknown>, lane: Record<string, unknown> = { consecutiveFailures: 0 }) => baseSources({
      inventory: async () => ({ enabled: true, source: 'console', stale: false, counts: { total: 40 }, config: { refreshMin: 60 },
        lanes: { endpoints: { lastOkAt: new Date(NOW - 5 * MIN).toISOString(), consecutiveFailures: 0 }, details: {}, presence: {}, tags: lane }, tags }),
    });
    const base = { enabled: true, catalogue: 42, hostsTagged: 30, assignments: 75, unknownIds: 1, maxAllowed: 100, byType: { 0: 23, 1: 19 }, lastRefreshAt: new Date(NOW - 5 * MIN).toISOString(), lastError: null, sweepRowsWithoutTagField: 0 };
    let r = await buildVerifyReport(inv(base));
    expect(byId(r, 'tags')).toMatchObject({ status: 'ok', facts: { catalogue: 42, hostsTagged: 30, assignments: 75, maxAllowed: 100 } });
    expect(byId(r, 'tags').summary).toMatch(/^42 tag\(s\) of 100 allowed, 30 host\(s\) tagged/);
    r = await buildVerifyReport(inv({ ...base, enabled: false }));
    expect(byId(r, 'tags').status).toBe('off');
    r = await buildVerifyReport(inv({ ...base, lastRefreshAt: null }));
    expect(byId(r, 'tags').status).toBe('pending');
    r = await buildVerifyReport(inv({ ...base, lastError: 'GzTags.readRecords timed out' }, { consecutiveFailures: 2 }));
    expect(byId(r, 'tags').status).toBe('warn');
    r = await buildVerifyReport(inv({ ...base, sweepRowsWithoutTagField: 3 }));
    expect(byId(r, 'tags').status).toBe('warn');
  });

  it('quarantine: never succeeded after its grace = fail, truncated = warn, failures = warn', async () => {
    const q = (over: Record<string, unknown>) => baseSources({ quarantine: async () => ({ enabled: true, intervalSec: 300, active: true, consecutiveFailures: 0, lastOkAt: new Date(NOW).toISOString(), ...over }) });
    expect(byId(await buildVerifyReport(q({ lastOkAt: null })), 'quarantine').status).toBe('fail');
    expect(byId(await buildVerifyReport(q({ truncated: true, consoleTotal: 900, records: 500 })), 'quarantine').status).toBe('warn');
    expect(byId(await buildVerifyReport(q({ consecutiveFailures: 1, lastError: 'timeout' })), 'quarantine').status).toBe('warn');
    expect(byId(await buildVerifyReport(q({ enabled: false })), 'quarantine').status).toBe('off');
  });

  it('activity: the lane facts come from activity.db (windows halved, page size, backfill, session logs, refused access)', async () => {
    const store = new ActivityStore(':memory:');
    await store.ready;
    try {
      const c = new FakeActivity();
      for (let i = 0; i < 60; i++) c.records.push(rec(NOW - 2 * DAY + i * 30 * MIN));
      c.limit = 40; // every day window is halved
      const s = new ActivitySync(store, c, { intervalSec: 300, backfillDays: 3, retentionDays: 365, sessionLogs: true, maxPages: 50, pageSize: 25, zone: ZONE, now: () => NOW, log: () => undefined, error: () => undefined });
      expect(await s.runOnce()).toMatchObject({ ok: true });
      await store.tickLane(new Date(NOW).toISOString()); // the scheduler ticked (runOnce alone does not)
      const st = await activityLaneStatus(store, 300, true, NOW);
      expect(st.windows).toMatchObject({ pageSize: 25 });
      expect(st.windows!.halvedTotal).toBeGreaterThan(0);
      let r = await buildVerifyReport(baseSources({ activity: () => activityLaneStatus(store, 300, true, NOW) }));
      expect(byId(r, 'activity')).toMatchObject({ status: 'ok', facts: { records: 60, pageSize: 25, backfillDone: true, consoleRefusedAccess: false } });
      expect(byId(r, 'activity').facts.windowsHalvedTotal).toBeGreaterThan(0);
      await store.patchLane(null, { lastError: 'RPC exception: You do not have permission to read the user activity', consecutiveFailures: 1 });
      r = await buildVerifyReport(baseSources({ activity: () => activityLaneStatus(store, 300, true, NOW) }));
      expect(byId(r, 'activity')).toMatchObject({ status: 'fail', facts: { consoleRefusedAccess: true } });
    } finally {
      await store.close();
    }
  });

  it('activity: ok (not pending) while the full-history read still runs, once the regular backfill is done', async () => {
    const store = new ActivityStore(':memory:');
    await store.ready;
    try {
      const c = new FakeActivity();
      for (let i = 0; i < 20; i++) c.records.push(rec(NOW - i * DAY));
      for (const d of [60, 200, 400]) c.records.push(rec(NOW - d * DAY));
      const s = new ActivitySync(store, c, { intervalSec: 300, backfillDays: 30, sessionLogs: false, zone: ZONE, fullHistory: true, historyFloor: null, historyPages: 1, now: () => NOW, log: () => undefined, error: () => undefined });
      await s.runOnce();
      await s.runOnce();
      await store.tickLane(new Date(NOW).toISOString());
      const st = await activityLaneStatus(store, 300, false, NOW);
      expect(st.history!.state).toBe('running');
      const r = await buildVerifyReport(baseSources({ activity: () => activityLaneStatus(store, 300, false, NOW) }));
      expect(byId(r, 'activity')).toMatchObject({ status: 'ok', facts: { backfillDone: true, fullHistory: { state: 'running' } } });
      expect(byId(r, 'activity').summary).toMatch(/full history reading/);
    } finally {
      await store.close();
    }
  });

  it('queue, storage, error log, mail and logs', async () => {
    const log = await makeLog();
    try {
      log.recorder.record({ source: 'job', severity: 'error', kind: 'path_missing', message: 'missing file' });
      await log.recorder.flush();
      const r = await buildVerifyReport(baseSources({
        startedAt: new Date(NOW - DAY * 2),
        queue: {
          getStats: async () => ({ pendingJobs: 3, processingJobs: 0, completedJobs: 5, storedInConsoleJobs: 0, failedJobs: 1, expiredJobs: 0, cancelledJobs: 0 }),
          getWorkerState: () => ({ running: false, lastCycleAt: null, nextCycleAt: null }),
          getActivity: async () => ({ oldestPendingAt: new Date(NOW - 2 * DAY).toISOString(), nextAttemptAt: null, oldestProcessingClaimAt: null, lastCompletedAt: null, lastFailedAt: null, recentErrors: [{ status: 'failed', error: 'Device is offline 3', at: null }, { status: 'failed', error: 'Device is offline 4', at: null }] }),
        },
        storage: async () => ({ usedBytes: 90, quotaBytes: 100, percent: 90, retentionDays: 31, jobsWithContent: 1, oldestContentAt: null, evictedCount: { quota: 0, retention: 0, manual: 0 }, lastSweepAt: null }),
        errorLog: () => log.store,
        mail: () => ({ enabled: true, enabledSetting: 'true', configured: true, host: 'relay.invalid', port: 25, secure: false, startTlsAuto: true, tlsInsecure: false, authentication: 'none', hasUser: false, domain: null, from: 'x <x@example.org>', baseUrl: 'https://b.invalid', bcc: false, warnings: [], lastSend: { at: new Date(NOW).toISOString(), ok: false, error: 'connect refused' } }),
        logs: () => [{ ts: new Date(NOW - MIN).toISOString(), level: 'error', msg: '[x] boom' }],
      }));
      expect(byId(r, 'queue')).toMatchObject({ status: 'fail', facts: { pending: 3, workerRunning: false } });
      expect((byId(r, 'queue').facts.recentFailureShapes as unknown[])[0]).toMatchObject({ shape: 'Device is offline N', count: 2 });
      expect(byId(r, 'storage').status).toBe('warn');
      expect(byId(r, 'errors')).toMatchObject({ status: 'warn', facts: { openGroups: 1 } });
      expect((byId(r, 'errors').facts.top as unknown[])[0]).toMatchObject({ source: 'job', kind: 'path_missing', count: 1 });
      expect(byId(r, 'mail')).toMatchObject({ status: 'warn', facts: { relay: 'configured', lastSendOk: false } });
      expect(JSON.stringify(byId(r, 'mail'))).not.toContain('relay.invalid');
      expect(byId(r, 'logs')).toMatchObject({ status: 'warn', facts: { errors: 1 } });
      expect(r.verdict).toBe('fail');
    } finally {
      await log.store.close();
    }
  });

  it('a source that throws is a note, never an exception', async () => {
    const r = await buildVerifyReport(baseSources({ quarantine: async () => { throw new Error('db gone'); } }));
    expect(byId(r, 'quarantine').status).toBe('fail');
    expect(byId(r, 'notes').facts.notes).toEqual([expect.stringContaining('db gone')]);
  });
});

describe('privacy', () => {
  it('no personal value of any store reaches the JSON or the text', async () => {
    const activity = new ActivityStore(':memory:');
    const dash = new DashboardStore(':memory:');
    const log = await makeLog();
    await Promise.all([activity.ready, dash.ready]);
    try {
      const c = new FakeActivity();
      c.records.push(...sessionRecords(1, NOW - 3 * 3_600_000, NOW - 2 * 3_600_000), ...sessionRecords(2, NOW - 90 * MIN, null, { userName: 'bob.ops', email: 'bob.ops@example.com', ip: '10.0.0.2', role: 'x' }));
      for (let i = 0; i < 5; i++) c.records.push(rec(NOW - i * 3_600_000));
      const s = new ActivitySync(activity, c, { intervalSec: 300, backfillDays: 1, retentionDays: 365, sessionLogs: true, zone: ZONE, now: () => NOW, log: () => undefined, error: () => undefined });
      await s.runOnce();
      await activity.patchLane(null, { lastError: 'readRecords failed for alice.admin from 10.0.0.1 on LAB-0001 (shell-user)', consecutiveFailures: 1 });
      const fr = await dash.createRequest({
        hostQuery: 'WKS-ZETA-17', hostname: 'WKS-ZETA-17', endpointId: 'e1', deviceOnlineAtSubmit: true, filePath: 'C:\\Users\\zetauser\\secret-plan.docx',
        reason: null, requestedByUsername: 'qq-requester', requestedByName: 'Quentin Quarterly', requestedByEmail: 'qq@example.org', status: 'queued', queueJobId: 'j1',
      } as Parameters<DashboardStore['createRequest']>[0]);
      await dash.addEvent(fr.id, 'created', 'qq-requester', {});
      log.recorder.record({ source: 'http', severity: 'error', kind: 'GET', message: 'Request by qq-requester for WKS-ZETA-17 C:\\Users\\zetauser\\secret-plan.docx failed (192.168.77.5)' });
      log.recorder.record({ source: 'login', severity: 'error', kind: 'rejected', message: 'Console login failed for "Quentin Quarterly" with hunter2-SECRET-pw' });
      await log.recorder.flush();
      const report = await buildVerifyReport(baseSources({
        redactor: () => new Redactor(['hunter2-SECRET-pw']),
        identities: async () => [...await dash.identityValues(), ...await activity.identityValues(), 'SRV-OMEGA-9', 'CORP\\omega-op', 'verify-admin-zq'],
        console: {
          baseUrl: 'https://zeta-host.corp.example.com', isConfigured: () => true, loginBlock: () => ({ since: new Date(NOW), reason: 'qq@example.org rejected with hunter2-SECRET-pw' }),
          bootLogin: () => ({ at: new Date(NOW - 59 * MIN).toISOString(), ok: false, error: 'login of alice.admin@example.com from 192.168.77.5 failed', trigger: 'boot', backgroundStarted: false }),
        },
        remoteShell: () => ({ checked: true, ok: false, enforced: true, reason: 'connect-failed', error: 'ws to zeta-host.corp.example.com:443 (192.168.77.5) refused for omega-op' }),
        activity: () => activityLaneStatus(activity, 300, true, NOW),
        quarantine: async () => ({ enabled: true, intervalSec: 300, active: true, consecutiveFailures: 1, lastOkAt: new Date(NOW).toISOString(), lastError: 'record of SRV-OMEGA-9 by omega-op failed' }),
        inventory: async () => ({ enabled: true, source: 'console', stale: false, counts: { total: 1 }, lanes: { endpoints: { lastOkAt: null, lastError: 'entity SRV-OMEGA-9 (10.0.0.2) user CORP\\omega-op', consecutiveFailures: 4 }, details: {}, presence: {} }, sourceProblem: 'Public API zeta-host.corp.example.com unusable', config: {} }),
        queue: {
          getStats: async () => ({ pendingJobs: 1, processingJobs: 0, completedJobs: 0, storedInConsoleJobs: 0, failedJobs: 2, expiredJobs: 0, cancelledJobs: 0 }),
          getWorkerState: () => ({ running: true, lastCycleAt: null, nextCycleAt: null }),
          getActivity: async () => ({ oldestPendingAt: null, nextAttemptAt: null, oldestProcessingClaimAt: null, lastCompletedAt: null, lastFailedAt: null, recentErrors: [
            { status: 'failed', error: 'Path does not exist on endpoint: C:\\Users\\zetauser\\secret-plan.docx on WKS-ZETA-17', at: null },
            { status: 'failed', error: 'requested by qq-requester (qq@example.org) for SRV-OMEGA-9', at: null },
          ] }),
        },
        errorLog: () => log.store,
        mail: () => ({ enabled: true, enabledSetting: 'true', configured: true, host: 'zeta-host.corp.example.com', port: 25, secure: false, startTlsAuto: true, tlsInsecure: false, authentication: 'login', hasUser: true, domain: null, from: 'qq@example.org', baseUrl: null, bcc: true, warnings: [], lastSend: { at: new Date(NOW).toISOString(), ok: false, error: '550 qq@example.org unknown at zeta-host.corp.example.com' } }),
        logs: () => [
          { ts: new Date(NOW - MIN).toISOString(), level: 'warn', msg: '[mail] test mail by verify-admin-zq to qq@example.org: FAILED' },
          { ts: new Date(NOW - MIN).toISOString(), level: 'error', msg: '[queue] job for Quentin Quarterly on WKS-ZETA-17 failed: C:\\Users\\zetauser\\secret-plan.docx' },
          { ts: new Date(NOW - MIN).toISOString(), level: 'error', msg: '[shell] omega-op on SRV-OMEGA-9 typed a command' },
        ],
        env: { NODE_ENV: 'test', MAIL_ENABLED: 'true', INVENTORY_SOURCE: 'qq-requester', LOG_LEVEL: 'C:\\Users\\zetauser\\secret-plan.docx' },
      }));
      const json = JSON.stringify(report);
      const text = formatVerifyText(report);
      expectClean(json);
      expectClean(text);
      // the facts are still there, only the personal parts are gone
      expect(byId(report, 'activity').facts.records).toBeGreaterThan(0);
      expect(json).toContain('<name>');
      expect(text).toContain('[FAIL] console');
    } finally {
      await Promise.all([activity.close(), dash.close(), log.store.close()]);
    }
  });
});

describe('privacy of the configuration facts', () => {
  it('paths, settings, build values and source errors never show a personal value', async () => {
    const r = await buildVerifyReport(baseSources({
      env: {
        NODE_ENV: 'production', DATA_DIR: '/srv/zetauser/data', QUEUE_DB_PATH: '/home/zetauser/secret-plan/queue.db', ERROR_LOG_DB_PATH: '/srv/zetauser/data/errors.db',
        INVENTORY_SOURCE: 'zeta-host.corp.example.com', LOG_LEVEL: '192.168.77.5', PRESENCE_TIMEZONE: 'WKS-ZETA-17/x y', DASHBOARD_THEME: 'brick',
      },
      build: () => ({ version: '1.2.3', gitSha: null, gitShort: 'abcdef1', buildDate: 'built by qq-requester', imageTag: 'zeta-host.corp.example.com/img', nodeVersion: 'v26.0.0' }),
      identities: async () => { throw new Error('SQLITE_CANTOPEN /home/zetauser/secret-plan/dashboard.db on zeta-host.corp.example.com'); },
      inventory: async () => ({ enabled: false, presenceHistory: { dbPath: '/home/zetauser/presence.db', available: true, migration: 'none' } }),
    }));
    const json = JSON.stringify(r);
    expectClean(json);
    expectClean(formatVerifyText(r));
    const data = byId(r, 'data').facts as { dataDir: string; databases: Record<string, { file: string; insideDataDir: boolean }> };
    expect(data.dataDir).toBe('custom');
    expect(data.databases.queue).toMatchObject({ file: 'outside DATA_DIR (queue.db)', insideDataDir: false });
    expect(data.databases.errors.file).toBe('errors.db');
    expect(byId(r, 'presence-history').facts.database).toBe('outside DATA_DIR (presence.db)');
    expect((byId(r, 'config').facts.settings as Record<string, string>)).toMatchObject({ DATA_DIR: 'custom', INVENTORY_SOURCE: 'set', LOG_LEVEL: 'set', PRESENCE_TIMEZONE: 'set', DASHBOARD_THEME: 'brick', NODE_ENV: 'production' });
    expect(byId(r, 'build').facts).toMatchObject({ gitSha: 'abcdef1', imageTag: 'unexpected value', buildDate: 'unexpected value' });
    expect(byId(r, 'notes').facts.notes).toEqual([expect.stringContaining('SQLITE_CANTOPEN <path>')]);
  });
});

describe('GET /dashboard/api/verify', () => {
  const env = { ...process.env };
  beforeAll(() => { process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins'; });
  afterAll(() => { process.env = env; });

  async function setup() {
    const probeSession = jest.fn(async () => 'ok' as const);
    const resetLogin = jest.fn(async () => ({ ok: true, error: null }));
    const app = express();
    const quiet = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const h = registerDashboard(app, {
      port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false,
      status: {
        startedAt: new Date(Date.now() - 30 * MIN),
        console: {
          baseUrl: 'https://zeta-host.corp.example.com', isConfigured: () => true, loginBlock: () => null, probeSession, resetLogin, isAuthenticated: () => true,
          bootLogin: () => ({ at: new Date(Date.now() - 29 * MIN).toISOString(), ok: true, error: null, trigger: 'boot', backgroundStarted: true }),
        },
      },
    });
    quiet.mockRestore();
    await h.ready;
    await h.store.createRequest({
      hostQuery: 'WKS-ZETA-17', hostname: 'WKS-ZETA-17', endpointId: 'e1', deviceOnlineAtSubmit: true, filePath: 'C:\\Users\\zetauser\\secret-plan.docx',
      reason: null, requestedByUsername: 'qq-requester', requestedByName: 'Quentin Quarterly', requestedByEmail: 'qq@example.org', status: 'queued', queueJobId: 'j1',
    } as Parameters<DashboardStore['createRequest']>[0]);
    return { app, probeSession, resetLogin, stop: () => h.stop() };
  }

  it('is admin only, never touches the console, logs one [verify] line and returns both formats', async () => {
    const { app, probeSession, resetLogin, stop } = await setup();
    const lines: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.join(' ')); });
    try {
      expect((await request(app).get('/dashboard/api/verify').set(USER)).status).toBe(403);
      expect((await request(app).get('/dashboard/api/verify').set(ADMIN).set('Origin', 'https://evil.example')).status).toBe(403);
      expect((await request(app).get('/dashboard/api/verify?format=xml').set(ADMIN)).status).toBe(400);
      const j = await request(app).get('/dashboard/api/verify').set(ADMIN);
      expect(j.status).toBe(200);
      expect(j.headers['cache-control']).toBe('no-store');
      expect(j.body).toMatchObject({ format: 'bdhelper-verify', version: 1, verdict: expect.stringMatching(/^(ok|warn|fail|pending)$/) });
      expect(j.body.checks.map((c: { id: string }) => c.id)).toEqual(expect.arrayContaining(['build', 'data', 'console', 'remote-shell', 'queue', 'errors', 'mail', 'logs', 'config']));
      for (const c of j.body.checks) {
        expect(['ok', 'warn', 'fail', 'pending', 'off']).toContain(c.status);
        if (c.status !== 'ok' && c.status !== 'off') expect(typeof c.hint).toBe('string');
      }
      const t = await request(app).get('/dashboard/api/verify?format=text').set(ADMIN);
      expect(t.status).toBe(200);
      expect(t.headers['content-type']).toMatch(/^text\/plain/);
      const text = t.text;
      expect(text).toMatch(/^bdhelper verification report \d{4}-\d{2}-\d{2}T/);
      expect(text).toMatch(/\nverdict: (OK|WARN|FAIL|PENDING) \(ok \d+, warn \d+, fail \d+, pending \d+, off \d+\)\n/);
      expect(text).toMatch(/\n\[OK\] console: boot login ok/);
      expect(text).toMatch(/\n {2}consoleHost=configured /);
      expect(text).toContain('\nrecent warn/error lines (');
      expectClean(JSON.stringify(j.body));
      expectClean(text);
      expect(probeSession).not.toHaveBeenCalled();
      expect(resetLogin).not.toHaveBeenCalled();
      const verifyLines = lines.filter(l => l.startsWith('[verify] '));
      expect(verifyLines).toHaveLength(2);
      expect(verifyLines[0]).toMatch(/^\[verify\] verification report by verify-admin-zq: (OK|WARN|FAIL|PENDING) \(/);
    } finally {
      spy.mockRestore();
      await stop();
    }
  });
});
