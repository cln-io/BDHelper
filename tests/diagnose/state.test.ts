/** The "why is nothing moving" state report from fixture facts, the shape grouping and the log ring. */
import { buildStateReport, collectStateFacts, errorShape, groupShapes, type StateFacts } from '../../src/diagnose/state.js';
import { installConsoleRing, LogRing } from '../../src/diagnose/log-ring.js';

const NOW = Date.parse('2026-11-05T12:00:00Z');
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString();
const MIN = 60_000;

function facts(over: Partial<StateFacts> = {}): StateFacts {
  return {
    now: NOW,
    startedAt: iso(60 * MIN),
    console: { configured: true, missing: [], session: 'ok', sessionError: null, lastAuthAt: iso(10 * MIN), lastAuthError: null },
    queues: [{
      name: 'File retrieval',
      worker: { running: true, intervalMs: 30_000, cycleInProgress: false, lastCycleAt: iso(20_000), nextCycleAt: iso(-10_000) },
      stats: { pendingJobs: 0, processingJobs: 0, completedJobs: 3, failedJobs: 0, expiredJobs: 0 },
      activity: { oldestPendingAt: null, oldestProcessingClaimAt: null, lastCompletedAt: iso(5 * MIN), lastFailedAt: null, recentErrors: [] },
    }],
    inventory: {
      enabled: true, stale: false, lastSyncAt: iso(5 * MIN), counts: { total: 10 },
      lanes: { endpoints: { lastStartedAt: iso(6 * MIN), lastFinishedAt: iso(5 * MIN), lastOkAt: iso(5 * MIN), lastError: null, running: false, nextRunAt: null, consecutiveFailures: 0 } },
    },
    storage: { usedBytes: 10, quotaBytes: 100, percent: 10, retentionDays: 7, jobsWithContent: 1, oldestContentAt: null, evictedCount: { quota: 0, retention: 0, manual: 0 }, lastSweepAt: null },
    logs: [],
    notes: [],
    ...over,
  };
}

const codes = (f: StateFacts) => buildStateReport(f).findings.map(x => x.code);

describe('buildStateReport', () => {
  it('healthy facts: one ok finding, no likely cause, timeline newest first', () => {
    const r = buildStateReport(facts());
    expect(r.severity).toBe('ok');
    expect(r.findings.map(f => f.code)).toEqual(['all_clear']);
    expect(r.likelyCause).toBeNull();
    const ts = r.timeline.map(l => Date.parse(l.ts));
    expect([...ts].sort((a, b) => b - a)).toEqual(ts);
    expect(r.timeline.map(l => l.msg)).toEqual(expect.arrayContaining(['console login succeeded', 'File retrieval job completed', 'server started']));
  });

  it('boot gate: a failed boot login is the headline and idle workers / stale lane errors are not blamed', () => {
    const base = facts();
    const r = buildStateReport(facts({
      console: { ...base.console, session: 'none', lastAuthAt: null, lastAuthError: { at: iso(59 * MIN), message: 'Login failed: code 1' },
        bootLogin: { at: iso(59 * MIN), ok: false, error: 'RPC exception in SecurityManager.authenticate: code 1', trigger: 'boot', backgroundStarted: false } },
      queues: [{ ...base.queues[0], worker: { ...base.queues[0].worker!, running: false, lastCycleAt: null }, stats: { ...base.queues[0].stats!, pendingJobs: 2 } }],
      inventory: { ...base.inventory!, stale: true, lastSyncAt: null,
        lanes: { endpoints: { lastStartedAt: iso(3 * 60 * MIN), lastFinishedAt: iso(3 * 60 * MIN), lastOkAt: null, lastError: 'AuthenticationFailed', running: false, nextRunAt: null, consecutiveFailures: 1 } } },
    }));
    expect(r.likelyCause?.code).toBe('boot_login_failed');
    expect(r.headline).toMatch(/boot login failed/i);
    const by = Object.fromEntries(r.findings.map(f => [f.code, f]));
    expect(by.auth_failing).toBeUndefined();
    expect(by.file_retrieval_worker_idle.severity).toBe('info');
    expect(by.file_retrieval_worker_idle.title).toMatch(/boot gate/);
    expect(by.file_retrieval_worker_stopped).toBeUndefined();
    expect(by.inventory_endpoints_failing.severity).toBe('info');
    expect(by.inventory_endpoints_failing.title).toMatch(/stale/i);
    expect(by.inventory_endpoints_failing.detail).toMatch(/STALE/);
    expect(by.inventory_stale.remediation).toMatch(/boot login/);
    expect(r.timeline.map(l => l.msg)).toEqual(expect.arrayContaining([expect.stringMatching(/^boot login failed/)]));
  });

  it('a boot login still running is informational, not a failure', () => {
    const base = facts();
    const r = buildStateReport(facts({ console: { ...base.console, session: 'none', lastAuthAt: null, bootLogin: { at: iso(5_000), ok: false, error: null, trigger: 'boot', backgroundStarted: false, pending: true } } }));
    expect(r.findings.map(f => f.code)).toContain('boot_login_pending');
    expect(r.findings.map(f => f.code)).not.toContain('boot_login_failed');
    expect(r.severity).not.toBe('critical');
  });

  it('a login block is critical and points at Retry login', () => {
    const base = facts();
    const r = buildStateReport(facts({ console: { ...base.console, session: 'none', loginBlock: { since: iso(5 * MIN), reason: 'code 1 - Invalid user' }, lastAuthError: { at: iso(5 * MIN), message: 'code 1 - Invalid user' } } }));
    expect(r.likelyCause?.code).toBe('login_blocked');
    expect(r.likelyCause?.remediation).toMatch(/Retry login/);
    expect(r.findings.map(f => f.code)).not.toContain('auth_failing');
  });

  it('a lane error from this process is still a warning', () => {
    const base = facts();
    const r = buildStateReport(facts({ inventory: { ...base.inventory!, lanes: { endpoints: { ...base.inventory!.lanes.endpoints, lastFinishedAt: iso(2 * MIN), lastOkAt: iso(30 * MIN), lastError: 'ETIMEDOUT' } } } }));
    const f = r.findings.find(x => x.code === 'inventory_endpoints_failing');
    expect(f?.severity).toBe('warning');
    expect(f?.detail).not.toMatch(/STALE/);
  });

  it('failing login is the critical likely cause', () => {
    const r = buildStateReport(facts({ console: { configured: true, missing: [], session: 'none', sessionError: null, lastAuthAt: iso(60 * MIN), lastAuthError: { at: iso(MIN), message: 'RPC exception in SecurityManager.authenticate: code 1 - Invalid user 12345' } } }));
    expect(r.likelyCause).toMatchObject({ code: 'auth_failing' });
    expect(r.findings[0]).toMatchObject({ code: 'auth_failing', severity: 'critical', remediation: expect.stringMatching(/Check the running configuration/) });
    expect(r.findings[0].detail).toContain('code N - Invalid user N');
    expect(r.findings.map(f => f.code)).not.toContain('no_session');
  });

  it('an older auth error followed by a good login is not a finding', () => {
    expect(codes(facts({ console: { configured: true, missing: [], session: 'ok', sessionError: null, lastAuthAt: iso(MIN), lastAuthError: { at: iso(10 * MIN), message: 'x' } } }))).not.toContain('auth_failing');
  });

  it('stopped worker with pending jobs is critical; stalled worker is a warning', () => {
    const q = facts().queues[0];
    const stopped = buildStateReport(facts({ queues: [{ ...q, worker: { ...q.worker!, running: false }, stats: { ...q.stats!, pendingJobs: 4 } }] }));
    expect(stopped.findings[0]).toMatchObject({ code: 'file_retrieval_worker_stopped', severity: 'critical' });
    const stalled = codes(facts({ queues: [{ ...q, worker: { ...q.worker!, lastCycleAt: iso(30 * MIN) } }] }));
    expect(stalled).toContain('file_retrieval_worker_stalled');
  });

  it('pending backlog, stuck processing claim and recent job failures', () => {
    const q = facts().queues[0];
    const r = buildStateReport(facts({ queues: [{ ...q,
      stats: { ...q.stats!, pendingJobs: 2, processingJobs: 1 },
      activity: { oldestPendingAt: iso(30 * 60 * MIN), oldestProcessingClaimAt: iso(45 * MIN), lastCompletedAt: null, lastFailedAt: iso(10 * MIN),
        recentErrors: [{ status: 'failed', error: 'Host 5f3a9c0d1e2b3a4c5d6e7f80 offline after 3 attempts', at: iso(10 * MIN) }, { status: 'failed', error: 'Host 0f3a9c0d1e2b3a4c5d6e7f81 offline after 7 attempts', at: iso(20 * MIN) }] } }] }));
    const by = Object.fromEntries(r.findings.map(f => [f.code, f]));
    expect(by.file_retrieval_pending.severity).toBe('warning');
    expect(by.file_retrieval_job_stuck.severity).toBe('warning');
    expect(by.file_retrieval_jobs_failing.detail).toContain('2× Host <id> offline after N attempts');
  });

  it('stale inventory and a failing lane', () => {
    const r = buildStateReport(facts({ inventory: {
      enabled: true, stale: true, lastSyncAt: iso(5 * 60 * MIN), counts: { total: 10 },
      lanes: { endpoints: { lastStartedAt: iso(MIN), lastFinishedAt: iso(MIN), lastOkAt: iso(5 * 60 * MIN), lastError: 'page 3 exploded: ETIMEDOUT 10.1.2.3:443', running: false, nextRunAt: iso(-MIN), consecutiveFailures: 3 } },
    } }));
    const by = Object.fromEntries(r.findings.map(f => [f.code, f]));
    expect(by.inventory_stale.severity).toBe('warning');
    expect(by.inventory_endpoints_failing.detail).toMatch(/^3 failed run\(s\) in a row; last error: page N exploded: ETIMEDOUT <ip>/);
    expect(r.errorShapes.find(s => s.source === 'inventory.endpoints')?.shape).toBe('page N exploded: ETIMEDOUT <ip>');
  });

  it('storage over 95 % is critical, over 80 % a warning', () => {
    const sg = facts().storage!;
    expect(buildStateReport(facts({ storage: { ...sg, percent: 97 } })).findings[0]).toMatchObject({ code: 'storage_quota', severity: 'critical' });
    expect(buildStateReport(facts({ storage: { ...sg, percent: 85 } })).findings[0]).toMatchObject({ code: 'storage_quota', severity: 'warning' });
  });

  it('unconfigured console: critical, workers and inventory idle by design (info)', () => {
    const q = facts().queues[0];
    const r = buildStateReport(facts({ console: { configured: false, missing: ['BITDEFENDER_MFA_SEED'], session: null, sessionError: null, lastAuthAt: null, lastAuthError: null }, queues: [{ ...q, worker: { ...q.worker!, running: false } }] }));
    expect(r.likelyCause?.code).toBe('console_not_configured');
    const by = Object.fromEntries(r.findings.map(f => [f.code, f]));
    expect(by.file_retrieval_worker_idle.severity).toBe('info');
    expect(by.inventory_idle.severity).toBe('info');
  });

  it('unconfigured console with a Public API index: the inventory is NOT idle; a public-api source without a key is', () => {
    const unconfigured = { configured: false, missing: ['BITDEFENDER_MFA_SEED'], session: null, sessionError: null, lastAuthAt: null, lastAuthError: null };
    const inv = facts().inventory!;
    const api = buildStateReport(facts({ console: unconfigured, inventory: { ...inv, source: 'public-api', idle: false } }));
    const by = Object.fromEntries(api.findings.map(f => [f.code, f]));
    expect(by.inventory_idle).toBeUndefined();
    expect(by.console_not_configured.detail).toMatch(/still syncs from the Public API/);
    const noKey = buildStateReport(facts({ inventory: { ...inv, source: 'public-api', idle: true, sourceProblem: 'INVENTORY_SOURCE=public-api but BITDEFENDER_API_KEY is not set' } }));
    expect(noKey.findings.find(f => f.code === 'inventory_idle')).toMatchObject({ severity: 'warning', detail: expect.stringMatching(/BITDEFENDER_API_KEY is not set/) });
  });

  it('groups log errors by shape, newest recent errors first', () => {
    const logs = [
      { ts: iso(3 * MIN), level: 'error' as const, msg: '❌ [AUTH] Login failed: timeout after 30000 ms' },
      { ts: iso(2 * MIN), level: 'error' as const, msg: '❌ [AUTH] Login failed: timeout after 15000 ms' },
      { ts: iso(MIN), level: 'warn' as const, msg: 'something else' },
    ];
    const r = buildStateReport(facts({ logs }));
    expect(r.recentErrors[0].msg).toBe('something else');
    expect(r.errorShapes[0]).toMatchObject({ shape: '❌ [AUTH] Login failed: timeout after N ms', count: 2, source: 'log.error' });
    expect(r.findings.map(f => f.code)).toContain('recent_log_errors');
  });
});

describe('errorShape / groupShapes', () => {
  it('collapses uuids, timestamps, hex ids and numbers', () => {
    expect(errorShape('job 3f2b8c1e-1111-2222-3333-444455556666 at 2026-11-05T10:00:00.000Z on 64a1b2c3d4e5f60718293a4b code 42'))
      .toBe('job <uuid> at <time> on <id> code N');
    expect(groupShapes([{ msg: 'a 1', at: null, source: 's' }, { msg: 'a 2', at: 'x', source: 's' }])).toEqual([{ shape: 'a N', count: 2, lastSeen: 'x', source: 's' }]);
  });
});

describe('collectStateFacts', () => {
  it('never throws: a failing source becomes a note', async () => {
    const f = await collectStateFacts({
      now: () => NOW,
      console: { isConfigured: () => true, probe: async () => ({ session: 'ok' }) },
      inventory: async () => { throw new Error('db closed'); },
      queues: [{ name: 'File upload', queue: { getStats: async () => { throw new Error('nope'); }, getWorkerState: () => ({ running: true, lastCycleAt: null, nextCycleAt: null }) } }],
    });
    expect(f.inventory).toBeNull();
    expect(f.notes).toEqual(expect.arrayContaining(['inventory: db closed', 'File upload stats: nope']));
    expect(buildStateReport(f).findings.map(x => x.code)).toContain('source_unavailable');
  });
});

describe('LogRing', () => {
  it('keeps the last N lines, redacted and capped', () => {
    const ring = new LogRing(3, ['S3cr3tPassw0rd']);
    for (let i = 0; i < 5; i++) ring.push('warn', [`line ${i}`]);
    ring.push('error', ['login failed for S3cr3tPassw0rd ?csrfToken=abcdef123456', new Error('boom')]);
    const lines = ring.lines();
    expect(lines).toHaveLength(3);
    expect(lines[2].msg).not.toContain('S3cr3tPassw0rd');
    expect(lines[2].msg).not.toContain('abcdef123456');
    expect(lines[2].level).toBe('error');
  });

  it('hooks a console once and still prints', () => {
    const out: unknown[][] = [];
    const fake = { warn: (...a: unknown[]) => out.push(a), error: (...a: unknown[]) => out.push(a) } as unknown as Console;
    const ring = new LogRing(10, []);
    expect(installConsoleRing(ring, fake)).toBe(true);
    expect(installConsoleRing(ring, fake)).toBe(false);
    fake.warn('hello', 1);
    expect(out).toEqual([['hello', 1]]);
    expect(ring.lines()[0]).toMatchObject({ level: 'warn', msg: 'hello 1' });
  });
});
