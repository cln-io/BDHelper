/**
 * Health summary (computeHealth over status-payload fixtures), GET /dashboard/api/health,
 * `health` in GET /dashboard/api/status, and the "setup page stays unadvertised" guard.
 */
import fs from 'fs';
import path from 'path';
import express from 'express';
import request from 'supertest';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import { computeHealth, type HealthFacts } from '../../src/dashboard/status.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';

const NOW = Date.parse('2026-11-06T12:00:00Z');
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString();

/** Everything healthy: the shape of GET /dashboard/api/status blocks. */
function healthy(): HealthFacts {
  return {
    console: { baseUrl: 'console.example.com', configured: true, loginBlocked: null, bootLogin: { at: iso(60_000), ok: true, error: null, trigger: 'boot', backgroundStarted: true }, session: 'ok', sessionCheckedAt: iso(1000), lastAuthAt: iso(60_000) },
    remoteShell: { ok: true, checkedAt: iso(30_000), host: 'wbs.example.com', connectMs: 40, reason: 'ok', error: null, enforced: true },
    queue: { pending: 2, processing: 0, workerRunning: true, workerPaused: null, cycleInProgress: false, intervalMs: 30_000, lastCycleAt: iso(10_000), nextCycleAt: iso(-20_000) },
    storage: { percent: 12 },
    inventory: { enabled: true, idle: false, stale: false },
  };
}

function withF(over: (f: HealthFacts) => void): HealthFacts {
  const f = healthy();
  over(f);
  return f;
}

describe('computeHealth', () => {
  it('ok when every fact is fine, and with no sources at all', () => {
    expect(computeHealth(healthy(), NOW)).toEqual({ level: 'ok', reasons: [], items: [] });
    expect(computeHealth({}, NOW)).toMatchObject({ level: 'ok', reasons: [] });
  });

  it.each<[string, (f: HealthFacts) => void, RegExp]>([
    ['console not configured', f => { f.console!.configured = false; }, /^Console not configured/],
    ['login blocked', f => { f.console!.loginBlocked = { since: iso(5000), reason: 'credentials rejected' }; }, /^Console login blocked: credentials rejected/],
    ['boot login failed', f => { f.console!.bootLogin = { at: iso(5000), ok: false, error: 'wrong password', trigger: 'boot' }; }, /^Boot login failed: wrong password/],
    ['session probe error', f => { f.console!.error = 'connect ETIMEDOUT'; }, /^Console unreachable: connect ETIMEDOUT/],
    ['remote shell unavailable (enforced)', f => { f.remoteShell = { ok: false, error: 'Authentication failed (code 23)', enforced: true }; }, /^Remote shell unavailable, new file requests refused: Authentication failed/],
    ['worker not running with pending jobs', f => { f.queue!.workerRunning = false; }, /^Queue worker not running with 2 job\(s\) waiting/],
    ['storage >= 95 %', f => { f.storage = { percent: 95 }; }, /^Storage 95 % full/],
  ])('critical: %s', (_name, mutate, reason) => {
    const h = computeHealth(withF(mutate), NOW);
    expect(h.level).toBe('critical');
    expect(h.reasons).toHaveLength(1);
    expect(h.reasons[0]).toMatch(reason);
    expect(h.items[0].level).toBe('critical');
  });

  it.each<[string, (f: HealthFacts) => void, RegExp]>([
    ['session stuck at 2FA', f => { f.console!.session = 'pending2fa'; }, /^Console session waiting for 2FA/],
    ['remote shell not checked yet', f => { f.remoteShell = { checked: false, enforced: true }; }, /^Remote shell not checked yet/],
    ['remote shell unavailable (not enforced)', f => { f.remoteShell = { ok: false, error: 'x', enforced: false }; }, /not enforced/],
    ['inventory stale', f => { f.inventory = { enabled: true, idle: false, stale: true }; }, /^Hostname index stale/],
    ['storage >= 80 %', f => { f.storage = { percent: 80 }; }, /^Storage 80 % full/],
    ['worker tick overdue', f => { f.queue!.nextCycleAt = iso(5 * 60_000); }, /^Queue worker stalled: no tick since/],
    ['no new cycle for 30 min', f => { f.queue!.lastCycleAt = iso(31 * 60_000); f.queue!.cycleInProgress = true; }, /^Queue worker stalled: one cycle running since/],
  ])('warning: %s', (_name, mutate, reason) => {
    const h = computeHealth(withF(mutate), NOW);
    expect(h.level).toBe('warning');
    expect(h.reasons).toHaveLength(1);
    expect(h.reasons[0]).toMatch(reason);
  });

  it('does not flag what is expected right now', () => {
    // Boot login still running: neither "failed" nor "worker not running"
    expect(computeHealth(withF(f => { f.console!.bootLogin = { at: iso(1000), ok: false, error: null, trigger: 'boot', pending: true }; f.queue!.workerRunning = false; }), NOW).level).toBe('ok');
    // Worker stopped with nothing to do; paused workers are not "stalled"; idle index is not "stale"
    expect(computeHealth(withF(f => { f.queue!.workerRunning = false; f.queue!.pending = 0; f.queue!.processing = 0; }), NOW).level).toBe('ok');
    expect(computeHealth(withF(f => { f.queue!.workerPaused = 'remote shell'; f.queue!.nextCycleAt = iso(3_600_000); }), NOW).level).toBe('ok');
    expect(computeHealth(withF(f => { f.inventory = { enabled: true, idle: true, stale: true }; }), NOW).level).toBe('ok');
    expect(computeHealth(withF(f => { f.storage = { percent: 79.4 }; }), NOW).level).toBe('ok');
  });

  it('unconfigured console: one reason, not a cascade; critical sorted before warnings', () => {
    const un = computeHealth(withF(f => { f.console!.configured = false; f.console!.error = 'no client'; f.queue!.workerRunning = false; f.remoteShell = { checked: false, enforced: true }; f.inventory = { enabled: true, stale: true }; }), NOW);
    expect(un.reasons).toEqual(['Console not configured (credentials missing)']);
    const mixed = computeHealth(withF(f => { f.storage = { percent: 85 }; f.console!.loginBlocked = { since: iso(1), reason: 'r' }; }), NOW);
    expect(mixed.level).toBe('critical');
    expect(mixed.items.map(i => i.level)).toEqual(['critical', 'warning']);
  });
});

describe('GET /dashboard/api/health and health in /status', () => {
  const port: FileQueuePort = { submit: async () => ({ jobId: 'j' }), get: async () => null, cancel: async () => true, content: async () => null };
  let store: DashboardStore;
  beforeEach(async () => { store = new DashboardStore(':memory:'); await store.ready; });
  afterEach(async () => { await store.close(); });

  function app(probeSession: () => Promise<string>, storagePercent = 97) {
    const a = express();
    a.use('/dashboard/api', createDashboardApiRouter({
      store, port, lookup: async () => [],
      status: {
        now: () => NOW,
        console: { baseUrl: 'https://console.example.com', isConfigured: () => true, probeSession, isAuthenticated: () => true, loginBlock: () => null, bootLogin: () => ({ at: iso(1), ok: true, error: null, trigger: 'boot', backgroundStarted: true }) },
        storage: async () => ({ usedBytes: 97, quotaBytes: 100, percent: storagePercent, retentionDays: 14, jobsWithContent: 1, oldestContentAt: null, evictedCount: { quota: 0, retention: 0, manual: 0 }, lastSweepAt: null }),
        queue: {
          getStats: async () => ({ pendingJobs: 0, processingJobs: 0, completedJobs: 0, storedInConsoleJobs: 0, failedJobs: 0, expiredJobs: 0, cancelledJobs: 0 }),
          getWorkerState: () => ({ running: true, lastCycleAt: new Date(NOW - 1000), nextCycleAt: new Date(NOW + 29_000), intervalMs: 30_000, paused: null, cycleInProgress: false }),
        },
        inventory: async () => ({ enabled: true, idle: false, stale: true }),
        remoteShell: () => ({ checked: false, enforced: true }),
      },
    }));
    return a;
  }

  it('answers {level, reasons, items, checkedAt} from the cached probe only', async () => {
    const probe = jest.fn(async () => 'ok');
    const a = app(probe);
    const res = await request(a).get('/dashboard/api/health');
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      level: 'critical',
      reasons: ['Storage 97 % full', 'Remote shell not checked yet', 'Hostname index stale'],
      items: [{ level: 'critical', reason: 'Storage 97 % full' }, { level: 'warning', reason: 'Remote shell not checked yet' }, { level: 'warning', reason: 'Hostname index stale' }],
      checkedAt: new Date(NOW).toISOString(),
    });
    await request(a).get('/dashboard/api/health');
    await request(a).get('/dashboard/api/status');
    expect(probe).toHaveBeenCalledTimes(1); // one cached probe for /health and /status (now() is frozen)
  });

  it('includes the same summary in /status, and a probe error is critical', async () => {
    const res = await request(app(async () => { throw new Error('ECONNREFUSED'); }, 10)).get('/dashboard/api/status');
    expect(res.status).toBe(200);
    expect(res.body.health).toMatchObject({ level: 'critical' });
    expect(res.body.health.reasons[0]).toBe('Console unreachable: ECONNREFUSED');
    expect(res.body.console).toMatchObject({ loginBlocked: null, bootLogin: { ok: true } });
  });
});

describe('the setup page stays unadvertised', () => {
  const dir = path.resolve('src/dashboard/public');
  const files = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => {
    const p = path.join(d, e.name);
    return e.isDirectory() ? (e.name === 'vendor' ? [] : files(p)) : /\.(html|js)$/.test(e.name) ? [p] : [];
  });

  it('no href / link to /setup/ anywhere in the dashboard front-end (navbar included)', () => {
    const list = files(dir);
    expect(list.some(f => f.endsWith('edr-navbar.js'))).toBe(true);
    const hits: string[] = [];
    for (const f of list) {
      const text = fs.readFileSync(f, 'utf8');
      for (const m of text.matchAll(/(?:href\s*[:=]\s*['"`]?|['"`])\/setup\//g)) hits.push(`${path.relative(dir, f)}: ${m[0]}`);
      if (/→ \/setup|on \/setup\//.test(text)) hits.push(`${path.relative(dir, f)}: text pointing at /setup/`);
    }
    expect(hits).toEqual([]);
  });
});
