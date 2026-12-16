/**
 * Console activity service: user group, query validation, transcript view and session log download
 * (per-user rate limits, one activity_session_log event each with actor and via). Invented fixtures only.
 */
import { DashboardStore, ACTIVITY_EVENT_PREFIX } from '../../src/dashboard/store.js';
import { ActivityStore } from '../../src/dashboard/activity-store.js';
import { ActivitySync, activityLaneStatus } from '../../src/dashboard/activity-sync.js';
import { createActivityService, type ActivityService } from '../../src/services/activity.js';
import { FakeActivity, ZONE, rec, sessionRecords, sid } from '../dashboard/activity-fixtures.js';
import { dash, groupEnv, mcp, serviceError } from './helpers.js';

const NOW = Date.parse('2026-11-18T10:00:00Z');

describe('console activity service', () => {
  groupEnv();
  let store: DashboardStore;
  let activity: ActivityStore;
  let c: FakeActivity;
  let spies: jest.SpyInstance[];

  const make = (over: Partial<Parameters<typeof createActivityService>[0]> = {}): ActivityService => createActivityService({
    store, activity, console: c, lane: () => activityLaneStatus(activity, 300, true, NOW), sessionLogs: true, zone: ZONE, now: () => NOW, ...over,
  });

  beforeEach(async () => {
    store = new DashboardStore(':memory:');
    activity = new ActivityStore(':memory:');
    await Promise.all([store.ready, activity.ready]);
    c = new FakeActivity();
    c.records.push(rec(NOW - 2 * 3_600_000, { action: 1 }), ...sessionRecords(1, NOW - 6 * 3_600_000, NOW - 5.5 * 3_600_000), ...sessionRecords(3, NOW - 600_000, null));
    c.exists.set(sid(1), true);
    const sync = new ActivitySync(activity, c, { intervalSec: 300, backfillDays: 60, maxPages: 100, zone: ZONE, now: () => NOW, log: () => undefined, error: () => undefined, sessionLogs: true });
    await sync.runOnce();
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation(() => undefined));
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
    await activity.close();
  });

  const events = async (n: number) => store.listEvents(ACTIVITY_EVENT_PREFIX + sid(n));

  it('reads are open to dashboard users (not admin only), closed outside the user group; query validation as on the route', async () => {
    const svc = make();
    expect((await svc.listRecords(mcp('viewer1'), {})).meta.total).toBeGreaterThan(0);
    expect((await svc.overview(mcp('viewer1'), {})).period).toEqual({ from: '2026-10-20', to: '2026-11-18' });
    expect((await svc.listSessions(mcp('viewer1'), { per_page: 1 })).meta.per_page).toBe(1);
    expect((await svc.getSession(mcp('viewer1'), sid(1))).session).toMatchObject({ streamId: sid(1) });
    expect((await serviceError(svc.listRecords(mcp('mallory', ['other']), {}))).code).toBe('forbidden');
    const bad = await serviceError(svc.listRecords(mcp('viewer1'), { from: '2026-13-40' }));
    expect(bad).toMatchObject({ code: 'invalid_param', httpStatus: 400, details: { param: 'from' } });
    expect((await serviceError(svc.getSession(mcp('viewer1'), 'x'))).code).toBe('invalid_id');
  });

  it('transcript view: one audit event (format text, via), rate limited per user after the session lookup', async () => {
    const svc = make({ transcriptRateLimit: { max: 1, windowMs: 60_000 } });
    const t = await svc.viewTranscript(mcp('viewer1'), sid(1));
    expect(t.text).toContain('whoami');
    expect(t.fileName).toMatch(/_session\.txt$/);
    expect(await events(1)).toEqual([expect.objectContaining({ type: 'activity_session_log', actorUsername: 'viewer1', detail: expect.objectContaining({ format: 'text', via: 'mcp' }) })]);
    const e = await serviceError(svc.viewTranscript(mcp('viewer1'), sid(1)));
    expect(e).toMatchObject({ code: 'rate_limited', httpStatus: 429 });
    expect(e.retryAfterSec).toBeGreaterThan(0);
    // other users keep their own budget; a missing session is a 404 before the limit counts
    await svc.viewTranscript(dash('viewer2'), sid(1));
    expect((await serviceError(svc.viewTranscript(mcp('viewer1'), 'zzzzzzzz-missing'))).code).toBe('not_found');
    expect(await events(1)).toHaveLength(2);
    expect((await events(1))[1].detail).toMatchObject({ via: 'dashboard' });
  });

  it('session log download: one audit event (format zip, via); an open session answers 409 session_open without audit', async () => {
    const svc = make({ downloadRateLimit: { max: 1, windowMs: 60_000 } });
    const z = await svc.prepareSessionLog(mcp('viewer1'), sid(1));
    expect(z.zip.length).toBeGreaterThan(0);
    expect(z.source).toBe('stored');
    expect(await events(1)).toEqual([expect.objectContaining({ actorUsername: 'viewer1', detail: expect.objectContaining({ format: 'zip', via: 'mcp' }) })]);
    expect((await serviceError(svc.prepareSessionLog(mcp('viewer1'), sid(1)))).code).toBe('rate_limited');
    expect((await serviceError(svc.prepareSessionLog(mcp('viewer2'), sid(3)))).code).toBe('session_open');
    expect(await events(3)).toHaveLength(0);
  });
});
