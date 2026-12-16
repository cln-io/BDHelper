/**
 * Tag service: roles (reads for users, everything else admin), write switch, per-user change limit,
 * preview token bound to its user, confirmCount, one operation at a time, and one audit event per change
 * with actor and via. Invented hosts and tags only.
 */
import { DashboardStore } from '../../src/dashboard/store.js';
import { createTagService, type TagService } from '../../src/services/tags.js';
import { CUSTOM, host, hostId, kit, type Kit } from '../tags/helpers.js';
import { dash, groupEnv, mcp, serviceError } from './helpers.js';

const ALICE = () => mcp('alice', ['edr-users', 'edr-admins']);
const CAROL = () => mcp('carol', ['edr-users', 'edr-admins']);
const BOB = () => mcp('bob', ['edr-users']);

describe('tag service', () => {
  groupEnv();
  let k: Kit;
  let store: DashboardStore;
  let spies: jest.SpyInstance[];

  async function setup(over: { cfg?: Parameters<typeof kit>[1]['cfg']; rateLimit?: { max: number; windowMs: number } } = {}): Promise<TagService> {
    k = await kit([host(1), host(2, [CUSTOM[0]]), host(3)], { cfg: over.cfg });
    store = new DashboardStore(':memory:');
    await store.ready;
    return createTagService({
      store: k.ops, engine: null, index: k.inv, console: k.fake, config: k.cfg, now: () => k.clock.t, rateLimit: over.rateLimit,
      audit: (id, type, actor, detail) => store.addEvent(id, type, actor, detail),
    });
  }

  beforeEach(() => {
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation(() => undefined));
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
    await k.close();
  });

  const audit = async (type: string) => (await store.listAudit(100, 0)).rows.filter(e => e.type === type);
  const body = { hosts: { ids: [hostId(1), hostId(3)] }, add: [CUSTOM[1]] };

  it('reads: write status, catalogue and tag detail for users; previews and operations admin only', async () => {
    const svc = await setup();
    expect(await svc.writeStatus(BOB())).toMatchObject({ enabled: true, isAdmin: false, running: null });
    expect((await svc.writeStatus(ALICE())).isAdmin).toBe(true);
    const cat = await svc.catalogue(BOB(), { q: 'custom' });
    expect(cat.data.map(t => t.id)).toEqual(expect.arrayContaining([CUSTOM[0], CUSTOM[1]]));
    expect(await svc.tagDetail(BOB(), CUSTOM[0])).toMatchObject({ id: CUSTOM[0], known: true, name: 'Custom 1', hosts: 1 });
    expect((await serviceError(svc.tagDetail(BOB(), 'f'.repeat(24)))).code).toBe('unknown_tag');
    expect((await serviceError(svc.preview(BOB(), body))).code).toBe('forbidden');
    expect((await serviceError(svc.listOperations(BOB(), {}))).code).toBe('forbidden');
    expect((await serviceError(svc.writeStatus(mcp('mallory', ['other'])))).code).toBe('forbidden');
  });

  it('write switch: TAGS_WRITE_ENABLED=false answers tags_write_disabled on every change', async () => {
    const svc = await setup({ cfg: { writeEnabled: false } });
    for (const call of [
      svc.preview(ALICE(), body), svc.startOperation(ALICE(), { previewToken: 'x.y', confirmCount: 1 }), svc.validateHostList(ALICE(), { text: 'host-1' }),
      svc.editTag(ALICE(), CUSTOM[0], { name: 'x' }), svc.deleteTag(ALICE(), CUSTOM[0]),
    ]) {
      expect(await serviceError(call)).toMatchObject({ code: 'tags_write_disabled', httpStatus: 403 });
    }
  });

  it('preview token is bound to its user; confirmCount must match; start writes one audit event with actor and via', async () => {
    const svc = await setup();
    const p = await svc.preview(ALICE(), body) as { previewToken: string; confirmCount: number };
    expect(p.confirmCount).toBe(2);
    expect((await serviceError(svc.previewHosts(CAROL(), p.previewToken, {}))).code).toBe('preview_not_yours');
    expect(await serviceError(svc.startOperation(CAROL(), { previewToken: p.previewToken, confirmCount: 2 }))).toMatchObject({ code: 'preview_not_yours', httpStatus: 403 });
    const mismatch = await serviceError(svc.startOperation(ALICE(), { previewToken: p.previewToken, confirmCount: 3 }));
    expect(mismatch).toMatchObject({ code: 'confirm_mismatch', httpStatus: 422, details: { confirmCount: 2 } });
    expect(await audit('tags_operation_started')).toHaveLength(0);
    const started = await svc.startOperation(ALICE(), { previewToken: p.previewToken, confirmCount: 2 });
    expect(started.operation).toMatchObject({ state: 'queued', requestedBy: 'alice' });
    expect(await audit('tags_operation_started')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', hosts: 2 }) })]);
    // one operation at a time
    const p2 = await svc.preview(ALICE(), { hosts: { ids: [hostId(1)] }, add: [CUSTOM[2]] }) as { previewToken: string };
    expect(await serviceError(svc.startOperation(ALICE(), { previewToken: p2.previewToken, confirmCount: 1 }))).toMatchObject({ code: 'operation_running', httpStatus: 409 });
    const ops = await svc.listOperations(ALICE(), {});
    expect(ops.meta.total).toBe(1);
    const id = (started.operation as { id: string }).id;
    expect((await svc.getOperation(ALICE(), id)).operation).toMatchObject({ id });
    // cancel: one cancel event by the actor (plus the system state event of a queued operation)
    await svc.cancelOperation(ALICE(), id);
    expect(await audit('tags_operation_cancel')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'mcp', state: 'queued' }) })]);
  });

  it('per-user change limit (keyed by username) with Retry-After', async () => {
    const svc = await setup({ rateLimit: { max: 1, windowMs: 60_000 } });
    await svc.preview(ALICE(), body);
    const e = await serviceError(svc.preview(ALICE(), body));
    expect(e).toMatchObject({ code: 'rate_limited', httpStatus: 429 });
    expect(e.retryAfterSec).toBeGreaterThan(0);
    await svc.preview(CAROL(), body);
  });

  it('tag edit and delete: one audit event each with the dashboard entry point', async () => {
    const svc = await setup();
    const admin = dash('alice', ['edr-users', 'edr-admins']);
    expect((await svc.editTag(admin, CUSTOM[1], { name: 'Renamed 2' })).tag).toMatchObject({ id: CUSTOM[1], name: 'Renamed 2' });
    expect(await audit('tags_tag_edited')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'dashboard', newName: 'Renamed 2' }) })]);
    expect((await serviceError(svc.deleteTag(admin, CUSTOM[0]))).code).toBe('tag_in_use');
    expect(await svc.deleteTag(admin, CUSTOM[2])).toEqual({ deleted: true, id: CUSTOM[2] });
    expect(await audit('tags_tag_deleted')).toEqual([expect.objectContaining({ actorUsername: 'alice', detail: expect.objectContaining({ via: 'dashboard', tagId: CUSTOM[2] }) })]);
  });
});
