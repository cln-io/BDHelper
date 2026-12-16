/**
 * GravityZone tags in the hostname index (read side): endpoint_tags kept in the sweep page's transaction (diff,
 * prune, Public API rows leave them alone, backfill from stored rows), the catalogue (tags lane: paging, complete
 * vs incomplete, never logs in, backoff, runs after each sweep, logs counts only), the Hosts tag filters and facets,
 * the overview, and the /api/inventory/tags routes. Every id and name here is invented.
 */
import express from 'express';
import request from 'supertest';
import { InventoryStore, recordTagIds, recordToRow, tagTypeLabel, type TagInput } from '../../src/inventory/store.js';
import { InventorySync, tagRecordToInput, type InventorySource } from '../../src/inventory/sync.js';
import { registerInventoryRoutes } from '../../src/inventory/routes.js';
import type { GzTagRecord, ProtectedEntityRecord } from '../../src/types/index.js';
import { pe } from './helpers.js';

const T = (n: number): string => `7a${String(n).padStart(22, '0')}`;
const SEEN = '2026-11-19T08:00:00.000Z';

function tag(n: number, over: Partial<TagInput> = {}): TagInput {
  return { id: T(n), name: `Tag ${n}`, type: 0, description: null, created: '2026-01-02T03:04:05', lastModified: '2026-02-03T04:05:06', ...over };
}

class FakeTagConsole implements InventorySource {
  fleet: ProtectedEntityRecord[] = [];
  tags: GzTagRecord[] = [];
  /** total the console reports (default: tags.length) */
  reportTotal: number | null = null;
  /** total per page (a catalogue that changes during the walk) */
  totalForPage: ((page: number) => number) | null = null;
  session = true;
  failTags = false;
  tagPages: number[] = [];
  async listPage(page: number, limit: number) {
    return { data: this.fleet.slice((page - 1) * limit, page * limit), total: this.fleet.length };
  }
  async listTags(page: number, limit: number) {
    this.tagPages.push(page);
    if (this.failTags) throw new Error('GzTags.readRecords exploded');
    return { data: this.tags.slice((page - 1) * limit, page * limit), total: this.totalForPage ? this.totalForPage(page) : this.reportTotal ?? this.tags.length };
  }
  async maxAllowedTags() { return 100; }
  hasSession() { return this.session; }
}

function setup() {
  const store = new InventoryStore(':memory:', { presence: { enabled: false } });
  const src = new FakeTagConsole();
  const logs: string[] = [];
  const sync = new InventorySync(store, src, { config: { pageSize: 2, pageDelayMs: 0, maxPages: 50, detailsPerSync: 0 }, log: m => logs.push(m) });
  return { store, src, sync, logs };
}

async function tagsOf(store: InventoryStore, id: string): Promise<string[]> {
  return ((await store.tagsForHosts([id])).get(id) ?? []).map(t => t.id).sort();
}

describe('endpoint_tags from the sweep rows', () => {
  it('recordTagIds: unique strings; a row without the field has no tags', () => {
    expect(recordTagIds(pe('A', { gzTagIds: [T(1), T(1), '', 5 as unknown as string, T(2)] }))).toEqual([T(1), T(2)]);
    expect(recordTagIds(pe('B'))).toEqual([]);
    expect(recordToRow(pe('C', { gzTagIds: [T(3)] }))!.tagIds).toEqual([T(3)]);
  });

  it('upsert writes the diff in the page transaction; a Public API row (no tagIds) keeps the stored tags; prune removes them', async () => {
    const { store } = setup();
    const a = pe('A', { gzTagIds: [T(1), T(2)] });
    const b = pe('B', { gzTagIds: [T(2)] });
    await store.upsertRecords([a, b], SEEN);
    expect(await tagsOf(store, a._id)).toEqual([T(1), T(2)]);
    // next sweep: A lost T1, gained T3; B has no field any more = no tags
    const b2 = { ...b, specifics: { ...b.specifics } } as ProtectedEntityRecord;
    delete b2.specifics.gzTagIds;
    await store.upsertRecords([{ ...a, specifics: { ...a.specifics, gzTagIds: [T(2), T(3)] } } as ProtectedEntityRecord, b2], '2026-11-19T09:00:00.000Z');
    expect(await tagsOf(store, a._id)).toEqual([T(2), T(3)]);
    expect(await tagsOf(store, b._id)).toEqual([]);
    // a source row without tag information leaves the tags alone
    const row = recordToRow(a)!;
    delete row.tagIds;
    await store.upsertRows([row], '2026-11-19T10:00:00.000Z');
    expect(await tagsOf(store, a._id)).toEqual([T(2), T(3)]);
    // pruned with the host
    await store.upsertRecords([pe('C', { gzTagIds: [T(9)] })], '2026-11-19T11:00:00.000Z');
    await store.deleteNotSeenSince('2026-11-19T11:00:00.000Z');
    expect(await tagsOf(store, a._id)).toEqual([]);
    expect((await store.tagCounts()).assignments).toBe(1);
    await store.close();
  });

  it('an index written before the table existed is filled from the stored list records once', async () => {
    const { store } = setup();
    const a = pe('A', { gzTagIds: [T(1), T(2)] });
    await store.upsertRecords([a], SEEN);
    const d = store as unknown as { run: (sql: string) => Promise<unknown>; backfillTags: () => Promise<void> };
    await d.run('DELETE FROM endpoint_tags');
    await d.backfillTags();
    expect(await tagsOf(store, a._id)).toEqual([T(1), T(2)]);
    await store.close();
  });
});

describe('Hosts filters, facets and the overview', () => {
  async function seeded() {
    const { store, sync } = setup();
    const hosts = [
      pe('WIN-A', { gzTagIds: [T(1), T(2)], isOnline: true }),
      pe('WIN-B', { gzTagIds: [T(1)], isOnline: false }),
      pe('LNX-C', { gzTagIds: [T(2), T(99)], operatingSystemVersion: 'Ubuntu 22.04', isOnline: true, gzTags: [{ id: T(2), name: 'Tag 2' }, { id: T(99), name: 'Gone tag' }] }),
      pe('NONE-D', { isOnline: true }),
    ];
    await store.upsertRecords(hosts, SEEN);
    await store.saveTagCatalogue([tag(1), tag(2, { type: 1 }), tag(3)], SEEN, true);
    return { store, sync, hosts };
  }

  it('tag = ALL of the given tags, untagged, tags on the rows, facets', async () => {
    const { store } = await seeded();
    const names = async (f: object) => (await store.search({ limit: 50, offset: 0, sort: 'name', ...f })).rows.map(h => h.name);
    expect(await names({ tags: [T(1)] })).toEqual(['WIN-A', 'WIN-B']);
    expect(await names({ tags: [T(1), T(2)] })).toEqual(['WIN-A']);
    expect(await names({ tags: [T(3)] })).toEqual([]);
    expect(await names({ untagged: true })).toEqual(['NONE-D']);
    expect(await names({ tags: [T(1)], state: 'online' })).toEqual(['WIN-A']);
    const a = (await store.search({ q: 'win-a', limit: 5, offset: 0 })).rows[0];
    expect(a.tags).toEqual([{ id: T(1), name: 'Tag 1', type: 0 }, { id: T(2), name: 'Tag 2', type: 1 }]);
    const c = (await store.search({ q: 'lnx-c', limit: 5, offset: 0 })).rows[0];
    expect(c.tags[c.tags.length - 1]).toEqual({ id: T(99), name: null, type: null }); // not in the catalogue: last
    const f = await store.facets({ tags: [T(1)], limit: 0, offset: 0 });
    expect(f.tags).toEqual([{ id: T(1), count: 2 }, { id: T(2), count: 1 }]);
    expect(f.untagged).toBe(1); // the tag filter left out
    expect((await store.getFull(a.protectedEntityId))!.tags.map(t => t.id)).toEqual([T(1), T(2)]);
    await store.close();
  });

  it('overview: counts per tag, unused tags, unknown ids with the host row name, fleet summary; co-occurrence', async () => {
    const { store } = await seeded();
    const ov = await store.tagOverview();
    const by = Object.fromEntries(ov.tags.map(t => [t.name, t]));
    expect(by['Tag 1']).toMatchObject({ hosts: 2, online: 1, offline: 1, byOsFamily: { windows: 2, linux: 0, mac: 0, other: 0 }, typeLabel: 'Custom' });
    expect(by['Tag 2']).toMatchObject({ hosts: 2, online: 2, typeLabel: 'Automatic', byOsFamily: { windows: 1, linux: 1 } });
    expect(by['Tag 3']).toMatchObject({ hosts: 0 });
    expect(ov.unknown).toEqual([{ id: T(99), name: 'Gone tag', hosts: 1, online: 1, offline: 0, byOsFamily: { windows: 0, linux: 1, mac: 0, other: 0 } }]);
    expect(ov.summary).toEqual({ hostsTotal: 4, hostsTagged: 3, hostsUntagged: 1, assignments: 5, catalogue: 3, byType: { 0: 2, 1: 1 }, tagsUsed: 2, tagsUnused: 1, unknownIds: 1 });
    expect(await store.tagCooccurrence(T(2))).toEqual([{ id: T(1), hosts: 1 }, { id: T(99), hosts: 1 }]);
    expect(await store.tagCounts()).toEqual({ catalogue: 3, hostsTagged: 3, assignments: 5, unknownIds: 1 });
    expect(tagTypeLabel(0)).toBe('Custom');
    expect(tagTypeLabel(1)).toBe('Automatic');
    expect(tagTypeLabel(7)).toBe('Type 7');
    expect(tagTypeLabel(null)).toBe('Unknown type');
    await store.close();
  });

  it('routes: /tags, /tags/:id, hosts?tag=&tag=, untagged, validation', async () => {
    const { store, sync } = await seeded();
    await store.claim('endpoints', 't', new Date().toISOString(), SEEN);
    await store.release('endpoints', 't', { ok: true, at: new Date().toISOString() });
    const app = express();
    app.use(express.json());
    registerInventoryRoutes(app, { store, sync });
    const list = await request(app).get('/api/inventory/tags');
    expect(list.status).toBe(200);
    expect(list.body.data.map((t: { name: string }) => t.name)).toEqual(['Tag 1', 'Tag 2', 'Tag 3']);
    expect(list.body.summary.hostsUntagged).toBe(1);
    expect(list.body.unknown).toHaveLength(1);
    expect(list.body.index).toMatchObject({ tagsEnabled: true, stale: false });
    expect((await request(app).get('/api/inventory/tags?type=1')).body.data.map((t: { name: string }) => t.name)).toEqual(['Tag 2']);
    expect((await request(app).get('/api/inventory/tags?q=AG 3')).body.data.map((t: { name: string }) => t.name)).toEqual(['Tag 3']);
    expect((await request(app).get('/api/inventory/tags?type=x')).status).toBe(400);
    const one = await request(app).get(`/api/inventory/tags/${T(2)}`);
    expect(one.body).toMatchObject({ id: T(2), known: true, name: 'Tag 2', typeLabel: 'Automatic', hosts: 2 });
    expect(one.body.cooccurring).toEqual([{ id: T(1), hosts: 1, name: 'Tag 1' }, { id: T(99), hosts: 1, name: null }]);
    expect((await request(app).get(`/api/inventory/tags/${T(99)}`)).body).toMatchObject({ known: false, hosts: 1, name: null });
    expect((await request(app).get(`/api/inventory/tags/${T(55)}`)).status).toBe(404);
    expect((await request(app).get('/api/inventory/tags/bad%20id')).status).toBe(400);
    const both = await request(app).get(`/api/inventory/hosts?tag=${T(1)}&tag=${T(2)}`);
    expect(both.body.data.map((h: { name: string }) => h.name)).toEqual(['WIN-A']);
    expect(both.body.filters).toMatchObject({ tag: [T(1), T(2)], untagged: false });
    expect(both.body.data[0].tags.map((t: { id: string }) => t.id)).toEqual([T(1), T(2)]);
    expect((await request(app).get('/api/inventory/hosts?untagged=1')).body.data.map((h: { name: string }) => h.name)).toEqual(['NONE-D']);
    expect((await request(app).get(`/api/inventory/hosts?untagged=1&tag=${T(1)}`)).status).toBe(400);
    expect((await request(app).get('/api/inventory/hosts?tag=no%20spaces')).status).toBe(400);
    expect((await request(app).get(`/api/inventory/hosts?${Array.from({ length: 21 }, (_, i) => `tag=${T(i)}`).join('&')}`)).status).toBe(400);
    expect((await request(app).get('/api/inventory/hosts?untagged=maybe')).status).toBe(400);
    const sync202 = await request(app).post('/api/inventory/sync').send({ lane: 'tags' });
    expect(sync202.status).toBe(202);
    await sync.stop();
    await store.close();
  });
});

describe('tags lane (catalogue)', () => {
  const records = (n: number): GzTagRecord[] => Array.from({ length: n }, (_, i) => ({
    _id: T(i), name: `Tag ${i}`, type: i % 2, description: i % 3 ? 'd' : '', created: '2026-01-01T00:00:00', lastModified: '2026-01-02T00:00:00',
    company: { id: 'c'.repeat(24), name: 'Corp' },
  }));

  it('tagRecordToInput keeps id, name, type, description, times', () => {
    expect(tagRecordToInput(records(1)[0])).toEqual({ id: T(0), name: 'Tag 0', type: 0, description: null, created: '2026-01-01T00:00:00', lastModified: '2026-01-02T00:00:00' });
    expect(tagRecordToInput({ _id: '' } as GzTagRecord)).toBeNull();
    expect(tagRecordToInput({ _id: T(1) } as GzTagRecord)).toBeNull();
  });

  it('reads every page, stores it, removes what a complete read no longer lists; logs counts only', async () => {
    const { store, src, sync, logs } = setup();
    src.tags = records(150);
    const r = await sync.runLane('tags');
    expect(r).toMatchObject({ ran: true, ok: true, upserted: 150, partial: false });
    expect(src.tagPages).toEqual([1, 2]);
    expect((await store.tagCatalogue())).toHaveLength(150);
    src.tags = records(40);
    await sync.runLane('tags');
    expect(await store.tagCatalogue()).toHaveLength(40);
    const st = await store.getState('tags');
    expect(st.stats).toMatchObject({ complete: true, removed: 110, maxAllowed: 100, byType: { 0: 20, 1: 20 } });
    expect(logs.some(l => l.startsWith('[tags] catalogue refreshed: tags=40 type0=20 type1=20 removed=110 limit=100'))).toBe(true);
    expect(logs.join('\n')).not.toMatch(/Tag \d/); // never a tag name in the lane lines
    // an incomplete read (count mismatch) removes nothing
    src.tags = records(10);
    src.reportTotal = 99;
    await sync.runLane('tags');
    expect(await store.tagCatalogue()).toHaveLength(40);
    expect((await store.getState('tags')).stats).toMatchObject({ complete: false, removed: 0 });
    // a count that changed during the walk (page 1 said 151, page 2 says 150): nothing removed either
    src.reportTotal = null;
    src.tags = records(150);
    src.totalForPage = p => (p === 1 ? 151 : 150);
    await sync.runLane('tags');
    expect((await store.getState('tags')).stats).toMatchObject({ complete: false, removed: 0 });
    src.totalForPage = null;
    src.tags = records(40);
    await sync.runLane('tags');
    const status = await sync.getStatus();
    expect(status.tags).toMatchObject({ enabled: true, catalogue: 40, maxAllowed: 100 });
    expect(status.lanes.tags.enabled).toBe(true);
    await store.close();
  });

  it('never starts without a console session; a failure is recorded and backs off', async () => {
    const { store, src, sync, logs } = setup();
    src.session = false;
    expect(await sync.runLane('tags')).toMatchObject({ ran: false });
    expect(src.tagPages).toEqual([]);
    src.session = true;
    src.failTags = true;
    const r = await sync.runLane('tags');
    expect(r).toMatchObject({ ran: true, ok: false });
    expect((await store.getState('tags')).lastError).toMatch(/exploded/);
    expect(logs.some(l => l.startsWith('[tags] catalogue refresh failed'))).toBe(true);
    await store.close();
  });

  it('tick: the catalogue follows every good sweep; the sweep notes rows without gzTagIds', async () => {
    const { store, src, sync } = setup();
    src.fleet = [pe('A', { gzTagIds: [T(1)] }), pe('B')];
    src.tags = records(3);
    await sync.tick();
    expect(src.tagPages).toEqual([1]);
    expect((await store.getState('endpoints')).stats).toMatchObject({ tagField: 1, tagFieldMissing: 1 });
    // the next tick: neither is due
    await sync.tick();
    expect(src.tagPages).toEqual([1]);
    // force a sweep: tags follow again
    await store.setNextRun('endpoints', new Date(Date.now() - 1000).toISOString());
    await sync.tick();
    expect(src.tagPages).toEqual([1, 1]);
    await store.close();
  });

  it('a source without listTags has the lane off', async () => {
    const store = new InventoryStore(':memory:');
    const sync = new InventorySync(store, { listPage: async () => ({ data: [], total: 0 }) }, { log: () => undefined });
    expect(sync.laneEnabled('tags')).toBe(false);
    expect(await sync.runLane('tags')).toMatchObject({ ran: false });
    await store.close();
  });
});
