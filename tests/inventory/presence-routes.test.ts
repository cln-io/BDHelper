/**
 * Host presence tracker routes: GET /api/inventory/hosts/{id}/presence, `presence` on the
 * index search rows, and on the dashboard host lookup and request list.
 */
import express from 'express';
import request from 'supertest';
import { InventoryStore } from '../../src/inventory/store.js';
import { InventorySync, type InventorySource } from '../../src/inventory/sync.js';
import { registerInventoryRoutes } from '../../src/inventory/routes.js';
import { PresenceStats } from '../../src/inventory/presence.js';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import type { HostSummary } from '../../src/dashboard/hosts.js';
import { pe } from './helpers.js';

const noopSource: InventorySource = { listPage: async () => ({ data: [], total: 0 }), entityInfo: async () => null };
const HOUR = 3_600_000;

/** Three weeks of hourly sweeps ending one hour ago: OFFICE online Mon–Fri 08–18 UTC, ALWAYS-OFF never. */
async function seeded() {
  const store = new InventoryStore(':memory:', { presence: { timeZone: 'UTC' } });
  const office = pe('OFFICE-PC');
  const off = pe('ALWAYS-OFF');
  const end = Math.floor(Date.now() / HOUR) * HOUR - HOUR;
  for (let t = end - 21 * 24 * HOUR; t <= end; t += HOUR) {
    const d = new Date(t);
    const on = d.getUTCDay() >= 1 && d.getUTCDay() <= 5 && d.getUTCHours() >= 8 && d.getUTCHours() < 18;
    await store.upsertRecords([
      { ...office, specifics: { ...office.specifics, isOnline: on } } as typeof office,
      { ...off, specifics: { ...off.specifics, isOnline: false } } as typeof off,
    ], d.toISOString());
  }
  const sync = new InventorySync(store, noopSource, { config: { pageDelayMs: 0 }, log: () => undefined });
  const app = express();
  app.use(express.json());
  registerInventoryRoutes(app, { store, sync });
  return { store, app, office, off };
}

describe('presence routes', () => {
  let ctx: Awaited<ReturnType<typeof seeded>>;
  beforeAll(async () => { ctx = await seeded(); }, 60_000);
  afterAll(async () => { await ctx.store.close(); });

  it('GET /api/inventory/hosts/{id}/presence by protected entity id or endpoint id', async () => {
    const res = await request(ctx.app).get(`/api/inventory/hosts/${ctx.office._id}/presence`);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      enabled: true, protectedEntityId: ctx.office._id, typicalLabel: 'Mon–Fri 08:00–18:00', timeZone: 'UTC',
      nextLikelyOnline: { basis: 'bucket', confidence: 1 },
    });
    expect(res.body.samples).toBeGreaterThan(500);
    expect(res.body.typicalWindows[0]).toEqual({ dow: 1, fromHour: 8, toHour: 18, ratio: 1, pooledHours: 0 });
    expect(res.body.uptimeByDow).toHaveLength(7);
    expect(res.body.uptimeByDow[0]).toBe(0);
    expect(new Date(res.body.nextLikelyOnline.at).getUTCHours()).toBeGreaterThanOrEqual(8);

    const byEndpoint = await request(ctx.app).get(`/api/inventory/hosts/${ctx.office.specifics.endpointId}/presence`);
    expect(byEndpoint.status).toBe(200);
    expect(byEndpoint.body.protectedEntityId).toBe(ctx.office._id);

    const offRes = await request(ctx.app).get(`/api/inventory/hosts/${ctx.off._id}/presence`);
    expect(offRes.body).toMatchObject({ currentState: 'offline', typicalLabel: null, onlineRatio: 0, nextLikelyOnline: { at: null, basis: 'none' } });

    expect((await request(ctx.app).get('/api/inventory/hosts/nope/presence')).status).toBe(404);
  });

  it('GET /api/inventory/hosts rows carry compact presence', async () => {
    const res = await request(ctx.app).get('/api/inventory/hosts?q=office');
    expect(res.status).toBe(200);
    expect(res.body.data[0].presence).toMatchObject({ typicalLabel: 'Mon–Fri 08:00–18:00', nextLikelyOnline: { basis: 'bucket' }, timeZone: 'UTC' });
    expect(res.body.data[0].presence.uptimeByDow).toBeUndefined();
  });

  it('the dashboard adds presence to host results and request rows', async () => {
    const dash = new DashboardStore(':memory:');
    await dash.ready;
    const hosts: HostSummary[] = [
      { id: ctx.office._id, endpointId: ctx.office.specifics.endpointId as string, name: 'OFFICE-PC', fqdn: null, ip: null, os: null, isOnline: false, lastSeen: null },
      { id: 'pe-x', endpointId: 'ep-x', name: 'UNKNOWN', fqdn: null, ip: null, os: null, isOnline: null, lastSeen: null },
    ];
    let jobs = 0;
    const port = { submit: async () => ({ jobId: `j${++jobs}` }), get: async () => null, cancel: async () => true, content: async () => null };
    const app = express();
    app.use('/dashboard/api', createDashboardApiRouter({ store: dash, port, lookup: async () => hosts, presence: new PresenceStats(ctx.store).lookup() }));
    try {
      const h = await request(app).get('/dashboard/api/hosts?q=off');
      expect(h.status).toBe(200);
      expect(h.body[0].presence).toMatchObject({ typicalLabel: 'Mon–Fri 08:00–18:00', currentState: expect.any(String) });
      expect(h.body[1].presence).toBeNull();

      const created = await request(app).post('/dashboard/api/requests').send({ hostQuery: 'OFFICE', hostId: ctx.office._id, filePath: 'C:\\x.txt' });
      expect(created.status).toBe(201);
      expect(created.body.status).toBe('waiting_for_host');
      const list = await request(app).get('/dashboard/api/requests');
      expect(list.status).toBe(200);
      expect(list.body.data[0]).toMatchObject({ endpointId: ctx.office.specifics.endpointId, presence: { typicalLabel: 'Mon–Fri 08:00–18:00' } });

      // a failing tracker never breaks the dashboard
      const broken = express();
      broken.use('/dashboard/api', createDashboardApiRouter({ store: dash, port, lookup: async () => hosts, presence: async () => { throw new Error('db gone'); } }));
      const b = await request(broken).get('/dashboard/api/requests');
      expect(b.status).toBe(200);
      expect(b.body.data[0].presence).toBeNull();
    } finally {
      await dash.close();
    }
  });
});
