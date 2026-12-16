/**
 * Rules lane + store + service + /dashboard/api/rules: rule list replacement, the bounded incident scan and the
 * alert → rule links, the quiet states (no session, Public API not configured / not enabled), backoff, the claim,
 * counts / filters / sort in SQL, the routes' access rule and validation. Invented fixtures only.
 */
import express from 'express';
import request from 'supertest';
import { RulesStore } from '../../src/dashboard/rules-store.js';
import { RulesSync, rulesLaneStatus, offRulesStatus, rulesNextDue } from '../../src/dashboard/rules-sync.js';
import { createRulesService } from '../../src/services/rules.js';
import { createRulesRouter } from '../../src/dashboard/rules-routes.js';
import { PublicApiError } from '../../src/inventory/public-api-client.js';
import { ServiceError, type Actor } from '../../src/services/actor.js';
import {
  CONSOLE_BASIC, FakeRulesConsole, PUBLIC_API_ITEM, RULE_BASIC_ID, RULE_GONE_ID, RULE_OFF_ID, RULE_YARA_ID, alert, incident,
} from './rules-fixtures.js';

const NOW = Date.parse('2026-12-08T12:00:00Z');
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SETTINGS = { intervalSec: 900, source: 'console' as const, windowDays: 30, maxPages: 5, alertReads: 50, ruleFilter: null };
const outsiderActor: Actor = { user: { username: 'other1', name: 'Other', email: 'other1@example.com', groups: ['other'], uid: 'u2' }, via: 'mcp' };

function seed(c: FakeRulesConsole): void {
  // 1: open, two alerts of the Basic rule; 2: closed, one YARA alert; 3: no rule alerts; 4: a deleted rule; 5: outside the window
  const i1 = incident(1, NOW - 2 * HOUR);
  const i2 = incident(2, NOW - 3 * DAY, { status: 3 });
  const i3 = incident(3, NOW - 4 * DAY);
  const i4 = incident(4, NOW - 5 * DAY, { status: 2 });
  const i5 = incident(5, NOW - 40 * DAY);
  c.incidents.push(i1, i2, i3, i4, i5);
  c.alerts.set(i1._id, [alert(i1._id, NOW - 3 * HOUR, { id: RULE_BASIC_ID, name: 'Name at alert time' }), alert(i1._id, NOW - 2 * HOUR, { id: RULE_BASIC_ID, name: 'Name at alert time' }), alert(i1._id, NOW - 2 * HOUR, null)]);
  c.alerts.set(i2._id, [alert(i2._id, NOW - 3 * DAY, { id: RULE_YARA_ID, criteria: 'not base64 at all!' })]);
  c.alerts.set(i3._id, [alert(i3._id, NOW - 4 * DAY, null)]);
  c.alerts.set(i4._id, [alert(i4._id, NOW - 5 * DAY, { id: RULE_GONE_ID, name: 'Deleted rule' })]);
  c.alerts.set(i5._id, [alert(i5._id, NOW - 40 * DAY, { id: RULE_BASIC_ID })]);
}

describe('rules lane', () => {
  let store: RulesStore;
  let c: FakeRulesConsole;
  let logs: string[];
  let warns: string[];
  let errors: string[];
  let now: number;

  function lane(over: Partial<ConstructorParameters<typeof RulesSync>[2]> = {}) {
    return new RulesSync(store, c, {
      // The per-rule filter is on by default in production; these tests turn it on where they test it
      ...SETTINGS, ruleFilter: null, now: () => now, owner: 'test',
      log: m => logs.push(m), warn: m => warns.push(m), error: m => errors.push(m), ...over,
    });
  }

  beforeEach(async () => {
    store = new RulesStore(':memory:');
    await store.ready;
    c = new FakeRulesConsole();
    seed(c);
    logs = []; warns = []; errors = [];
    now = NOW;
  });
  afterEach(async () => { await store.close(); });

  it('stores the rule list and links incidents of the window to rules from their alerts', async () => {
    await lane().runOnce();
    expect(errors).toEqual([]);
    expect(await store.countRules()).toBe(3);
    expect(c.calls).toContain('rules:1');
    expect(c.calls.filter(x => x.startsWith('alerts:'))).toHaveLength(4); // incident 5 is outside the window
    const basic = await store.ruleCounts(RULE_BASIC_ID, NOW - 30 * DAY, [1, 2]);
    expect(basic).toEqual({ open: 1, total: 1, lastHit: '2026-12-08T10:00:00' });
    const yara = await store.ruleCounts(RULE_YARA_ID, NOW - 30 * DAY, [1, 2]);
    expect(yara).toMatchObject({ open: 0, total: 1 });
    const inc = await store.ruleIncidents(RULE_BASIC_ID, NOW - 30 * DAY, 1, 50);
    expect(inc.total).toBe(1);
    expect(inc.rows[0]).toMatchObject({ alerts: 2, ruleName: 'Name at alert time', criteriaState: 'ok' });
    expect(inc.rows[0].incident).toMatchObject({ host: 'HOST-001', number: 1001 });
    // Bad criteria: unavailable, one warning
    const y = await store.ruleIncidents(RULE_YARA_ID, NOW - 30 * DAY, 1, 50);
    expect(y.rows[0].criteriaState).toBe('unavailable');
    expect(warns).toHaveLength(1);
    expect(warns[0]).not.toContain('not base64');
    // A rule id no longer listed: still reachable by its links
    expect(await store.linkedRuleName(RULE_GONE_ID)).toEqual({ name: 'Deleted rule', links: 1 });
    const st = await rulesLaneStatus(store, SETTINGS, now);
    expect(st.rules).toMatchObject({ state: 'ok', stored: 3, consoleTotal: 3 });
    expect(st.links).toMatchObject({ state: 'ok', incidents: 4, scanned: 4, pending: 0, complete: true, linkedIncidents: 3 });
  });

  it('reads alerts again only when an incident changed, and drops incidents that left the window', async () => {
    const l = lane();
    await l.runOnce();
    c.calls = [];
    now = NOW + 16 * 60_000;
    await l.runOnce();
    expect(c.calls.filter(x => x.startsWith('alerts:'))).toEqual([]);
    c.incidents[0].lastUpdated = new Date(now).toISOString().slice(0, 19);
    now += 16 * 60_000;
    await l.runOnce();
    expect(c.calls.filter(x => x.startsWith('alerts:'))).toEqual([`alerts:${c.incidents[0]._id}:1`]);
    now = NOW + 29 * DAY;
    await l.runOnce(true);
    expect((await rulesLaneStatus(store, SETTINGS, now)).links.incidents).toBeLessThan(4);
  });

  it('caps the scan: pages per run, alert reads per run (backlog next minute), partial window', async () => {
    c.incidents = [];
    for (let n = 1; n <= 250; n++) c.incidents.push(incident(100 + n, NOW - n * HOUR));
    await lane({ maxPages: 2, alertReads: 10 }).runOnce();
    expect(c.calls.filter(x => x.startsWith('incidents:'))).toEqual(['incidents:1', 'incidents:2']);
    expect(c.calls.filter(x => x.startsWith('alerts:'))).toHaveLength(10);
    const lanes = await store.getLane();
    expect(lanes.linksComplete).toBe(false);
    expect(Date.parse(lanes.linksNextAt!)).toBe(NOW + 60_000);
    expect(logs.join('\n')).toMatch(/only the newest are scanned/);
  });

  it('RULES_ALERT_READS_PER_RUN=0: rules only, no incident reads', async () => {
    await lane({ alertReads: 0 }).runOnce();
    expect(c.calls).toEqual(['rules:1']);
    expect((await rulesLaneStatus(store, { ...SETTINGS, alertReads: 0 }, now)).links.state).toBe('off');
  });

  it('without a console session: waits quietly (one log line), never reads', async () => {
    c.session = false;
    const l = lane();
    await l.runOnce();
    now += 61_000;
    await l.runOnce();
    expect(c.calls).toEqual([]);
    expect(errors).toEqual([]);
    expect(logs.filter(m => /waiting|Waiting/.test(m))).toHaveLength(2); // one per part, once
    expect((await store.getLane()).rulesState).toBe('waiting_session');
  });

  it('a console failure: error line, backoff, the stored list kept', async () => {
    const l = lane();
    await l.runOnce();
    c.failRules = new Error('console said no');
    now += 16 * 60_000;
    await l.runOnce();
    expect(errors.join('\n')).toMatch(/rule list read \(console\) failed \(1 in a row, next try in 30 s/);
    expect(await store.countRules()).toBe(3);
    const lanes = await store.getLane();
    expect(lanes.rulesState).toBe('failing');
    expect(rulesNextDue(lanes, 900_000, now).rules).toBe(now + 30_000);
  });

  it('a complete read drops rules no longer listed', async () => {
    const l = lane();
    await l.runOnce();
    c.rules = [CONSOLE_BASIC];
    now += 16 * 60_000;
    await l.runOnce();
    expect(await store.countRules()).toBe(1);
    expect(await store.getRule(RULE_OFF_ID)).toBeNull();
  });

  it('a malformed answer never passes for an empty list; a missing total reads on while pages are full', async () => {
    const l = lane();
    await l.runOnce();
    const orig = c.readDetectionRules.bind(c);
    c.readDetectionRules = async () => ({ total: 0 } as never);
    now += 16 * 60_000;
    await l.runOnce();
    expect(await store.countRules()).toBe(3);
    expect((await store.getLane()).rulesState).toBe('failing');
    // 150 rules, no total in the answer: page 2 is read, all stored
    c.rules = Array.from({ length: 150 }, (_, i) => ({ ...CONSOLE_BASIC, _id: (i + 1).toString(16).padStart(24, '0') }));
    c.readDetectionRules = async (p, lim) => ({ data: (await orig(p, lim)).data, total: null });
    now += 16 * 60_000;
    await l.runOnce(true);
    expect(await store.countRules()).toBe(150);
  });

  it('a run that lost its claim writes nothing more', async () => {
    const l = lane();
    const orig = c.readDetectionRules.bind(c);
    c.readDetectionRules = async (p, lim) => {
      // Another worker takes the lane over while this read is on its way
      await store.patchLane(null, {}, true);
      await store.claimLane('other', new Date(now).toISOString(), new Date(now - 300_000).toISOString());
      return orig(p, lim);
    };
    await l.runOnce();
    expect(await store.countRules()).toBe(0);
    expect(logs.join('\n')).toMatch(/lost its claim/);
    expect(errors).toEqual([]);
    expect((await store.getLane()).claimOwner).toBe('other');
  });

  it('a part another worker ran between the due check and the claim is skipped', async () => {
    await lane().runOnce();
    c.calls = [];
    now += 16 * 60_000;
    const l = lane({ owner: 'second' });
    const getLane = store.getLane.bind(store);
    let first = true;
    store.getLane = async () => {
      const s = await getLane();
      // The first read (the due check) sees the old state; by the claim the other worker has run both parts
      if (first) { first = false; return { ...s, rulesAt: '2000-01-01T00:00:00.000Z', linksAt: '2000-01-01T00:00:00.000Z' }; }
      return s;
    };
    await l.runOnce();
    store.getLane = getLane;
    expect(c.calls).toEqual([]);
  });

  describe('RULES_SOURCE=public-api', () => {
    it('not configured: one log line, no error, no console rule read', async () => {
      const l = lane({ source: 'public-api', publicApi: () => ({ configured: false, message: 'BITDEFENDER_API_KEY not set' }) });
      await l.runOnce();
      now += 16 * 60_000;
      await l.runOnce();
      expect(errors).toEqual([]);
      expect(logs.filter(m => m.includes('not configured'))).toHaveLength(1);
      expect(c.calls.filter(x => x.startsWith('rules:'))).toEqual([]);
      expect((await store.getLane()).rulesState).toBe('not_configured');
    });

    it('key without the Incidents API (-32001 / 403): not enabled, says what to enable, no error line', async () => {
      for (const err of [
        new PublicApiError('Authorization error: API Key is not allowed to access the selected API: Incidents', 200, -32001),
        new PublicApiError('Forbidden', 403, null),
      ]) {
        await store.close();
        store = new RulesStore(':memory:');
        await store.ready;
        logs = []; errors = [];
        await lane({ source: 'public-api', alertReads: 0, publicApi: () => ({ configured: true, getCustomRulesList: async () => { throw err; } }) }).runOnce();
        expect(errors).toEqual([]);
        const lanes = await store.getLane();
        expect(lanes.rulesState).toBe('not_enabled');
        expect(lanes.rulesMessage).toMatch(/enable the Incidents API/);
        expect(logs).toHaveLength(1);
      }
    });

    it('reads every page of getCustomRulesList', async () => {
      const items = Array.from({ length: 150 }, (_, i) => ({ ...PUBLIC_API_ITEM, id: (i + 1).toString(16).padStart(24, '0') }));
      const pages: number[] = [];
      await lane({ source: 'public-api', alertReads: 0, publicApi: () => ({ configured: true, getCustomRulesList: async (p, per) => { pages.push(p); return { total: 150, page: p, perPage: per, pagesCount: 2, items: items.slice((p - 1) * per, p * per) }; } }) }).runOnce();
      expect(pages).toEqual([1, 2]);
      expect(await store.countRules()).toBe(150);
      expect((await store.getRule('000000000000000000000001'))!.source).toBe('public-api');
    });
  });

  describe('RULES_INCIDENT_RULE_FILTER (the console per-rule incident filter)', () => {
    it('off when set off: never sent', async () => {
      await lane({ ruleFilter: null }).runOnce();
      expect(c.filterSent).toEqual([]);
    });

    it('on by default with the captured property; the value is an array of one rule id', async () => {
      const saved = process.env.RULES_INCIDENT_RULE_FILTER;
      delete process.env.RULES_INCIDENT_RULE_FILTER;
      try {
        const d = new RulesSync(store, c, { ...SETTINGS, ruleFilter: undefined, now: () => now, owner: 'test2', log: () => undefined, warn: () => undefined, error: () => undefined });
        expect(d.ruleFilter).toBe('searchFields.values.userDetectionRulesIds');
      } finally {
        if (saved === undefined) delete process.env.RULES_INCIDENT_RULE_FILTER; else process.env.RULES_INCIDENT_RULE_FILTER = saved;
      }
      const on = lane({ ruleFilter: 'searchFields.values.userDetectionRulesIds' });
      await on.runOnce();
      expect(c.filterSent[0]).toEqual({ property: 'searchFields.values.userDetectionRulesIds', value: [expect.stringMatching(/^[0-9a-f]{24}$/)] });
      expect(c.filterSent.every(f => Array.isArray(f.value) && f.value.length === 1)).toBe(true);
      expect(logs.join('\n')).toContain('{"property":"searchFields.values.userDetectionRulesIds","value":["<rule id>"]}');
    });

    it('set: one read per rule with the configured property, links merged with the alert links, logged once', async () => {
      const i3 = c.incidents[2]._id; // no rule alerts
      const i1 = c.incidents[0]._id; // Basic rule alerts too
      c.byRule.set(RULE_OFF_ID, [i3]);
      c.byRule.set(RULE_BASIC_ID, [i1]);
      const l = lane({ ruleFilter: 'searchFields.values.userDetectionRulesIds' });
      await l.runOnce();
      expect(c.filterSent.map(f => f.property)).toEqual(['searchFields.values.userDetectionRulesIds', 'searchFields.values.userDetectionRulesIds', 'searchFields.values.userDetectionRulesIds']);
      expect(logs.filter(m => m.includes('per-rule incident filter on'))).toHaveLength(1);
      expect(logs.join('\n')).toContain('"property":"searchFields.values.userDetectionRulesIds"');
      const off = await store.ruleIncidents(RULE_OFF_ID, NOW - 30 * DAY, 1, 50);
      expect(off.rows.map(r => [r.incident.id, r.methods, r.alerts])).toEqual([[i3, ['rule_id_filter'], 0]]);
      const basic = await store.ruleIncidents(RULE_BASIC_ID, NOW - 30 * DAY, 1, 50);
      expect(basic.rows.map(r => r.methods)).toEqual([['rule_id_filter', 'alert_rule_id']]);
      expect(await store.ruleCounts(RULE_OFF_ID, NOW - 30 * DAY, [1, 2])).toMatchObject({ total: 1, open: 1 });
      // Each rule at most once per interval
      c.filterSent = [];
      now += 2 * 60_000;
      await l.runOnce(true);
      expect(c.filterSent).toEqual([]);
    });

    it('a failing filter: one error line per distinct message, alert links kept', async () => {
      c.filterFail = new Error('unknown filter property');
      const l = lane({ ruleFilter: 'searchFields.values.userDetectionRulesIds' });
      await l.runOnce();
      now += 16 * 60_000;
      await l.runOnce();
      expect(errors.filter(m => m.includes('per-rule incident filter'))).toHaveLength(1);
      expect((await store.getLane()).linksState).toBe('ok');
      expect((await store.ruleCounts(RULE_BASIC_ID, NOW - 30 * DAY, [1, 2])).total).toBe(1);
    });

    it('a read stopped at the page cap keeps the links it did not reach', async () => {
      const many = Array.from({ length: 350 }, (_, n) => incident(500 + n, NOW - (n + 1) * 60_000));
      c.incidents.push(...many);
      c.byRule.set(RULE_OFF_ID, many.map(i => i._id));
      const l = lane({ ruleFilter: 'searchFields.values.userDetectionRulesIds', alertReads: 0, maxPages: 1 });
      await l.runOnce();
      expect((await store.ruleCounts(RULE_OFF_ID, NOW - 30 * DAY, [1, 2])).total).toBe(300);
      // 50 newer incidents arrive: the next read (capped again) reaches 50 new + 250 known; the 50 it no longer reaches stay
      const fresh = Array.from({ length: 50 }, (_, n) => incident(900 + n, NOW - 30_000));
      c.incidents.unshift(...fresh);
      c.byRule.set(RULE_OFF_ID, [...fresh, ...many].map(i => i._id));
      now += 16 * 60_000;
      await l.runOnce(true);
      expect((await store.ruleCounts(RULE_OFF_ID, NOW - 30 * DAY, [1, 2])).total).toBe(350);
      // No backlog retry every minute with alert reads off
      expect((await store.getLane()).linksNextAt).toBeNull();
    });

    it('works with alert reads off', async () => {
      c.byRule.set(RULE_OFF_ID, [c.incidents[0]._id]);
      await lane({ alertReads: 0, ruleFilter: 'searchFields.values.userDetectionRulesIds' }).runOnce();
      expect(c.calls.filter(x => x.startsWith('alerts:'))).toEqual([]);
      expect((await store.ruleCounts(RULE_OFF_ID, NOW - 30 * DAY, [1, 2])).total).toBe(1);
      expect((await rulesLaneStatus(store, { ...SETTINGS, alertReads: 0, ruleFilter: 'searchFields.values.userDetectionRulesIds' }, now)).links.state).toBe('ok');
    });
  });

  it('one lane at a time (claim), a page request makes it due, off status', async () => {
    expect(await store.claimLane('other', new Date(NOW).toISOString(), new Date(NOW - 300_000).toISOString())).toBe(true);
    await lane().runOnce();
    expect(c.calls).toEqual([]);
    await store.patchLane('other', {}, true);
    await lane().runOnce();
    now += 60_000;
    let lanes = await store.getLane();
    expect(rulesNextDue(lanes, 900_000, now).next).toBeGreaterThan(now);
    await store.requestRefresh(new Date(now).toISOString());
    lanes = await store.getLane();
    expect(rulesNextDue(lanes, 900_000, now).next).toBe(now);
    expect(offRulesStatus(SETTINGS).rules.state).toBe('off');
  });
});

describe('rules service and routes', () => {
  let store: RulesStore;
  let app: express.Express;
  const ENV_KEYS = ['DASHBOARD_REQUIRE_AUTH', 'DASHBOARD_USER_GROUP', 'DASHBOARD_ADMIN_GROUP'];
  const saved: Record<string, string | undefined> = {};
  const viewer = { 'X-Authentik-Username': 'viewer1', 'X-Authentik-Name': 'Viewer One', 'X-Authentik-Email': 'viewer1@example.com', 'X-Authentik-Groups': 'edr-users', 'X-Authentik-Uid': 'u1' };
  const outsider = { ...viewer, 'X-Authentik-Groups': 'other' };
  let spies: jest.SpyInstance[];
  let logs: string[];

  beforeEach(async () => {
    for (const k of ENV_KEYS) saved[k] = process.env[k];
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    process.env.DASHBOARD_ADMIN_GROUP = 'edr-admins';
    delete process.env.DASHBOARD_REQUIRE_AUTH;
    store = new RulesStore(':memory:');
    await store.ready;
    const c = new FakeRulesConsole();
    seed(c);
    await new RulesSync(store, c, { ...SETTINGS, now: () => NOW, owner: 't', log: () => undefined, warn: () => undefined, error: () => undefined }).runOnce();
    const service = createRulesService({ store, lane: () => rulesLaneStatus(store, SETTINGS, NOW), windowDays: 30, now: () => NOW, env: {} });
    app = express();
    app.use('/dashboard/api/rules', createRulesRouter({ store, service }));
    logs = [];
    spies = (['log', 'warn', 'error'] as const).map(m => jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); }));
  });
  afterEach(async () => {
    spies.forEach(s => s.mockRestore());
    await store.close();
    for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  });

  it('lists rules with counts, facets and the sync state (dashboard user group)', async () => {
    const res = await request(app).get('/dashboard/api/rules').set(viewer);
    expect(res.status).toBe(200);
    expect(res.body.meta).toMatchObject({ total: 3 });
    expect(res.body.data.map((r: { name: string }) => r.name)).toEqual(['Disabled process rule', 'Example YARA marker', 'Script written to a scripts-share folder']);
    const basic = res.body.data.find((r: { id: string }) => r.id === RULE_BASIC_ID);
    expect(basic).toMatchObject({ severityLabel: 'High', kindLabel: 'Basic', counts: { open: 1, total: 1 } });
    expect(basic.criteria).toBeUndefined();
    expect(res.body.sync).toMatchObject({ source: 'console', rules: { state: 'ok' }, links: { complete: true } });
    expect(res.body.sync.note).toMatch(/not yet seen filled live/);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('filters, searches and sorts in SQL', async () => {
    const get = (q: string) => request(app).get(`/dashboard/api/rules?${q}`).set(viewer);
    expect((await get('enabled=off')).body.data.map((r: { id: string }) => r.id)).toEqual([RULE_OFF_ID]);
    expect((await get('kind=yara')).body.data.map((r: { id: string }) => r.id)).toEqual([RULE_YARA_ID]);
    expect((await get('severity=3')).body.data.map((r: { id: string }) => r.id)).toEqual([RULE_BASIC_ID]);
    expect((await get('q=EXAMPLE-MARKER')).body.data.map((r: { id: string }) => r.id)).toEqual([RULE_YARA_ID]);
    expect((await get('q=scripts-share')).body.data.map((r: { id: string }) => r.id)).toContain(RULE_BASIC_ID);
    expect((await get('hits=1')).body.data.map((r: { id: string }) => r.id).sort()).toEqual([RULE_BASIC_ID, RULE_YARA_ID].sort());
    expect((await get('sort=open&dir=desc')).body.data[0].id).toBe(RULE_BASIC_ID);
    expect((await get('sort=severity&dir=asc')).body.data[0].id).toBe(RULE_OFF_ID);
    expect((await get('per_page=1&page=2')).body.meta).toMatchObject({ page: 2, per_page: 1, total: 3, total_pages: 3 });
  });

  it('rejects bad filters with a 400 and a console line', async () => {
    for (const q of ['sort=nope', 'enabled=maybe', 'severity=high', 'kind=x', `q=${'a'.repeat(201)}`]) {
      const res = await request(app).get(`/dashboard/api/rules?${q}`).set(viewer);
      expect(res.status).toBe(400);
      expect(res.body.code).toBe('invalid_param');
    }
    expect(logs.filter(l => l.startsWith('[rules] GET /dashboard/api/rules'))).toHaveLength(5);
  });

  it('one rule: fields, criteria, incidents with host and status, the link note', async () => {
    const res = await request(app).get(`/dashboard/api/rules/${RULE_BASIC_ID}`).set(viewer);
    expect(res.status).toBe(200);
    expect(res.body.rule).toMatchObject({ id: RULE_BASIC_ID, kind: 'basic', severityLabel: 'High', owner: 'rule.author@example.com' });
    expect(res.body.rule.criteria).toHaveLength(3);
    expect(res.body.counts).toMatchObject({ open: 1, total: 1 });
    expect(res.body.incidents.data[0]).toMatchObject({ number: 1001, host: 'HOST-001', status: 1, statusLabel: 'open', open: true, alerts: 2, criteriaState: 'ok' });
    const yara = await request(app).get(`/dashboard/api/rules/${RULE_YARA_ID}`).set(viewer);
    expect(yara.body.incidents.data[0]).toMatchObject({ statusLabel: 'closed', open: false, criteriaState: 'unavailable' });
  });

  it('a deleted rule still named by alerts: rule null, removed; unknown id 404; malformed id 400', async () => {
    const gone = await request(app).get(`/dashboard/api/rules/${RULE_GONE_ID}`).set(viewer);
    expect(gone.status).toBe(200);
    expect(gone.body).toMatchObject({ rule: null, removed: true, name: 'Deleted rule' });
    expect(gone.body.incidents.data).toHaveLength(1);
    expect((await request(app).get(`/dashboard/api/rules/${'0'.repeat(24)}`).set(viewer)).status).toBe(404);
    expect((await request(app).get('/dashboard/api/rules/not-an-id').set(viewer)).body.code).toBe('invalid_id');
  });

  it('refresh request: 202, the lane is due', async () => {
    const res = await request(app).post('/dashboard/api/rules/refresh').set(viewer);
    expect(res.status).toBe(202);
    expect((await store.getLane()).requestedAt).toBe(new Date(NOW).toISOString());
  });

  it('outside the user group: 403', async () => {
    expect((await request(app).get('/dashboard/api/rules').set(outsider)).status).toBe(403);
    expect((await request(app).post('/dashboard/api/rules/refresh').set(outsider)).status).toBe(403);
  });

  it('incidents carry consoleUrl (the GravityZone incident page, by 24-hex id) only with BITDEFENDER_BASE_URL', async () => {
    const res = await request(app).get(`/dashboard/api/rules/${RULE_BASIC_ID}`).set(viewer);
    expect(res.body.incidents.data[0].consoleUrl).toBeNull();
    const viewerActor: Actor = { user: { username: 'viewer1', name: 'Viewer', email: 'viewer1@example.com', groups: ['edr-users'], uid: 'u3' }, via: 'dashboard' };
    const service = createRulesService({ store, lane: () => rulesLaneStatus(store, SETTINGS, NOW), windowDays: 30, now: () => NOW, env: { BITDEFENDER_BASE_URL: 'https://console.example.test' } });
    const ans = await service.get(viewerActor, RULE_BASIC_ID) as any;
    const row = ans.incidents.data[0];
    expect(row.id).toMatch(/^[0-9a-f]{24}$/);
    expect(row.consoleUrl).toBe(`https://console.example.test/#!/incidents/${row.id}`);
  });

  it('the service checks the role itself (MCP-ready)', async () => {
    const service = createRulesService({ store, lane: () => rulesLaneStatus(store, SETTINGS, NOW), windowDays: 30, now: () => NOW, env: {} });
    await expect(service.list(outsiderActor, {})).rejects.toBeInstanceOf(ServiceError);
  });
});
