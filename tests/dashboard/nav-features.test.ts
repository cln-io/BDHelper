/**
 * The navbar's pending-actions count against the server's switchable features: with write actions off (GET
 * /dashboard/api/me `features.writeActions: false`) the actions API is never asked and the Pending actions link is
 * hidden; on, the count is read and painted as before; a server that does not report its features and answers
 * 404 `disabled` gets asked once per page, then never again. No DOM in this jest setup: the component class runs
 * in a vm with a minimal element stand-in (rendering is covered by the UI harness).
 */
import fs from 'fs';
import path from 'path';
import vm from 'vm';

const SRC = fs.readFileSync(path.join(__dirname, '../../src/dashboard/public/components/edr-navbar.js'), 'utf8');
const flush = async () => { for (let i = 0; i < 6; i++) await new Promise(r => setImmediate(r)); };

interface Run { calls: string[]; nav: any; items: Array<{ attr: Record<string, string>; hidden: boolean; textContent: string }>; storage: Map<string, string> }

async function run(me: unknown, actions: { status: number; body: unknown }, storage = new Map<string, string>()): Promise<Run> {
  const calls: string[] = [];
  // the Pending actions <li data-feature> and its count <span data-nav-count>
  const li = { attr: { 'data-feature': 'writeActions' } as Record<string, string>, hidden: false, textContent: '' };
  const count = { attr: { 'data-nav-count': 'actions-pending' } as Record<string, string>, hidden: true, textContent: '', title: '', setAttribute() { /* noop */ } };
  const items = [li, count];
  class FakeElement {
    querySelector() { return null; }
    querySelectorAll(sel: string) {
      if (sel === '[data-feature]') return [{ ...li, getAttribute: (k: string) => li.attr[k], set hidden(v: boolean) { li.hidden = v; }, get hidden() { return li.hidden; } }];
      if (sel === '[data-nav-count]') return [Object.assign(count, { getAttribute: (k: string) => count.attr[k] })];
      return [];
    }
  }
  let Cls: any = null;
  const answer = (status: number, body: unknown) => Promise.resolve({ ok: status >= 200 && status < 300, status, json: async () => body });
  const fetch = (u: string) => {
    calls.push(u);
    if (u === '/dashboard/api/me') return answer(200, me);
    if (u.startsWith('/dashboard/api/actions')) return answer(actions.status, actions.body);
    return answer(200, {});
  };
  const pollers: any[] = [];
  const win: any = {
    location: { pathname: '/dashboard/hosts' },
    addEventListener() { /* noop */ }, matchMedia: () => ({ matches: false, addEventListener() { /* noop */ } }),
    EdrRefresh: { poller: (o: any) => { const p = { ...o, now: () => o.run({ stale: false, quiet: () => false }) }; pollers.push(p); return p; }, drop() { /* noop */ } },
  };
  const ctx = vm.createContext({
    window: win, fetch,
    document: { documentElement: { classList: { toggle() { /* noop */ } }, setAttribute() { /* noop */ } } },
    localStorage: { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => storage.set(k, v), removeItem: (k: string) => storage.delete(k) },
    HTMLElement: FakeElement,
    customElements: { get: () => undefined, define: (_n: string, c: any) => { Cls = c; } },
    console: { warn() { /* noop */ }, error() { /* noop */ }, info() { /* noop */ }, log() { /* noop */ } },
  });
  vm.runInContext(SRC, ctx);
  // Markup and the account menu need a DOM: stubbed (covered by the harness screenshots)
  // (render applies the remembered features, as the real one does with cachedFeatures())
  Cls.prototype.render = function () { this.applyFeatures(JSON.parse(storage.get('edr-nav-features') ?? '{}')); };
  Cls.prototype.renderUser = function () { /* noop */ };
  Cls.prototype.startHealth = function () { /* noop */ };
  Cls.prototype.updateActive = function () { /* noop */ };
  const nav = new Cls();
  nav.connectedCallback();
  await flush();
  return { calls, nav, items, storage };
}

const USER = { username: 'jdoe', name: 'J Doe' };
const PENDING = { status: 200, body: { total: 3, rows: [] } };

describe('navbar pending-actions count and the write-actions feature flag', () => {
  it('flag off: the actions API is never called, the link is hidden, no count', async () => {
    const r = await run({ user: USER, isAdmin: false, features: { writeActions: false } }, PENDING);
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toEqual([]);
    expect(r.items[0].hidden).toBe(true);
    expect(r.items[1].hidden).toBe(true);
    // remembered, so the next page paints without the link from the start
    expect(JSON.parse(r.storage.get('edr-nav-features')!)).toEqual({ writeActions: false });
  });

  it('flag on: the count is read and painted as before', async () => {
    const r = await run({ user: USER, isAdmin: false, features: { writeActions: true } }, PENDING);
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toEqual(['/dashboard/api/actions?status=pending']);
    expect(r.items[0].hidden).toBe(false);
    expect(r.items[1]).toMatchObject({ hidden: false, textContent: '3' });
  });

  it('a server without the features block: a 404 disabled stops the asking and hides the link', async () => {
    const r = await run({ user: USER, isAdmin: false }, { status: 404, body: { error: 'disabled' } });
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toHaveLength(1);
    expect(r.nav._countPoller).toBeNull();
    expect(r.items[0].hidden).toBe(true);
  });

  it('another 404 (a proxy, an older build) stops the asking but keeps the link and records no "off"', async () => {
    const r = await run({ user: USER, isAdmin: false, features: { writeActions: true } }, { status: 404, body: null });
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toHaveLength(1);
    expect(r.nav._countPoller).toBeNull();
    expect(r.items[0].hidden).toBe(false);
    expect(JSON.parse(r.storage.get('edr-nav-features')!)).toEqual({ writeActions: true });
  });

  it('a remembered "off" does not outlive a /me without the features block: the API is asked again', async () => {
    const storage = new Map([['edr-nav-features', JSON.stringify({ writeActions: false })]]);
    const r = await run({ user: USER, isAdmin: false }, PENDING, storage);
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toHaveLength(1);
    expect(r.items[0].hidden).toBe(false);
    expect(r.items[1].textContent).toBe('3');
  });

  it('a count remembered for another user is dropped; direct access never asks', async () => {
    const storage = new Map([['edr-nav-counts', JSON.stringify({ u: 'someone-else', c: { 'actions-pending': 9 } })]]);
    const r = await run({ user: null, isAdmin: true, features: { writeActions: true } }, PENDING, storage);
    expect(r.calls.filter(c => c.startsWith('/dashboard/api/actions'))).toEqual([]);
    expect(r.items[1].hidden).toBe(true);
    expect(JSON.parse(r.storage.get('edr-nav-counts')!)).toEqual({ u: '', c: {} });
  });
});
