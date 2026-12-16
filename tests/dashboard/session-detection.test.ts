/**
 * Session-ended detection (public/session.js): an ended forward-auth session is NOT an outage.
 * Once the proxy's session is gone it answers every request with a redirect to the identity provider
 * (a followed fetch then fails like a network error), a 401, or its sign-in page as HTML. The page
 * probes GET /dashboard/api/session with redirect:'manual' to tell those apart from a real outage / 5xx.
 * No jsdom: the shipped scripts run in a vm with a minimal DOM stub. Plus the server's probe route.
 */
import fs from 'fs';
import path from 'path';
import vm from 'vm';
import express from 'express';
import request from 'supertest';
import { createDashboardApiRouter } from '../../src/dashboard/routes.js';
import { DashboardStore } from '../../src/dashboard/store.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const SESSION = fs.readFileSync(path.join(PUB, 'session.js'), 'utf8');
const CLIENT_ERRORS = fs.readFileSync(path.join(PUB, 'client-errors.js'), 'utf8');

type Reply = { type?: string; status: number; body?: string; contentType?: string } | 'network-error';
/** A route may also answer later (a Promise) or never ('hang'). */
type RouteAnswer = Reply | Promise<Reply> | 'hang';

function response(r: Exclude<Reply, 'network-error'>) {
  const ct = r.contentType ?? (r.body && /^\s*[{[]/.test(r.body) ? 'application/json' : 'text/html');
  return {
    type: r.type ?? 'basic',
    status: r.status,
    ok: r.status >= 200 && r.status < 300,
    headers: { get: (k: string) => (k.toLowerCase() === 'content-type' ? ct : null) },
    text: async () => r.body ?? '',
    json: async () => JSON.parse(r.body ?? 'null'),
    clone() { return this; },
  };
}

interface Page {
  win: any;
  calls: Array<{ path: string; init: any }>;
  bodyChildren: any[];
  events: any[];
  timers: Array<() => void>;
}

/** Loads the scripts with `route(path, init)` answering every fetch. */
function page(route: (p: string, init: any) => RouteAnswer, scripts = [SESSION]): Page {
  const calls: Page['calls'] = [];
  const registry = new Map<string, any>();
  const bodyChildren: any[] = [];
  const events: any[] = [];
  const timers: Array<() => void> = [];
  const listeners: Record<string, Array<(e: any) => void>> = {};
  function makeEl(tag: string): any {
    const el: any = {
      tagName: tag.toUpperCase(), id: '', className: '', textContent: '', type: '', hidden: false,
      children: [] as any[], listeners: {} as Record<string, Array<(e: any) => void>>,
      setAttribute() { /* noop */ },
      addEventListener(t: string, fn: (e: any) => void) { (this.listeners[t] ||= []).push(fn); },
      appendChild(c: any) { this.children.push(c); if (c.id) registry.set(c.id, c); for (const k of c.children) if (k.id) registry.set(k.id, k); return c; },
      insertBefore(c: any) { this.children.unshift(c); return c; },
      get firstChild() { return this.children[0] ?? null; },
      remove() {
        const walk = (n: any) => { if (n.id) registry.delete(n.id); n.children.forEach(walk); };
        walk(el);
        const i = bodyChildren.indexOf(el);
        if (i >= 0) bodyChildren.splice(i, 1);
      },
      focus() { /* noop */ },
      click() { for (const fn of this.listeners.click || []) fn({ target: this }); },
    };
    return el;
  }
  const body = makeEl('body');
  body.appendChild = (c: any) => {
    bodyChildren.push(c);
    const walk = (n: any) => { if (n.id) registry.set(n.id, n); n.children.forEach(walk); };
    walk(c);
    return c;
  };
  const document = {
    hidden: false,
    body,
    createElement: makeEl,
    getElementById: (id: string) => registry.get(id) ?? null,
    addEventListener() { /* noop */ },
  };
  const fetch = (input: any, init: any) => {
    const u = new URL(typeof input === 'string' ? input : input.url, 'https://dash.example.test/dashboard/');
    calls.push({ path: u.pathname, init });
    const r = route(u.pathname, init || {});
    if (r === 'hang') return new Promise(() => undefined);
    return Promise.resolve(r).then(x => {
      if (x === 'network-error') throw new TypeError('Failed to fetch');
      return response(x);
    });
  };
  class CustomEvent { type: string; detail: any; constructor(t: string, o: any) { this.type = t; this.detail = o && o.detail; } }
  const win: any = {
    fetch, document, CustomEvent,
    location: { href: 'https://dash.example.test/dashboard/hosts?q=pc', origin: 'https://dash.example.test', pathname: '/dashboard/hosts', reload: jest.fn() },
    open: jest.fn(() => ({ closed: false, close: jest.fn() })),
    addEventListener: (t: string, fn: (e: any) => void) => { (listeners[t] ||= []).push(fn); },
    dispatchEvent: (e: any) => { events.push(e); (listeners[e.type] || []).forEach(fn => fn(e)); },
  };
  win.window = win;
  const ctx = vm.createContext({
    window: win, document, console: { warn() {}, info() {}, error() {}, log() {} }, navigator: { onLine: true },
    URL, AbortController,
    setTimeout: (fn: () => void) => { timers.push(fn); return timers.length; },
    clearTimeout() { /* noop */ }, setInterval: () => 1, clearInterval() { /* noop */ },
  });
  for (const s of scripts) vm.runInContext(s, ctx);
  return { win, calls, bodyChildren, events, timers };
}

const ACTIVE: Reply = { status: 200, body: JSON.stringify({ session: 'active', user: 'jdoe' }) };
const REDIRECT: Reply = { type: 'opaqueredirect', status: 0 };
const LOGIN_HTML = '<!DOCTYPE html><html><head><meta name="generator" content="authentik"></head><body>Sign in</body></html>';
const dialogs = (p: Page) => p.bodyChildren.filter(c => c.id === 'edr-session-overlay').length;
const flush = () => new Promise(r => setImmediate(r));

describe('session.js classify (the probe answer)', () => {
  const { win } = page(() => ACTIVE);
  const c = (r: Exclude<Reply, 'network-error'>) => win.EdrSession.classify(response(r), r.body ?? '');
  it('redirect (opaque), 401 and an Authentik HTML page are a sign-out', () => {
    expect(c(REDIRECT as any)).toBe('signed-out');
    expect(c({ status: 401 })).toBe('signed-out');
    expect(c({ status: 200, body: LOGIN_HTML })).toBe('signed-out');
  });
  it('only the route\'s own JSON is signed in', () => {
    expect(c(ACTIVE as any)).toBe('signed-in');
    expect(c({ status: 200, body: '{"status":"healthy"}' })).toBe('unknown');
  });
  it('5xx, other HTML pages and no answer are not a sign-out', () => {
    expect(c({ status: 502, body: '<html>Bad Gateway</html>' })).toBe('unknown');
    expect(c({ status: 503 })).toBe('unknown');
    expect(c({ status: 200, body: '<html><body>proxy page</body></html>' })).toBe('unknown');
    expect(win.EdrSession.classify(null, '')).toBe('unknown');
  });
  it('the probe never follows a redirect', async () => {
    const p = page(() => ACTIVE);
    await p.win.EdrSession.check();
    expect(p.calls[0].path).toBe('/dashboard/api/session');
    expect(p.calls[0].init.redirect).toBe('manual');
  });
});

describe('session.js fetch wrapper', () => {
  it('a followed redirect (network error) that the probe confirms as a sign-out: SessionExpiredError, one dialog, no more calls', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? REDIRECT : 'network-error'));
    const errs = await Promise.all([
      p.win.fetch('/dashboard/api/requests').catch((e: any) => e),
      p.win.fetch('/dashboard/api/status').catch((e: any) => e),
      p.win.fetch('/api/inventory/hosts').catch((e: any) => e),
    ]);
    for (const e of errs) expect(p.win.EdrSession.isSessionError(e)).toBe(true);
    expect(p.win.EdrSession.expired()).toBe(true);
    expect(dialogs(p)).toBe(1);
    expect(p.calls.filter(c => c.path === '/dashboard/api/session')).toHaveLength(1); // one shared probe
    const before = p.calls.length;
    const e = await p.win.fetch('/dashboard/api/requests').catch((x: any) => x);
    expect(e.name).toBe('SessionExpiredError');
    expect(p.calls.length).toBe(before); // nothing reaches the proxy any more
    expect(p.events.map(x => x.detail.signedIn)).toEqual([false]);
  });

  it('401 from an API call: sign-out', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? { status: 401 } : { status: 401, body: 'Unauthorized', contentType: 'text/plain' }));
    const e = await p.win.fetch('/dashboard/api/requests').catch((x: any) => x);
    expect(e.name).toBe('SessionExpiredError');
    expect(dialogs(p)).toBe(1);
  });

  it('HTML instead of JSON from an API call: sign-out when the probe gets the sign-in page too', async () => {
    const p = page(() => ({ status: 200, body: LOGIN_HTML }));
    const e = await p.win.fetch('/dashboard/api/quarantine').catch((x: any) => x);
    expect(e.name).toBe('SessionExpiredError');
    expect(p.win.EdrSession.expired()).toBe(true);
  });

  it('a real network outage is NOT a sign-out: the original error, no dialog', async () => {
    const p = page(() => 'network-error');
    const e = await p.win.fetch('/dashboard/api/requests').catch((x: any) => x);
    expect(e).toBeInstanceOf(TypeError);
    expect(e.message).toBe('Failed to fetch');
    expect(p.win.EdrSession.expired()).toBe(false);
    expect(dialogs(p)).toBe(0);
  });

  it('a 5xx is returned untouched and not probed', async () => {
    const p = page(() => ({ status: 502, body: '{"error":"Bad Gateway"}' }));
    const r = await p.win.fetch('/dashboard/api/status');
    expect(r.status).toBe(502);
    expect(p.calls.map(c => c.path)).toEqual(['/dashboard/api/status']);
  });

  it('a 401 the probe does not confirm (service answers the probe) is handed back as is', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? ACTIVE : { status: 401, body: '{"error":"Unauthorized"}' }));
    const r = await p.win.fetch('/dashboard/api/requests');
    expect(r.status).toBe(401);
    expect(p.win.EdrSession.expired()).toBe(false);
  });

  it('signed in again: the next probe with the JSON closes the dialog and says so', async () => {
    let signedOut = true;
    const p = page(pth => (pth === '/dashboard/api/session' ? (signedOut ? REDIRECT : ACTIVE) : 'network-error'));
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    expect(p.win.EdrSession.expired()).toBe(true);
    signedOut = false;
    await p.win.EdrSession.check();
    expect(p.win.EdrSession.expired()).toBe(false);
    expect(dialogs(p)).toBe(0);
    expect(p.bodyChildren.some(c => c.className === 'edr-session-toast')).toBe(true);
    expect(p.events.map(x => x.detail.signedIn)).toEqual([false, true]);
  });

  it('an outage while signed out drops the signed-out state silently', async () => {
    let probe: Reply = REDIRECT;
    const p = page(pth => (pth === '/dashboard/api/session' ? probe : 'network-error'));
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    probe = 'network-error';
    await p.win.EdrSession.check();
    expect(p.win.EdrSession.expired()).toBe(false);
    expect(p.bodyChildren.some(c => c.className === 'edr-session-toast')).toBe(false);
  });

  it('"Sign in again" opens the sign-in popup and keeps the page; a blocked popup reloads this URL', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? REDIRECT : 'network-error'));
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    p.win.document.getElementById('edr-session-signin').click();
    expect(p.win.open).toHaveBeenCalledWith('/dashboard/signed-in.html?popup=1', 'edr-reauth', expect.any(String));
    expect(p.win.location.reload).not.toHaveBeenCalled();
    expect(p.bodyChildren.some(c => c.id === 'edr-session-pill')).toBe(true);
    p.win.open.mockReturnValueOnce(null);
    p.win.document.getElementById('edr-session-pill').click();
    p.win.document.getElementById('edr-session-signin').click();
    expect(p.win.location.reload).toHaveBeenCalled();
  });

  it('a write while signed out brings the dialog back (still one), a background read does not', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? REDIRECT : 'network-error'));
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    p.win.document.getElementById('edr-session-overlay').remove();
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    expect(dialogs(p)).toBe(0);
    await p.win.fetch('/dashboard/api/requests', { method: 'POST' }).catch(() => undefined);
    await p.win.fetch('/dashboard/api/requests', { method: 'POST' }).catch(() => undefined);
    expect(dialogs(p)).toBe(1);
  });

  it('a hung probe is bounded: its verdict is unknown, nothing waits forever', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? 'hang' : 'network-error'));
    const call = p.win.fetch('/dashboard/api/requests').catch((x: any) => x);
    await flush();
    p.timers.forEach(fn => fn()); // the probe's time bound fires
    const e = await call;
    expect(e).toBeInstanceOf(TypeError); // the original error: an unanswered probe is not a sign-out
    expect(p.win.EdrSession.expired()).toBe(false);
  });

  it('a probe that left before the failed call was sent is not trusted: the call waits for a fresh one', async () => {
    let probes = 0;
    let answerFirst: (r: Reply) => void = () => undefined;
    const p = page(pth => {
      if (pth !== '/dashboard/api/session') return 'network-error';
      probes++;
      return probes === 1 ? new Promise<Reply>(res => { answerFirst = res; }) : REDIRECT;
    });
    const first = p.win.EdrSession.check(); // still in flight when the call below is sent
    await new Promise(r => setTimeout(r, 5));
    const call = p.win.fetch('/dashboard/api/requests').catch((x: any) => x);
    await flush();
    answerFirst(ACTIVE); // the old probe still saw the session
    expect(await first).toBe('signed-in');
    const e = await call;
    expect(e.name).toBe('SessionExpiredError');
    expect(probes).toBe(2);
  });

  it('other origins and non-API paths pass straight through', async () => {
    const p = page(() => 'network-error');
    await p.win.fetch('/health').catch(() => undefined);
    await p.win.fetch('https://elsewhere.example.test/api/x').catch(() => undefined);
    expect(p.calls.map(c => c.path)).toEqual(['/health', '/api/x']);
  });
});

describe('client-errors.js keeps quiet about an ended session', () => {
  it('no report for calls that failed because the session ended, nor while it is', async () => {
    const p = page(pth => (pth === '/dashboard/api/session' ? REDIRECT : 'network-error'), [SESSION, CLIENT_ERRORS]);
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    await p.win.fetch('/dashboard/api/status').catch(() => undefined);
    await flush();
    expect(p.calls.filter(c => c.path === '/dashboard/api/client-errors')).toHaveLength(0);
  });

  it('write actions switched off (the actions API\'s 404 {error: "disabled"}) is no error; another 404, or the same body elsewhere, still is', async () => {
    const DISABLED: Reply = { status: 404, body: JSON.stringify({ error: 'disabled', message: 'write actions are off on this server' }) };
    const p = page(pth => (pth === '/dashboard/api/client-errors' ? { status: 204 }
      : pth.startsWith('/dashboard/api/actions') || pth === '/dashboard/api/other' ? DISABLED
        : { status: 404, body: JSON.stringify({ error: 'not_found' }) }), [SESSION, CLIENT_ERRORS]);
    await p.win.fetch('/dashboard/api/actions?status=pending');
    await p.win.fetch('/dashboard/api/actions/11111111-1111-4111-8111-111111111111');
    await flush();
    expect(p.calls.filter(c => c.path === '/dashboard/api/client-errors')).toHaveLength(0);
    await p.win.fetch('/dashboard/api/requests/x');
    await p.win.fetch('/dashboard/api/other');
    await flush();
    expect(p.calls.filter(c => c.path === '/dashboard/api/client-errors')).toHaveLength(2);
  });

  it('a real outage is still reported', async () => {
    const p = page(pth => (pth === '/dashboard/api/client-errors' ? { status: 204 } : 'network-error'), [SESSION, CLIENT_ERRORS]);
    await p.win.fetch('/dashboard/api/requests').catch(() => undefined);
    await flush();
    expect(p.calls.filter(c => c.path === '/dashboard/api/client-errors')).toHaveLength(1);
  });
});

describe('GET /dashboard/api/session', () => {
  const port: FileQueuePort = {
    submit: async () => ({ jobId: 'x' }), get: async () => null, cancel: async () => false, content: async () => null, evict: async () => false,
  } as unknown as FileQueuePort;
  let store: DashboardStore;
  const saved = { group: process.env.DASHBOARD_USER_GROUP, req: process.env.DASHBOARD_REQUIRE_AUTH };
  beforeEach(async () => {
    process.env.DASHBOARD_USER_GROUP = 'edr-users';
    delete process.env.DASHBOARD_REQUIRE_AUTH;
    store = new DashboardStore(':memory:');
    await store.ready;
  });
  afterEach(async () => {
    await store.close();
    if (saved.group === undefined) delete process.env.DASHBOARD_USER_GROUP; else process.env.DASHBOARD_USER_GROUP = saved.group;
    if (saved.req === undefined) delete process.env.DASHBOARD_REQUIRE_AUTH; else process.env.DASHBOARD_REQUIRE_AUTH = saved.req;
  });
  const app = () => {
    const a = express();
    a.use('/dashboard/api', createDashboardApiRouter({ store, port, lookup: async () => [] }));
    return a;
  };

  it('answers the probe JSON, no-store, for any signed-in user (before the group gate)', async () => {
    const res = await request(app()).get('/dashboard/api/session').set({ 'X-Authentik-Username': 'jdoe', 'X-Authentik-Groups': 'other' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ session: 'active', user: 'jdoe' });
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('direct access: user null; with DASHBOARD_REQUIRE_AUTH=true a 401 (what the page reads as signed out)', async () => {
    expect((await request(app()).get('/dashboard/api/session')).body).toEqual({ session: 'active', user: null });
    process.env.DASHBOARD_REQUIRE_AUTH = 'true';
    expect((await request(app()).get('/dashboard/api/session')).status).toBe(401);
  });
});
