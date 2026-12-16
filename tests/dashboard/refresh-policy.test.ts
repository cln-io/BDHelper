/**
 * Background refresh policy (public/refresh.js): a background refresh that gets no answer (a redeploy, a
 * sleeping network) keeps the data on screen, shows a neutral "Reconnecting…" hint, retries with backoff and
 * only escalates to a truthful error after ~30 s; hidden tabs send nothing and never show a failure; a wake
 * (visible / pageshow / online) refreshes once at once with one retry; the session-ended path is untouched;
 * client-errors.js does not report transient background failures. The shipped scripts run in a vm with a
 * minimal DOM stub and jest's fake timers (the vm gets the faked setTimeout / Date).
 */
import fs from 'fs';
import path from 'path';
import vm from 'vm';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const REFRESH = fs.readFileSync(path.join(PUB, 'refresh.js'), 'utf8');
const CLIENT_ERRORS = fs.readFileSync(path.join(PUB, 'client-errors.js'), 'utf8');

const T0 = new Date('2026-11-19T14:05:00Z').getTime();

interface Env {
  win: any;
  doc: any;
  logs: { warn: string[]; error: string[]; info: string[] };
  reports: any[];
  session: { expired: boolean };
  fire(target: 'window' | 'document', type: string, e?: any): void;
  /** Run one more page script in the same vm (after the stubs it needs are on window). */
  run(script: string): void;
}

function makeEl(tag: string): any {
  const el: any = {
    tagName: tag.toUpperCase(), className: '', textContent: '', title: '', children: [] as any[], parentNode: null as any,
    attrs: {} as Record<string, string>,
    setAttribute(k: string, v: string) { this.attrs[k] = v; },
    get nextSibling() {
      if (!this.parentNode) return null;
      const s = this.parentNode.children;
      return s[s.indexOf(this) + 1] ?? null;
    },
    appendChild(c: any) { c.parentNode = this; this.children.push(c); return c; },
    insertBefore(c: any, ref: any) {
      c.parentNode = this;
      const i = ref ? this.children.indexOf(ref) : -1;
      if (i < 0) this.children.push(c); else this.children.splice(i, 0, c);
      return c;
    },
    removeChild(c: any) { this.children.splice(this.children.indexOf(c), 1); c.parentNode = null; return c; },
  };
  return el;
}

function env(scripts: string[] = [REFRESH], fetchImpl?: (p: string, init: any) => Promise<any>): Env {
  const listeners: Record<string, Array<(e: any) => void>> = {};
  const docListeners: Record<string, Array<(e: any) => void>> = {};
  const logs = { warn: [] as string[], error: [] as string[], info: [] as string[] };
  const reports: any[] = [];
  const session = { expired: false };
  const doc: any = {
    hidden: false,
    createElement: makeEl,
    addEventListener: (t: string, fn: (e: any) => void) => { (docListeners[t] ||= []).push(fn); },
  };
  const win: any = {
    document: doc,
    location: { href: 'https://dash.example.test/dashboard/console-activity/sessions', origin: 'https://dash.example.test', pathname: '/dashboard/console-activity/sessions' },
    addEventListener: (t: string, fn: (e: any) => void) => { (listeners[t] ||= []).push(fn); },
    EdrSession: {
      expired: () => session.expired,
      isSessionError: (e: any) => !!(e && e.sessionExpired),
    },
  };
  if (fetchImpl) win.fetch = (input: string, init: any) => fetchImpl(new URL(input, win.location.href).pathname, init);
  win.window = win;
  const fmt = (a: any[]) => a.map(x => (x instanceof Error ? x.message : String(x))).join(' ');
  const ctx = vm.createContext({
    window: win, document: doc, navigator: { onLine: true }, URL, URLSearchParams,
    history: { state: null, pushState() {}, replaceState() {} },
    console: { warn: (...a: any[]) => logs.warn.push(fmt(a)), error: (...a: any[]) => logs.error.push(fmt(a)), info: (...a: any[]) => logs.info.push(fmt(a)), log() {} },
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    clearTimeout: (t: any) => clearTimeout(t),
    Date,
  });
  for (const s of scripts) vm.runInContext(s, ctx);
  if (!win.EdrReportError) win.EdrReportError = (r: any) => reports.push(r);
  return {
    win, doc, logs, reports, session,
    run(script) { vm.runInContext(script, ctx); },
    fire(target, type, e = {}) {
      const l = target === 'window' ? listeners : docListeners;
      (l[type] || []).forEach(fn => fn({ type, ...e }));
    },
  };
}

const netErr = () => new TypeError('Failed to fetch');
const httpErr = (status: number) => Object.assign(new Error('HTTP ' + status), { status });

/** A view on a poller: `server` says how the next request answers; the view paints like the real ones. */
function view(e: Env, opts: { intervalMs?: number; enabled?: () => boolean } = {}) {
  const box = makeEl('div');
  const updated = box.appendChild(makeEl('span'));
  const v = {
    server: 'up' as 'up' | 'down' | 'hang' | '503' | '500',
    runs: [] as Array<{ at: number; bg: any }>,
    shown: [] as string[],   // what the view itself painted as an error (user loads, real errors)
    banner: '',              // the poller's escalated message
    pending: [] as Array<(ok: boolean) => void>,
    data: 'old',
    seq: 0,
    hint() { return box.children.find((c: any) => c.className.includes('edr-reconnect')) ?? null; },
    poller: null as any,
    load(bg?: any) {
      const seq = ++v.seq;
      const p = v.server === 'hang' ? new Promise<boolean>(res => v.pending.push(res)) : Promise.resolve(v.server === 'up');
      const status = v.server;
      return p.then(ok => {
        if (ok) return 'fresh';
        throw status === '503' ? httpErr(503) : status === '500' ? httpErr(500) : netErr();
      }).then(d => {
        if (seq !== v.seq) return;
        v.data = d;
        v.poller.ok();
      }, err => {
        if (seq !== v.seq) return;
        if (v.poller.quiet(err, bg)) return;
        v.shown.push(err.message);
      });
    },
  };
  v.poller = e.win.EdrRefresh.poller({
    name: 'test view', intervalMs: opts.intervalMs ?? 60000, api: '/dashboard/api/activity/sessions',
    enabled: opts.enabled,
    run: (bg: any) => { v.runs.push({ at: Date.now() - T0, bg }); return v.load(bg); },
    hint: () => updated,
    showError: (m: string) => { v.banner = m; },
  });
  return v;
}

const advance = (ms: number) => jest.advanceTimersByTimeAsync(ms);

beforeEach(() => { jest.useFakeTimers({ now: T0 }); });
afterEach(() => { jest.useRealTimers(); });

describe('refresh.js classification', () => {
  const { win } = env();
  const R = win.EdrRefresh;
  it('no answer, gateway errors and aborts are transient; real errors and page bugs are not', () => {
    expect(R.transient(new TypeError('Failed to fetch'))).toBe(true);
    expect(R.transient(new TypeError('NetworkError when attempting to fetch resource.'))).toBe(true);
    expect(R.transient(new TypeError('Load failed'))).toBe(true);
    expect(R.transient(Object.assign(new Error('x'), { name: 'AbortError' }))).toBe(true);
    for (const s of [502, 503, 504]) expect(R.transient(httpErr(s))).toBe(true);
    for (const s of [400, 401, 403, 404, 500]) expect(R.transient(httpErr(s))).toBe(false);
    expect(R.transient(new TypeError("Cannot read properties of null (reading 'textContent')"))).toBe(false);
    expect(R.transient(null)).toBe(false);
    expect(R.transientStatus(0)).toBe(true);
    expect(R.transientStatus(503)).toBe(true);
    expect(R.transientStatus(500)).toBe(false);
  });
  it('backoff: 2 s, 5 s, 10 s, 15 s, then the interval (at most 30 s), never longer than the interval', () => {
    expect([1, 2, 3, 4, 5, 9].map(n => R.retryDelay(n, 60000))).toEqual([2000, 5000, 10000, 15000, 30000, 30000]);
    expect([1, 2, 3, 4, 5].map(n => R.retryDelay(n, 5000))).toEqual([2000, 5000, 5000, 5000, 5000]);
    expect([1, 2, 3].map(n => R.retryDelay(n, 3000))).toEqual([2000, 3000, 3000]);
  });
  it('the escalated text says since when and how old the data is', () => {
    const t = R.outageText(T0, T0 - 3 * 60000, netErr(), T0 + 40000);
    expect(t).toMatch(/^No answer from the server since \d{1,2}[:.]\d{2}.*— showing data from 4 min ago\. Retrying…$/);
    expect(R.outageText(T0, 0, httpErr(503), T0)).toMatch(/\(HTTP 503\)\. Retrying…$/);
  });
});

describe('refresh.js poller: a background refresh without an answer', () => {
  it('the first failure stays quiet: data kept, small hint, no error, one console warning', async () => {
    const e = env();
    const v = view(e);
    await advance(60000);
    expect(v.runs).toHaveLength(1);
    v.server = 'down';
    await advance(60000);
    expect(v.runs).toHaveLength(2);
    expect(v.data).toBe('fresh');
    expect(v.shown).toEqual([]);
    expect(v.banner).toBe('');
    expect(v.hint()?.textContent).toBe('Reconnecting…');
    expect(e.logs.error).toEqual([]);
    expect(e.logs.warn).toHaveLength(1);
  });

  it('retries with backoff, escalates after ~30 s with a truthful message, clears on the first answer and reports once', async () => {
    const e = env();
    const v = view(e);
    v.server = 'down';
    await advance(60000); // fails at 60 s
    await advance(2000); // 62 s
    await advance(5000); // 67 s
    await advance(10000); // 77 s
    expect(v.banner).toBe(''); // 17 s of failures: still quiet
    await advance(15000); // 92 s: 32 s since the first failure
    expect(v.runs.map(r => r.at)).toEqual([60000, 62000, 67000, 77000, 92000]);
    expect(v.banner).toMatch(/^No answer from the server since .*\. Retrying…$/);
    expect(v.banner).not.toMatch(/showing data/); // this view never had an answer
    expect(v.shown).toEqual([]);
    expect(e.logs.warn).toHaveLength(2); // the first failure and the escalation, not every retry
    await advance(30000);
    expect(v.runs.map(r => r.at).slice(-1)).toEqual([122000]);
    v.server = 'up';
    await advance(30000);
    expect(v.banner).toBe('');
    expect(v.hint()).toBeNull();
    expect(v.data).toBe('fresh');
    expect(e.reports).toHaveLength(1);
    expect(e.reports[0].kind).toBe('fetch');
    expect(e.reports[0].message).toMatch(/no answer from the server for 1\.?\d* min|for \d+ s|for \d+ min/);
    expect(e.logs.info.join('\n')).toMatch(/answers again/);
    // back to the normal cadence
    await advance(60000);
    expect(v.runs.map(r => r.at).slice(-1)).toEqual([212000]);
  });

  it('a short outage (one redeploy) never shows an error and reports nothing', async () => {
    const e = env();
    const v = view(e, { intervalMs: 5000 });
    await advance(5000);
    v.server = '503';
    await advance(5000); // fail
    await advance(2000); // fail
    v.server = 'up';
    await advance(5000); // ok
    expect(v.banner).toBe('');
    expect(v.shown).toEqual([]);
    expect(v.hint()).toBeNull();
    expect(e.reports).toEqual([]);
  });

  it('a real error (500) of a background refresh is shown as before', async () => {
    const e = env();
    const v = view(e);
    v.server = '500';
    await advance(60000);
    expect(v.shown).toEqual(['HTTP 500']);
    expect(v.hint()).toBeNull();
  });

  it('a user load is not a background refresh: its failure is shown', async () => {
    const e = env();
    const v = view(e);
    v.server = 'down';
    await v.load();
    expect(v.shown).toEqual(['Failed to fetch']);
  });
});

describe('refresh.js poller: hidden tabs and wakes', () => {
  it('no background request starts while the tab is hidden', async () => {
    const e = env();
    const v = view(e);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    await advance(10 * 60000);
    expect(v.runs).toHaveLength(0);
  });

  it('a request in flight when the tab is hidden fails silently; shown again it refreshes at once', async () => {
    const e = env();
    const v = view(e);
    v.server = 'hang';
    await advance(60000);
    expect(v.runs).toHaveLength(1);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    v.server = 'down';
    v.pending.shift()!(false); // the suspended request fails while hidden
    await advance(0);
    expect(v.hint()).toBeNull();
    expect(v.shown).toEqual([]);
    expect(v.banner).toBe('');
    v.server = 'up';
    e.doc.hidden = false;
    e.fire('document', 'visibilitychange');
    await advance(0);
    expect(v.runs).toHaveLength(2);
    expect(v.data).toBe('fresh');
    expect(v.hint()).toBeNull();
  });

  it('visibilitychange + pageshow + online of one wake refresh once', async () => {
    const e = env();
    const v = view(e);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    await advance(120000);
    e.doc.hidden = false;
    e.fire('window', 'pageshow', { persisted: true });
    e.fire('document', 'visibilitychange');
    e.fire('window', 'online');
    await advance(0);
    expect(v.runs).toHaveLength(1);
    expect(v.runs[0].bg.wake).toBe(true);
  });

  it('a wake whose first request gets no answer retries once after 1.5 s, then the normal backoff', async () => {
    const e = env();
    const v = view(e);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    await advance(5000);
    v.server = 'down';
    e.doc.hidden = false;
    e.fire('document', 'visibilitychange');
    await advance(0);
    await advance(1500);
    expect(v.runs.map(r => r.at)).toEqual([5000, 6500]);
    expect(v.runs[1].bg.retry).toBe(true);
    await advance(5000); // second failure: 5 s
    expect(v.runs.map(r => r.at)).toEqual([5000, 6500, 11500]);
    expect(v.shown).toEqual([]);
  });

  it('a wake retry that succeeds leaves no trace', async () => {
    const e = env();
    const v = view(e);
    v.server = 'down';
    e.fire('window', 'online');
    await advance(0);
    v.server = 'up';
    await advance(1500);
    expect(v.runs).toHaveLength(2);
    expect(v.hint()).toBeNull();
    expect(e.reports).toEqual([]);
  });

  it('one run at a time: a wake during a run does not start another; a run left from before a hide is replaced and its late answer ignored', async () => {
    const e = env();
    const v = view(e);
    v.server = 'hang';
    await advance(60000);
    e.fire('window', 'online'); // in flight, not hidden in between: no second run
    await advance(0);
    expect(v.runs).toHaveLength(1);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    await advance(2000);
    e.doc.hidden = false;
    v.server = 'up';
    e.fire('document', 'visibilitychange');
    await advance(0);
    expect(v.runs).toHaveLength(2); // the suspended run is replaced
    expect(v.data).toBe('fresh');
    v.data = 'newest';
    v.pending.shift()!(true); // the old run answers late: the view's seq ignores it
    await advance(0);
    expect(v.data).toBe('newest');
    await advance(59999);
    expect(v.runs).toHaveLength(2);
    await advance(1);
    expect(v.runs).toHaveLength(3); // still one chain: next refresh a full interval after the wake
  });

  it('a replaced run that fails late does not reopen the outage', async () => {
    const e = env();
    const v = view(e);
    v.server = 'hang';
    await advance(60000);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    e.doc.hidden = false;
    v.server = 'up';
    await advance(1000);
    e.fire('document', 'visibilitychange');
    await advance(0);
    expect(v.runs).toHaveLength(2);
    const stale = v.runs[0].bg;
    expect(stale.stale).toBe(true);
    expect(v.poller.quiet(netErr(), stale)).toBe(true);
    expect(v.poller.failing()).toBe(false);
    expect(v.hint()).toBeNull();
  });

  it("'online' while hidden does not use up the wake: shown again, it refreshes at once", async () => {
    const e = env();
    const v = view(e);
    e.doc.hidden = true;
    e.fire('document', 'visibilitychange');
    e.fire('window', 'online');
    await advance(200);
    e.doc.hidden = false;
    e.fire('document', 'visibilitychange');
    await advance(0);
    expect(v.runs).toHaveLength(1);
  });

  it('a request started later by a finished run (a detail reload) that gets no answer schedules the quiet retry', async () => {
    const e = env();
    const v = view(e);
    await advance(60000);
    const bg = v.runs[0].bg;
    expect(bg.finished).toBe(true);
    v.server = 'up';
    expect(v.poller.quiet(netErr(), bg)).toBe(true);
    expect(v.hint()).not.toBeNull();
    await advance(2000);
    expect(v.runs).toHaveLength(2);
    expect(v.hint()).toBeNull();
  });

  it('a run the view skipped (cached answer, load already running) neither clears nor counts', async () => {
    const e = env();
    let skip = false;
    const p = e.win.EdrRefresh.poller({
      name: 's', intervalMs: 5000,
      run: (bg: any) => { if (skip) { bg.skip(); return null; } return Promise.reject(netErr()).catch((err: any) => { bg.quiet(err); }); },
    });
    await advance(5000);
    expect(p.failing()).toBe(true);
    skip = true;
    await advance(2000);
    expect(p.failing()).toBe(true);
  });

  it('the escalated message keeps the age of the data current between retries', async () => {
    const e = env();
    const v = view(e);
    await advance(60000); // an answer at 60 s
    v.server = 'down';
    await advance(60000 + 2000 + 5000 + 10000 + 15000); // escalates at 152 s
    const first = v.banner;
    expect(first).toMatch(/showing data from 2 min ago/);
    await advance(15000 * 4);
    expect(v.banner).toMatch(/showing data from 3 min ago/);
  });

  it('a request that never answers does not stop the refreshes (watchdog)', async () => {
    const e = env();
    const v = view(e, { intervalMs: 5000 });
    v.server = 'hang';
    await advance(5000);
    expect(v.runs).toHaveLength(1);
    v.server = 'up';
    await advance(30000);
    expect(v.runs).toHaveLength(2);
    expect(v.data).toBe('fresh');
  });

  it('disabled (another view, paused): no requests', async () => {
    const e = env();
    let on = false;
    const v = view(e, { enabled: () => on });
    await advance(180000);
    e.fire('window', 'online');
    expect(v.runs).toHaveLength(0);
    on = true;
    await advance(60000);
    expect(v.runs).toHaveLength(1);
  });
});

describe('refresh.js poller: the ended session keeps precedence', () => {
  it('signed out: no tick sends anything (no hammering of the proxy)', async () => {
    const e = env();
    const v = view(e);
    e.session.expired = true;
    await advance(10 * 60000);
    e.fire('window', 'online');
    await advance(5000);
    expect(v.runs).toHaveLength(0);
    e.session.expired = false;
    await advance(60000);
    expect(v.runs).toHaveLength(1);
  });

  it('a session error is left to the session dialog: no hint, no count, no error', async () => {
    const e = env();
    const v = view(e);
    const err = Object.assign(new Error('Signed out'), { name: 'SessionExpiredError', sessionExpired: true });
    expect(v.poller.quiet(err)).toBe(true);
    expect(v.poller.quiet(err, { failed: false })).toBe(true);
    expect(v.poller.failing()).toBe(false);
    expect(v.hint()).toBeNull();
  });
});

describe('client-errors.js and background refreshes', () => {
  function withReporter(answer: () => Promise<any>) {
    const posts: string[] = [];
    const e = env([REFRESH, CLIENT_ERRORS], (p, _init) => {
      if (p === '/dashboard/api/client-errors') { posts.push(p); return Promise.resolve({ ok: true, status: 204 }); }
      return answer();
    });
    return { e, posts };
  }
  const resp503 = () => Promise.resolve({ ok: false, status: 503, clone: () => ({ text: async () => 'Service Unavailable' }) });

  it('a transient failure of a background call is not reported (no answer, 503)', async () => {
    for (const answer of [() => Promise.reject(netErr()), resp503]) {
      const { e, posts } = withReporter(answer);
      await e.win.EdrRefresh.background(() => e.win.fetch('/dashboard/api/activity/sessions')).then(() => undefined, () => undefined);
      await advance(0);
      expect(posts).toEqual([]);
    }
  });

  it('nor any transient failure while the tab is hidden', async () => {
    const { e, posts } = withReporter(() => Promise.reject(netErr()));
    e.doc.hidden = true;
    await e.win.fetch('/dashboard/api/requests').catch(() => undefined);
    await advance(0);
    expect(posts).toEqual([]);
  });

  it('a user action that gets no answer, and a background 500, are still reported', async () => {
    const { e, posts } = withReporter(() => Promise.reject(netErr()));
    await e.win.fetch('/dashboard/api/requests').catch(() => undefined);
    await advance(0);
    expect(posts).toHaveLength(1);
    const r = withReporter(() => Promise.resolve({ ok: false, status: 500, clone: () => ({ text: async () => '{"error":"boom"}' }) }));
    await r.e.win.EdrRefresh.background(() => r.e.win.fetch('/dashboard/api/status'));
    await advance(0);
    expect(r.posts).toHaveLength(1);
  });

  it('a poller run marks its requests as background calls', async () => {
    const { e, posts } = withReporter(() => Promise.reject(netErr()));
    const p = e.win.EdrRefresh.poller({
      name: 'x', intervalMs: 5000,
      run: (bg: any) => e.win.fetch('/dashboard/api/requests').catch((err: any) => { bg.quiet(err); }),
    });
    await advance(5000);
    await advance(2000);
    expect(posts).toEqual([]);
    expect(p.failing()).toBe(true);
  });
});

describe('tag operation pages (tags-ops.js) on the shared policy', () => {
  const TAGS_OPS = fs.readFileSync(path.join(PUB, 'tags-ops.js'), 'utf8');
  const OP_ID = '0f0f0f0f-1111-2222-3333-444455556666';

  /** The shipped tags-ops.js in the vm with a small DOM, the dashboard / editor helpers it uses, and a fake API. */
  function opsEnv() {
    const calls: string[] = [];
    const posts: string[] = [];
    const server = { mode: 'up' as 'up' | 'down' | '503' | '500', state: 'running', hosts: 'up' as 'up' | 'down' };
    const answer = (status: number, body: unknown) => Promise.resolve({ ok: status < 400, status, json: async () => body, clone: () => ({ text: async () => JSON.stringify(body) }) });
    const op = () => ({ id: OP_ID, kind: 'add', state: server.state, requestedBy: 'alice', createdAt: '2026-11-19T14:00:00Z', counts: { hosts: 4, ok: calls.length, pending: 1 }, parameters: { add: [], addNew: [], remove: [] }, batches: { size: 3, done: 1 } });
    const e = env([REFRESH, CLIENT_ERRORS], p => {
      if (p === '/dashboard/api/client-errors') { posts.push(p); return answer(204, {}); }
      calls.push(p);
      const hosts = p.endsWith('/hosts');
      const mode = hosts && server.hosts === 'down' ? 'down' : server.mode;
      if (mode === 'down') return Promise.reject(netErr());
      if (mode === '503' || mode === '500') return answer(Number(mode), { error: 'x' });
      if (p === '/dashboard/api/tags/operations') return answer(200, { data: [op()], meta: { total: 1, total_pages: 1 } });
      return answer(200, hosts ? { data: [], meta: { total: 0, total_pages: 1 } } : { operation: op() });
    });
    const root = makeEl('div');
    const box = root.appendChild(makeEl('div'));
    box.id = 'tags-ops';
    const find = (n: any, id: string): any => {
      if (n.id === id) return n;
      for (const c of n.children) { const f = find(c, id); if (f) return f; }
      return null;
    };
    e.doc.getElementById = (id: string) => find(root, id);
    const el = (tag: string, props: Record<string, any> | null, kids?: any[]) => {
      const n = makeEl(tag);
      n.style = { setProperty() {} };
      n.classList = { add() {}, remove() {} };
      n.closest = () => ({ hidden: false });
      for (const [k, v] of Object.entries(props || {})) {
        if (k === 'text') n.textContent = v;
        else if (k === 'className' || k === 'id' || k === 'hidden' || k.startsWith('on')) n[k] = v;
        else n.attrs[k] = v;
      }
      for (const c of kids || []) if (c !== null && c !== undefined) n.appendChild(typeof c === 'string' ? Object.assign(makeEl('#text'), { textContent: c }) : c);
      return n;
    };
    e.win.location.pathname = '/dashboard/tags/operations/' + OP_ID;
    e.win.location.search = '';
    e.win.Event = class { constructor(public type: string) {} };
    e.win.dispatchEvent = () => true;
    e.win.EdrDashboard = {
      api: (p: string, init?: any) => e.win.fetch('/dashboard/api/' + p, init).then((r: any) => (r.ok ? r.json() : Promise.reject(httpErr(r.status)))),
      el, clear: (n: any) => { n.children.forEach((c: any) => { c.parentNode = null; }); n.children = []; },
      fmtDate: String, relTime: String, navigate() {},
    };
    e.win.EdrTagEditor = {
      status: () => Promise.resolve({ isAdmin: true, enabled: true }),
      tagChip: () => el('span', null), chipList: () => el('span', null), errText: (x: any) => x.message, skipLabel: String, openRevert() {},
    };
    e.run(TAGS_OPS);
    const opCalls = () => calls.filter(c => c === '/dashboard/api/tags/operations/' + OP_ID).length;
    const errorBox = () => find(root, 'ops-error');
    const hint = () => { const b = find(root, 'op-state'); return b?.parentNode?.children.find((c: any) => String(c.className).includes('edr-reconnect')) ?? null; };
    return { e, calls, posts, server, opCalls, errorBox, hint, find, root };
  }

  it('a running operation is refreshed every 3 s; finished, the polling stops', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    expect(t.opCalls()).toBe(1);
    expect(t.calls.filter(c => c.endsWith('/hosts'))).toHaveLength(1);
    await advance(3000);
    expect(t.opCalls()).toBe(2);
    await advance(3000);
    expect(t.opCalls()).toBe(3);
    t.server.state = 'done';
    await advance(3000);
    expect(t.opCalls()).toBe(4);
    await advance(60000);
    expect(t.opCalls()).toBe(4);
    expect(t.e.win.EdrRefresh._pollers).toHaveLength(0);
  });

  it('nothing is asked while the tab is hidden; shown again it refreshes at once', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.e.doc.hidden = true;
    t.e.fire('document', 'visibilitychange');
    await advance(60000);
    expect(t.opCalls()).toBe(1);
    t.e.doc.hidden = false;
    t.e.fire('document', 'visibilitychange');
    await advance(0);
    expect(t.opCalls()).toBe(2);
  });

  it('a refresh without an answer: nothing red, the shared hint, quiet retries, no client-error report; the answer clears it', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.server.mode = 'down';
    await advance(3000); // fails
    expect(t.errorBox().hidden).toBe(true);
    expect(t.hint()?.textContent).toBe('Reconnecting…');
    await advance(2000); // quiet retry (2 s), fails again
    expect(t.opCalls()).toBe(3);
    t.server.mode = '503';
    await advance(3000); // backoff capped at the 3 s cadence
    expect(t.opCalls()).toBe(4);
    expect(t.errorBox().hidden).toBe(true);
    expect(t.posts).toEqual([]);
    expect(t.e.logs.error.filter(l => l.includes('[tags]'))).toEqual([]);
    t.server.mode = 'up';
    await advance(3000);
    expect(t.opCalls()).toBe(5);
    expect(t.hint()).toBeNull();
    expect(t.errorBox().hidden).toBe(true);
  });

  it('a long outage is shown truthfully after ~30 s; a real error (500) is shown at once', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.server.mode = 'down';
    await advance(20000);
    expect(t.errorBox().hidden).toBe(true);
    await advance(15000);
    expect(t.errorBox().hidden).toBe(false);
    expect(t.errorBox().textContent).toMatch(/^No answer from the server since .* — showing data from .* ago\. Retrying…$/);
    t.server.mode = '500';
    await advance(3000);
    expect(t.errorBox().textContent).toMatch(/^Could not load the operation: HTTP 500 \(retrying\)$/);
    expect(t.e.logs.error.some(l => l.includes('[tags] could not load tag operation'))).toBe(true);
  });

  it('a host read without an answer during a refresh stays quiet and is read again on the next refresh', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.server.hosts = 'down';
    await advance(3000); // the counts moved: hosts re-read, no answer
    const hostReads = () => t.calls.filter(c => c.endsWith('/hosts')).length;
    const before = hostReads();
    expect(t.errorBox().hidden).toBe(true);
    expect(t.posts).toEqual([]);
    t.server.hosts = 'up';
    await advance(3000);
    expect(hostReads()).toBeGreaterThan(before);
    expect(t.hint()).toBeNull();
  });

  it('host reads that keep getting no answer escalate like any outage (the operation read alone does not clear it)', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.server.hosts = 'down';
    await advance(20000);
    expect(t.errorBox().hidden).toBe(true);
    await advance(15000);
    expect(t.errorBox().hidden).toBe(false);
    expect(t.errorBox().textContent).toMatch(/^No answer from the server since .*Retrying…$/);
    t.server.hosts = 'up';
    await advance(3000);
    expect(t.errorBox().hidden).toBe(true);
    expect(t.hint()).toBeNull();
  });

  it('finished while its host read gets no answer: retried quietly, then the polling stops', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.server.hosts = 'down';
    t.server.state = 'done';
    await advance(3000); // the operation is done, its last host read gets no answer
    expect(t.errorBox().hidden).toBe(true);
    expect(t.e.win.EdrRefresh._pollers).toHaveLength(1);
    t.server.hosts = 'up';
    await advance(2000); // quiet retry: operation + hosts, then no more polling
    const n = t.opCalls();
    expect(t.calls.slice(-1)[0]).toMatch(/\/hosts$/);
    await advance(60000);
    expect(t.opCalls()).toBe(n);
    expect(t.e.win.EdrRefresh._pollers).toHaveLength(0);
    expect(t.errorBox().hidden).toBe(true);
  });

  it('the list refreshes while an operation runs and stops when none does', async () => {
    const t = opsEnv();
    t.e.win.location.pathname = '/dashboard/tags/operations';
    t.e.win.EdrTagOps.show({ page: 'ops' });
    await advance(0);
    const list = () => t.calls.filter(c => c === '/dashboard/api/tags/operations').length;
    expect(list()).toBe(1);
    await advance(3000);
    expect(list()).toBe(2);
    t.server.state = 'done';
    await advance(3000);
    await advance(30000);
    expect(list()).toBe(3);
  });

  it('leaving the page drops its poller', async () => {
    const t = opsEnv();
    t.e.win.EdrTagOps.show({ page: 'op', id: OP_ID });
    await advance(0);
    t.e.win.EdrTagOps.hide();
    await advance(30000);
    expect(t.opCalls()).toBe(1);
    expect(t.e.win.EdrRefresh._pollers).toHaveLength(0);
  });
});

describe('every polling view uses the shared policy', () => {
  const read = (f: string) => fs.readFileSync(path.join(PUB, f), 'utf8');
  it.each([
    ['app.js', 3], ['activity.js', 1], ['quarantine.js', 2], ['errors.js', 1], ['components/edr-navbar.js', 2], ['tags-ops.js', 1],
  ])('%s creates its pollers with EdrRefresh.poller', (f, n) => {
    expect((read(f).match(/EdrRefresh\.poller\(|R\.poller\(/g) || []).length).toBe(n);
  });
  it('no polling setInterval is left in the views', () => {
    for (const f of ['activity.js', 'quarantine.js', 'errors.js', 'tags-ops.js']) expect(read(f)).not.toMatch(/setInterval\(/);
    // the tag operation pages have no timers of their own at all
    expect(read('tags-ops.js')).not.toMatch(/setTimeout\(/);
    // app.js keeps only the download button's cookie watch (a user action, no request)
    expect(read('app.js')).not.toMatch(/state\.(timer|statusTimer|remoteShellTimer) = setInterval/);
  });
  it('quarantine: the 60 s list refresh and a follow-up read never overlap (one list read at a time)', () => {
    const q = read('quarantine.js');
    // a background refresh skips while a list read is on its way; the follow-up read waits for it (its answer re-arms it)
    expect(q).toMatch(/if \(bg && listReading\(\)\) \{ bg\.skip\(\); return Promise\.resolve\(\); \}/);
    expect(q).toMatch(/var fire = function \(\) \{[\s\S]*?if \(listReading\(\)\) \{ state\.followTimer = setTimeout\(fire, FOLLOW_MS\); return; \}[\s\S]*?load\(false, true\)/);
    // set when a read starts, cleared when that read is over (also when it failed); a hung read stops counting
    expect(q).toMatch(/state\.inflight = seq;\s*state\.inflightAt = Date\.now\(\);/);
    expect(q).toMatch(/clearTimeout\(spin\);\s*if \(state\.inflight === seq\) state\.inflight = 0;\s*if \(seq !== state\.seq\) return;/);
    expect(q).toMatch(/function listReading\(\) \{ return !!state\.inflight && Date\.now\(\) - state\.inflightAt < 60000; \}/);
  });

  it('errors card: an outage is over only once a deep-linked group answered too; a missed group keeps its link', () => {
    const src = read('errors.js');
    const load = src.slice(src.indexOf('  function load(bg) {'), src.indexOf('  // ---------- detail ----------'));
    // no ok() / hiding of the error between the list answer and the group read
    expect(load).not.toMatch(/\.then\(function \(d\) \{\s*\$\('err-error'\)\.hidden = true;\s*if \(state\.timer\) state\.timer\.ok\(\);/);
    expect(load).toMatch(/return \(bg \? bg\.calls\(detail\) : detail\(\)\)\.then\(function \(g\) \{\s*state\.linkPending = null;\s*answered\(\);/);
    // gone (404): the list without it; no answer: the link stays, the policy decides what is shown, and the
    // background refresh (otherwise paused while a group is open) asks again for that link
    expect(load).toMatch(/if \(e && e\.status === 404\) \{ state\.linkPending = null; answered\(\); state\.openId = null; writeUrl\(\); renderRows\(d\); return; \}/);
    expect(load).toMatch(/state\.linkPending = state\.openId;/);
    expect(src).toMatch(/enabled: function \(\) \{ return \(!state\.openId \|\| state\.linkPending === state\.openId\) && onStatusVisible\(\); \}/);
    expect(load).toMatch(/if \(state\.timer && state\.timer\.quiet\(e, bg\)\) return;\s*console\.error\('\[errors\] could not load the linked error:'/);
  });

  it('refresh.js loads after session.js and client-errors.js and before the views', () => {
    const html = read('index.html');
    const at = (s: string) => html.indexOf(s);
    expect(at('/dashboard/refresh.js')).toBeGreaterThan(at('/dashboard/client-errors.js'));
    expect(at('/dashboard/refresh.js')).toBeGreaterThan(at('/dashboard/session.js'));
    expect(at('/dashboard/refresh.js')).toBeLessThan(at('/dashboard/components/edr-navbar.js'));
    expect(at('/dashboard/refresh.js')).toBeLessThan(at('/dashboard/app.js'));
  });
});
