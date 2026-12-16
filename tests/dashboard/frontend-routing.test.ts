/**
 * Dashboard front-end: URL follows the UI as History API paths (/dashboard/requests/<id>,
 * /dashboard/hosts/<ref>, old #-links and /dashboard/status/requests/<id> converted), hostname links,
 * Status page rows linking to the request page, and the request detail panel docked below the
 * requests view's cards (never inside a table).
 * No DOM in this jest setup: the router is evaluated on its own, the rest is checked statically.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const read = (f: string): string => fs.readFileSync(path.join(PUB, f), 'utf8');
const app = read('app.js');
const html = read('index.html');
const css = read('style.css');
const inventory = read('inventory.js');
const navbar = read('components/edr-navbar.js');

type Route = { view: string; request?: string | null; host?: string | null; audit?: boolean };
interface Router {
  parseRoute: (p: string) => Route;
  routePath: (r: Route) => string;
  legacyHashPath: (h: string) => string | null;
  isRoutePath: (p: string) => boolean;
}

function loadRouter(): Router {
  const start = app.indexOf('  var REQ_ID = ');
  const end = app.indexOf('  function currentRoute()');
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('console', "var BASE = '/dashboard/';\n" + app.slice(start, end)
    + '\nreturn { parseRoute: parseRoute, routePath: routePath, legacyHashPath: legacyHashPath, isRoutePath: isRoutePath };')(console) as Router;
}

describe('dashboard routing (History API paths)', () => {
  const { parseRoute, routePath, legacyHashPath, isRoutePath } = loadRouter();
  const id = '3f1c2a9e-1b2c-4d5e-8f90-0123456789ab';

  it('selects the view from the path', () => {
    expect(parseRoute('/dashboard/')).toEqual({ view: 'requests', request: null, audit: false });
    expect(parseRoute('/dashboard')).toEqual({ view: 'requests', request: null, audit: false });
    expect(parseRoute('/dashboard/audit')).toEqual({ view: 'requests', request: null, audit: true });
    expect(parseRoute('/dashboard/status')).toEqual({ view: 'status', request: null });
    expect(parseRoute('/dashboard/status/')).toEqual({ view: 'status', request: null });
    expect(parseRoute('/dashboard/hosts')).toEqual({ view: 'hosts', host: null });
  });

  it('parses request deep links; the Status page form of earlier builds is the request page', () => {
    expect(parseRoute('/dashboard/requests/' + id)).toEqual({ view: 'requests', request: id });
    expect(parseRoute('/dashboard/status/requests/' + id)).toEqual({ view: 'requests', request: id });
    expect(routePath(parseRoute('/dashboard/status/requests/' + id))).toBe('/dashboard/requests/' + id);
    expect(routePath({ view: 'status', request: id })).toBe('/dashboard/status');
    expect(parseRoute('/dashboard/requests/bad%20id')).toEqual({ view: 'requests', request: null, audit: false });
  });

  it('parses host deep links, decoding the reference', () => {
    expect(parseRoute('/dashboard/hosts/PC-0042')).toEqual({ view: 'hosts', host: 'PC-0042' });
    expect(parseRoute('/dashboard/hosts/' + encodeURIComponent('pc 1.corp.example'))).toEqual({ view: 'hosts', host: 'pc 1.corp.example' });
    expect(parseRoute('/dashboard/hosts/%E0%A4%A')).toEqual({ view: 'hosts', host: '%E0%A4%A' }); // malformed: kept as is
  });

  it('routePath is the inverse of parseRoute', () => {
    for (const p of ['/dashboard/', '/dashboard/audit', '/dashboard/status',
      '/dashboard/requests/' + id, '/dashboard/hosts', '/dashboard/hosts/PC-0042', '/dashboard/hosts/pc%201.corp.example']) {
      expect(routePath(parseRoute(p))).toBe(p);
    }
  });

  it('converts the hash links of earlier builds (mails already sent) to their path', () => {
    expect(legacyHashPath('#requests/' + id)).toBe('/dashboard/requests/' + id);
    expect(legacyHashPath('#status/requests/' + id)).toBe('/dashboard/requests/' + id);
    expect(legacyHashPath('#status')).toBe('/dashboard/status');
    expect(legacyHashPath('#audit')).toBe('/dashboard/audit');
    expect(legacyHashPath('#hosts')).toBe('/dashboard/hosts');
    expect(legacyHashPath('#hosts/' + encodeURIComponent('pc 1.corp'))).toBe('/dashboard/hosts/pc%201.corp');
    // In-page anchors and anything unknown are left alone
    expect(legacyHashPath('#net-card')).toBeNull();
    expect(legacyHashPath('#mail-card')).toBeNull();
    expect(legacyHashPath('#requests/bad id')).toBeNull();
    expect(legacyHashPath('')).toBeNull();
  });

  it('recognises the same view paths the server answers with index.html', () => {
    for (const p of ['/dashboard/', '/dashboard', '/dashboard/audit', '/dashboard/status', '/dashboard/status/requests/' + id,
      '/dashboard/requests/' + id, '/dashboard/hosts', '/dashboard/hosts/PC-0042']) {
      expect(isRoutePath(p)).toBe(true);
      if (p !== '/dashboard/' && p !== '/dashboard') expect(PAGE_ROUTE.test(p)).toBe(true);
    }
    for (const p of ['/dashboard/api/me', '/dashboard/app.js', '/dashboard/vendor/bootstrap.css', '/dashboard/nope',
      '/api-docs', '/setup/', '/dashboard/requests/', '/dashboard/hosts/a/b']) {
      expect(isRoutePath(p)).toBe(false);
      expect(PAGE_ROUTE.test(p)).toBe(false);
    }
  });

  it('navbar links are paths and highlight Status / Hosts for their sub-paths', () => {
    const nav = loadNav();
    const hrefs = nav.PAGES.map(p => p.href);
    expect(hrefs).toEqual(expect.arrayContaining(['/dashboard/audit', '/dashboard/hosts', '/dashboard/status', '/api-docs']));
    for (const h of hrefs) expect(h).not.toContain('#');
    expect(activeOf(nav, '/dashboard/status')).toBe('status');
    expect(activeOf(nav, '/dashboard/status/verify')).toBe('verify');
    expect(activeOf(nav, '/dashboard/hosts/PC-0042')).toBe('hosts');
    expect(navbar).toContain("addEventListener('popstate'");
    expect(navbar).not.toContain('location.hash');
  });

  it('view switches push, panels replace, Back/Forward re-route, plain left-clicks only', () => {
    expect(app).toMatch(/function setPath\(p\) \{[\s\S]*?history\.replaceState/);
    expect(app).toMatch(/function navigate\(url\) \{[\s\S]*?history\.pushState/);
    expect(app).toContain("addEventListener('popstate'");
    expect(app).toContain('e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey');
    expect(app).toContain('convertLegacyHash();');
    expect(inventory).toContain("addEventListener('hidden.bs.offcanvas'");
    expect(inventory).toMatch(/history\.replaceState/);
    expect(inventory).toMatch(/open: function \(ref\)/);
    expect(inventory).not.toContain('location.hash');
  });

  it('every asset and API URL is absolute (the page is also served from deep paths; base-uri is none)', () => {
    expect(app).toContain("var BASE = '/dashboard/';");
    expect(app).toContain("var API = BASE + 'api/';");
    expect(html).not.toMatch(/<base\b/);
    const refs = [...html.matchAll(/\s(?:href|src)="([^"]*)"/g)].map(m => m[1]);
    expect(refs.length).toBeGreaterThan(10);
    for (const r of refs) expect(r).toMatch(/^(\/dashboard\/|data:)/);
    for (const src of [app, inventory, navbar, read('mail.js'), read('network.js'), read('presence.js')]) {
      for (const m of src.matchAll(/fetch\(\s*'([^']*)'/g)) expect(m[1]).toMatch(/^\//);
    }
  });
});

describe('request detail panel placement', () => {
  it('has one full-width dock below the requests view cards; the Status page has none', () => {
    expect(html).toContain('<tbody id="requests-body">');
    expect(html).toMatch(/<div id="detail-dock" class="col-12 detail-dock" data-view="requests"[^>]*hidden><\/div>\s*<\/div>\s*<\/div>\s*<div id="status-page"/);
    expect(html).toContain('<div id="status-active" class="status-active">');
    expect(html).toContain('<tbody id="status-recent">');
    expect(html).not.toContain('data-dock');
    expect(html).not.toContain('status-detail-');
    expect(app).not.toContain('status-detail-');
    expect(app).not.toContain("'status/requests/'");
    expect(app).toMatch(/function requestPath\(id\) \{\s*return BASE \+ 'requests\/' \+ id;/);
  });

  it('Status page rows lead to /dashboard/requests/<id> (pushState), with a real link inside', () => {
    const active = app.slice(app.indexOf('function renderActive('), app.indexOf('function renderRecent('));
    const recent = app.slice(app.indexOf('function renderRecent('), app.indexOf('function loadStatus('));
    for (const src of [active, recent]) {
      expect(src).toContain('linkRow(');
      expect(src).toContain('requestLink(r, ');
      expect(src).not.toContain('hookRow(');
    }
    const linkRow = app.slice(app.indexOf('function linkRow('), app.indexOf('var detailSeq'));
    expect(linkRow).toMatch(/closest\('button, a, input, select, textarea'\)/); // hostname / request links route themselves
    expect(linkRow).toContain('navigate(url');
    expect(linkRow).toContain('rememberScroll()');
    expect(linkRow).toContain("window.open(url, '_blank', 'noopener')");
    expect(linkRow).toContain("addEventListener('auxclick'");
    expect(app).toMatch(/function requestLink\(r, content\) \{\s*return el\('a', \{ className: 'request-link', href: requestPath\(r\.id\)/);
    expect(app).toMatch(/addEventListener\('popstate', function \(e\) \{[\s\S]*?restoreScroll\(e\.state\)/);
    expect(app).toContain('convertLegacyStatusPath();');
    expect(css).not.toMatch(/\.status-row[^{]*\.expanded/);
  });

  it('no longer opens inside a table', () => {
    expect(app).not.toContain('detail-row');
    expect(app).not.toContain('detail-fallback');
    expect(html).not.toContain('detail-fallback');
    expect(css).not.toContain('detail-row');
    expect(css).not.toContain('detail-fallback');
  });

  it('hostnames are links to /dashboard/hosts/<name> that the row click ignores', () => {
    expect(app).toMatch(/href: BASE \+ 'hosts\/' \+ encodeURIComponent\(name\)/);
    expect(app).toMatch(/closest\('button, a, input, select, textarea'\)/);
    expect((app.match(/hostLink\(r\.hostname/g) || []).length).toBeGreaterThanOrEqual(4); // table, panel head, status active, status recent
  });
});

describe('requests table layout', () => {
  it('keeps Status and Actions on screen beside the form (seen at 1280 and 1728 px)', () => {
    expect(html).toContain('<div class="col-lg-4">');
    expect(html).toContain('<div class="col-lg-8">');
    expect(html).toMatch(/<table id="requests-table" class="[^"]*req-table scope-mine/);
    expect(html).toContain('<th class="col-requester">Requester</th>');
    expect((html.match(/<th class="[^"]*col-wide[^"]*">/g) || []).length).toBe(1); // Size; attempts sit under the status badge
    expect(app).toContain("$('requests-table').classList.toggle('scope-mine', tab !== 'all')");
    expect(css).toMatch(/\.req-table\.scope-mine \.col-requester \{ display: none; \}/);
    expect(css).toMatch(/\.edr-table td \.presence-line \{ max-width: 8rem;[^}]*white-space: nowrap; \}/);
  });

  it('lines columns up with their headers and keeps rows one line high (table polish)', () => {
    // the selected-row chevron room is kept in the header of the selectable lists too
    expect((html.match(/class="table table-hover table-sm edr-table edr-selectable/g) || []).length).toBe(2);
    expect(css).toContain('.edr-table.edr-selectable > thead > tr > th:first-child { padding-left: 1.1rem; }');
    // paths: one line, directory shortened, file name whole; no character-level wrapping in lists
    expect(app).toContain("el('td', { className: 'path', title: r.filePath }, [pathSplit(r.filePath)])");
    expect(app).not.toContain('path-clamp');
    expect(css).not.toContain('path-clamp');
    // requester truncates with a tooltip; attempts only under an active request's badge
    expect(app).toContain("truncCell('col-requester'");
    expect(app).not.toContain('Attempts / next');
    expect(html).not.toContain('Attempts / next');
    // Prev / Next only when there is more than one page
    expect(app).toContain("prev.closest('.pagination').hidden = pages <= 1;");
  });

  it('shows no next attempt for a finished request and keeps raw event JSON behind a toggle in the URL', () => {
    expect(app).toMatch(/if \(r\.nextAttemptAt && CANCELLABLE\[r\.status\] && r\.status !== 'retrieving'\) field\(dl, 'Next attempt'/);
    expect(app).toContain("setSearchParam('events', on ? 'raw' : null)");
    expect(app).toContain("new URLSearchParams(window.location.search).get('events') === 'raw'");
    expect(css).toContain('.timeline.show-raw .ev-detail { display: block; }');
  });

  it('Status page progress bars still move under prefers-reduced-motion (Bootstrap turns them off)', () => {
    expect(css).toMatch(/\.edr-progress \.progress-bar-animated \{ animation: 1s linear infinite progress-bar-stripes; \}/);
  });

  it('declares the service icon (SVG, PNG fallback, apple-touch) with absolute paths', () => {
    expect(html).toContain('<link rel="icon" href="/dashboard/favicon.svg" type="image/svg+xml">');
    expect(html).toContain('<link rel="icon" href="/dashboard/favicon-32.png" type="image/png" sizes="32x32">');
    expect(html).toContain('<link rel="apple-touch-icon" href="/dashboard/apple-touch-icon.png">');
  });
});

/** A slice of app.js between two markers (run with new Function and its free variables as parameters). */
function slice(from: string, to: string): string {
  const start = app.indexOf(from);
  const end = app.indexOf(to, start);
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return app.slice(start, end);
}

describe('table and timeline text helpers', () => {
  type Node = { tag: string; className?: string; text?: string; children: Array<Node | null> };
  const el = (tag: string, attrs: { className?: string; text?: string } | null, children?: Array<Node | null>): Node =>
    ({ tag, className: attrs?.className, text: attrs?.text, children: children || [] });
  type Pieces = { dir: string; sep: string; file: string };
  const lib = new Function('el', slice('  function splitPath(p)', '  /**\n   * Shorten every path under')
    + '\nreturn { pathSplit: pathSplit, shortenPath: shortenPath };')(el) as
    { pathSplit: (p: string) => Node; shortenPath: (p: string, max: number) => Pieces };
  const parts = (p: string) => lib.pathSplit(p).children.filter(Boolean).map(c => [c!.className, c!.text]);
  const shown = (p: string, max: number) => { const r = lib.shortenPath(p, max); return r.dir + r.sep + r.file; };

  it('splits a path into directory and file name at the last separator, never inside a name', () => {
    expect(parts('\\\\fileserver01\\share\\home\\Documents\\Test.txt')).toEqual([
      ['path-dir', '\\\\fileserver01\\share\\home\\Documents'], ['path-sep', '\\'], ['path-file', 'Test.txt']]);
    expect(parts('/home/user/.cache/payload.bin')).toEqual([['path-dir', '/home/user/.cache'], ['path-sep', '/'], ['path-file', 'payload.bin']]);
    expect(parts('C:\\Users/mixed\\name.log')).toEqual([['path-dir', 'C:\\Users/mixed'], ['path-sep', '\\'], ['path-file', 'name.log']]);
    expect(parts('notes.txt')).toEqual([['path-file', 'notes.txt']]);
    expect(parts('C:\\DumpStack.log')).toEqual([['path-dir', 'C:'], ['path-sep', '\\'], ['path-file', 'DumpStack.log']]);
    expect(parts('/etc')).toEqual([['path-sep', '/'], ['path-file', 'etc']]);
    expect(parts('C:\\Users\\jdoe\\')).toEqual([['path-dir', 'C:\\Users'], ['path-sep', '\\'], ['path-file', 'jdoe\\']]);
  });

  it('shortens the folder in the middle first and the file name only when it alone does not fit', () => {
    const p = 'C:\\Users\\user002\\Desktop\\Projects\\notes.txt';
    expect(shown(p, 99)).toBe(p);
    expect(shown(p, p.length)).toBe(p);
    expect(shown(p, 37)).toBe('C:\\Users\\…\\Desktop\\Projects\\notes.txt');
    expect(shown(p, 34)).toBe('C:\\Users\\…\\Projects\\notes.txt');
    expect(shown(p, 28)).toBe('C:\\Users\\user002\\…\\notes.txt'); // the nearest folder does not fit: the next one from the start does
    expect(shown(p, 27)).toBe('C:\\Users\\…\\notes.txt');
    expect(shown(p, 20)).toBe('C:\\Users\\…\\notes.txt');
    expect(shown(p, 14)).toBe('C:\\…\\notes.txt');
    expect(shown(p, 11)).toBe('…\\notes.txt');
    // UNC: the server and share stay, then the folders nearest the file
    const unc = '\\\\fileserver01.corp.example.com\\share\\home\\user005\\Documents\\Testing data set.txt';
    expect(shown(unc, 70)).toBe('\\\\fileserver01.corp.example.com\\share\\…\\Documents\\Testing data set.txt');
    expect(shown(unc, 40)).toBe('\\\\fileserver01.cor…\\Testing data set.txt');
    // the file name alone too long: shortened in the middle, its end and extension kept
    const long = 'C:\\x\\quarterly report final v2 (copy).docx';
    const r = lib.shortenPath(long, 24);
    expect(r.dir + r.sep).toBe('');
    expect(r.file).toHaveLength(24);
    expect(r.file.endsWith('(copy).docx')).toBe(true);
    expect(r.file.startsWith('quarterly')).toBe(true);
    // every result fits
    for (let max = 2; max < 90; max++) expect(shown(unc, max).length).toBeLessThanOrEqual(max);
  });

  const summary = new Function('STATUS_LABEL', 'fmtSize', slice('  /** One readable line for an event', '  /** Consecutive detail-less')
    + '\nreturn eventSummary;')({ queued: 'Queued', retrieving: 'Retrieving', ready: 'Ready' }, (n: number) => n + ' B') as
    (e: { type: string; detail?: Record<string, unknown> | null }) => string;

  it('renders event details as short readable text', () => {
    expect(summary({ type: 'status_changed', detail: { from: 'queued', to: 'retrieving', queueStatus: 'pending', attempts: 0 } })).toBe('Queued → Retrieving');
    expect(summary({ type: 'status_changed', detail: { from: 'retrieving', to: 'ready', attempts: 1 } })).toBe('Retrieving → Ready · attempt 1');
    expect(summary({ type: 'notified', detail: { status: 'ready', channel: 'mail', attempt: 1, messageId: '<x@y>' } })).toBe('mail sent (Ready)');
    expect(summary({ type: 'mail_failed', detail: { status: 'ready', attempts: 3, error: 'refused' } })).toBe('mail not sent after 3 attempts · refused');
    expect(summary({ type: 'created', detail: { hostname: 'H', endpointId: 'e', filePath: 'p', queueJobId: 'j', deviceOnline: true } })).toBe('host online at submit');
    expect(summary({ type: 'downloaded', detail: { bytes: 12, passwordZip: true } })).toBe('12 B · as password ZIP');
    expect(summary({ type: 'viewed', detail: null })).toBe('');
  });

  it('folds repeated detail-less events of one actor into one timeline entry', () => {
    const runs = new Function(slice('  function timelineRuns(events)', '  function rawEventsShown()') + '\nreturn timelineRuns;')() as
      (e: Array<{ type: string; actorUsername: string; detail?: unknown }>) => unknown[][];
    const v = (actor: string) => ({ type: 'viewed', actorUsername: actor, detail: null });
    const r = runs([{ type: 'created', actorUsername: 'a', detail: { x: 1 } }, v('a'), v('a'), v('b'), v('a')]);
    expect(r.map(x => x.length)).toEqual([1, 2, 1, 1]);
    // via: 'dashboard' alone counts as no detail (views recorded by the service layer still fold); MCP views stay apart
    const d = (actor: string, via: string) => ({ type: 'viewed', actorUsername: actor, detail: { via } });
    expect(runs([d('a', 'dashboard'), v('a'), d('a', 'dashboard'), d('a', 'mcp')]).map(x => x.length)).toEqual([3, 1]);
  });

  it('marks MCP events in the summary; the dashboard entry point adds nothing', () => {
    expect(summary({ type: 'viewed', detail: { via: 'dashboard' } })).toBe('');
    expect(summary({ type: 'viewed', detail: { via: 'mcp' } })).toBe('via MCP');
    expect(summary({ type: 'cancelled', detail: { from: 'queued', via: 'mcp' } })).toBe('was Queued · via MCP');
  });
});
