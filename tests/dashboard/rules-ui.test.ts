/**
 * Rules page front-end: the router (app.js) knows /dashboard/rules[/<id>], the server serves index.html for them
 * (PAGE_ROUTE), the navbar item and its active state, rules.js URL state (filters in the query, the rule in the path)
 * evaluated without a DOM, errors to the console, text only through textContent. Static checks otherwise.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const read = (f: string): string => fs.readFileSync(path.join(PUB, f), 'utf8');
const app = read('app.js');
const rules = read('rules.js');
const html = read('index.html');
const nav = loadNav();
const ID = 'a1a1a1a1a1a1a1a1a1a1a1a1';

function loadRouter() {
  const start = app.indexOf('  var REQ_ID = ');
  const end = app.indexOf('  function currentRoute()');
  return new Function('console', "var BASE = '/dashboard/';\n" + app.slice(start, end)
    + '\nreturn { parseRoute: parseRoute, routePath: routePath, isRoutePath: isRoutePath };')(console) as {
    parseRoute: (p: string) => Record<string, unknown>; routePath: (r: Record<string, unknown>) => string; isRoutePath: (p: string) => boolean;
  };
}

/** rules.js's readUrl / listQs over a fake location. */
function loadRulesUrl(pathname: string, search: string) {
  const win: Record<string, unknown> = { location: { pathname, search }, addEventListener: () => undefined };
  new Function('window', 'document', 'history', 'console', 'setTimeout', 'clearTimeout', 'URLSearchParams', rules)(
    win, {}, {}, console, setTimeout, clearTimeout, URLSearchParams);
  return win.EdrRules as { _readUrl: () => Record<string, any>; _listQs: (v: Record<string, unknown>) => string; _consoleDate: (s: string) => string; route: () => void; hide: () => void };
}

describe('Rules page routing', () => {
  const r = loadRouter();

  it('parses the list and an opened rule; other ids are not a rules view', () => {
    expect(r.parseRoute('/dashboard/rules')).toEqual({ view: 'rules', rule: null });
    expect(r.parseRoute('/dashboard/rules/')).toEqual({ view: 'rules', rule: null });
    expect(r.parseRoute(`/dashboard/rules/${ID.toUpperCase()}`)).toEqual({ view: 'rules', rule: ID });
    expect(r.routePath({ view: 'rules', rule: ID })).toBe(`/dashboard/rules/${ID}`);
    expect(r.isRoutePath('/dashboard/rules')).toBe(true);
    expect(r.isRoutePath(`/dashboard/rules/${ID}`)).toBe(true);
    expect(r.isRoutePath('/dashboard/rules/not-an-id')).toBe(false);
  });

  it('the server answers the deep links with the page', () => {
    expect(PAGE_ROUTE.test('/dashboard/rules')).toBe(true);
    expect(PAGE_ROUTE.test(`/dashboard/rules/${ID}`)).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/rules/x')).toBe(false);
  });

  it('page, script, stylesheet, navbar item and active state are wired', () => {
    expect(html).toContain('<div id="rules-page"');
    expect(html).toContain('/dashboard/rules.js');
    expect(html).toContain('/dashboard/rules.css');
    expect(nav.navMatch('/dashboard/rules')!.href).toBe('/dashboard/rules');
    for (const p of ['/dashboard/rules', '/dashboard/rules/', `/dashboard/rules/${ID}`]) expect(activeOf(nav, p)).toBe('rules');
    expect(app).toContain("window.EdrRules.route()");
    expect(app).toContain("console.error('[route] Rules view requested but rules.js is not loaded')");
    expect(app).toContain('renderRulesCard(wrap, st.rules)');
  });
});

describe('rules.js URL state', () => {
  it('reads filters, sort, page and the opened rule from the URL; drops unknown values', () => {
    const v = loadRulesUrl(`/dashboard/rules/${ID}`, '?q=vbs&enabled=off&severity=3&kind=yara&hits=1&sort=open&dir=desc&page=2&ipage=3')._readUrl();
    expect(v).toMatchObject({ q: 'vbs', enabled: 'off', severity: '3', kind: 'yara', hits: '1', sort: 'open', dir: 'desc', page: 2, rule: ID, ipage: 3 });
    const bad = loadRulesUrl('/dashboard/rules', '?enabled=maybe&severity=x&kind=nope&sort=evil&dir=up&page=-4&hits=yes')._readUrl();
    expect(bad).toMatchObject({ enabled: '', severity: '', kind: '', sort: '', dir: '', page: 1, hits: '', rule: null });
  });

  it('writes short query strings (defaults left out) and shows console times as the console does', () => {
    const m = loadRulesUrl('/dashboard/rules', '');
    expect(m._listQs({ q: 'vbs', enabled: '', severity: '', kind: 'basic', hits: '', sort: '', dir: '', page: 1 })).toBe('q=vbs&kind=basic');
    expect(m._listQs({ q: '', enabled: 'on', severity: '', kind: '', hits: '1', sort: 'hit', dir: 'desc', page: 3 })).toBe('enabled=on&hits=1&sort=hit&dir=desc&page=3');
    expect(m._consoleDate('2026-12-03T11:34:05')).toBe('03/12/2026, 11:34');
  });

  it('a pending search never takes the URL back after a rule was opened; the return list travels in the history entry', () => {
    expect(rules).toContain("if (state.active && !readUrl().rule) { goList(fromInputs(), 'replace'); load(); }");
    expect(rules).toMatch(/function openRule\(id\) \{\n    clearTimeout\(state\.typing\);/);
    expect(rules).toContain("go(BASE + '/' + id, 'push', { rulesList: window.location.search });");
    expect(app).toContain('Object.assign({}, prev, { scrollY: window.scrollY })');
  });

  it('every failure is logged to the console; text never goes in as HTML', () => {
    expect(rules).toContain("console.error('[rules] list failed:', e)");
    expect(rules).toContain("console.error('[rules] rule ' + id + ' failed:', e)");
    expect(rules).toContain("console.error('[rules] refresh request failed:', e)");
    expect(rules).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML/);
    expect(rules).toContain("window.EdrRefresh.poller(");
    // Read-only: no write to a rule
    expect(rules).not.toMatch(/method: '(PUT|DELETE|PATCH)'/);
  });

  it('an incident row links to the GravityZone console with the server-built consoleUrl (http(s) only, new tab, no referrer)', () => {
    const start = rules.indexOf('  function consoleLink(url)');
    const fn = rules.slice(start, rules.indexOf('\n  }\n', start) + 4);
    const el = (tag: string, attrs: Record<string, unknown>) => ({ tag, attrs });
    const consoleLink = new Function('el', fn + '\nreturn consoleLink;')(el) as (u: unknown) => unknown;
    const url = 'https://console.example.test/#!/incidents/0123456789abcdef01234567';
    expect(consoleLink(url)).toMatchObject({ tag: 'a', attrs: { href: url, target: '_blank', rel: 'noopener noreferrer', title: 'Open in GravityZone' } });
    for (const bad of [null, undefined, '', 'javascript:alert(1)', '/relative', 42]) expect(consoleLink(bad)).toBeNull();
    expect(rules).toContain('consoleLink(i.consoleUrl)');
  });
});
