/**
 * Console activity page: view state in the URL (path + query round trip, invalid values dropped, header click
 * order), the server's page routes, and its navbar entry (position, visibility, active state) and the Hosts cross-link.
 * No DOM in this jest setup: the pure URL block of activity.js is evaluated on its own, the rest is checked statically.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const js = fs.readFileSync(path.join(PUB, 'activity.js'), 'utf8');

interface View { [k: string]: string | number }
interface UrlState {
  parseActivityPath: (p: string) => { view: string; item: string | null; session: string | null } | null;
  activityPath: (r: { view: string; item?: string | null; session?: string | null }) => string;
  emptyView: () => View;
  parseActivityQuery: (s: string, view: string) => View;
  activityQueryString: (v: View, view: string) => string;
  nextSort: (v: View, view: string, key: string) => { sort: string; dir: string };
  hasFilters: (v: View, view: string) => boolean;
}

function load(): UrlState {
  const start = js.indexOf('  // ---------- URL state');
  const end = js.indexOf('  // ---------- end URL state ----------');
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('URLSearchParams', js.slice(start, end)
    + '\nreturn { parseActivityPath: parseActivityPath, activityPath: activityPath, emptyView: emptyView, parseActivityQuery: parseActivityQuery,'
    + ' activityQueryString: activityQueryString, nextSort: nextSort, hasFilters: hasFilters };')(URLSearchParams) as UrlState;
}

const SID = 'sock0000000000000001-00000001-4000-8000-000000000001';

describe('console activity view state in the URL', () => {
  const u = load();

  it('paths: events, an opened record, sessions, an opened session (round trip); others are not this page', () => {
    for (const p of ['/dashboard/console-activity', '/dashboard/console-activity/0000000000000000ac0000d1', '/dashboard/console-activity/sessions', `/dashboard/console-activity/sessions/${SID}`]) {
      const r = u.parseActivityPath(p)!;
      expect(u.activityPath(r)).toBe(p);
    }
    expect(u.parseActivityPath('/dashboard/console-activity/')).toEqual({ view: 'events', item: null, session: null });
    expect(u.parseActivityPath(`/dashboard/console-activity/sessions/${SID}`)).toEqual({ view: 'sessions', item: null, session: SID });
    expect(u.parseActivityPath('/dashboard/console-activity/sessions/bad')).toBeNull();
    expect(u.parseActivityPath('/dashboard/console-activity/a/b')).toBeNull();
    expect(u.parseActivityPath('/dashboard/hosts')).toBeNull();
  });

  it('events query: every parameter round-trips in a fixed order; defaults are left out', () => {
    const qs = '?from=2026-11-01&to=2026-11-18&q=role&user=alice&ip=10.0.0.&target=LAB&model=1&action=4%2C5%2C6&flag=new_device&sort=user&page=3';
    const v = u.parseActivityQuery(qs, 'events');
    expect(v).toMatchObject({ from: '2026-11-01', to: '2026-11-18', q: 'role', user: 'alice', ip: '10.0.0.', target: 'LAB', model: '1', action: '4,5,6', flag: 'new_device', sort: 'user', dir: '', page: 3 });
    expect(u.activityQueryString(v, 'events')).toBe(qs);
    expect(u.activityQueryString(u.emptyView(), 'events')).toBe('');
  });

  it('sessions query keeps its own parameters only', () => {
    const v = u.parseActivityQuery('?user=bob&endpoint=LAB-0001&state=stored&q=ignored&sort=duration&dir=asc', 'sessions');
    expect(v).toMatchObject({ user: 'bob', endpoint: 'LAB-0001', state: 'stored', q: '', sort: 'duration', dir: 'asc' });
    expect(u.activityQueryString(v, 'sessions')).toBe('?user=bob&endpoint=LAB-0001&state=stored&sort=duration&dir=asc');
  });

  it('drops invalid values', () => {
    const v = u.parseActivityQuery('?from=yesterday&to=2026-11-18&model=1;drop&action=x&flag=all&sort=password&dir=up&page=-4', 'events');
    expect(v).toMatchObject({ from: '', to: '2026-11-18', model: '', action: '', flag: '', sort: '', dir: '', page: 1 });
    expect(u.parseActivityQuery('?state=everything', 'sessions').state).toBe('');
  });

  it('header clicks: same column flips, another starts at its natural direction, back to the default drops both', () => {
    const e = u.emptyView();
    expect(u.nextSort(e, 'events', 'created')).toEqual({ sort: 'created', dir: 'asc' });
    expect(u.nextSort({ ...e, sort: 'created', dir: 'asc' }, 'events', 'created')).toEqual({ sort: '', dir: '' });
    expect(u.nextSort(e, 'events', 'user')).toEqual({ sort: 'user', dir: '' });
    expect(u.nextSort({ ...e, sort: 'user' }, 'events', 'user')).toEqual({ sort: 'user', dir: 'desc' });
    expect(u.nextSort(e, 'sessions', 'duration')).toEqual({ sort: 'duration', dir: '' });
    expect(u.hasFilters({ ...e, flag: 'new_device' }, 'events')).toBe(true);
    expect(u.hasFilters({ ...e, from: '2026-11-01' }, 'events')).toBe(false);
  });

  it('the server answers the page paths with index.html (PAGE_ROUTE), malformed ones not', () => {
    for (const p of ['/dashboard/console-activity', '/dashboard/console-activity/', '/dashboard/console-activity/0000000000000000ac0000d1', '/dashboard/console-activity/sessions', `/dashboard/console-activity/sessions/${SID}`]) {
      expect([p, PAGE_ROUTE.test(p)]).toEqual([p, true]);
    }
    for (const p of ['/dashboard/console-activity/a/b', '/dashboard/console-activity/sessions/short', '/dashboard/console-activity/%2e%2e']) {
      expect([p, PAGE_ROUTE.test(p)]).toEqual([p, false]);
    }
  });
});

describe('console activity in the navbar', () => {
  const nav = loadNav();

  it('has its own entry (first line, after Rules) for every signed-in user, apart from the admin-only Audit', () => {
    const page = nav.PAGES.find(p => p.id === 'console-activity')!;
    expect(page).toMatchObject({ label: 'Console activity', icon: 'lu-history', href: '/dashboard/console-activity' });
    const ids = nav.PAGES.map(p => p.id);
    expect(ids.indexOf('console-activity')).toBe(ids.indexOf('rules') + 1);
    // same visibility rule as Hosts and Quarantine: not admin-only (Audit is)
    expect(page.admin).toBeFalsy();
    expect(nav.PAGES.find(p => p.id === 'audit')!.admin).toBe(true);
  });

  it('is active on all its paths, and only there', () => {
    for (const p of ['/dashboard/console-activity', '/dashboard/console-activity/', '/dashboard/console-activity/0000000000000000ac0000d1',
      '/dashboard/console-activity/sessions', `/dashboard/console-activity/sessions/${SID}`]) expect([p, activeOf(nav, p)]).toEqual([p, 'console-activity']);
    for (const p of ['/dashboard/console-activityx', '/dashboard/audit', '/dashboard/quarantine']) expect([p, activeOf(nav, p)]).not.toEqual([p, 'console-activity']);
  });

  it('the Hosts panel links to the sessions view filtered by that endpoint (an existing filter)', () => {
    const inv = fs.readFileSync(path.join(PUB, 'inventory.js'), 'utf8');
    expect(inv).toContain("'/dashboard/console-activity/sessions?endpoint=' + encodeURIComponent(h.name)");
    expect(load().parseActivityQuery('?endpoint=LAB-0001', 'sessions').endpoint).toBe('LAB-0001');
  });

  it('UI text does not mention Claude and the page names no setup path', () => {
    expect(js).not.toMatch(/claude/i);
    expect(js).not.toMatch(/\/setup/);
    // transcripts and record values only ever go in via textContent
    expect(js).not.toMatch(/innerHTML|insertAdjacentHTML|outerHTML/);
  });
});
