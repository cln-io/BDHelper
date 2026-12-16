/**
 * Tags page (/dashboard/tags): its view state in the query string (parse + build round trip, invalid values
 * dropped, foreign parameters kept), the table order and filters, the link to the Hosts list, the routing
 * (client and server) and the navbar entry. The pure block of tags.js is evaluated on its own; the rest statically.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_PATHS, PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const tagsJs = fs.readFileSync(path.join(PUB, 'tags.js'), 'utf8');
const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(PUB, 'app.js'), 'utf8');
const nav = loadNav();

interface View { q: string; type: string; use: string; sort: string; dir: string }
interface Tag { id: string; name: string; type: number | null; description: string | null; hosts: number; online: number; lastModified: string | null }
interface Api {
  emptyTagsView: () => View;
  parseTagsQuery: (s: string) => View;
  tagsQueryString: (v: View, base?: string) => string;
  effectiveTagSort: (v: View) => { key: string; dir: string };
  nextTagSort: (v: View, key: string) => { sort: string; dir: string };
  visibleTags: (list: Tag[], v: View) => Tag[];
  hostsLink: (id: string | null) => string;
}

function load(): Api {
  const start = tagsJs.indexOf('  // ---------- URL state');
  const end = tagsJs.indexOf('  // ---------- end URL state ----------');
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('URLSearchParams', tagsJs.slice(start, end)
    + '\nreturn { emptyTagsView: emptyTagsView, parseTagsQuery: parseTagsQuery, tagsQueryString: tagsQueryString, effectiveTagSort: effectiveTagSort,'
    + ' nextTagSort: nextTagSort, visibleTags: visibleTags, hostsLink: hostsLink };')(URLSearchParams) as Api;
}

const TAGS: Tag[] = [
  { id: 't1', name: 'Finance', type: 0, description: 'Finance PCs', hosts: 77, online: 40, lastModified: '2026-11-14T10:52:00' },
  { id: 't2', name: 'linux', type: 1, description: 'Rule: OS is Linux', hosts: 90, online: 60, lastModified: '2026-10-05T10:52:00' },
  { id: 't3', name: 'Unused', type: 0, description: null, hosts: 0, online: 0, lastModified: null },
  { id: 't4', name: 'VIP', type: 0, description: 'Executives', hosts: 18, online: 11, lastModified: '2026-11-09T10:52:00' },
];

describe('Tags view state in the URL', () => {
  const u = load();
  const view = (over: Partial<View>): View => ({ ...u.emptyTagsView(), ...over });

  it('round trip, defaults left out, invalid values dropped, foreign parameters kept', () => {
    expect(u.parseTagsQuery('')).toEqual(u.emptyTagsView());
    expect(u.tagsQueryString(u.emptyTagsView())).toBe('');
    const qs = '?q=fin&type=custom&use=used&sort=hosts&dir=desc';
    expect(u.parseTagsQuery(qs)).toEqual({ q: 'fin', type: 'custom', use: 'used', sort: 'hosts', dir: 'desc' });
    expect(u.tagsQueryString(u.parseTagsQuery(qs))).toBe(qs);
    expect(u.parseTagsQuery('?type=1&use=maybe&sort=bogus&dir=desc')).toEqual(u.emptyTagsView());
    expect(u.parseTagsQuery('?sort=NAME&dir=x')).toMatchObject({ sort: 'name', dir: 'asc' });
    expect(u.tagsQueryString(view({ type: 'automatic' }), '?theme=x&type=custom')).toBe('?type=automatic&theme=x');
  });

  it('default order: most used first; header clicks flip, counts start descending', () => {
    expect(u.effectiveTagSort(u.emptyTagsView())).toEqual({ key: 'hosts', dir: 'desc' });
    expect(u.nextTagSort(u.emptyTagsView(), 'hosts')).toEqual({ sort: 'hosts', dir: 'asc' });
    expect(u.nextTagSort(u.emptyTagsView(), 'name')).toEqual({ sort: 'name', dir: 'asc' });
    expect(u.nextTagSort(u.emptyTagsView(), 'modified')).toEqual({ sort: 'modified', dir: 'desc' });
  });

  it('filters by text (name or description), type and usage; sorts with empty values last', () => {
    const names = (v: Partial<View>) => u.visibleTags(TAGS, view(v)).map(t => t.name);
    expect(names({})).toEqual(['linux', 'Finance', 'VIP', 'Unused']);
    expect(names({ sort: 'name', dir: 'asc' })).toEqual(['Finance', 'linux', 'Unused', 'VIP']); // case-insensitive
    expect(names({ q: 'exec' })).toEqual(['VIP']);
    expect(names({ type: 'automatic' })).toEqual(['linux']);
    expect(names({ use: 'unused' })).toEqual(['Unused']);
    expect(names({ use: 'used', type: 'custom', sort: 'online', dir: 'asc' })).toEqual(['VIP', 'Finance']);
    expect(names({ sort: 'modified', dir: 'asc' })).toEqual(['linux', 'VIP', 'Finance', 'Unused']); // no date last
    expect(names({ sort: 'modified', dir: 'desc' })).toEqual(['Finance', 'VIP', 'linux', 'Unused']);
    expect(names({ sort: 'description', dir: 'asc' })).toEqual(['VIP', 'Finance', 'linux', 'Unused']);
  });

  it('a tag opens the Hosts list filtered by it; the untagged tile opens hosts without tags', () => {
    expect(u.hostsLink('t1')).toBe('/dashboard/hosts?tag=t1');
    expect(u.hostsLink(null)).toBe('/dashboard/hosts?untagged=1');
  });
});

describe('Tags page wiring (static)', () => {
  it('routing: client view, server page path, navbar entry after Hosts', () => {
    expect(app).toContain("if (p === 'tags' || TAGS_SUB_RE.test(p)) return { view: 'tags' };");
    expect(app).toMatch(/p === 'hosts' \|\| p === 'tags' \|\|/);
    expect(app).toContain('window.EdrTags.show()');
    expect(PAGE_PATHS).toContain('/dashboard/tags');
    expect(PAGE_ROUTE.test('/dashboard/tags')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tags/')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tags/x')).toBe(false);
    // Hosts, Tags, Quarantine next to each other on the navbar's first line; Tags stays current on its sub-pages
    const ids = nav.PAGES.map(p => p.id);
    expect(ids.slice(ids.indexOf('hosts'), ids.indexOf('hosts') + 3)).toEqual(['hosts', 'tags', 'quarantine']);
    expect(nav.PAGES.find(p => p.id === 'tags')!.href).toBe('/dashboard/tags');
    for (const p of ['/dashboard/tags', '/dashboard/tags/', '/dashboard/tags/host-list']) expect(activeOf(nav, p)).toBe('tags');
    expect(PAGE_ROUTE.test('/dashboard/tags/operations/x')).toBe(false);
    expect(html).toContain('<div id="tags-page" class="container-fluid pb-4" hidden></div>');
    expect(html).toContain('<script src="/dashboard/tags.js" defer></script>');
    expect(html).toContain('<link rel="stylesheet" href="/dashboard/tags.css">');
  });

  it('URL replaced while typing, re-read on show, errors in the console, text only via textContent', () => {
    expect(tagsJs).toMatch(/function writeUrl\(\) \{[\s\S]*?history\.replaceState/);
    expect(tagsJs).toMatch(/show: function \(\) \{[\s\S]*?state\.view = parseTagsQuery\(window\.location\.search\)/);
    expect(tagsJs).toContain("console.error('[tags] could not load tags:', e)");
    expect(tagsJs).not.toMatch(/innerHTML|insertAdjacentHTML|setAttribute\('style'/);
    expect(tagsJs).not.toMatch(/claude/i);
    expect(tagsJs).toContain("inventoryApi('tags')");
  });
});
