/**
 * Hosts view: sort / filters / search / page live in the query string of /dashboard/hosts[/<ref>]
 * (parse + build round trip, invalid values dropped, foreign parameters kept, header click order),
 * and the wiring rules: typing / toggling replaces the history entry, a page change pushes one,
 * the side panel keeps the query, "Request file" leaves the list state behind.
 * No DOM in this jest setup: the pure block of inventory.js is evaluated on its own, the rest is checked statically.
 */
import fs from 'fs';
import path from 'path';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const inventory = fs.readFileSync(path.join(PUB, 'inventory.js'), 'utf8');
const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(PUB, 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(PUB, 'inventory.css'), 'utf8');

interface View {
  q: string; name: string; fqdn: string; ip: string; state: string; os: string; seen_within: string; not_seen_for: string; details: string;
  group: string; user: string; agent: string; remote: string; tag: string[]; untagged: boolean; waiting: boolean; sort: string; dir: string; page: number; edit: string; bulk: boolean;
}
interface UrlState {
  emptyView: () => View;
  parseHostsQuery: (s: string) => View;
  hostsQueryString: (v: View, base?: string) => string;
  hostsApiQuery: (v: View, perPage: number) => string;
  effectiveSort: (v: View) => { key: string; dir: string } | null;
  nextSort: (v: View, key: string) => { sort: string; dir: string };
  hasFilters: (v: View) => boolean;
  filterChips: (v: View, names?: Record<string, string>) => Array<{ key: string; label: string }>;
  filterSignature: (v: View) => string;
  withoutHostsParams: (s: string) => string;
  SORT_KEYS: string[];
}

function loadUrlState(): UrlState {
  const start = inventory.indexOf('  // ---------- URL state');
  const end = inventory.indexOf('  // ---------- end URL state ----------');
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('URLSearchParams', inventory.slice(start, end)
    + '\nreturn { emptyView: emptyView, parseHostsQuery: parseHostsQuery, hostsQueryString: hostsQueryString, hostsApiQuery: hostsApiQuery,'
    + ' effectiveSort: effectiveSort, nextSort: nextSort, hasFilters: hasFilters, filterChips: filterChips, withoutHostsParams: withoutHostsParams, SORT_KEYS: SORT_KEYS, filterSignature: filterSignature };')(URLSearchParams) as UrlState;
}

describe('Hosts view state in the URL', () => {
  const u = loadUrlState();
  const view = (over: Partial<View>): View => ({ ...u.emptyView(), ...over });

  it('bulk mode: ?bulk=1 in the URL, off by default; the Tags page preset (?edit=) implies it', () => {
    expect(u.emptyView().bulk).toBe(false);
    expect(u.parseHostsQuery('?bulk=1&os=linux')).toMatchObject({ bulk: true, os: 'linux' });
    expect(u.parseHostsQuery('?bulk=nope').bulk).toBe(false);
    expect(u.hostsQueryString(view({ bulk: true, os: 'linux' }))).toBe('?os=linux&bulk=1');
    const preset = u.parseHostsQuery('?edit=add:t1');
    expect(preset).toMatchObject({ bulk: true, edit: 'add:t1' });
    expect(u.hostsQueryString(preset)).toBe('?edit=add%3At1'); // no separate bulk=1 next to edit=
    // the mode is not a filter: toggling it never clears the selection through apply()
    expect(u.filterSignature(view({ bulk: true }))).toBe(u.filterSignature(view({})));
  });

  it('empty query = default view, empty query string', () => {
    expect(u.parseHostsQuery('')).toEqual(u.emptyView());
    expect(u.hostsQueryString(u.emptyView())).toBe('');
  });

  it('round-trips every parameter in a fixed order', () => {
    const qs = '?q=web+01&name=web&fqdn=corp&ip=10.22.&state=offline&os=windows&seen_within=30d&not_seen_for=7d&details=failed&group=Servers%2FWeb&user=jdoe&agent=7.9.20.110&remote=no&tag=t1&tag=t2&waiting=1&sort=last_seen&dir=desc&page=3';
    const v = u.parseHostsQuery(qs);
    expect(v).toEqual({ q: 'web 01', name: 'web', fqdn: 'corp', ip: '10.22.', state: 'offline', os: 'windows', seen_within: '30d', not_seen_for: '7d', details: 'failed',
      group: 'Servers/Web', user: 'jdoe', agent: '7.9.20.110', remote: 'no', tag: ['t1', 't2'], untagged: false, waiting: true, sort: 'last_seen', dir: 'desc', page: 3, edit: '', bulk: false });
    expect(u.hostsQueryString(v)).toBe(qs);
    expect(u.parseHostsQuery(u.hostsQueryString(v))).toEqual(v);
  });

  it('drops invalid values instead of sending them to the API (which would answer 400)', () => {
    expect(u.parseHostsQuery('?sort=bogus&dir=desc&state=maybe&os=beos&details=x&seen_within=99999d&not_seen_for=0h&page=-2&waiting=yes&remote=maybe'))
      .toEqual(u.emptyView());
    expect(u.parseHostsQuery('?sort=IP&dir=sideways')).toMatchObject({ sort: 'ip', dir: 'asc' }); // default direction
    expect(u.parseHostsQuery('?seen_within=007D')).toMatchObject({ seen_within: '7d' });
    expect(u.parseHostsQuery('?q=' + 'x'.repeat(300)).q).toHaveLength(256);
    expect(u.parseHostsQuery('?page=100001').page).toBe(1);
  });

  it('keeps foreign parameters, after its own', () => {
    expect(u.hostsQueryString(view({ os: 'linux' }), '?events=raw&os=mac&page=9')).toBe('?os=linux&events=raw');
    expect(u.withoutHostsParams('?events=raw&os=mac&sort=ip&dir=desc&page=2&q=x')).toBe('?events=raw');
    expect(u.withoutHostsParams('?state=online')).toBe('');
  });

  it('sends the same names to the API, with paging and facets', () => {
    const p = new URLSearchParams(u.hostsApiQuery(view({ state: 'unknown', waiting: true, sort: 'ip', dir: 'desc', page: 2, group: 'Lab', agent: '7.10.1', remote: 'yes' }), 50));
    expect(Object.fromEntries(p)).toEqual({ page: '2', per_page: '50', facets: 'true', state: 'unknown', group: 'Lab', agent: '7.10.1', remote: 'yes', waiting: 'true', sort: 'ip', dir: 'desc' });
    expect(u.filterChips(view({ agent: '7.10.1', remote: 'no' }))).toEqual([{ key: 'agent', label: 'Agent: 7.10.1' }, { key: 'remote', label: 'Remote access: no' }]);
    expect(u.parseHostsQuery('?remote=YES&agent=+7.9+')).toMatchObject({ remote: 'yes', agent: '7.9' });
    expect(u.parseHostsQuery('?name=' + 'n'.repeat(300)).name).toHaveLength(256);
    expect(Object.fromEntries(new URLSearchParams(u.hostsApiQuery(view({ q: 'pc', name: 'web', fqdn: 'corp', ip: '10.' }), 50))))
      .toEqual({ page: '1', per_page: '50', facets: 'true', q: 'pc', name: 'web', fqdn: 'corp', ip: '10.' });
    expect(u.filterChips(view({ q: 'pc', name: 'web', fqdn: 'corp', ip: '10.' })).map(c => c.label)).toEqual(['Search: pc', 'Name: web', 'FQDN: corp', 'IP: 10.']);
    expect(u.hasFilters(view({ ip: '10.' }))).toBe(true);
    expect(Object.fromEntries(new URLSearchParams(u.hostsApiQuery(u.emptyView(), 50)))).toEqual({ page: '1', per_page: '50', facets: 'true' });
  });

  it('tags: repeated tag (ALL of them), untagged, invalid ids dropped, chips with names, API query', () => {
    expect(u.parseHostsQuery('?tag=a1&tag=a1&tag=bad%20id&tag=b2').tag).toEqual(['a1', 'b2']);
    expect(u.parseHostsQuery('?untagged=1')).toMatchObject({ tag: [], untagged: true });
    expect(u.parseHostsQuery('?untagged=1&tag=a1')).toMatchObject({ tag: ['a1'], untagged: false }); // would match nothing
    expect(u.parseHostsQuery('?' + Array.from({ length: 25 }, (_, i) => `tag=t${i}`).join('&')).tag).toHaveLength(20);
    expect(u.hostsQueryString(view({ untagged: true }))).toBe('?untagged=1');
    expect(u.hostsQueryString(view({ tag: ['a1', 'b2'], os: 'mac' }))).toBe('?os=mac&tag=a1&tag=b2');
    const api = new URLSearchParams(u.hostsApiQuery(view({ tag: ['a1', 'b2'] }), 50));
    expect(api.getAll('tag')).toEqual(['a1', 'b2']);
    expect(new URLSearchParams(u.hostsApiQuery(view({ untagged: true }), 50)).get('untagged')).toBe('1');
    expect(u.filterChips(view({ tag: ['a1', 'zz'], untagged: false }), { a1: 'Finance' })).toEqual([{ key: 'tag:a1', label: 'Tag: Finance' }, { key: 'tag:zz', label: 'Tag: zz' }]);
    expect(u.filterChips(view({ untagged: true })).map(c => c.label)).toEqual(['Without tags']);
    expect(u.hasFilters(view({ tag: ['a1'] }))).toBe(true);
    expect(u.hasFilters(view({ untagged: true }))).toBe(true);
    expect(u.withoutHostsParams('?tag=a1&untagged=1&events=raw')).toBe('?events=raw');
    // came from the Tags page: ?edit=add:<id> / remove:<id> (in the URL, not a filter, not sent to the list API)
    expect(u.parseHostsQuery('?edit=add:a1').edit).toBe('add:a1');
    expect(u.parseHostsQuery('?edit=delete:a1').edit).toBe('');
    expect(u.hostsQueryString(view({ tag: ['a1'], edit: 'remove:a1' }))).toBe('?tag=a1&edit=remove%3Aa1');
    expect(u.hasFilters(view({ edit: 'add:a1' }))).toBe(false);
    expect(new URLSearchParams(u.hostsApiQuery(view({ edit: 'add:a1' }), 50)).has('edit')).toBe(false);
    expect(u.withoutHostsParams('?edit=add:a1&events=raw')).toBe('?events=raw');
  });

  it('the selection depends on the filters only: paging and sorting keep it, a filter change does not', () => {
    const base = view({ os: 'linux', tag: ['a1'] });
    expect(u.filterSignature({ ...base, page: 4, sort: 'ip', dir: 'desc' })).toBe(u.filterSignature(base));
    expect(u.filterSignature({ ...base, tag: ['a1', 'b2'] })).not.toBe(u.filterSignature(base));
    expect(u.filterSignature({ ...base, q: 'x' })).not.toBe(u.filterSignature(base));
  });

  it('header clicks: same column flips, another starts at its natural direction; default shown on State', () => {
    expect(u.SORT_KEYS).toEqual(['name', 'fqdn', 'ip', 'os', 'group', 'user', 'online', 'last_seen', 'agent', 'remote']);
    expect(u.effectiveSort(u.emptyView())).toEqual({ key: 'online', dir: 'desc' }); // the list's historical order
    expect(u.effectiveSort(view({ q: 'web' }))).toBeNull(); // relevance
    expect(u.nextSort(u.emptyView(), 'online')).toEqual({ sort: 'online', dir: 'asc' });
    expect(u.nextSort(u.emptyView(), 'name')).toEqual({ sort: 'name', dir: 'asc' });
    expect(u.nextSort(u.emptyView(), 'last_seen')).toEqual({ sort: 'last_seen', dir: 'desc' });
    expect(u.nextSort(view({ sort: 'ip', dir: 'asc' }), 'ip')).toEqual({ sort: 'ip', dir: 'desc' });
    expect(u.nextSort(view({ sort: 'ip', dir: 'desc' }), 'ip')).toEqual({ sort: 'ip', dir: 'asc' });
  });

  it('chips name every active filter; sort and page are not filters', () => {
    expect(u.hasFilters(view({ sort: 'ip', page: 4 }))).toBe(false);
    expect(u.filterChips(view({ q: 'pc', state: 'unknown', os: 'mac', seen_within: '24h', not_seen_for: '1d', details: 'pending', group: 'Lab', user: 'jd', waiting: true }))
      .map(c => c.label)).toEqual(['Search: pc', 'State unknown', 'macOS', 'Seen within 24 h', 'Not seen for 1 day', 'Details not fetched yet', 'Group: Lab…', 'User: jd', 'Waiting requests']);
  });
});

describe('Hosts view wiring (static)', () => {
  it('Tags column, tag filter, selection column and bar; the selection stays out of the URL', () => {
    expect(html).toContain('<th class="col-tags">Tags</th>');
    expect(html).toContain('id="hosts-tag" form="hosts-filters"');
    expect(html).toContain('id="hosts-sel-page"');
    expect(html).toContain('id="hosts-selbar"');
    // the checkboxes and the bar only in bulk mode (the Bulk button: admins with tag changes on); off clears the selection
    expect(html).toMatch(/<button type="button" id="hosts-bulk"[^>]*hidden>/);
    expect(inventory).toMatch(/function bulkOn\(\) \{ return !!state\.write && !!state\.view\.bulk; \}/);
    expect(inventory).toMatch(/btn\.hidden = !state\.write;/);
    expect(inventory).toMatch(/table\.classList\.toggle\('is-bulk', on\)/);
    expect(inventory).toMatch(/bar\.hidden = !bulkOn\(\);\s*if \(!bulkOn\(\)\) return;/);
    expect(inventory).toMatch(/if \(!on\) \{ clearSelection\(\); state\.notice = null; \}/);
    expect(css).toContain('.hosts-table:not(.is-bulk) .col-sel { display: none; }');
    // a filter change clears the selection with a notice; the URL writer never sees it
    expect(inventory).toMatch(/function apply\(changes, push\) \{[\s\S]*?filterSignature\(v\) !== before && selectionCount\(\) > 0[\s\S]*?clearSelection\(\)/);
    expect(inventory).not.toMatch(/hostsQueryString\([^)]*sel/);
    expect(inventory).toContain("'Select all ' + fmtN(state.total) + ' matching hosts'");
    expect(inventory).toContain("id: 'hosts-edit-tags'");
    expect(inventory).toMatch(/function hostsFilterObject\(v\) \{\s*if \(v\.waiting\) return null;/);
    expect(inventory).toContain("console.error('[hosts] could not load the tag names:', e)");
  });

  it('typing and toggling replace the history entry, page changes push, the panel keeps the query', () => {
    expect(inventory).toMatch(/function writeUrl\(push\) \{[\s\S]*?history\.pushState[\s\S]*?history\.replaceState/);
    expect(inventory).toMatch(/hosts-prev'\)\.addEventListener\('click', function \(\) \{ if \(state\.view\.page > 1\) apply\(\{ page: state\.view\.page - 1 \}, true\)/);
    expect(inventory).toMatch(/hosts-next'\)\.addEventListener\('click', function \(\) \{ apply\(\{ page: state\.view\.page \+ 1 \}, true\)/);
    expect(inventory).toMatch(/apply\(ch, false\)/);
    expect(inventory).toMatch(/function setHostPath\(ref\) \{[\s\S]*?history\.replaceState\(null, '', p \+ window\.location\.search\)/);
    // Back/Forward and links: show() re-reads the URL
    expect(inventory).toMatch(/show: function \(\) \{[\s\S]*?state\.view = parseHostsQuery\(window\.location\.search\)/);
    // "Request file from this host" leaves the list state behind
    expect(inventory).toContain('d.requestFrom(d.hostFromIndex(h), withoutHostsParams(window.location.search))');
    expect(app).toMatch(/requestFrom: function \(h, search\) \{\s*history\.pushState\(null, '', BASE \+ \(typeof search === 'string' \? search : window\.location\.search\)\)/);
  });

  it('headers are keyboard buttons with aria-sort; rows open by keyboard; errors reach the console', () => {
    for (const key of ['online', 'name', 'fqdn', 'ip', 'os', 'group', 'last_seen', 'user', 'agent', 'remote']) {
      expect(html).toContain(`data-sort="${key}"`);
    }
    expect(inventory).toContain("type: 'button', className: 'sort-btn'");
    expect(inventory).toContain("th.setAttribute('aria-sort', cur.dir === 'asc' ? 'ascending' : 'descending')");
    expect(inventory).toContain("th.removeAttribute('aria-sort')");
    expect(inventory).toMatch(/tabindex: '0'[\s\S]*?e\.key !== 'Enter' && e\.key !== ' '/);
    expect(inventory).toContain("console.error('[hosts] could not load hosts:', e)");
    expect(html).toContain('No hosts match these filters.');
    expect(html).toContain('id="hosts-nomatch-clear"');
  });

  it('no inline styles or scripts, text only via textContent', () => {
    const hostsHtml = html.slice(html.indexOf('<div id="hosts-page"'), html.indexOf('<div id="host-drawer"'));
    expect(hostsHtml).not.toMatch(/\sstyle=|\son[a-z]+=|<script/i);
    expect(inventory).not.toMatch(/innerHTML|insertAdjacentHTML|\.style\./);
  });
});
