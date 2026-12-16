/**
 * "Paste a host list" UI (tags-paste.js): URL state (result filter, page, preset; never the pasted text), the hosts
 * the editor gets (matched + ticked eligible candidates, each once), the not-found copy, the result filter (pure
 * block evaluated on its own), plus the static wiring: admin-only, the backend path, the hand-over into the existing
 * editor (no second write path), sessionStorage draft, routing on client and server, entry points on the Tags and
 * Hosts pages, the Audit label. Invented values only.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_PATHS, PAGE_ROUTE } from '../../src/dashboard/index.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const paste = fs.readFileSync(path.join(PUB, 'tags-paste.js'), 'utf8');
const tagsJs = fs.readFileSync(path.join(PUB, 'tags.js'), 'utf8');
const inventory = fs.readFileSync(path.join(PUB, 'inventory.js'), 'utf8');
const app = fs.readFileSync(path.join(PUB, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');

function block(src: string, startMark: string, endMark: string, names: string[]): Record<string, any> {
  const start = src.indexOf(startMark);
  const end = src.indexOf(endMark);
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('URLSearchParams', src.slice(start, end) + `\nreturn { ${names.map(n => `${n}: ${n}`).join(', ')} };`)(URLSearchParams);
}

const v = block(paste, '  // ---------- URL state + list rules', '  // ---------- end URL state ----------',
  ['parsePasteQuery', 'pasteQueryString', 'presetOf', 'linesOf', 'filledLines', 'filterResults', 'readyIds', 'notFoundText', 'STATUS_LABELS', 'REASON_LABELS']);

const cand = (id: string, extra: Record<string, unknown> = {}) => ({ protectedEntityId: id, name: id.toUpperCase(), skipReason: null, listedOnLine: null, ...extra });
const RESULT = {
  hostIds: ['p1', 'p2'],
  results: [
    { line: 1, input: 'ws-01', status: 'matched', host: cand('p1') },
    { line: 2, input: 'kiosk', status: 'ambiguous', candidates: [cand('p3'), cand('p4', { skipReason: 'unmanaged' }), cand('p1', { listedOnLine: 1 })] },
    { line: 3, input: 'ghost', status: 'not_found' },
    { line: 4, input: 'ws-02', status: 'matched', host: cand('p2') },
    { line: 5, input: 'ghost', status: 'not_found' },
    { line: 6, input: 'ws-01', status: 'duplicate', duplicateOf: 1 },
    { line: 7, input: 'Phantom.corp.example', status: 'not_found' },
  ],
};

describe('host list rules (pure)', () => {
  it('URL: show and page and the editor preset; invalid values dropped; the text is never part of it', () => {
    expect(v.parsePasteQuery('?show=not_found&page=3&edit=add:7a00')).toEqual({ show: 'not_found', page: 3, edit: 'add:7a00' });
    expect(v.parsePasteQuery('?show=bogus&page=0&edit=rename:x&text=ws-01')).toEqual({ show: '', page: 1, edit: '' });
    expect(v.parsePasteQuery('?show=all')).toEqual({ show: '', page: 1, edit: '' });
    expect(v.pasteQueryString({ show: 'ambiguous', page: 2, edit: 'remove:t9' })).toBe('?edit=remove%3At9&show=ambiguous&page=2');
    expect(v.pasteQueryString({ show: '', page: 1, edit: '' })).toBe('');
    expect(v.pasteQueryString({ show: '', page: 1, edit: '', text: 'ws-01' })).toBe('');
    expect(v.presetOf('add:t1')).toEqual({ add: ['t1'], remove: [] });
    expect(v.presetOf('remove:t2')).toEqual({ add: [], remove: ['t2'] });
    expect(v.presetOf('')).toBeNull();
  });

  it('lines and the counter: CRLF / CR / LF, blank and # lines not counted', () => {
    expect(v.linesOf('a\r\nb\rc\nd')).toEqual(['a', 'b', 'c', 'd']);
    expect(v.filledLines('ws-01\n\n  \n# note\nws-02, ws-03\n')).toBe(2);
  });

  it('the editor gets the matched hosts, then the ticked eligible candidates, each once', () => {
    expect(v.readyIds(RESULT, {})).toEqual(['p1', 'p2']);
    expect(v.readyIds(RESULT, { 2: { p3: true, p4: true, p1: true } })).toEqual(['p1', 'p2', 'p3']); // p4 not eligible, p1 already in
    expect(v.readyIds(null, {})).toEqual([]);
  });

  it('copy: the not-found entries as typed, each once; filters', () => {
    expect(v.notFoundText(RESULT)).toBe('ghost\nPhantom.corp.example');
    expect(v.filterResults(RESULT.results, '').length).toBe(7);
    expect(v.filterResults(RESULT.results, 'problems').map((r: { line: number }) => r.line)).toEqual([2, 3, 5, 6, 7]);
    expect(v.filterResults(RESULT.results, 'duplicate').map((r: { line: number }) => r.line)).toEqual([6]);
    for (const s of ['matched', 'not_found', 'ambiguous', 'duplicate', 'not_eligible', 'invalid']) expect(v.STATUS_LABELS[s]).toBeTruthy();
    for (const r of ['too_long', 'control_characters', 'not_a_name', 'mac_address', 'ip_not_found']) expect(v.REASON_LABELS[r]).toBeTruthy();
  });
});

describe('host list wiring (static)', () => {
  it('admins with tag changes on only; validation on the server; hand-over into the existing editor (no own write path)', () => {
    expect(paste).toMatch(/if \(!E\(\)\.canWrite\(s\)\) \{/);
    expect(paste).toContain("D().api('tags/host-list/validate', { method: 'POST', body: { lines: linesOf(text) } })");
    expect(paste).toMatch(/E\(\)\.open\(\{ hosts: \{ ids: ids \}, count: ids\.length, label: [^}]+preset: presetOf\(state\.view\.edit\) \}\)/);
    expect(paste).not.toMatch(/operations\/preview|'operations'|method: 'PATCH'|method: 'DELETE'/);
    // a changed list must be validated again; the operation cap is respected
    expect(paste).toMatch(/disabled: !ids\.length \|\| stale \|\| tooMany \? true : null/);
    expect(paste).toMatch(/if \(!ids\.length \|\| changed\(\) \|\|/);
  });

  it('the pasted text stays in this tab (sessionStorage), never in the URL; sign-out keeps it', () => {
    expect(paste).toMatch(/sessionStorage\.setItem\(DRAFT_KEY, JSON\.stringify\(\{ user: state\.user, text: state\.text/);
    expect(paste).toMatch(/var url = window\.location\.pathname \+ pasteQueryString\(state\.view\);/);
    expect(paste).toMatch(/if \(sessionEnded\(e\)\) \{ \$\('paste-session'\)\.hidden = false; return; \}/);
    expect(paste).not.toMatch(/location\.reload/);
  });

  it('a stored validation is restored for its own user only, for at most 30 minutes; an old one needs a new validation', () => {
    expect(paste).toContain('var RESULT_TTL_MS = 30 * 60000;');
    expect(paste).toMatch(/if \(\(d\.user \|\| ''\) !== \(user \|\| ''\)\) \{\s*try \{ sessionStorage\.removeItem\(DRAFT_KEY\)/);
    expect(paste).toMatch(/Date\.now\(\) - d\.resultAt < RESULT_TTL_MS\)\) \{ d\.result = null;/);
    expect(paste).toMatch(/var stale = changed\(\) \|\| Date\.now\(\) - state\.resultAt >= RESULT_TTL_MS;/);
    expect(paste).toMatch(/if \(!ids\.length \|\| changed\(\) \|\| Date\.now\(\) - state\.resultAt >= RESULT_TTL_MS\) return;/);
  });

  it('Hosts page: Back / Forward to other filters or out of bulk mode drops a kept selection', () => {
    expect(inventory).toMatch(/if \(selectionCount\(\) > 0 && \(!state\.view\.bulk \|\| filterSignature\(state\.view\) !== before\)\) \{ clearSelection\(\);/);
  });

  it('errors shown are also logged; the copy falls back to a selectable field', () => {
    expect(paste).toMatch(/console\.error\('\[tags\] validating the host list failed:', e\);\s*showError\('Validate: '/);
    expect(paste).toMatch(/D\(\)\.copyText\(text\)/);
    expect(paste).toContain('paste-copy-fallback');
  });

  it('routing: /dashboard/tags/host-list on client and server, the script loaded', () => {
    expect(app).toContain("if (p === 'tags' || TAGS_SUB_RE.test(p)) return { view: 'tags' };");
    expect(tagsJs).toMatch(/if \(\/\^\\\/dashboard\\\/tags\\\/host-list\\\/\?\$\/\.test\(pathname \|\| ''\)\) return \{ page: 'paste', id: null \};/);
    expect(tagsJs).toMatch(/window\.EdrTagPaste\.show\(\)/);
    expect(PAGE_ROUTE.test('/dashboard/tags/host-list')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tags/host-list/')).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tags/host-list/x')).toBe(false);
    expect(PAGE_PATHS).toContain('/dashboard/tags/host-list');
    expect(html).toContain('<script src="/dashboard/tags-paste.js" defer></script>');
  });

  it('entry points: Tags page header and tag rows (admins), the Hosts page bulk bar and the ?edit= intent', () => {
    expect(tagsJs).toMatch(/href: '\/dashboard\/tags\/host-list', className: 'btn btn-sm btn-outline-secondary', id: 'tags-paste-link'/);
    expect(tagsJs).toContain("link('/dashboard/tags/host-list?edit=add:' + encodeURIComponent(t.id)");
    // Hosts page: in the bulk mode's bar (the Bulk button: admins with tag changes on), never inline
    expect(inventory).toMatch(/d\.el\('a', \{ href: '\/dashboard\/tags\/host-list' \+ \(state\.view\.edit \? '\?edit=' \+ encodeURIComponent\(state\.view\.edit\) : ''\), className: 'btn btn-sm btn-outline-secondary', id: 'hosts-paste-link'/);
    expect(html).toContain('id="hosts-bulk"');
    expect(html).not.toContain('paste-text');
    expect(inventory).toContain("href: '/dashboard/tags/host-list?edit=' + encodeURIComponent(state.view.edit)");
  });

  it('Audit label; no product names or setup path; text only', () => {
    expect(app).toContain("tags_hostlist_validated: 'Host list validated'");
    expect(app).toContain("case 'tags_hostlist_validated':");
    expect(paste).not.toMatch(/claude/i);
    expect(paste).not.toMatch(/\/setup/);
    expect(paste).not.toMatch(/innerHTML|insertAdjacentHTML|setAttribute\('style'|style\.cssText/);
  });
});
