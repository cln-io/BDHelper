/**
 * Bulk tag editor UI (tags-editor.js, tags-ops.js): new tag name validation, the preview request body, add/remove
 * exclusivity, the typed confirmation, the operation page's URL state and read-back diff (pure blocks evaluated on
 * their own), plus the static wiring: write controls only for admins with changes on, the API paths of the backend,
 * the session handling, the policy and canary notes, routing and the Audit labels. Invented values only.
 */
import fs from 'fs';
import path from 'path';
import { PAGE_PATHS, PAGE_ROUTE } from '../../src/dashboard/index.js';
import { loadNav, activeOf } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const editor = fs.readFileSync(path.join(PUB, 'tags-editor.js'), 'utf8');
const ops = fs.readFileSync(path.join(PUB, 'tags-ops.js'), 'utf8');
const tagsJs = fs.readFileSync(path.join(PUB, 'tags.js'), 'utf8');
const inventory = fs.readFileSync(path.join(PUB, 'inventory.js'), 'utf8');
const app = fs.readFileSync(path.join(PUB, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
const nav = loadNav();

function block(src: string, startMark: string, endMark: string, names: string[]): Record<string, any> {
  const start = src.indexOf(startMark);
  const end = src.indexOf(endMark);
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return new Function('URLSearchParams', src.slice(start, end) + `\nreturn { ${names.map(n => `${n}: ${n}`).join(', ')} };`)(URLSearchParams);
}

describe('editor rules (pure)', () => {
  const v = block(editor, '  // ---------- validation', '  // ---------- end validation ----------', ['newNameProblem', 'previewBody', 'togglePick', 'confirmMatches', 'skipLabel']);
  const ctx = { nameMax: 40, maxTags: 100, usedTags: 42, existing: ['Finance', 'VIP'], pending: ['Lab move'] };

  it('new tag names: required, at most 40, no control characters, unique (case-insensitive), within the limit', () => {
    expect(v.newNameProblem('Q4 audit', ctx)).toBe('');
    expect(v.newNameProblem('   ', ctx)).toBe('Enter a name');
    expect(v.newNameProblem('x'.repeat(41), ctx)).toMatch(/At most 40/);
    expect(v.newNameProblem('x'.repeat(40), ctx)).toBe('');
    expect(v.newNameProblem('bad\tname', ctx)).toMatch(/control/);
    expect(v.newNameProblem('finance', ctx)).toMatch(/exists already/);
    expect(v.newNameProblem('LAB MOVE', ctx)).toMatch(/Already in the list/);
    expect(v.newNameProblem('One more', { ...ctx, usedTags: 99 })).toMatch(/tag limit \(100/);
    expect(v.newNameProblem('One more', { ...ctx, pending: Array.from({ length: 20 }, (_, i) => `n${i}`) })).toMatch(/At most 20 new/);
  });

  it('a tag is added or removed, never both; the preview body carries exactly the picks', () => {
    const pick = { add: ['t1'], remove: ['t2'], newTags: [] as Array<{ name: string; description: string | null }> };
    v.togglePick(pick, 'remove', 't1');
    expect(pick).toMatchObject({ add: [], remove: ['t2', 't1'] });
    v.togglePick(pick, 'add', 't2');
    expect(pick).toMatchObject({ add: ['t2'], remove: ['t1'] });
    v.togglePick(pick, 'add', 't2');
    expect(pick.add).toEqual([]);
    pick.newTags.push({ name: 'Q4 audit', description: null }, { name: 'Pilot 2', description: 'Second ring' });
    expect(v.previewBody({ ids: ['p1', 'p2'] }, pick)).toEqual({ hosts: { ids: ['p1', 'p2'] }, add: [], remove: ['t1'],
      addNew: [{ name: 'Q4 audit' }, { name: 'Pilot 2', description: 'Second ring' }] });
    expect(v.previewBody({ filter: { os: 'linux', tag: ['t9'] } }, { add: ['t3'], remove: [], newTags: [] }).hosts).toEqual({ filter: { os: 'linux', tag: ['t9'] } });
  });

  it('the typed confirmation must equal the host count', () => {
    expect(v.confirmMatches('1234', 1234)).toBe(true);
    expect(v.confirmMatches(' 1,234 ', 1234)).toBe(true);
    expect(v.confirmMatches('123', 1234)).toBe(false);
    expect(v.confirmMatches('1234x', 1234)).toBe(false);
    expect(v.confirmMatches('0', 0)).toBe(false);
    expect(v.skipLabel('appliance')).toBe('security appliance');
    expect(v.skipLabel('something_new')).toBe('something_new');
  });
});

describe('operation page state (pure)', () => {
  const o = block(ops, '  // ---------- URL state', '  // ---------- end URL state ----------', ['parseOpQuery', 'opQueryString', 'progressOf', 'tagDiff', 'isActive', 'STOP_LABELS', 'STATE_LABELS']);

  it('result filter and page in the query string; invalid values dropped', () => {
    expect(o.parseOpQuery('?result=failed&page=3')).toEqual({ result: 'failed', page: 3 });
    expect(o.parseOpQuery('?result=bogus&page=-1')).toEqual({ result: '', page: 1 });
    expect(o.opQueryString({ result: 'mismatch', page: 2 })).toBe('?result=mismatch&page=2');
    expect(o.opQueryString({ result: '', page: 1 })).toBe('');
  });

  it('progress, active states, the expected vs observed difference, every stop reason has a label', () => {
    expect(o.progressOf({ counts: { hosts: 10, ok: 3, skipped: 1, mismatch: 1, failed: 0, pending: 5 } })).toBeCloseTo(0.5);
    expect(o.progressOf({ counts: { hosts: 0 } })).toBe(0);
    expect(['queued', 'running', 'verifying'].every(s => o.isActive({ state: s }))).toBe(true);
    expect(['done', 'stopped', 'cancelled', 'failed'].some(s => o.isActive({ state: s }))).toBe(false);
    expect(o.tagDiff([{ id: 'a' }, { id: 'b' }, { id: 'c' }], [{ id: 'a' }, { id: 'c' }, { id: 'x' }])).toEqual({ missing: ['b'], extra: ['x'] });
    for (const r of ['mismatch', 'verify_timeout', 'canary_mismatch', 'canary_timeout', 'tag_changed', 'new_tag_unresolved', 'restart_unverified',
      'console_write_failed', 'console_read_failed', 'tag_limit_reached', 'tag_name_taken', 'guard_refused', 'internal_error', 'cancelled']) {
      expect(typeof o.STOP_LABELS[r]).toBe('string');
    }
    expect(o.STOP_LABELS.canary_mismatch).toMatch(/differs from expected/);
    for (const s of ['queued', 'running', 'verifying', 'done', 'stopped', 'cancelled', 'failed', 'preview-expired']) expect(typeof o.STATE_LABELS[s]).toBe('string');
  });
});

describe('editor wiring (static)', () => {
  it('write controls only for admins with tag changes on (write-status), everywhere', () => {
    expect(editor).toContain("tagsApi('write-status')");
    expect(editor).toMatch(/function canWrite\(s\) \{ return !!\(s && s\.enabled && s\.isAdmin\); \}/);
    expect(inventory).toMatch(/state\.write = window\.EdrTagEditor\.canWrite\(s\) \? s : null/);
    expect(inventory).toMatch(/bar\.hidden = !bulkOn\(\);[\s\S]*?'Edit tags…'/);
    expect(inventory).not.toContain('Bulk tag editing comes in a later version');
    expect(tagsJs).toMatch(/state\.write = window\.EdrTagEditor\.canWrite\(s\) \? s : null/);
    expect(tagsJs).toMatch(/state\.write \? el\('td', \{ className: 'col-actions' \}/);
    expect(ops).toMatch(/if \(state\.enabled && isActive\(op\) && !op\.cancelRequested\)/);
    expect(ops).toMatch(/if \(state\.enabled && !isActive\(op\)/);
    expect(ops).toContain('Tag operations are shown to dashboard admins only.');
  });

  it('automatic tags are never offered for a change; delete only for a custom tag on no host', () => {
    expect(editor).toMatch(/function customTags\(\) \{ return [^\n]*t\.type === 0/);
    expect(editor).toContain("Automatic tags (assigned by the console\\'s tag rules) are never changed here:");
    expect(tagsJs).toMatch(/if \(t\.type !== 0\) return el\('span', \{ className: 'small text-muted', text: 'read-only'/);
    expect(tagsJs).toMatch(/t\.hosts === 0 \? btn\('lu-trash-2', 'Delete'/);
  });

  it('the backend paths and bodies (contract): preview, preview hosts, start with the typed count, cancel, revert, PATCH / DELETE, CSV', () => {
    expect(editor).toContain("tagsApi('operations/preview', { method: 'POST', body: previewBody(st.ctx.hosts, st.pick) })");
    expect(editor).toContain("'operations/preview/' + encodeURIComponent(token) + '/hosts?page='");
    expect(editor).toContain("tagsApi('operations', { method: 'POST', body: { previewToken: p.previewToken, confirmCount: p.confirmCount } })");
    expect(editor).toContain("'/revert/preview', { method: 'POST', body: {} }");
    expect(editor).toContain("tagsApi(encodeURIComponent(tag.id), { method: 'PATCH', body: bodyReq })");
    expect(editor).toContain("tagsApi(encodeURIComponent(tag.id), { method: 'DELETE' })");
    expect(ops).toContain("'/cancel', { method: 'POST', body: {} }");
    expect(ops).toContain("'/report.csv'");
    expect(ops).toContain("api('operations?page='");
    expect(editor).toMatch(/function tagsApi\(path, opts\) \{ return D\(\)\.api\('tags\/' \+ path, opts\); \}/);
  });

  it('mandatory preview with the policy and first-host notes; start only after the typed count', () => {
    expect(editor).toContain('Console policy assignment rules can match on tags: this change can change which policy these hosts get.');
    expect(editor).toContain('The first host is written alone and read back from the console before any other host is touched');
    expect(editor).toMatch(/oninput: function \(e\) \{ \$\('te-start'\)\.disabled = !confirmMatches\(e\.target\.value, p\.confirmCount\); \}/);
    expect(editor).toMatch(/button\('btn-edr', revert \? 'Start revert' : 'Start', start, \{ id: 'te-start', disabled: true \}\)/);
    expect(editor).toMatch(/if \(errCode\(e\) === 'preview_expired'\)/);
  });

  it('a sign-out mid-dialog keeps what was typed (sessionStorage draft, session notice, no reload)', () => {
    expect(editor).toMatch(/function saveDraft\(\) \{[\s\S]*?sessionStorage\.setItem\(DRAFT_KEY/);
    expect(editor).toMatch(/if \(sessionEnded\(e\)\) \{ st\.signedOut = true; \$\('te-session'\)\.hidden = false; return; \}/);
    expect(editor).toMatch(/var draft = readDraft\(key\);/);
    expect(editor).toMatch(/clearDraft\(\);\s*st\.status = null;/); // only after a started operation
    expect(editor).not.toMatch(/location\.reload/);
  });

  it('the running view polls on the shared refresh policy, tolerates missed ticks, survives a reload (its own path), shows warnings', () => {
    // every 3 s while it runs (refresh.js poller), no more polling once finished; behaviour: refresh-policy.test.ts
    expect(ops).toMatch(/var POLL_MS = 3000;/);
    expect(ops).toMatch(/window\.EdrRefresh\.poller\(\{[\s\S]*?intervalMs: POLL_MS/);
    expect(ops).toMatch(/var active = isActive\(state\.op\);\s*if \(active\) opPoll\(\);/);
    expect(ops).toMatch(/if \(!active\) stopPolling\(\);/);
    expect(ops).toMatch(/if \(anyActive\) listPoll\(\); else stopPolling\(\);/);
    // a missed answer of a background refresh is left to the policy (hint, quiet retry, truthful outage)
    expect(ops).toMatch(/if \(state\.poller && state\.poller\.quiet\(e, bg\)\) return;/);
    expect(ops).not.toMatch(/setTimeout\(|MISSES_SHOWN|op-reconnect/);
    expect(ops).toMatch(/function warningsBox\(op\) \{[\s\S]*?Array\.isArray\(op\.warnings\)/);
    expect(editor).toContain("D().navigate('/dashboard/tags/operations/' + encodeURIComponent(id))");
  });

  it('routing: operations paths on client and server; navbar Tags active below /dashboard/tags', () => {
    expect(app).toContain('var TAGS_SUB_RE = /^tags\\/(?:operations(?:\\/[0-9a-f-]{36})?|host-list)$/;');
    expect(app).toContain("if (p === 'tags' || TAGS_SUB_RE.test(p)) return { view: 'tags' };");
    for (const p of ['/dashboard/tags/operations', '/dashboard/tags/operations/0b3f2c1e-1111-4a2b-8c3d-123456789abc']) expect(PAGE_ROUTE.test(p)).toBe(true);
    expect(PAGE_ROUTE.test('/dashboard/tags/operations/not-an-id')).toBe(false);
    expect(PAGE_PATHS).toEqual(expect.arrayContaining(['/dashboard/tags/operations', '/dashboard/tags/operations/:id']));
    for (const p of ['/dashboard/tags/operations', '/dashboard/tags/operations/0b3f2c1e-1111-4a2b-8c3d-123456789abc']) expect(activeOf(nav, p)).toBe('tags');
    expect(html).toContain('<script src="/dashboard/tags-editor.js" defer></script>');
    expect(html).toContain('<script src="/dashboard/tags-ops.js" defer></script>');
  });

  it('Audit view labels for the tag events; no product names or setup path in the UI text; text only', () => {
    for (const [t, l] of [['tags_operation_started', 'Tag operation started'], ['tags_operation_state', 'Tag operation state'], ['tags_operation_cancel', 'Tag operation cancel'],
      ['tags_tag_edited', 'Tag edited'], ['tags_tag_deleted', 'Tag deleted']]) {
      expect(app).toContain(`${t}: '${l}'`);
      expect(app).toContain(`case '${t}':`);
    }
    for (const src of [editor, ops]) {
      expect(src).not.toMatch(/claude/i);
      expect(src).not.toMatch(/\/setup/);
      expect(src).not.toMatch(/innerHTML|insertAdjacentHTML|setAttribute\('style'/);
    }
  });
});
