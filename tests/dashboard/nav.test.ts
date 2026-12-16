/**
 * The navbar (public/components/edr-navbar.js NAV): one flat bar of direct links on two lines. Every dashboard page
 * route is in exactly one nav page (a new route without a nav entry, or a hidden one, fails here), the current page
 * follows the path (deep links, sub-paths, earlier-build paths), the line order, admin-only pages, the
 * pending-actions badge's source, keyboard and narrow-width rules, and the single API docs link. No DOM in this
 * jest setup: the definition is evaluated on its own.
 */
import fs from 'fs';
import path from 'path';
import request from 'supertest';
import express from 'express';
import { PAGE_PATHS, PAGE_ROUTE, registerDashboard } from '../../src/dashboard/index.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';
import { DOCS_VIEWERS } from '../../src/server/api-docs.js';
import { loadNav, activeOf, navLines } from './nav-def.js';

const PUB = path.join(__dirname, '../../src/dashboard/public');
const css = fs.readFileSync(path.join(PUB, 'style.css'), 'utf8');
const gz = fs.readFileSync(path.join(PUB, 'theme-gravityzone.css'), 'utf8');
const def = loadNav();
const pages = def.PAGES;

/** A concrete path for a route pattern (ids in the shapes PAGE_ROUTE accepts). */
function sample(pattern: string): string {
  return pattern
    .replace('/requests/:id', '/requests/3f1c2a9e-1b2c-4d5e')
    .replace('/errors/:id', '/errors/0123456789abcdef01234567')
    .replace('/operations/:id', '/operations/3f1c2a9e-1b2c-4d5e-8f90-0123456789ab')
    .replace('/actions/:id', '/actions/3f1c2a9e-1b2c-4d5e-8f90-0123456789ab')
    .replace('/hosts/:ref', '/hosts/PC-0042')
    .replace('/quarantine/:id', '/quarantine/0123456789abcdef01234567')
    .replace('/rules/:id', '/rules/0123456789abcdef01234567')
    .replace('/tasks/:id', '/tasks/0123456789abcdef01234567')
    .replace('/sessions/:sid', '/sessions/abcdefgh1234')
    .replace('/console-activity/:id', '/console-activity/rec1')
    .replace(/:[a-z]+/g, 'x1');
}

describe('navigation definition', () => {
  it('covers every dashboard page route: each PAGE_PATHS entry is in exactly one nav page', () => {
    const owners = new Map<string, string[]>();
    for (const page of pages) {
      for (const p of page.paths) owners.set(p, [...(owners.get(p) ?? []), page.id]);
    }
    const missing = PAGE_PATHS.filter(p => !owners.has(p));
    expect(missing).toEqual([]); // add the route to a page's paths in edr-navbar.js NAV (hidden: true if it needs no link)
    for (const p of PAGE_PATHS) expect(owners.get(p)).toHaveLength(1);
  });

  it('lists no dashboard path the server does not serve (the requests view and /api-docs aside)', () => {
    for (const page of pages) {
      for (const p of page.paths) {
        if (p === '/dashboard' || p.startsWith('/api-docs')) continue;
        expect(PAGE_PATHS).toContain(p);
      }
    }
  });

  it('every route sample opens its own page, and is a path the server answers with the page', () => {
    for (const page of pages) {
      for (const p of page.paths) {
        const s = sample(p);
        if (s.startsWith('/dashboard/')) expect(PAGE_ROUTE.test(s)).toBe(true);
        expect([s, activeOf(def, s)]).toEqual([s, page.id]);
        expect(activeOf(def, s + '/')).toBe(page.id); // optional trailing slash
      }
    }
  });

  it('current page from the path: deep links, card paths and earlier-build paths', () => {
    expect(activeOf(def, '/dashboard/')).toBe('dashboard');
    expect(activeOf(def, '/dashboard')).toBe('dashboard');
    expect(activeOf(def, '/dashboard/status/requests/abc')).toBe('dashboard'); // earlier builds
    expect(activeOf(def, '/dashboard/audit')).toBe('audit');
    expect(activeOf(def, '/dashboard/hosts/pc%201.corp.example')).toBe('hosts');
    expect(activeOf(def, '/dashboard/tags/host-list')).toBe('tags');
    expect(activeOf(def, '/dashboard/status')).toBe('status');
    expect(activeOf(def, '/dashboard/status/errors/0123456789abcdef01234567')).toBe('errors');
    expect(activeOf(def, '/dashboard/status/mcp')).toBe('mcp-briefing');
    expect(activeOf(def, '/dashboard/status/mcp/usage')).toBe('mcp-usage');
    expect(activeOf(def, '/dashboard/actions/3f1c2a9e-1b2c-4d5e-8f90-0123456789ab')).toBe('actions');
    expect(activeOf(def, '/dashboard/console-activity/sessions')).toBe('console-activity');
    expect(activeOf(def, '/setup/')).toBeNull();
    expect(activeOf(def, '/dashboard/hostsX')).toBeNull();
  });

  it('one flat bar: the daily-work pages, one fixed break, then the status / admin / reference pages', () => {
    expect(def.NAV.filter(e => 'break' in e)).toHaveLength(1);
    expect(navLines(def)).toEqual([
      ['dashboard', 'hosts', 'tags', 'quarantine', 'rules', 'console-activity', 'tasks', 'actions'],
      ['status', 'errors', 'verify', 'digest', 'mcp-usage', 'mcp-briefing', 'audit', 'docs'],
    ]);
    // Labels stand on their own (no section name next to them) and are unique
    const labels = pages.map(p => p.label);
    expect(new Set(labels).size).toBe(labels.length);
    expect(labels).toEqual(expect.arrayContaining(['MCP usage', 'MCP briefing', 'Pending actions', 'Console tasks']));
    // No section concept or second bar left
    expect(def.source).not.toMatch(/edr-subnav|data-nav-section|\.pages\b/);
  });

  it('links are real paths (never hashes) that open their own page', () => {
    for (const page of pages) {
      expect(page.href).toMatch(/^\/[^#]*$/);
      expect(activeOf(def, page.href.replace(/\/$/, '') || '/')).toBe(page.id);
    }
    expect(def.source).not.toContain('location.hash');
  });

  it('ids are unique; one API docs link covers every viewer (switched on the docs page itself)', () => {
    const ids = pages.map(p => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const v of DOCS_VIEWERS) expect(activeOf(def, `/api-docs/${v}`)).toBe('docs');
    expect(pages.filter(p => p.href.startsWith('/api-docs'))).toHaveLength(1);
  });

  it('admin-only pages are the ones whose cards / tabs only admins get', () => {
    const admin = pages.filter(p => p.admin).map(p => p.id).sort();
    expect(admin).toEqual(['audit', 'digest', 'errors', 'verify']);
  });

  it('every icon has the lu base class and a rule in the icon sheet; no two pages share one', () => {
    const sheet = fs.readFileSync(path.join(PUB, 'vendor/lucide-icons.css'), 'utf8');
    for (const p of pages) expect(sheet).toMatch(new RegExp(`\\.${p.icon}\\s*[,{]`));
    expect(new Set(pages.map(p => p.icon)).size).toBe(pages.length);
  });
});

describe('navbar behaviour (static)', () => {
  const src = def.source;
  it('derives the current page from the path on load, edr:navchange and Back/Forward', () => {
    expect(src).toContain("window.addEventListener('popstate', this._onNav)");
    expect(src).toContain("window.addEventListener('edr:navchange', this._onNav)");
    expect(src).toContain('var hit = navMatch(p)');
  });
  it('one nav landmark, the current page aria-current="page"; the break is out of the accessibility tree', () => {
    expect(src).toContain("a.setAttribute('aria-current', 'page')");
    expect(src).toContain('aria-label="Main"');
    expect(src.match(/<nav /g)).toHaveLength(1);
    expect(src).toContain('<li class="edr-nav-break" role="none" aria-hidden="true"></li>');
    expect(css).toMatch(/edr-navbar \.edr-nav-break \{[^}]*flex: 0 0 100%/);
  });
  it('fixed line heights (same bar height on every page); admin links rendered hidden and shown by the admin flag', () => {
    expect(css).toContain("grid-template-rows: var(--edr-nav-l1) minmax(var(--edr-nav-l2), auto);");
    expect(css).toContain('edr-navbar .edr-nav-l1 { height: var(--edr-nav-l1); }');
    expect(src).toContain("(pg.admin ? ' data-admin-only hidden' : '')");
    expect(src).toContain('li.hidden = !isAdmin;');
  });
  it('the pending badge counts what the actions API shows this viewer (its own scoping)', () => {
    expect(src).toContain("fetch('/dashboard/api/actions?status=pending'");
    expect(src).toContain("console.warn('[navbar] pending actions count failed: '");
    expect(pages.filter(p => p.count).map(p => p.id)).toEqual(['actions']);
    expect(src).toContain('if (me && me.user'); // direct access has no proposals to count
    // the remembered count (first paint) only stays for the user it was read for; a 403 clears it
    expect(src).toContain('if (!who || who !== this._countsOwner) this.setCounts({}, who);');
    expect(src).toContain('if (r.status === 403) { this.setCounts({}, this._countsOwner); this.stopCounts(); return null; }');
    // a decision on the actions page updates the badge at once
    expect(fs.readFileSync(path.join(PUB, 'actions.js'), 'utf8')).toContain('window.EdrNavbar.refreshCounts()');
  });
  it('visible focus ring; labels always shown (narrow widths drop the icons, never the labels)', () => {
    expect(css).toMatch(/edr-navbar \.nav-link:focus-visible[^{]*\{[^}]*outline: 2px solid/);
    expect(css).toMatch(/@media \(max-width: 1099\.98px\) \{[^@]*edr-navbar \.edr-nav-list \.nav-link \.lu \{ display: none; \}/);
    expect(css).not.toContain('edr-nav-label');
  });
  it('both themes make the second line a step quieter in the same bar', () => {
    expect(css).toMatch(/edr-navbar \.edr-nav-l2 \.nav-link \{ font-size: 0\.8rem/);
    expect(gz).toContain('html.dark edr-navbar .edr-nav-l2 .nav-link');
    expect(gz).not.toContain('subnav');
    expect(css).not.toContain('subnav');
  });
});

describe('page routes still resolve', () => {
  it('every PAGE_PATHS sample answers index.html', async () => {
    const app = express();
    const port: FileQueuePort = { submit: async () => ({ jobId: 'j' }), get: async () => null, cancel: async () => false, content: async () => null };
    const handle = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false });
    await handle.ready;
    try {
      for (const p of PAGE_PATHS) {
        const res = await request(app).get(sample(p));
        expect([sample(p), res.status]).toEqual([sample(p), 200]);
        expect(res.text).toContain('<edr-navbar></edr-navbar>');
      }
    } finally {
      await handle.stop();
    }
  });
});
