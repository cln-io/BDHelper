/* global window, document, localStorage, fetch, HTMLElement, customElements, console */
/* <edr-navbar>: top navbar for the EDR file request dashboard, modelled on
 * a common brand-bar navbar pattern (solid brand bar, lucide icons, auto/light/dark theme
 * toggle persisted in localStorage `theme`, user menu). Loaded as a plain
 * (non-deferred) script in <head> so the theme is applied before first paint;
 * no inline scripts or handlers, so it works under the dashboard CSP.
 * User-supplied text is inserted via textContent only.
 *
 * One navigation bar: every page is a direct link that is always there, in the same place on every page. The
 * daily-work pages fill the first line, a fixed line break follows, then the status, admin and reference pages
 * (a little quieter). It all comes from NAV below, the one place a page is added; the current page follows the
 * path only (never a hash). */
(function () {
  'use strict';

  /* nav-def:start (tests/dashboard/nav.test.ts evaluates this block on its own) */
  /**
   * The dashboard's navigation, in display order. A page:
   *   id, label (clear on its own: no section name stands next to it), icon, href (where the link goes), paths
   *   (every route of the page, written exactly as src/dashboard/index.ts PAGE_PATHS writes them; '/dashboard'
   *   is the requests view, /api-docs pages are outside /dashboard), and optionally admin (shown to dashboard
   *   admins only; the page itself enforces the rule), hidden (no link, but its paths still mark it current),
   *   count (a badge key, filled by startCounts), dot (carries the health dot), title (tooltip), feature (a
   *   GET /dashboard/api/me `features` flag: the link is hidden while that feature is off on the server; the
   *   page still opens by URL and says it is off).
   * BREAK is no page: it is where the bar's second line starts (layout only, the same on every page).
   * Adding a page = one line here (plus its route in PAGE_PATHS); tests/dashboard/nav.test.ts fails when a
   * route in PAGE_PATHS is in no page's paths.
   */
  var BREAK = { break: true };
  var NAV = [
    { id: 'dashboard', label: 'Requests', icon: 'lu-inbox', href: '/dashboard/', title: 'File requests: fetch a file from a host', paths: ['/dashboard', '/dashboard/requests/:id', '/dashboard/status/requests/:id'] },
    { id: 'hosts', label: 'Hosts', icon: 'lu-monitor', href: '/dashboard/hosts', paths: ['/dashboard/hosts', '/dashboard/hosts/:ref'] },
    { id: 'tags', label: 'Tags', icon: 'lu-tags', href: '/dashboard/tags', paths: ['/dashboard/tags', '/dashboard/tags/operations', '/dashboard/tags/operations/:id', '/dashboard/tags/host-list'] },
    { id: 'quarantine', label: 'Quarantine', icon: 'lu-shield-alert', href: '/dashboard/quarantine', paths: ['/dashboard/quarantine', '/dashboard/quarantine/:id'] },
    { id: 'rules', label: 'Rules', icon: 'lu-scan-search', href: '/dashboard/rules', title: 'Custom detection rules and the incidents they raised', paths: ['/dashboard/rules', '/dashboard/rules/:id'] },
    { id: 'console-activity', label: 'Console activity', icon: 'lu-history', href: '/dashboard/console-activity', title: 'What the GravityZone console\'s users did (the console\'s own user activity log)', paths: ['/dashboard/console-activity', '/dashboard/console-activity/sessions', '/dashboard/console-activity/sessions/:sid', '/dashboard/console-activity/:id'] },
    { id: 'tasks', label: 'Console tasks', icon: 'lu-list-checks', href: '/dashboard/tasks', title: 'The console\'s Network > Tasks: did an isolate or kill process run, what is pending', paths: ['/dashboard/tasks', '/dashboard/tasks/:id'] },
    { id: 'actions', label: 'Pending actions', icon: 'lu-clipboard-check', href: '/dashboard/actions', count: 'actions-pending', feature: 'writeActions', title: 'Write actions an assistant proposed, waiting for a person', paths: ['/dashboard/actions', '/dashboard/actions/:id'] },
    BREAK,
    { id: 'status', label: 'Status', icon: 'lu-activity', href: '/dashboard/status', dot: true, paths: ['/dashboard/status'] },
    { id: 'errors', label: 'Errors', icon: 'lu-bug', href: '/dashboard/status/errors', admin: true, paths: ['/dashboard/status/errors', '/dashboard/status/errors/:id'] },
    { id: 'verify', label: 'Verification', icon: 'lu-badge-check', href: '/dashboard/status/verify', admin: true, paths: ['/dashboard/status/verify'] },
    { id: 'digest', label: 'Daily digest', icon: 'lu-calendar-days', href: '/dashboard/status/digest', admin: true, paths: ['/dashboard/status/digest'] },
    { id: 'mcp-usage', label: 'MCP usage', icon: 'lu-chart-bar', href: '/dashboard/status/mcp/usage', title: 'What AI assistants asked through the MCP endpoint', paths: ['/dashboard/status/mcp/usage'] },
    { id: 'mcp-briefing', label: 'MCP briefing', icon: 'lu-file-text', href: '/dashboard/status/mcp', title: 'SKILLS.md and connection notes for chat clients', paths: ['/dashboard/status/mcp'] },
    { id: 'audit', label: 'Audit', icon: 'lu-scroll-text', href: '/dashboard/audit', admin: true, paths: ['/dashboard/audit'] },
    { id: 'docs', label: 'API docs', icon: 'lu-book-open', href: '/api-docs', title: 'REST API reference (Scalar, Swagger or Redoc, switched on the page)', paths: ['/api-docs', '/api-docs/scalar', '/api-docs/swagger', '/api-docs/redoc'] }
  ];
  /** The pages alone (NAV without the line break). */
  var PAGES = NAV.filter(function (p) { return !p.break; });

  function pathRe(pattern) {
    var body = pattern.split('/').map(function (seg) {
      return seg.charAt(0) === ':' ? '[^/]+' : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }).join('/');
    return new RegExp('^' + body + '/?$');
  }

  /** The page of a path (the most literal pattern wins: /status/mcp/usage over /status/:x), or null. */
  function navMatch(pathname) {
    var best = null;
    var bestScore = -1;
    PAGES.forEach(function (pg) {
      pg.paths.forEach(function (pat) {
        if (!pathRe(pat).test(pathname || '')) return;
        var score = pat.split('/').filter(function (s) { return s && s.charAt(0) !== ':'; }).length;
        if (score > bestScore) { best = pg; bestScore = score; }
      });
    });
    return best;
  }
  /* nav-def:end */

  var THEMES = ['auto', 'light', 'dark'];
  var HEALTH_POLL_MS = 30000;
  var COUNT_POLL_MS = 60000;
  // Last build stamp and admin flag seen, so the first paint already has the
  // final badge text and nav items instead of growing once the fetches land.
  var BUILD_KEY = 'edr-build-stamp';
  var ADMIN_KEY = 'edr-nav-admin';
  // Last badge counts seen: on narrow screens a number can wrap its link onto a new line, so the first paint
  // already has it (the bar keeps one height from page to page instead of growing once the count lands)
  var COUNTS_KEY = 'edr-nav-counts';
  // Last /me `features` seen ({writeActions: false} hides Pending actions from the first paint)
  var FEATURES_KEY = 'edr-nav-features';
  var mePromise = null;
  var buildPromise = null;
  // Product name (src/brand.ts BRAND_NAME; tests/brand.test.ts keeps the two in step). Below 1366 px the
  // navbar shows the mark alone (style.css); the link keeps the full name as its label and tooltip.
  var BRAND_NAME = 'BitDefender Helper tool';
  // The project's mark (same drawing as /dashboard/favicon.svg and docs/logo/), in its own red in every theme
  var BRAND_MARK =
    '<svg class="edr-brand-mark" viewBox="0 0 32 32" width="22" height="22" aria-hidden="true" focusable="false">' +
    '<rect x="2" y="2" width="28" height="28" rx="5" fill="#d9272e"/>' +
    '<path d="M9.5 9.5 16.5 16l-7 6.5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>' +
    '<path d="M18.5 22.5h5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round"/>' +
    '</svg>';

  function readStore(key) {
    try { return localStorage ? localStorage.getItem(key) : null; } catch { return null; }
  }

  function writeStore(key, value) {
    try { if (localStorage) localStorage.setItem(key, value); } catch { /* storage blocked */ }
  }

  function readTheme() {
    try {
      var v = localStorage ? localStorage.getItem('theme') : null;
      return THEMES.indexOf(v) >= 0 ? v : 'auto';
    } catch { return 'auto'; }
  }

  function writeTheme(theme) {
    try {
      if (theme === 'auto') localStorage.removeItem('theme');
      else localStorage.setItem('theme', theme);
    } catch { /* storage blocked: the choice lasts for this page only */ }
  }

  function applyTheme(theme) {
    var isDark = theme === 'dark' ||
      (theme === 'auto' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    // Both signals stay in sync: html.dark drives the custom palette,
    // data-bs-theme drives Bootstrap's --bs-* variables.
    document.documentElement.classList.toggle('dark', isDark);
    document.documentElement.setAttribute('data-bs-theme', isDark ? 'dark' : 'light');
  }

  /** One shared GET /dashboard/api/me; app.js reuses it. Rejects with err.status set. */
  function loadMe() {
    if (!mePromise) {
      mePromise = fetch('/dashboard/api/me', {
        headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store'
      }).then(function (resp) {
        return resp.json().catch(function () { return null; }).then(function (data) {
          if (!resp.ok) {
            var err = new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
            err.status = resp.status;
            throw err;
          }
          return data;
        });
      });
    }
    return mePromise;
  }

  /** Display strings for the running build, from the /health build block. */
  function buildStamp(b) {
    if (!b) return { badge: '?', title: 'build unknown', ver: 'version unknown', verTitle: '' };
    return {
      // "v1.0.412 · f0ebd60": release version (commit count) and short sha; the image tag is in the tooltip
      badge: 'v' + b.version + ' · ' + (b.gitShort ? b.gitShort : 'local'),
      title: 'v' + b.version + (b.gitSha ? ' · git ' + b.gitSha : ' · local build') + (b.imageTag ? ' · image ' + b.imageTag : '') +
        (b.buildDate ? ' · built ' + b.buildDate : ''),
      ver: 'v' + b.version + (b.gitShort ? ' · ' + b.gitShort : ' · local') + (b.imageTag ? ' · ' + b.imageTag : '') +
        (b.buildDate ? ' · ' + b.buildDate.slice(0, 16).replace('T', ' ') : ''),
      verTitle: b.gitSha ? 'git ' + b.gitSha + (b.buildDate ? ' built ' + b.buildDate : '') : ''
    };
  }

  function cachedStamp() {
    try {
      var v = JSON.parse(readStore(BUILD_KEY) || 'null');
      return v && typeof v.badge === 'string' ? v : null;
    } catch { return null; }
  }

  /** {u: the signed-in user the counts belong to, c: {key: number}}; checked against /dashboard/api/me before it stays. */
  function cachedCounts() {
    try {
      var v = JSON.parse(readStore(COUNTS_KEY) || 'null');
      return v && typeof v.u === 'string' && v.c && typeof v.c === 'object' ? v : { u: '', c: {} };
    } catch { return { u: '', c: {} }; }
  }

  function cachedFeatures() {
    try {
      var v = JSON.parse(readStore(FEATURES_KEY) || 'null');
      return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
    } catch { return {}; }
  }

  /** One GET /health per page, started as soon as the script loads (not after /dashboard/api/me). */
  function loadBuild() {
    if (!buildPromise) {
      buildPromise = fetch('/health', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.json(); })
        .then(function (h) { var s = buildStamp(h && h.build); writeStore(BUILD_KEY, JSON.stringify(s)); return s; },
          function () { return null; });
    }
    return buildPromise;
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function icon(name) { return el('i', 'lu ' + name + ' me-1'); }

  class EdrNavbar extends HTMLElement {
    connectedCallback() {
      if (this._rendered) return;
      this._rendered = true;
      this.theme = readTheme();
      this.me = null;
      this.stamp = cachedStamp();
      var cc = cachedCounts();
      this.counts = cc.c;
      this._countsOwner = cc.u;
      this.render();
      this._onNav = () => {
        this.updateActive();
        // On or leaving the actions page (a decision made there): the badge catches up at once
        var ac = /^\/dashboard\/actions(\/|$)/;
        if (this._countPoller && (ac.test(this._lastPath || '') || ac.test(window.location.pathname))) this._countPoller.now();
        this._lastPath = window.location.pathname;
      };
      this._lastPath = window.location.pathname;
      window.addEventListener('popstate', this._onNav);
      window.addEventListener('edr:navchange', this._onNav);
      if (window.matchMedia) {
        window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
          if (this.theme === 'auto') applyTheme('auto');
        });
      }
      loadMe().then((me) => {
        this.me = me;
        writeStore(ADMIN_KEY, me && me.isAdmin ? '1' : '0');
        this.renderUser();
        this.startHealth();
        // The cached counts only stand for the user they were read for
        var who = me && me.user ? String(me.user.username || '') : '';
        if (!who || who !== this._countsOwner) this.setCounts({}, who);
        // Switched-off features (an older server sends none: then the actions API's own answer tells)
        // A /me without the block: unknown, not off (a remembered false must not outlive the server that said it)
        this.setFeatures(me && me.features && typeof me.features === 'object' ? me.features : {});
        if (this.features.writeActions === false) this.setCounts({}, who);
        // Proposals belong to an Authentik identity: direct access (no SSO user) has none to count; with write
        // actions off there is nothing to count and the actions API is never asked
        else if (me && me.user) this.startCounts();
      }, () => { this.setCounts({}, ''); this.renderUser(); });
      loadBuild().then((stamp) => this.setBuild(stamp || buildStamp(null)));
    }

    /** Fills the badge and the menu's version line; a no-op when the text is unchanged. */
    setBuild(stamp) {
      if (!stamp) return;
      this.stamp = stamp;
      var badge = this.querySelector('.edr-build-badge');
      if (badge) {
        if (badge.textContent !== stamp.badge) badge.textContent = stamp.badge;
        badge.title = stamp.title;
      }
      var ver = this.querySelector('.edr-version');
      if (ver) { ver.textContent = stamp.ver; ver.title = stamp.verTitle || ''; }
    }

    disconnectedCallback() {
      window.removeEventListener('popstate', this._onNav);
      window.removeEventListener('edr:navchange', this._onNav);
      this.stopHealth();
      this.stopCounts();
      this._rendered = false;
    }

    /** GET /dashboard/api/health every 30 s while the tab is visible; at once when it becomes visible again. */
    startHealth() {
      if (this._healthTimer || this._healthPoller) return;
      if (window.EdrRefresh) {
        // The dashboard's background refresh policy (refresh.js): nothing while hidden or signed out, at once
        // when shown again, quiet backoff when there is no answer. The dot keeps its last state meanwhile.
        this._healthPoller = window.EdrRefresh.poller({
          name: 'health', intervalMs: HEALTH_POLL_MS, api: '/dashboard/api/health',
          run: (bg) => fetch('/dashboard/api/health', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
            .then((r) => {
              if (!r.ok) { var err = new Error('HTTP ' + r.status); err.status = r.status; throw err; }
              return r.json();
            })
            .then((h) => { if (h && !bg.stale) this.setHealth(h); }, (e) => { bg.quiet(e); })
        });
        this._healthPoller.now();
        return;
      }
      this._healthAt = 0;
      var poll = () => {
        if (document.hidden || this._healthBusy || (window.EdrSession && window.EdrSession.expired())) return; // signed out: session.js probes
        this._healthBusy = true;
        fetch('/dashboard/api/health', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then((h) => { if (h) this.setHealth(h); }, () => undefined)
          .then(() => { this._healthBusy = false; this._healthAt = Date.now(); });
      };
      this._onVisible = () => { if (!document.hidden && Date.now() - this._healthAt >= HEALTH_POLL_MS) poll(); };
      document.addEventListener('visibilitychange', this._onVisible);
      this._healthTimer = window.setInterval(poll, HEALTH_POLL_MS);
      poll();
    }

    stopHealth() {
      if (this._healthPoller && window.EdrRefresh) window.EdrRefresh.drop(this._healthPoller);
      this._healthPoller = null;
      if (this._healthTimer) window.clearInterval(this._healthTimer);
      this._healthTimer = null;
      if (this._onVisible) document.removeEventListener('visibilitychange', this._onVisible);
    }

    /** Red dot = critical, amber = warning, none when ok; the reasons are the tooltip. */
    setHealth(h) {
      var dot = this.querySelector('[data-health-dot]');
      if (!dot || !h) return;
      var level = h.level === 'critical' || h.level === 'warning' ? h.level : 'ok';
      // The dot overlays the Status icon (absolutely positioned), so showing or
      // hiding it never moves the nav items next to it.
      dot.className = 'edr-health-dot' + (level === 'ok' ? '' : ' ' + level);
      dot.hidden = level === 'ok';
      var reasons = Array.isArray(h.reasons) ? h.reasons : [];
      var text = level === 'ok' ? '' : (level === 'critical' ? 'Health: critical' : 'Health: warning') + reasons.map(function (r) { return '\n• ' + r; }).join('');
      dot.title = text;
      dot.setAttribute('aria-label', text || 'Healthy');
      var link = dot.closest('a');
      if (link) link.title = text || 'Status: healthy';
    }

    themeIcon() {
      return this.theme === 'dark' ? 'lu-moon' : this.theme === 'light' ? 'lu-sun' : 'lu-contrast';
    }

    render() {
      // Every page, in NAV order; line 2 starts at the break. Admin pages are rendered too and shown or hidden
      // by the admin flag (applyAdmin), so the links never get rebuilt and a focused link keeps the focus.
      var line = 1;
      var items = NAV.map(function (pg) {
        if (pg.break) {
          line = 2;
          // The fixed line break: a full-width, zero-height flex item, out of the accessibility tree
          return '<li class="edr-nav-break" role="none" aria-hidden="true"></li>';
        }
        if (pg.hidden) return '';
        var dot = pg.dot ? '<span class="edr-health-dot" data-health-dot hidden></span>' : '';
        var count = pg.count ? '<span class="edr-nav-count" data-nav-count="' + pg.count + '" hidden></span>' : '';
        return '<li class="nav-item edr-nav-l' + line + '"' + (pg.admin ? ' data-admin-only hidden' : '') +
          (pg.feature ? ' data-feature="' + pg.feature + '"' : '') + '>' +
          '<a class="nav-link" data-nav="' + pg.id + '" href="' + pg.href + '"' +
          (pg.title ? ' title="' + pg.title.replace(/"/g, '&quot;') + '"' : '') + '>' +
          '<span class="edr-nav-icon me-1"><i class="lu ' + pg.icon + '"></i>' + dot + '</span>' +
          pg.label + count + '</a></li>';
      }).join('');
      this.innerHTML =
        '<nav class="navbar navbar-dark navbar-expand edr-nav" aria-label="Main">' +
        '  <div class="container-fluid">' +
        '    <a href="/dashboard/" class="navbar-brand mb-0 h1" title="' + BRAND_NAME + '" aria-label="' + BRAND_NAME + '">' + BRAND_MARK +
        '<span class="edr-brand-name">BitDefender Helper <span class="edr-brand-tool">tool</span></span></a>' +
        '    <span class="edr-build-badge font-mono small" title="running build (from /health)"></span>' +
        '    <ul class="navbar-nav edr-nav-list">' + items + '</ul>' +
        '    <div class="d-flex gap-2 align-items-center edr-nav-tools">' +
        '      <button type="button" class="btn btn-outline-light btn-sm" data-theme-toggle><i class="lu"></i></button>' +
        '      <div class="dropdown" data-user-menu></div>' +
        '    </div>' +
        '  </div>' +
        '</nav>';
      this.querySelector('[data-theme-toggle]').addEventListener('click', () => {
        this.theme = THEMES[(THEMES.indexOf(this.theme) + 1) % THEMES.length];
        writeTheme(this.theme);
        applyTheme(this.theme);
        this.updateThemeButton();
      });
      var badge = this.querySelector('.edr-build-badge');
      badge.textContent = this.stamp ? this.stamp.badge : '…';
      if (this.stamp) badge.title = this.stamp.title;
      // Last known admin flag until /dashboard/api/me answers (renderUser sets the real one)
      this.applyAdmin(readStore(ADMIN_KEY) === '1');
      this.applyFeatures(cachedFeatures());
      this.updateThemeButton();
      this.updateActive();
      this.paintCounts();
    }

    /** Admin-only links (Errors, Verification, Daily digest, Audit): shown for admins only; each page enforces its own rule. */
    applyAdmin(isAdmin) {
      Array.prototype.forEach.call(this.querySelectorAll('[data-admin-only]'), function (li) { li.hidden = !isAdmin; });
    }

    /** Links of switchable features (data-feature): hidden while the server reports the feature off (false). */
    applyFeatures(features) {
      this.features = features || {};
      var f = this.features;
      Array.prototype.forEach.call(this.querySelectorAll('[data-feature]'), function (li) { li.hidden = f[li.getAttribute('data-feature')] === false; });
    }

    /** A feature is off (from /me, or learnt from a `disabled` answer): link hidden, remembered for the next first paint. */
    setFeatures(features) {
      writeStore(FEATURES_KEY, JSON.stringify(features || {}));
      this.applyFeatures(features);
    }

    updateThemeButton() {
      var btn = this.querySelector('[data-theme-toggle]');
      btn.title = 'Theme: ' + this.theme;
      btn.setAttribute('aria-label', 'Theme: ' + this.theme);
      btn.firstChild.className = 'lu ' + this.themeIcon();
    }

    /** The current page from the path alone: History API views fire edr:navchange, Back/Forward popstate. */
    updateActive() {
      var p = window.location.pathname;
      // Any other /dashboard path is the requests view (as app.js parseRoute falls back to it)
      var hit = navMatch(p) || (/^\/dashboard(\/|$)/.test(p) ? PAGES[0] : null);
      var id = hit ? hit.id : '';
      Array.prototype.forEach.call(this.querySelectorAll('[data-nav]'), function (a) {
        var on = a.getAttribute('data-nav') === id;
        a.classList.toggle('active', on);
        if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
      });
    }

    /**
     * Pending MCP actions, from GET /dashboard/api/actions?status=pending: the API's own scoping (the viewer's
     * proposals, every user's for a dashboard admin), so the badge never counts what the page would not show.
     * Never started when /me reports write actions off; a 404 (write actions off, `disabled`, on a server that
     * does not report its features) hides the link and stops asking for this page. Every minute while the tab is
     * visible (refresh.js), dashboard pages only.
     */
    startCounts() {
      if (this._countPoller || !window.EdrRefresh || !/^\/dashboard(\/|$)/.test(window.location.pathname)) return;
      var run = (bg) => fetch('/dashboard/api/actions?status=pending', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
        .then((r) => {
          if (r.status === 404) {
            // 404 `disabled`: write actions are off, an expected state (link hidden, remembered); any other 404
            // (a proxy, an older build): no count, no more asking on this page, the link stays
            this.setCounts({}, this._countsOwner);
            this.stopCounts();
            return r.json().catch(() => null).then((b) => {
              if (b && b.error === 'disabled') this.setFeatures(Object.assign({}, this.features, { writeActions: false }));
              return null;
            });
          }
          if (r.status === 403) { this.setCounts({}, this._countsOwner); this.stopCounts(); return null; } // not allowed to read them: stop asking
          if (!r.ok) { var err = new Error('HTTP ' + r.status); err.status = r.status; throw err; }
          return r.json();
        })
        .then((d) => {
          if (bg && bg.stale) return;
          this.setCounts({ 'actions-pending': d && typeof d.total === 'number' ? d.total : 0 }, this._countsOwner);
        }, (e) => {
          if (bg && bg.quiet(e)) return;
          // Never shown in the page (the badge just stays as it was); logged for the browser console and client-errors.js
          console.warn('[navbar] pending actions count failed: ' + (e && e.message ? e.message : String(e)));
        });
      this._countPoller = window.EdrRefresh.poller({ name: 'nav counts', intervalMs: COUNT_POLL_MS, api: '/dashboard/api/actions', run: run });
      this._countPoller.now();
    }

    stopCounts() {
      if (this._countPoller && window.EdrRefresh) window.EdrRefresh.drop(this._countPoller);
      this._countPoller = null;
    }

    /** New badge counts for the signed-in user `owner` ('' = nobody): painted, and remembered for the next page's first paint. */
    setCounts(counts, owner) {
      this.counts = counts;
      this._countsOwner = owner;
      writeStore(COUNTS_KEY, JSON.stringify({ u: owner, c: counts }));
      this.paintCounts();
    }

    paintCounts() {
      var counts = this.counts || {};
      Array.prototype.forEach.call(this.querySelectorAll('[data-nav-count]'), function (n) {
        var v = counts[n.getAttribute('data-nav-count')] || 0;
        n.hidden = !v;
        var label = v + ' waiting for approval';
        n.title = label;
        n.setAttribute('aria-label', label);
        // Pending actions is the last link of its line: the number appearing moves no other link
        n.textContent = v ? (v > 99 ? '99+' : String(v)) : '';
      });
    }

    renderUser() {
      var me = this.me || {};
      var u = me.user;
      var wrap = this.querySelector('[data-user-menu]');
      while (wrap.firstChild) wrap.removeChild(wrap.firstChild);
      this.applyAdmin(me.isAdmin);

      var toggle = el('button', 'btn btn-outline-light btn-sm dropdown-toggle edr-user-btn');
      toggle.type = 'button';
      toggle.setAttribute('data-bs-toggle', 'dropdown');
      toggle.setAttribute('aria-expanded', 'false');
      toggle.appendChild(el('i', 'lu lu-circle-user me-1'));
      var name = this.me ? (u ? (u.name || u.username) : 'Direct access') : 'Not signed in';
      toggle.appendChild(el('span', 'edr-user-name', name || 'Direct access')); // icon only below 1100 px (style.css)
      toggle.title = name || 'Direct access';
      wrap.appendChild(toggle);

      var menu = el('ul', 'dropdown-menu dropdown-menu-end edr-user-menu');
      var head = el('li', 'px-3 py-2');
      head.appendChild(el('div', 'fw-semibold', name || 'Direct access'));
      if (u && u.username && u.name) head.appendChild(el('div', 'small text-muted', u.username));
      if (u && u.email) head.appendChild(el('div', 'small text-muted', u.email));
      if (!u && this.me) head.appendChild(el('div', 'small text-muted', 'No SSO identity on this request'));
      if (me.isAdmin) head.appendChild(el('span', 'badge badge-muted-warning mt-1', 'admin'));
      menu.appendChild(head);
      menu.appendChild(el('li')).appendChild(el('hr', 'dropdown-divider'));
      var health = el('a', 'dropdown-item');
      health.href = '/api/health';
      health.appendChild(icon('lu-plug'));
      health.appendChild(document.createTextNode('API health (JSON)'));
      menu.appendChild(el('li')).appendChild(health);
      // Build stamp (git sha / image tag) from /health, so the running version is one click away
      var ver = el('li');
      var verSpan = el('span', 'dropdown-item-text small text-muted font-mono edr-version');
      verSpan.textContent = this.stamp ? this.stamp.ver : 'version …';
      if (this.stamp) verSpan.title = this.stamp.verTitle || '';
      ver.appendChild(verSpan);
      menu.appendChild(ver);
      if (u && me.logoutUrl) {
        menu.appendChild(el('li')).appendChild(el('hr', 'dropdown-divider'));
        var a = el('a', 'dropdown-item');
        a.href = me.logoutUrl;
        a.appendChild(icon('lu-log-out'));
        a.appendChild(document.createTextNode('Sign out'));
        menu.appendChild(el('li')).appendChild(a);
      }
      wrap.appendChild(menu);
    }
  }

  applyTheme(readTheme());
  window.EdrNavbar = {
    loadMe: loadMe,
    applyTheme: applyTheme,
    /** The Status page passes the health block of each /dashboard/api/status refresh. */
    setHealth: function (h) {
      Array.prototype.forEach.call(document.querySelectorAll('edr-navbar'), function (n) { if (n.setHealth) n.setHealth(h); });
    },
    /** Re-read the badge counts now (e.g. after an action was approved or rejected). */
    refreshCounts: function () {
      Array.prototype.forEach.call(document.querySelectorAll('edr-navbar'), function (n) { if (n._countPoller) n._countPoller.now(); });
    },
    /** The NAV page of a path (the navigation definition above), or null. */
    match: navMatch
  };
  if (!customElements.get('edr-navbar')) customElements.define('edr-navbar', EdrNavbar);
})();
