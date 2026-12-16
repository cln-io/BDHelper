/* global document, window, setTimeout, clearTimeout, history, console, URLSearchParams, fetch */
/* Console activity (/dashboard/console-activity): what the GravityZone console's users did, from the activity lane's
 * database (GET /dashboard/api/activity, /overview, /sessions). Navbar entry Console activity (every signed-in user).
 * Views: events (/dashboard/console-activity, a record opened at /dashboard/console-activity/<id>) and remote-shell
 * sessions (/dashboard/console-activity/sessions, one opened at /sessions/<session id>). All view state is in the
 * URL: filters, sort and page in the query string, the opened record or session in the path. app.js owns routing
 * and exposes its helpers as window.EdrDashboard. All text goes in via textContent (transcripts are untrusted
 * endpoint output). */
(function () {
  'use strict';

  // ---------- URL state (pure: tests/dashboard/activity-ui.test.ts evaluates this block on its own) ----------
  var BASE = '/dashboard/console-activity';
  var EV_PARAMS = ['from', 'to', 'q', 'user', 'ip', 'target', 'model', 'action', 'flag', 'sort', 'dir', 'page'];
  var SS_PARAMS = ['from', 'to', 'user', 'endpoint', 'state', 'sort', 'dir', 'page'];
  var EV_SORTS = ['created', 'user', 'ip', 'model', 'action', 'target'];
  var SS_SORTS = ['started', 'user', 'endpoint', 'duration', 'files', 'state'];
  var SS_STATES = ['stored', 'pending', 'unavailable', 'failed', 'open'];
  var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
  var SID_RE = /^[A-Za-z0-9_-]{8,128}$/;
  var DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
  var CODES_RE = /^\d{1,4}(,\d{1,4}){0,19}$/;

  /** '/dashboard/console-activity[/<id>|/sessions[/<sid>]]' → { view, item, session }; null for any other path. */
  function parseActivityPath(pathname) {
    var p = String(pathname || '').replace(/\/$/, '');
    if (p === BASE) return { view: 'events', item: null, session: null };
    if (p.indexOf(BASE + '/') !== 0) return null;
    var rest = p.slice(BASE.length + 1);
    if (rest === 'sessions') return { view: 'sessions', item: null, session: null };
    if (rest.indexOf('sessions/') === 0) {
      var sid = rest.slice(9);
      return SID_RE.test(sid) ? { view: 'sessions', item: null, session: sid } : null;
    }
    return ID_RE.test(rest) ? { view: 'events', item: rest, session: null } : null;
  }

  function activityPath(route) {
    if (route.view === 'sessions') return BASE + '/sessions' + (route.session ? '/' + route.session : '');
    return BASE + (route.item ? '/' + route.item : '');
  }

  function emptyView() {
    return { from: '', to: '', q: '', user: '', ip: '', target: '', model: '', action: '', flag: '', endpoint: '', state: '', sort: '', dir: '', page: 1 };
  }

  /** Query string → view state; invalid values are dropped (a hand-edited link never breaks the page). */
  function parseActivityQuery(search, view) {
    var sp = new URLSearchParams(search || '');
    var v = emptyView();
    var params = view === 'sessions' ? SS_PARAMS : EV_PARAMS;
    params.forEach(function (k) { var x = sp.get(k); if (x !== null && k !== 'page') v[k] = x.trim().slice(0, 256); });
    if (v.from && !DAY_RE.test(v.from)) v.from = '';
    if (v.to && !DAY_RE.test(v.to)) v.to = '';
    if (v.model && !CODES_RE.test(v.model)) v.model = '';
    if (v.action && !CODES_RE.test(v.action)) v.action = '';
    if (v.flag && v.flag !== 'new_device') v.flag = '';
    if (v.state && SS_STATES.indexOf(v.state) < 0) v.state = '';
    var sorts = view === 'sessions' ? SS_SORTS : EV_SORTS;
    if (v.sort && sorts.indexOf(v.sort) < 0) v.sort = '';
    if (v.dir !== 'asc' && v.dir !== 'desc') v.dir = '';
    if (!v.sort) v.dir = v.dir && v.dir !== defaultDir(view, '') ? v.dir : '';
    var page = parseInt(sp.get('page') || '', 10);
    v.page = page > 0 && page < 100000 ? page : 1;
    return v;
  }

  function defaultDir(view, key) {
    if (!key) return 'desc';
    if (view === 'sessions') return key === 'started' || key === 'duration' || key === 'files' ? 'desc' : 'asc';
    return key === 'created' ? 'desc' : 'asc';
  }

  /** View state → '?…' in a fixed order (defaults left out), '' for the default view. */
  function activityQueryString(v, view) {
    var sp = new URLSearchParams();
    (view === 'sessions' ? SS_PARAMS : EV_PARAMS).forEach(function (k) {
      var x = v[k];
      if (k === 'page') { if (x > 1) sp.set('page', String(x)); return; }
      if (x !== '' && x !== null && x !== undefined) sp.set(k, String(x));
    });
    var s = sp.toString();
    return s ? '?' + s : '';
  }

  /** The API query of a view state (the page asks per_page rows). */
  function activityApiQuery(v, view, perPage) {
    var sp = new URLSearchParams(activityQueryString(v, view).slice(1));
    sp.set('per_page', String(perPage));
    return sp.toString();
  }

  /** A header click: the same column flips the direction, another starts at its natural direction. */
  function nextSort(v, view, key) {
    var first = view === 'sessions' ? 'started' : 'created';
    var cur = v.sort || first;
    var dir = v.dir || defaultDir(view, cur);
    var nd = cur === key ? (dir === 'desc' ? 'asc' : 'desc') : defaultDir(view, key);
    if (key === first && nd === 'desc') return { sort: '', dir: '' };
    return { sort: key, dir: nd === defaultDir(view, key) ? '' : nd };
  }

  function hasFilters(v, view) {
    var keys = view === 'sessions' ? ['user', 'endpoint', 'state'] : ['q', 'user', 'ip', 'target', 'model', 'action', 'flag'];
    return keys.some(function (k) { return !!v[k]; });
  }
  // ---------- end URL state ----------

  var PER_PAGE = 50;
  var REFRESH_MS = 60000;
  var UPDATED_TICK_MS = 30000;
  var STATE_TEXT = {
    stored: 'Stored', pending: 'Not ready on the console yet (retrying)', unavailable: 'No session log on the console',
    failed: 'Could not be fetched', open: 'Session still open'
  };
  var STATE_SHORT = { stored: 'Stored', pending: 'Not ready yet', unavailable: 'Not on the console', failed: 'Failed', open: 'Open' };
  var STATE_TONE = { stored: 'success', pending: 'info', unavailable: 'neutral', failed: 'danger', open: 'warning' };

  var state = {
    built: false, active: false, seq: 0, ovSeq: 0, openSeq: 0, data: null, sessions: null, overview: null, lane: null,
    openKey: null, refreshTimer: null, updatedTimer: null, lastOvQs: null
  };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function el(tag, attrs, children) { return D().el(tag, attrs, children); }

  function route() { return parseActivityPath(window.location.pathname) || { view: 'events', item: null, session: null }; }
  function readView() { return parseActivityQuery(window.location.search, route().view); }

  /** push: a step Back walks through (a filter picked, a page, a view); replace: typing. */
  function go(r, v, mode) {
    var u = activityPath(r) + activityQueryString(v, r.view);
    if (window.location.pathname + window.location.search === u) return;
    if (mode === 'push') history.pushState(r.item || r.session ? { actOpened: true } : null, '', u);
    else history.replaceState(history.state, '', u);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  // ---------------------------------------------------------------- formatting

  /** Console time without offset as wall time, the way the console shows it. */
  function consoleDate(s, withYear) {
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/.exec(s || '');
    if (!m) return s || '';
    var now = new Date();
    return (withYear || Number(m[1]) !== now.getFullYear() ? m[3] + '/' + m[2] + '/' + m[1] : m[3] + '/' + m[2]) + ', ' + m[4] + ':' + m[5] + (withYear && m[6] ? ':' + m[6] : '');
  }

  function fmtMs(ms) {
    if (ms === null || ms === undefined) return '—';
    var s = Math.round(ms / 1000);
    if (s < 60) return s + ' s';
    var m = Math.floor(s / 60);
    if (m < 60) return m + ' min ' + (s % 60) + ' s';
    return Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
  }

  function stateBadge(st) {
    return el('span', { className: 'badge badge-muted-' + (STATE_TONE[st] || 'neutral'), text: STATE_SHORT[st] || st, title: STATE_TEXT[st] || st });
  }

  function errorText(e) {
    var d = e && e.data;
    var t = (d && d.error) || (e && e.message) || 'unknown error';
    if (d && d.message && d.message !== t) t += ': ' + d.message;
    return t;
  }

  // ---------------------------------------------------------------- skeleton

  function sortTh(label, key, cls) {
    var b = el('button', { type: 'button', className: 'sort-btn', 'data-sort': key, onclick: function () { sortBy(key); } }, [label, el('span', { className: 'sort-ind', 'aria-hidden': 'true', text: '↕' })]);
    return el('th', { className: cls || null, 'data-sort': key, 'aria-sort': 'none' }, [b]);
  }

  function textFilter(id, label, cls) {
    return el('td', { className: cls }, [el('input', { id: id, className: 'form-control form-control-sm hosts-filter', type: 'search', maxlength: '256', spellcheck: 'false', placeholder: 'Filter…', 'aria-label': label })]);
  }

  function build() {
    if (state.built) return;
    state.built = true;
    var page = $('activity-page');
    page.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-history me-2', 'aria-hidden': 'true' }), 'Console activity']),
      el('nav', { className: 'act-views ms-2', 'aria-label': 'Console activity views' }, [
        el('a', { id: 'act-tab-events', className: 'act-view', href: BASE, onclick: function (e) { switchView(e, 'events'); } }, ['Events']),
        el('a', { id: 'act-tab-sessions', className: 'act-view', href: BASE + '/sessions', onclick: function (e) { switchView(e, 'sessions'); } }, [el('i', { className: 'lu lu-terminal me-1', 'aria-hidden': 'true' }), 'Remote shell sessions'])
      ]),
      el('div', { className: 'ms-auto d-flex align-items-center flex-wrap gap-2' }, [
        el('label', { className: 'q-date small text-muted act-date' }, ['From', el('input', { id: 'act-from', className: 'form-control form-control-sm', type: 'date', 'aria-label': 'From (console day)' })]),
        el('label', { className: 'q-date small text-muted act-date' }, ['To', el('input', { id: 'act-to', className: 'form-control form-control-sm', type: 'date', 'aria-label': 'To (console day)' })]),
        el('span', { id: 'act-history', className: 'small text-muted' }),
        el('span', { id: 'act-updated', className: 'small text-muted' })
      ])
    ]));
    page.appendChild(el('div', { id: 'act-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    page.appendChild(el('div', { id: 'act-notice', className: 'alert alert-info py-2 small', role: 'status', hidden: true }));
    page.appendChild(el('div', { id: 'act-overview', className: 'act-overview mb-3', 'aria-live': 'polite' }));

    // Events
    page.appendChild(el('div', { id: 'act-events', className: 'card' }, [el('div', { className: 'card-body' }, [
      el('form', { id: 'act-filters', className: 'hosts-toolbar', role: 'search', 'aria-label': 'Filter console activity' }, [
        el('input', { id: 'act-q', className: 'form-control form-control-sm hosts-q', type: 'search', maxlength: '200', spellcheck: 'false', placeholder: 'Search user, IP, target or details', 'aria-label': 'Search console activity' }),
        el('div', { className: 'hosts-chips', 'aria-live': 'polite' }, [
          el('span', { id: 'act-count', className: 'hosts-count' }),
          el('span', { id: 'act-chips', className: 'hosts-chip-list' }),
          el('button', { type: 'button', id: 'act-clear', className: 'btn btn-link btn-sm hosts-clear', hidden: true, text: 'Clear all', onclick: clearFilters })
        ])
      ]),
      el('div', { className: 'table-responsive' }, [
        el('table', { id: 'act-table', className: 'table table-hover table-sm edr-table hosts-table act-table mb-0' }, [
          el('thead', null, [
            el('tr', { className: 'hosts-filter-row' }, [
              el('td', { className: 'col-act-time' }), textFilter('act-user', 'User column: filter by user (contains)', 'col-act-user'),
              textFilter('act-ip', 'IP column: filter by IP (contains)', 'col-act-ip'),
              el('td', { className: 'col-act-area' }, [el('select', { id: 'act-model', className: 'form-select form-select-sm hosts-filter', 'aria-label': 'Area column: filter by area' })]),
              el('td', { className: 'col-act-action' }, [el('select', { id: 'act-action', className: 'form-select form-select-sm hosts-filter', 'aria-label': 'Action column: filter by action' })]),
              textFilter('act-target', 'Target column: filter by target (contains)', 'col-act-target'),
              el('td', { className: 'col-act-details' })
            ]),
            el('tr', null, [
              sortTh('Time', 'created', 'col-act-time'), sortTh('User', 'user', 'col-act-user'), sortTh('IP', 'ip', 'col-act-ip'),
              sortTh('Area', 'model', 'col-act-area'), sortTh('Action', 'action', 'col-act-action'), sortTh('Target', 'target', 'col-act-target'),
              el('th', { className: 'col-act-details', text: 'Details' })
            ])
          ]),
          el('tbody', { id: 'act-body' })
        ]),
        el('div', { id: 'act-empty', className: 'edr-empty', hidden: true })
      ]),
      pager('act')
    ])]));

    // Sessions
    page.appendChild(el('div', { id: 'act-sessions', className: 'card', hidden: true }, [el('div', { className: 'card-body' }, [
      el('div', { className: 'hosts-toolbar' }, [
        el('div', { className: 'hosts-chips' }, [
          el('span', { id: 'ss-count', className: 'hosts-count' }),
          el('button', { type: 'button', id: 'ss-clear', className: 'btn btn-link btn-sm hosts-clear', hidden: true, text: 'Clear all', onclick: clearFilters })
        ]),
        el('span', { id: 'ss-prefetch', className: 'small text-muted ms-auto' })
      ]),
      el('div', { className: 'table-responsive' }, [
        el('table', { id: 'ss-table', className: 'table table-hover table-sm edr-table hosts-table act-table mb-0' }, [
          el('thead', null, [
            el('tr', { className: 'hosts-filter-row' }, [
              el('td', { className: 'col-act-time' }), textFilter('ss-user', 'User column: filter by user (contains)', 'col-act-user'),
              textFilter('ss-endpoint', 'Endpoint column: filter by endpoint (contains)', 'col-act-target'),
              el('td'), el('td'),
              el('td', { className: 'col-act-state' }, [el('select', { id: 'ss-state', className: 'form-select form-select-sm hosts-filter', 'aria-label': 'Session log column: filter by state' }, [
                el('option', { value: '', text: 'Any state' }), el('option', { value: 'stored', text: 'Stored' }), el('option', { value: 'pending', text: 'Not ready yet' }),
                el('option', { value: 'unavailable', text: 'Not on the console' }), el('option', { value: 'failed', text: 'Failed' }), el('option', { value: 'open', text: 'Still open' })
              ])])
            ]),
            el('tr', null, [
              sortTh('Started', 'started', 'col-act-time'), sortTh('User', 'user', 'col-act-user'), sortTh('Endpoint', 'endpoint', 'col-act-target'),
              sortTh('Duration', 'duration', 'num'), sortTh('Files', 'files', 'num'), sortTh('Session log', 'state', 'col-act-state')
            ])
          ]),
          el('tbody', { id: 'ss-body' })
        ]),
        el('div', { id: 'ss-empty', className: 'edr-empty', hidden: true })
      ]),
      pager('ss')
    ])]));
    buildDrawer();
    wire();
  }

  function pager(p) {
    return el('div', { className: 'd-flex align-items-center justify-content-end gap-3 mt-3' }, [
      el('span', { id: p + '-pageinfo', className: 'small text-muted' }),
      el('ul', { className: 'pagination pagination-sm mb-0' }, [
        el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: p + '-prev', onclick: function () { pageBy(-1); } }, [el('i', { className: 'lu lu-chevron-left' }), ' Prev'])]),
        el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: p + '-next', onclick: function () { pageBy(1); } }, ['Next ', el('i', { className: 'lu lu-chevron-right' })])])
      ])
    ]);
  }

  function buildDrawer() {
    var d = el('div', { id: 'act-drawer', className: 'offcanvas offcanvas-end edr-drawer q-drawer act-drawer', tabindex: '-1', 'aria-labelledby': 'act-drawer-title' }, [
      el('div', { className: 'offcanvas-header border-bottom' }, [
        el('h2', { id: 'act-drawer-title', className: 'offcanvas-title h5 text-truncate', text: 'Activity record' }),
        el('button', { type: 'button', className: 'btn-close', 'data-bs-dismiss': 'offcanvas', 'aria-label': 'Close' })
      ]),
      el('div', { className: 'offcanvas-body' }, [
        el('div', { id: 'act-drawer-error', className: 'alert alert-danger py-2 small', role: 'alert', hidden: true }),
        el('div', { id: 'act-drawer-body' })
      ])
    ]);
    document.body.appendChild(d);
    d.addEventListener('hidden.bs.offcanvas', function () {
      state.openSeq++;
      var was = state.openKey;
      state.openKey = null;
      var r = route();
      if (!was || (!r.item && !r.session)) return;
      if (history.state && history.state.actOpened) history.back();
      else go({ view: r.view, item: null, session: null }, readView(), 'replace');
    });
  }

  function wire() {
    var t = null;
    var typed = function () { clearTimeout(t); t = setTimeout(function () { applyInputs('replace'); }, 300); };
    ['act-q', 'act-user', 'act-ip', 'act-target', 'ss-user', 'ss-endpoint'].forEach(function (id) {
      $(id).addEventListener('input', typed);
      $(id).addEventListener('change', function () { clearTimeout(t); applyInputs('push'); });
    });
    ['act-model', 'act-action', 'ss-state', 'act-from', 'act-to'].forEach(function (id) {
      $(id).addEventListener('change', function () { applyInputs('push'); });
    });
    $('act-filters').addEventListener('submit', function (e) { e.preventDefault(); clearTimeout(t); applyInputs('push'); });
  }

  function applyInputs(mode) {
    var r = route();
    var v = readView();
    v.from = $('act-from').value;
    v.to = $('act-to').value;
    if (r.view === 'sessions') {
      v.user = $('ss-user').value.trim();
      v.endpoint = $('ss-endpoint').value.trim();
      v.state = $('ss-state').value;
    } else {
      v.q = $('act-q').value.trim();
      v.user = $('act-user').value.trim();
      v.ip = $('act-ip').value.trim();
      v.target = $('act-target').value.trim();
      v.model = $('act-model').value;
      v.action = $('act-action').value;
    }
    v.page = 1;
    go({ view: r.view, item: r.item, session: r.session }, v, mode);
    load();
  }

  function toInputs(v, view, all) {
    var keep = function (id) { return !all && document.activeElement === $(id); };
    $('act-from').value = v.from;
    $('act-to').value = v.to;
    if (view === 'sessions') {
      if (!keep('ss-user')) $('ss-user').value = v.user;
      if (!keep('ss-endpoint')) $('ss-endpoint').value = v.endpoint;
      $('ss-state').value = v.state;
    } else {
      ['q', 'user', 'ip', 'target'].forEach(function (k) { if (!keep('act-' + k)) $('act-' + k).value = v[k]; });
    }
    [['act-user', v.user], ['act-ip', v.ip], ['act-target', v.target], ['act-model', v.model], ['act-action', v.action], ['ss-user', v.user], ['ss-endpoint', v.endpoint], ['ss-state', v.state]].forEach(function (p) {
      $(p[0]).classList.toggle('is-active', !!p[1]);
    });
  }

  function switchView(e, view) {
    if (e && (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) return;
    if (e) e.preventDefault();
    var v = readView();
    var keep = emptyView();
    keep.from = v.from;
    keep.to = v.to;
    go({ view: view, item: null, session: null }, keep, 'push');
    onRoute();
  }

  function sortBy(key) {
    var r = route();
    var v = readView();
    var s = nextSort(v, r.view, key);
    v.sort = s.sort;
    v.dir = s.dir;
    v.page = 1;
    go(r, v, 'push');
    load();
  }

  function paintSort(v, view) {
    var table = $(view === 'sessions' ? 'ss-table' : 'act-table');
    var key = v.sort || (view === 'sessions' ? 'started' : 'created');
    var dir = v.dir || defaultDir(view, key);
    Array.prototype.forEach.call(table.querySelectorAll('th[data-sort]'), function (h) {
      var on = h.getAttribute('data-sort') === key;
      h.classList.toggle('sorted', on);
      h.setAttribute('aria-sort', on ? (dir === 'asc' ? 'ascending' : 'descending') : 'none');
      var ind = h.querySelector('.sort-ind');
      if (ind) ind.textContent = on ? (dir === 'asc' ? '↑' : '↓') : '↕';
    });
  }

  function pageBy(n) {
    var r = route();
    var v = readView();
    v.page = Math.max(v.page + n, 1);
    go(r, v, 'push');
    load();
    var top = $('activity-page');
    if (top && top.getBoundingClientRect().top < 0) top.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function clearFilters() {
    var r = route();
    var v = readView();
    var keep = emptyView();
    keep.from = v.from;
    keep.to = v.to;
    keep.sort = v.sort;
    keep.dir = v.dir;
    go(r, keep, 'push');
    load();
  }

  /** A tile or chart bar: open the events (or sessions) view with these filters, the period kept. */
  function drill(view, filters) {
    var v = readView();
    var nv = emptyView();
    nv.from = v.from;
    nv.to = v.to;
    Object.keys(filters).forEach(function (k) { nv[k] = filters[k]; });
    go({ view: view, item: null, session: null }, nv, 'push');
    onRoute();
  }

  // ---------------------------------------------------------------- data

  function showError(msg) {
    $('act-error').hidden = !msg;
    $('act-error').textContent = msg || '';
  }

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function load(bg) {
    var r = route();
    var v = readView();
    toInputs(v, r.view, false);
    paintSort(v, r.view);
    $('act-events').hidden = r.view !== 'events';
    $('act-sessions').hidden = r.view !== 'sessions';
    $('act-tab-events').classList.toggle('active', r.view === 'events');
    $('act-tab-sessions').classList.toggle('active', r.view === 'sessions');
    $('act-tab-events').setAttribute('aria-current', r.view === 'events' ? 'page' : 'false');
    $('act-tab-sessions').setAttribute('aria-current', r.view === 'sessions' ? 'page' : 'false');
    var ov = loadOverview(v, bg);
    var seq = ++state.seq;
    var path = r.view === 'sessions' ? 'activity/sessions?' : 'activity?';
    var table = $(r.view === 'sessions' ? 'ss-table' : 'act-table');
    table.classList.add('is-loading');
    var list = D().api(path + activityApiQuery(v, r.view, PER_PAGE)).then(function (resp) {
      if (seq !== state.seq) return;
      showError('');
      refresher().ok();
      state.lane = resp.lane || null;
      if (r.view === 'sessions') { state.sessions = resp; renderSessions(resp, v); }
      else { state.data = resp; renderEvents(resp, v); }
      paintUpdated();
    }).catch(function (e) {
      if (seq !== state.seq) return;
      if (refresher().quiet(e, bg)) return; // no answer during a background refresh: the list stays, retried quietly
      console.error('[activity] list failed:', e);
      showError(e && e.status === 404 ? 'Console activity is not available on this service (switched off, or its database could not be opened).' : 'Could not read the console activity: ' + errorText(e));
    }).then(function () {
      if (seq === state.seq) table.classList.remove('is-loading');
      schedule();
    });
    // The background run is over when both answered (an overview without an answer gets the quiet retry too)
    return Promise.all([list, ov]).then(function () { return undefined; });
  }

  function loadOverview(v, bg) {
    var qs = activityQueryString({ from: v.from, to: v.to, page: 1 }, 'events').replace(/^\?/, '');
    if (state.lastOvQs === qs && state.overview && Date.now() - state.overview.at < 20000) return null;
    var seq = ++state.ovSeq;
    return D().api('activity/overview' + (qs ? '?' + qs : '')).then(function (o) {
      if (seq !== state.ovSeq) return;
      state.lastOvQs = qs;
      state.overview = { at: Date.now(), data: o };
      renderOverview(o);
    }).catch(function (e) {
      if (seq !== state.ovSeq) return;
      if (refresher().quiet(e, bg)) return; // the tiles stay as they are
      console.error('[activity] overview failed:', e);
      D().clear($('act-overview'));
    });
  }

  /**
   * The 60 s refresh (list, overview, the "still reading" lines): a background refresh (refresh.js) that keeps
   * the list on screen when it gets no answer, sends nothing while the tab is hidden or signed out, and
   * refreshes at once when the tab is shown again.
   */
  var poller = null;
  function refresher() {
    if (!poller) {
      poller = window.EdrRefresh.poller({
        name: 'console activity', intervalMs: REFRESH_MS, api: '/dashboard/api/activity',
        enabled: function () { return state.active; },
        run: function (bg) { state.overview = null; return load(bg); },
        hint: function () { return $('act-updated'); },
        showError: showError
      });
    }
    return poller;
  }

  function schedule() {
    if (state.active) refresher().later();
  }

  function paintUpdated() {
    var n = $('act-updated');
    var l = state.lane || {};
    var notice = $('act-notice');
    var msgs = [];
    if (l.enabled === false) msgs.push('The background read is off or its database could not be opened' + (l.lastError ? ': ' + l.lastError : '.'));
    else if (!l.updatedAt) msgs.push('The first read of the console activity has not finished yet: the list fills in over the next minutes.');
    else if (l.backfilling) msgs.push('Reading older activity from the console in the background (backfill of ' + (l.backfillDays || '?') + ' days): older days fill in over the next minutes.');
    if (l.waitingForSession) msgs.push('Waiting for a console session: the list shows what is stored.');
    if (l.lastError && l.enabled !== false) msgs.push('Last background read failed: ' + l.lastError);
    notice.hidden = !msgs.length;
    notice.textContent = msgs.join(' ');
    var hist = historyLine(l);
    $('act-history').textContent = hist.text;
    $('act-history').title = hist.title;
    n.textContent = l.updatedAt ? 'Updated ' + D().relTime(l.updatedAt) : '';
    n.title = l.updatedAt ? 'Last background read ' + D().fmtDate(l.updatedAt) + (l.completeThrough ? ' · complete through ' + D().fmtDate(l.completeThrough) : '') : '';
    clearTimeout(state.updatedTimer);
    if (state.active) state.updatedTimer = setTimeout(paintUpdated, UPDATED_TICK_MS);
  }

  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function longDay(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})/.exec(s || '');
    return m ? Number(m[3]) + ' ' + MONTHS[Number(m[2]) - 1] + ' ' + m[1] : '';
  }

  /** "History from 12 Mar 2024 · still reading older records" / "· complete" (how far back the stored history goes). */
  function historyLine(l) {
    var h = l.history || null;
    var from = longDay(l.oldest);
    if (!from) return { text: '', title: '' };
    var state = !h || h.state === 'off' ? '' : h.state === 'complete' ? ' · complete' : ' · still reading older records';
    var title = !h ? '' : h.state === 'complete' ? 'The console\'s whole user-activity history has been read' + (h.finishedAt ? ' (' + D().fmtDate(h.finishedAt) + ')' : '') +
      (h.reason === 'floor' ? ': stopped at the configured floor' : h.reason === 'retention' ? ': stopped at the retention horizon' : '')
      : h.state === 'running' ? 'Older records are read in the background, a few pages a minute' + (h.reachedDay ? '; read back to ' + longDay(h.reachedDay) : '')
      : h.state === 'waiting' ? 'The read of the older history starts once the regular backfill is done' : 'Reading the full history is off';
    return { text: 'History from ' + from + state, title: title };
  }

  // ---------------------------------------------------------------- overview

  function tile(icon, title, value, lines, onclick, tone) {
    var attrs = { className: 'act-tile' + (tone ? ' act-tile-' + tone : '') };
    var kids = [
      el('div', { className: 'act-tile-head' }, [el('i', { className: 'lu ' + icon + ' me-1', 'aria-hidden': 'true' }), title]),
      el('div', { className: 'act-tile-value', text: value })
    ].concat((lines || []).filter(Boolean).map(function (l) { return typeof l === 'string' ? el('div', { className: 'act-tile-line', text: l }) : l; }));
    if (!onclick) return el('div', attrs, kids);
    attrs.type = 'button';
    attrs.onclick = onclick;
    return el('button', attrs, kids);
  }

  function nameList(items, onpick) {
    if (!items || !items.length) return el('div', { className: 'act-tile-line text-muted', text: 'None' });
    return el('ol', { className: 'act-names' }, items.slice(0, 5).map(function (u) {
      return el('li', null, [
        el('button', { type: 'button', className: 'btn btn-link btn-sm p-0 act-name', text: u.name, title: 'Show the records of ' + u.name, onclick: function (e) { e.stopPropagation(); onpick(u.name); } }),
        el('span', { className: 'act-n', text: String(u.count) })
      ]);
    }));
  }

  /** Events per day: plain SVG bars (no library); a bar opens that day. */
  function dayChart(perDay) {
    var NS = 'http://www.w3.org/2000/svg';
    var w = 300, h = 56, n = Math.max(perDay.length, 1);
    var max = Math.max.apply(null, perDay.map(function (d) { return d.count; }).concat([1]));
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('class', 'act-chart');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Events per day');
    var bw = w / n;
    perDay.forEach(function (d, i) {
      var bh = d.count ? Math.max(2, Math.round((d.count / max) * (h - 2))) : 1;
      var r = document.createElementNS(NS, 'rect');
      r.setAttribute('x', String(i * bw + bw * 0.12));
      r.setAttribute('y', String(h - bh));
      r.setAttribute('width', String(Math.max(bw * 0.76, 0.5)));
      r.setAttribute('height', String(bh));
      r.setAttribute('class', d.count ? 'act-bar' : 'act-bar act-bar-zero');
      var title = document.createElementNS(NS, 'title');
      title.textContent = d.day + ': ' + d.count + ' event' + (d.count === 1 ? '' : 's');
      r.appendChild(title);
      r.addEventListener('click', function (e) { e.stopPropagation(); var v = readView(); v.from = d.day; v.to = d.day; drillPeriod(d.day); });
      svg.appendChild(r);
    });
    return svg;
  }

  function drillPeriod(day) {
    var nv = emptyView();
    nv.from = day;
    nv.to = day;
    go({ view: 'events', item: null, session: null }, nv, 'push');
    onRoute();
  }

  function renderOverview(o) {
    var wrap = $('act-overview');
    D().clear(wrap);
    var p = o.period || {};
    var rs = o.remoteShell || {};
    var ch = o.changes || {};
    wrap.appendChild(tile('lu-chart-bar', 'Events', String(o.total || 0), [
      dayChart(o.perDay || []), el('div', { className: 'act-tile-line text-muted', text: (p.from || '') + ' to ' + (p.to || '') })
    ], function () { drill('events', {}); }));
    wrap.appendChild(tile('lu-users', 'Most active', o.topUsers && o.topUsers.length ? o.topUsers[0].name : '—', [
      nameList((o.topUsers || []).slice(1, 6), function (name) { drill('events', { user: name }); })
    ], null));
    wrap.appendChild(tile('lu-key', 'Logins', String((o.logins || {}).count || 0), [
      el('button', {
        type: 'button', className: 'btn btn-link btn-sm p-0 act-failed' + ((o.failedLogins || {}).count ? ' text-danger-muted' : ''),
        text: ((o.failedLogins || {}).count || 0) + ' failed', onclick: function (e) { e.stopPropagation(); drill('events', (o.failedLogins || {}).link || {}); }
      }),
      (o.failedLogins || {}).users && o.failedLogins.users.length ? el('div', { className: 'act-tile-line text-muted', text: o.failedLogins.users.map(function (u) { return u.name + ' (' + u.count + ')'; }).join(', ') }) : null
    ], function () { drill('events', (o.logins || {}).link || {}); }, (o.failedLogins || {}).count ? 'warn' : null));
    wrap.appendChild(tile('lu-fingerprint', 'New device', String((o.newDevice || {}).count || 0), [
      'Logins from a device the console had not seen',
      (o.newDevice || {}).users && o.newDevice.users.length ? o.newDevice.users.map(function (u) { return u.name + ' (' + u.count + ')'; }).join(', ') : null
    ], function () { drill('events', { flag: 'new_device' }); }));
    wrap.appendChild(tile('lu-terminal', 'Remote shell', String(rs.count || 0) + ' session' + (rs.count === 1 ? '' : 's'), [
      '↓ ' + (rs.downloaded || 0) + ' downloaded · ↑ ' + (rs.uploaded || 0) + ' uploaded',
      rs.byUser && rs.byUser.length ? rs.byUser.map(function (u) { return u.name + ' (' + u.count + ')'; }).join(', ') : null,
      (rs.logsStored || 0) + ' session log' + (rs.logsStored === 1 ? '' : 's') + ' stored'
    ], function () { drill('sessions', {}); }));
    wrap.appendChild(tile('lu-file-pen', 'Changes', String(ch.count || 0), [
      ch.byArea && ch.byArea.length ? ch.byArea.map(function (a) { return a.label + ' ' + a.count; }).join(' · ') : 'Accounts, policies, authentication settings'
    ], function () { drill('events', ch.link || {}); }));
  }

  // ---------------------------------------------------------------- events table

  function fillSelect(sel, items, current, anyText) {
    D().clear(sel);
    sel.appendChild(el('option', { value: '', text: anyText }));
    var seen = false;
    (items || []).forEach(function (x) {
      var v = String(x.code);
      if (v === current) seen = true;
      sel.appendChild(el('option', { value: v, text: x.label + ' (' + x.count + ')' }));
    });
    if (current && !seen) sel.appendChild(el('option', { value: current, text: current.indexOf(',') >= 0 ? 'Selected (' + current.split(',').length + ' codes)' : 'Code ' + current + ' (0)' }));
    sel.value = current;
  }

  function chip(label, onremove) {
    return el('span', { className: 'badge rounded-pill text-bg-light border hosts-filter-chip d-inline-flex align-items-center gap-1' }, [
      el('span', { className: 'chip-label', text: label }),
      el('button', { type: 'button', className: 'btn-close btn-close-sm', 'aria-label': 'Remove filter ' + label, onclick: onremove })
    ]);
  }

  function renderChips(v, resp) {
    var list = $('act-chips');
    D().clear(list);
    var labelOf = function (items, code, word) {
      var codes = String(code).split(',');
      var names = codes.map(function (c) { var f = (items || []).filter(function (x) { return String(x.code) === c; })[0]; return f ? f.label : word + ' ' + c; });
      return names.join(' / ');
    };
    var f = resp.facets || {};
    var add = function (key, label) {
      list.appendChild(chip(label, function () { var nv = readView(); nv[key] = ''; nv.page = 1; go(route(), nv, 'push'); load(); }));
    };
    if (v.q) add('q', 'Search: ' + v.q);
    if (v.user) add('user', 'User: ' + v.user);
    if (v.ip) add('ip', 'IP: ' + v.ip);
    if (v.target) add('target', 'Target: ' + v.target);
    if (v.model) add('model', 'Area: ' + labelOf(f.models, v.model, 'Area'));
    if (v.action) add('action', 'Action: ' + labelOf(f.actions, v.action, 'Action'));
    if (v.flag) add('flag', 'New device');
    $('act-clear').hidden = !hasFilters(v, 'events');
  }

  function renderEvents(resp, v) {
    var body = $('act-body');
    D().clear(body);
    var rows = resp.data || [];
    rows.forEach(function (it) { body.appendChild(eventRow(it)); });
    var meta = resp.meta || {};
    $('act-count').textContent = (meta.total || 0) + ' record' + (meta.total === 1 ? '' : 's');
    $('act-empty').hidden = rows.length > 0;
    $('act-empty').textContent = hasFilters(v, 'events') ? 'No console activity matches these filters.' : 'No console activity stored for this period.';
    var f = resp.facets || {};
    fillSelect($('act-model'), f.models, v.model, 'Any area');
    fillSelect($('act-action'), f.actions, v.action, 'Any action');
    renderChips(v, resp);
    D().setPages($('act-pageinfo'), $('act-prev'), $('act-next'), meta.page || 1, meta.total_pages || 1, meta.total || 0, 'record');
    var flt = resp.filters || {};
    if (!$('act-from').value && flt.from) $('act-from').placeholder = flt.from;
  }

  function cell(cls, text, title) {
    return el('td', { className: cls, title: title || text || '' }, [el('span', { className: 'cell-trunc', text: text || '—' })]);
  }

  function eventRow(it) {
    var u = it.user || {};
    var tr = el('tr', { className: 'act-row', tabindex: '0', 'data-id': it.id }, [
      el('td', { className: 'col-act-time', text: consoleDate(it.created), title: consoleDate(it.created, true) + ' (console time)' }),
      cell('col-act-user', u.name, (u.name || '') + (u.email && u.email !== u.name ? ' · ' + u.email : '') + (u.role ? ' · ' + u.role : '')),
      cell('col-act-ip', u.ip),
      cell('col-act-area', it.modelLabel, it.modelLabel + ' (area ' + it.model + ')'),
      cell('col-act-action', it.actionLabel, it.actionLabel + ' (action ' + it.action + ')'),
      cell('col-act-target', it.targetName),
      cell('col-act-details', it.summary)
    ]);
    var open = function () { openRecord(it.id, true); };
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', function (e) { if (e.key === 'Enter') open(); });
    return tr;
  }

  // ---------------------------------------------------------------- sessions table

  function renderSessions(resp, v) {
    var body = $('ss-body');
    D().clear(body);
    var rows = resp.data || [];
    rows.forEach(function (s) { body.appendChild(sessionRow(s)); });
    var meta = resp.meta || {};
    $('ss-count').textContent = (meta.total || 0) + ' session' + (meta.total === 1 ? '' : 's');
    $('ss-clear').hidden = !hasFilters(v, 'sessions');
    $('ss-empty').hidden = rows.length > 0;
    $('ss-empty').textContent = hasFilters(v, 'sessions') ? 'No remote-shell session matches these filters.' : 'No remote-shell session stored for this period.';
    $('ss-prefetch').textContent = resp.prefetch ? 'Session logs are fetched from the console in the background' : 'Background fetch of session logs is off: Download fetches one from the console';
    D().setPages($('ss-pageinfo'), $('ss-prev'), $('ss-next'), meta.page || 1, meta.total_pages || 1, meta.total || 0, 'session');
  }

  function sessionRow(s) {
    var st = (s.transcript || {}).state;
    var tr = el('tr', { className: 'act-row', tabindex: '0', 'data-id': s.streamId }, [
      el('td', { className: 'col-act-time', text: consoleDate(s.started || s.ended), title: consoleDate(s.started || s.ended, true) + ' (console time)' }),
      cell('col-act-user', s.user, (s.user || '') + (s.userIp ? ' · ' + s.userIp : '')),
      cell('col-act-target', s.endpointName),
      el('td', { className: 'num', text: s.ended ? fmtMs(s.durationMs) : 'open' }),
      el('td', { className: 'num', title: s.downloadedCount + ' downloaded, ' + s.uploadedCount + ' uploaded', text: '↓' + s.downloadedCount + ' ↑' + s.uploadedCount }),
      el('td', { className: 'col-act-state' }, [stateBadge(st)])
    ]);
    var open = function () { openSession(s.streamId, true); };
    tr.addEventListener('click', open);
    tr.addEventListener('keydown', function (e) { if (e.key === 'Enter') open(); });
    return tr;
  }

  // ---------------------------------------------------------------- drawer

  function drawer() {
    var node = $('act-drawer');
    return window.bootstrap ? window.bootstrap.Offcanvas.getOrCreateInstance(node) : null;
  }

  function showDrawer(title) {
    $('act-drawer-error').hidden = true;
    $('act-drawer-title').textContent = title;
    D().clear($('act-drawer-body'));
    var inst = drawer();
    if (inst) inst.show(); else console.error('[activity] bootstrap is not loaded: cannot open the panel');
  }

  function drawerError(msg) {
    var b = $('act-drawer-error');
    b.hidden = false;
    b.textContent = msg;
  }

  function openRecord(id, push) {
    var r = { view: 'events', item: id, session: null };
    go(r, readView(), push ? 'push' : 'replace');
    loadRecord(id);
  }

  function openSession(sid, push) {
    var r = { view: 'sessions', item: null, session: sid };
    go(r, readView(), push ? 'push' : 'replace');
    loadSession(sid);
  }

  /** details → key / value rows (nested objects as "a.b", arrays of plain values joined). */
  function flatten(obj, prefix, out) {
    Object.keys(obj || {}).forEach(function (k) {
      var v = obj[k];
      var key = prefix ? prefix + '.' + k : k;
      if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, key, out);
      else if (Array.isArray(v)) {
        if (!v.length) out.push([key, '(none)']);
        else if (v.every(function (x) { return x === null || typeof x !== 'object'; })) out.push([key, v.join(', ')]);
        else v.slice(0, 50).forEach(function (x, i) { if (x && typeof x === 'object') flatten(x, key + '[' + i + ']', out); else out.push([key + '[' + i + ']', String(x)]); });
      } else out.push([key, v === null ? 'null' : typeof v === 'string' && v.length > 300 ? v.slice(0, 300) + '…' : String(v)]);
    });
    return out;
  }

  function kv(dl, label, value) {
    if (value === null || value === undefined || value === '') return;
    dl.appendChild(el('dt', { text: label }));
    dl.appendChild(el('dd', { className: 'act-dd', text: String(value) }));
  }

  function rawJson(obj, label) {
    return el('details', { className: 'mt-3' }, [
      el('summary', { className: 'small text-muted', text: label }),
      el('pre', { className: 'host-json', text: JSON.stringify(obj, null, 2) })
    ]);
  }

  function loadRecord(id) {
    var seq = ++state.openSeq;
    state.openKey = 'r:' + id;
    showDrawer('Activity record');
    D().api('activity/' + encodeURIComponent(id)).then(function (resp) {
      if (seq !== state.openSeq) return;
      paintRecord(resp);
    }).catch(function (e) {
      if (seq !== state.openSeq) return;
      console.error('[activity] record ' + id + ' failed:', e);
      drawerError(e && e.status === 404 ? 'This record is not in the stored activity (older than the retention, or not read yet).' : 'Could not read this record: ' + errorText(e));
    });
  }

  function paintRecord(resp) {
    var it = resp.item;
    var u = it.user || {};
    $('act-drawer-title').textContent = it.actionLabel + ' · ' + it.modelLabel;
    var body = $('act-drawer-body');
    D().clear(body);
    var dl = el('dl', { className: 'edr-kv' });
    kv(dl, 'Time', consoleDate(it.created, true) + ' (console time)');
    kv(dl, 'User', u.name);
    kv(dl, 'E-mail', u.email && u.email !== u.name ? u.email : null);
    kv(dl, 'Role', u.role);
    kv(dl, 'IP', u.ip);
    kv(dl, 'Area', it.modelLabel + ' (' + it.model + ')');
    kv(dl, 'Action', it.actionLabel + ' (' + it.action + ')');
    (it.targets || []).forEach(function (t, i) { kv(dl, i ? 'Target ' + (i + 1) : 'Target', (t.name || '—') + (t.modelLabel ? ' · ' + t.modelLabel : '')); });
    kv(dl, 'Summary', it.summary);
    kv(dl, 'Record ID', it.id);
    body.appendChild(dl);
    var rows = flatten(it.details || {}, '', []);
    if (rows.length) {
      body.appendChild(el('h3', { className: 'h6 mt-4 mb-2', text: 'Details' }));
      var d2 = el('dl', { className: 'edr-kv act-details-kv' });
      rows.forEach(function (r) { kv(d2, r[0], r[1]); });
      body.appendChild(d2);
    }
    if (resp.session) body.appendChild(sessionBlock(resp.session, resp.prefetch, true));
    body.appendChild(rawJson({ details: it.details, user: it.consoleUser, targets: it.targets }, 'Raw record (JSON)'));
  }

  function fileList(title, files) {
    var wrap = el('div', { className: 'mt-3' }, [el('h4', { className: 'h6 small text-muted mb-1', text: title + ' (' + (files || []).length + ')' })]);
    if (!files || !files.length) { wrap.appendChild(el('div', { className: 'small text-muted', text: 'None' })); return wrap; }
    wrap.appendChild(el('ul', { className: 'act-files small' }, files.map(function (f) {
      return el('li', { className: 'font-mono', text: (f.path || '') + (f.name && (!f.path || f.path.indexOf(f.name) < 0) ? (f.path ? ' · ' : '') + f.name : ''), title: f.path || f.name || '' });
    })));
    return wrap;
  }

  /** Session facts, file lists, the session log state and its Download button (record panel and session panel). */
  function sessionBlock(s, prefetch, withLink) {
    var t = s.transcript || {};
    var box = el('div', { className: 'act-session mt-4' });
    box.appendChild(el('h3', { className: 'h6 mb-2' }, [el('i', { className: 'lu lu-terminal me-1', 'aria-hidden': 'true' }), 'Remote shell session']));
    var dl = el('dl', { className: 'edr-kv' });
    kv(dl, 'Endpoint', s.endpointName);
    kv(dl, 'User', s.user);
    kv(dl, 'Shell user', s.shellUser && s.shellUser !== s.user ? s.shellUser : null);
    kv(dl, 'IP', s.userIp);
    kv(dl, 'Started', s.started ? consoleDate(s.started, true) + ' (console time)' : null);
    kv(dl, 'Ended', s.ended ? consoleDate(s.ended, true) + ' (console time)' : 'not yet');
    kv(dl, 'Duration', s.ended ? fmtMs(s.durationMs) : null);
    box.appendChild(dl);
    if (s.downloaded || s.uploaded) {
      box.appendChild(fileList('Files downloaded from the endpoint', s.downloaded));
      box.appendChild(fileList('Files uploaded to the endpoint', s.uploaded));
    }
    var line = el('div', { className: 'd-flex flex-wrap align-items-center gap-2 mt-3' }, [
      el('span', { className: 'small' }, ['Session log: ', stateBadge(t.state)]),
      el('span', { className: 'small text-muted', text: stateLine(t, prefetch) })
    ]);
    if (t.state !== 'open') {
      var href = '/dashboard/api/activity/sessions/' + encodeURIComponent(s.streamId) + '/download';
      var btn = D().downloadBtn({ id: 'act-' + s.streamId }, href);
      btn.title = t.state === 'stored' ? 'The console\'s session log ZIP (one text file: the terminal transcript). Recorded in the audit log.'
        : 'Asks the console once for the session log; if it has none yet you get a message at once. Recorded in the audit log.';
      var lbl = Array.prototype.filter.call(btn.childNodes, function (n) { return n.nodeType === 3; })[0];
      if (lbl) lbl.textContent = 'Download transcript (.zip)';
      line.appendChild(btn);
      var note = D().dlNote('act-' + s.streamId);
      if (note) line.appendChild(note);
    }
    if (withLink) {
      line.appendChild(el('a', { className: 'btn btn-sm btn-outline-secondary', href: BASE + '/sessions/' + encodeURIComponent(s.streamId), onclick: function (e) {
        if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        var keep = emptyView();
        var v = readView();
        keep.from = v.from; keep.to = v.to;
        go({ view: 'sessions', item: null, session: s.streamId }, keep, 'push');
        onRoute();
      } }, ['Open session']));
    }
    box.appendChild(line);
    return box;
  }

  function stateLine(t, prefetch) {
    if (t.state === 'stored') return (t.fetchedAt ? 'fetched ' + D().relTime(t.fetchedAt) : '') + (t.zipBytes ? ' · ' + D().fmtSize(t.zipBytes) + ' ZIP' : '') + (t.textBytes ? ', ' + D().fmtSize(t.textBytes) + ' text' : '');
    if (t.state === 'pending') return prefetch ? STATE_TEXT.pending + (t.nextTryAt ? ' · next try ' + D().relTime(t.nextTryAt) : '') : 'Not fetched (background fetch off): Download asks the console';
    if (t.state === 'unavailable') return STATE_TEXT.unavailable + (t.lastCheckedAt ? ' (last asked ' + D().relTime(t.lastCheckedAt) + ')' : '');
    if (t.state === 'failed') return STATE_TEXT.failed + (t.lastError ? ': ' + t.lastError : '');
    return 'The log is fetched after the session has ended';
  }

  function loadSession(sid) {
    var seq = ++state.openSeq;
    state.openKey = 's:' + sid;
    showDrawer('Remote shell session');
    D().api('activity/sessions/' + encodeURIComponent(sid)).then(function (resp) {
      if (seq !== state.openSeq) return;
      paintSession(resp, seq);
    }).catch(function (e) {
      if (seq !== state.openSeq) return;
      console.error('[activity] session failed:', e);
      drawerError(e && e.status === 404 ? 'This session is not in the stored activity.' : 'Could not read this session: ' + errorText(e));
    });
  }

  function paintSession(resp, seq) {
    var s = resp.session;
    $('act-drawer-title').textContent = 'Remote shell · ' + (s.endpointName || 'endpoint');
    var body = $('act-drawer-body');
    D().clear(body);
    body.appendChild(sessionBlock(s, resp.prefetch, false));
    var tw = el('div', { className: 'act-transcript-wrap mt-3' });
    body.appendChild(tw);
    if ((s.transcript || {}).state === 'stored') loadTranscript(s.streamId, tw, seq);
    if (resp.records && resp.records.length) {
      body.appendChild(el('h3', { className: 'h6 mt-4 mb-2', text: 'Records' }));
      body.appendChild(el('ul', { className: 'list-unstyled small mb-0' }, resp.records.map(function (r) {
        return el('li', null, [el('a', { href: BASE + '/' + encodeURIComponent(r.id), text: consoleDate(r.created, true) + ' · ' + r.actionLabel, onclick: function (e) {
          if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          go({ view: 'events', item: r.id, session: null }, readView(), 'push');
          onRoute();
        } })]);
      })));
    }
  }

  /** The stored transcript (plain text, escape sequences stripped server-side) into a <pre> via textContent. */
  function loadTranscript(sid, wrap, seq) {
    wrap.appendChild(el('div', { className: 'small text-muted', text: 'Loading the transcript…' }));
    fetch('/dashboard/api/activity/sessions/' + encodeURIComponent(sid) + '/transcript', { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'text/plain' } }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.text();
    }).then(function (text) {
      if (seq !== state.openSeq) return;
      D().clear(wrap);
      var pre = el('pre', { className: 'act-transcript', tabindex: '0', 'aria-label': 'Session transcript' });
      pre.textContent = text;
      var icon = el('i', { className: 'lu lu-copy me-1', 'aria-hidden': 'true' });
      wrap.appendChild(el('div', { className: 'd-flex align-items-center gap-2 mb-1' }, [
        el('h4', { className: 'h6 mb-0', text: 'Transcript' }),
        el('span', { className: 'small text-muted', text: text.split('\n').length + ' lines' }),
        el('button', { type: 'button', className: 'btn btn-sm btn-outline-secondary ms-auto', onclick: function () {
          D().copyText(text).then(function () { icon.className = 'lu lu-check me-1'; setTimeout(function () { icon.className = 'lu lu-copy me-1'; }, 1500); },
            function (e) { console.error('[activity] copy failed:', e && e.message); });
        } }, [icon, 'Copy'])
      ]));
      wrap.appendChild(pre);
    }).catch(function (e) {
      if (seq !== state.openSeq) return;
      console.error('[activity] transcript failed:', e && e.message);
      D().clear(wrap);
      wrap.appendChild(el('div', { className: 'small text-danger-muted', text: 'Could not load the transcript: ' + (e && e.message) }));
    });
  }

  function closeDrawer() {
    state.openSeq++;
    state.openKey = null;
    var node = $('act-drawer');
    if (node && node.classList.contains('show') && window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance(node).hide();
  }

  function onRoute() {
    var r = route();
    var v = readView();
    toInputs(v, r.view, true);
    load();
    var key = r.item ? 'r:' + r.item : r.session ? 's:' + r.session : null;
    if (key && key !== state.openKey) {
      if (r.item) loadRecord(r.item); else loadSession(r.session);
    } else if (!key && state.openKey) closeDrawer();
  }

  // ---------------------------------------------------------------- entry points (app.js)

  window.EdrActivity = {
    route: function () {
      if (!D()) return;
      build();
      state.active = true;
      onRoute();
    },
    hide: function () {
      state.active = false;
      clearTimeout(state.updatedTimer);
      closeDrawer();
    },
    reload: function () {
      if (!state.active) return Promise.resolve();
      var r = route();
      return load().then(function () {
        if (r.session && state.openKey === 's:' + r.session) loadSession(r.session);
        else if (r.item && state.openKey === 'r:' + r.item) loadRecord(r.item);
      });
    }
  };
})();
