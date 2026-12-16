/* global document, fetch, window, history, console, URLSearchParams, setTimeout, clearTimeout */
/* Errors card on the Status page (admins): the persistent error log (GET /dashboard/api/errors), one row per
 * distinct error with count, first/last seen and version; a row expands to its recent samples (GET
 * /dashboard/api/errors/<id>) with Acknowledge / Resolve / Reopen / Delete (PATCH / DELETE), and the whole log
 * downloads as JSON or CSV (GET /dashboard/api/errors/export). Deep-linkable: /dashboard/status/errors brings
 * the card into view, /dashboard/status/errors/<id> opens that group; the filters and the page are in the
 * query string (err_q, err_sev, err_state, err_src, err_since, err_sort, err_page). Text via textContent only. */
(function () {
  'use strict';

  var API = '/dashboard/api/errors';
  var BASE = '/dashboard/status';
  var ID_RE = /^[0-9a-f]{24}$/;
  var PER_PAGE = 25;
  var REFRESH_MS = 30000;
  var PARAMS = { q: 'err_q', severity: 'err_sev', state: 'err_state', source: 'err_src', since: 'err_since', sort: 'err_sort', page: 'err_page' };
  var DEFAULTS = { q: '', severity: 'error,warn', state: 'open,acknowledged', source: '', since: '', sort: 'last_seen', page: '1' };
  var state = { filters: null, openId: null, rows: [], meta: null, loading: false, timer: null, scrolled: false, linkPending: null };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function call(path, opts) {
    opts = opts || {};
    var headers = { Accept: 'application/json' };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    return fetch(API + path, {
      method: opts.method || 'GET', headers: headers, credentials: 'same-origin', cache: 'no-store',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
    }).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) {
          var msg = (data && (data.error || data.message)) || ('HTTP ' + resp.status);
          console.warn('[errors] ' + (opts.method || 'GET') + ' ' + API + path + ' failed: HTTP ' + resp.status + ': ' + msg);
          var err = new Error(msg);
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  // ---------- URL state ----------
  /** The group id in /dashboard/status/errors/<id>, '' for /dashboard/status/errors, null elsewhere. */
  function routeId() {
    var m = /^\/dashboard\/status\/errors(?:\/([0-9a-f]{24}))?\/?$/.exec(window.location.pathname);
    return m ? (m[1] || '') : null;
  }

  function readFilters() {
    var sp = new URLSearchParams(window.location.search);
    var f = {};
    Object.keys(PARAMS).forEach(function (k) {
      var v = sp.get(PARAMS[k]);
      f[k] = v === null ? DEFAULTS[k] : v;
    });
    return f;
  }

  /** Write the filters and the open group into the URL (replaceState: following the UI is not a Back step). */
  function writeUrl() {
    var sp = new URLSearchParams(window.location.search);
    Object.keys(PARAMS).forEach(function (k) {
      var v = state.filters[k];
      if (v === DEFAULTS[k] || v === '' && DEFAULTS[k] === '') sp.delete(PARAMS[k]);
      else sp.set(PARAMS[k], v);
    });
    var path = state.openId ? BASE + '/errors/' + state.openId : (routeId() !== null ? BASE + '/errors' : window.location.pathname);
    var qs = sp.toString();
    var url = path + (qs ? '?' + qs : '');
    if (url !== window.location.pathname + window.location.search) {
      history.replaceState(null, '', url);
      window.dispatchEvent(new window.Event('edr:navchange'));
    }
  }

  function syncControls() {
    $('err-q').value = state.filters.q;
    $('err-severity').value = state.filters.severity;
    $('err-state').value = state.filters.state;
    $('err-source').value = state.filters.source;
    $('err-since').value = state.filters.since;
    $('err-sort').value = state.filters.sort;
  }

  function query(extra) {
    var f = state.filters;
    var sp = new URLSearchParams();
    if (f.q) sp.set('q', f.q);
    sp.set('severity', f.severity || 'all');
    sp.set('state', f.state || 'all');
    if (f.source) sp.set('source', f.source);
    if (f.since) sp.set('since', f.since);
    sp.set('sort', f.sort || 'last_seen');
    Object.keys(extra || {}).forEach(function (k) { sp.set(k, extra[k]); });
    return '?' + sp.toString();
  }

  // ---------- formatting ----------
  function fmtDate(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  function relTime(iso) {
    var t = new Date(iso).getTime();
    if (isNaN(t)) return '';
    var s = Math.max(Math.round((Date.now() - t) / 1000), 0);
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  }

  var SEV_BADGE = { error: 'badge-muted-danger', warn: 'badge-muted-warning', info: 'badge-muted-secondary' };
  var STATE_BADGE = { open: 'badge-muted-danger', acknowledged: 'badge-muted-info', resolved: 'badge-muted-success' };

  function badge(cls, text) { return el('span', 'badge ' + cls, text); }

  // ---------- list ----------
  function renderSummary(d) {
    var s = d.summary || {};
    var parts = [s.groups + ' error' + (s.groups === 1 ? '' : 's'), (s.occurrences || 0) + ' occurrence' + (s.occurrences === 1 ? '' : 's')];
    if (s.firstSeen) parts.push('from ' + fmtDate(s.firstSeen) + ' to ' + fmtDate(s.lastSeen));
    if (s.versions && s.versions.length) parts.push('versions ' + (s.versions.length > 1 ? s.versions[0] + ' … ' + s.versions[s.versions.length - 1] : s.versions[0]));
    $('err-summary').textContent = parts.join(' · ');
    var l = d.limits || {};
    var rec = d.recorder || {};
    $('err-meta').textContent = 'keeps ' + l.maxGroups + ' errors, ' + l.maxSamples + ' samples each' + (l.retentionDays ? ', ' + l.retentionDays + ' days' : '') +
      (rec.dropped ? ' · ' + rec.dropped + ' dropped since start' : '');
    var open = (s.byState && s.byState.open) || 0;
    var pill = $('err-pill');
    pill.hidden = false;
    pill.className = 'badge ' + (open ? 'badge-muted-danger' : 'badge-muted-success');
    pill.textContent = open ? open + ' open' : 'none open';
  }

  function renderRows(d) {
    var body = $('err-body');
    clear(body);
    state.rows = d.data || [];
    state.rows.forEach(function (g) {
      var tr = el('tr', 'err-row');
      tr.setAttribute('data-id', g.id);
      tr.tabIndex = 0;
      tr.setAttribute('aria-expanded', state.openId === g.id ? 'true' : 'false');
      if (state.openId === g.id) tr.classList.add('table-active');
      var when = el('td', null);
      when.appendChild(el('span', null, relTime(g.lastSeen)));
      when.title = fmtDate(g.lastSeen);
      tr.appendChild(when);
      tr.appendChild(el('td', 'text-end font-mono', g.count));
      var src = el('td', null);
      src.appendChild(badge(SEV_BADGE[g.severity] || 'badge-muted-secondary', g.severity));
      src.appendChild(document.createTextNode(' ' + g.source + (g.kind ? ' · ' + g.kind : '')));
      tr.appendChild(src);
      var msg = el('td', 'err-msg');
      var title = el('div', 'err-title', g.title);
      title.title = g.title;
      msg.appendChild(title);
      if (g.route || g.status) msg.appendChild(el('div', 'err-sub font-mono', [g.status, g.route].filter(function (x) { return x; }).join(' ')));
      tr.appendChild(msg);
      tr.appendChild(el('td', 'font-mono small', g.lastVersion));
      var st = el('td', null);
      st.appendChild(badge(STATE_BADGE[g.state] || 'badge-muted-secondary', g.state));
      if (g.reopenCount) st.appendChild(el('span', 'small text-muted ms-1', '↺' + g.reopenCount));
      tr.appendChild(st);
      tr.addEventListener('click', function () { toggle(g.id); });
      tr.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(g.id); } });
      body.appendChild(tr);
      if (state.openId === g.id) {
        var dtr = el('tr', 'err-detail-row');
        var td = el('td', null);
        td.colSpan = 6;
        td.id = 'err-detail';
        td.appendChild(el('div', 'small text-muted', 'Loading…'));
        dtr.appendChild(td);
        body.appendChild(dtr);
        loadDetail(g.id);
      }
    });
    $('err-empty').hidden = state.rows.length > 0;
    var m = d.meta || { page: 1, total_pages: 1, total: 0 };
    state.meta = m;
    $('err-pageinfo').textContent = m.total ? 'Page ' + m.page + ' of ' + m.total_pages + ' (' + m.total + ')' : '';
    $('err-prev').disabled = m.page <= 1;
    $('err-next').disabled = m.page >= m.total_pages;
  }

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function load(bg) {
    if (state.loading) { if (bg) bg.skip(); return Promise.resolve(); }
    state.loading = true;
    if (!bg) $('err-error').hidden = true;
    var answered = function () {
      $('err-error').hidden = true;
      if (state.timer) state.timer.ok();
    };
    return call(query({ page: state.filters.page, per_page: String(PER_PAGE) })).then(function (d) {
      renderSummary(d);
      // A deep-linked group that this page of the list does not show is still opened (on top). The load (and an
      // outage shown) is only over once that group answered too.
      if (state.openId && !(d.data || []).some(function (g) { return g.id === state.openId; })) {
        var detail = function () { return call('/' + state.openId); };
        return (bg ? bg.calls(detail) : detail()).then(function (g) {
          state.linkPending = null;
          answered();
          d.data = [g].concat(d.data || []);
          renderRows(d);
        }, function (e) {
          if (e && e.status === 404) { state.linkPending = null; answered(); state.openId = null; writeUrl(); renderRows(d); return; } // gone: the list without it
          state.linkPending = state.openId; // the background refresh asks again for this link (it waits while a group is open otherwise)
          renderRows(d);
          if (window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())) return;
          // No answer or another error: the link stays (tried again with the next load)
          if (state.timer && state.timer.quiet(e, bg)) return;
          console.error('[errors] could not load the linked error:', e);
          $('err-error').textContent = 'Could not load the linked error: ' + e.message;
          $('err-error').hidden = false;
        });
      }
      state.linkPending = null;
      answered();
      renderRows(d);
    }, function (e) {
      if (window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())) return; // the session dialog says why
      if (state.timer && state.timer.quiet(e, bg)) return; // no answer during a background refresh: the list stays, retried quietly
      $('err-error').textContent = 'Could not read the error log: ' + e.message;
      $('err-error').hidden = false;
    }).then(function () {
      state.loading = false;
      if (!state.scrolled && routeId() !== null) {
        state.scrolled = true;
        var target = state.openId ? document.querySelector('#err-body tr[data-id="' + state.openId + '"]') : null;
        ($('err-card')).scrollIntoView({ block: 'start' });
        if (target) target.focus({ preventScroll: true });
      }
    });
  }

  // ---------- detail ----------
  function kv(dl, k, v) {
    if (v === null || v === undefined || v === '') return;
    dl.appendChild(el('dt', null, k));
    dl.appendChild(el('dd', 'font-mono', v));
  }

  function pre(text, cls) {
    var p = el('pre', 'host-json err-pre' + (cls ? ' ' + cls : ''), text);
    return p;
  }

  function actionButton(label, icon, cls, fn) {
    var b = el('button', 'btn btn-sm ' + cls);
    b.type = 'button';
    var i = el('i', 'lu ' + icon + ' me-1');
    b.appendChild(i);
    b.appendChild(document.createTextNode(label));
    b.addEventListener('click', function (e) { e.stopPropagation(); fn(b); });
    return b;
  }

  function setGroupState(id, to, btn) {
    btn.disabled = true;
    call('/' + id, { method: 'PATCH', body: { state: to } }).then(function () { return load(); }, function (e) {
      btn.disabled = false;
      showDetailError('Could not change the state: ' + e.message);
    });
  }

  function remove(id, btn) {
    if (!window.confirm('Delete this error and its samples? It is recorded again if it occurs again.')) return;
    btn.disabled = true;
    call('/' + id, { method: 'DELETE' }).then(function () {
      state.openId = null;
      writeUrl();
      return load();
    }, function (e) {
      btn.disabled = false;
      showDetailError('Could not delete: ' + e.message);
    });
  }

  function showDetailError(msg) {
    var box = $('err-detail-error');
    if (!box) return;
    box.textContent = msg;
    box.hidden = false;
  }

  function renderDetail(g) {
    var td = $('err-detail');
    if (!td) return;
    clear(td);
    var wrap = el('div', 'err-detail');
    var actions = el('div', 'd-flex flex-wrap gap-2 mb-2');
    if (g.state !== 'acknowledged') actions.appendChild(actionButton('Acknowledge', 'lu-check', 'btn-outline-secondary', function (b) { setGroupState(g.id, 'acknowledged', b); }));
    if (g.state !== 'resolved') actions.appendChild(actionButton('Resolve', 'lu-check', 'btn-edr', function (b) { setGroupState(g.id, 'resolved', b); }));
    if (g.state !== 'open') actions.appendChild(actionButton('Reopen', 'lu-rotate-ccw', 'btn-outline-secondary', function (b) { setGroupState(g.id, 'open', b); }));
    actions.appendChild(actionButton('Delete', 'lu-trash-2', 'btn-outline-danger', function (b) { remove(g.id, b); }));
    wrap.appendChild(actions);
    var errBox = el('div', 'alert alert-danger py-1 px-2 small mb-2');
    errBox.id = 'err-detail-error';
    errBox.hidden = true;
    wrap.appendChild(errBox);

    var dl = el('dl', 'mail-config small mb-2');
    kv(dl, 'Fingerprint', g.id);
    kv(dl, 'Pattern', g.pattern);
    kv(dl, 'Source', g.source + (g.kind ? ' · ' + g.kind : ''));
    kv(dl, 'Route', [g.status, g.route].filter(function (x) { return x; }).join(' '));
    kv(dl, 'Count', g.count);
    kv(dl, 'First seen', fmtDate(g.firstSeen) + ' (' + g.firstVersion + ')');
    kv(dl, 'Last seen', fmtDate(g.lastSeen) + ' (' + g.lastVersion + ')');
    kv(dl, 'State', g.state + (g.stateBy ? ' by ' + g.stateBy : '') + (g.stateAt ? ' at ' + fmtDate(g.stateAt) : '') + (g.resolvedVersion && g.state === 'resolved' ? ' in ' + g.resolvedVersion : ''));
    if (g.reopenCount) kv(dl, 'Reopened', g.reopenCount + '× (last ' + fmtDate(g.reopenedAt) + ' in ' + g.reopenedVersion + ')');
    kv(dl, 'Note', g.note);
    wrap.appendChild(dl);

    wrap.appendChild(el('div', 'small fw-semibold mb-1', 'Recent occurrences (' + (g.samples || []).length + ' kept)'));
    (g.samples || []).forEach(function (s) {
      var box = el('div', 'err-sample');
      box.appendChild(el('div', 'small text-muted', fmtDate(s.at) + ' · ' + s.version + (s.commit ? ' · ' + s.commit.slice(0, 12) : '')));
      box.appendChild(pre(s.message));
      if (s.context) box.appendChild(pre(JSON.stringify(s.context, null, 2), 'err-context'));
      if (s.stack) {
        var det = el('details', 'small');
        det.appendChild(el('summary', null, 'Stack'));
        det.appendChild(pre(s.stack));
        box.appendChild(det);
      }
      wrap.appendChild(box);
    });
    td.appendChild(wrap);
  }

  function loadDetail(id) {
    call('/' + id).then(function (g) {
      if (state.openId === id) renderDetail(g);
    }, function (e) {
      var td = $('err-detail');
      if (td) { clear(td); td.appendChild(el('div', 'text-danger small', 'Could not load this error: ' + e.message)); }
    });
  }

  function toggle(id) {
    state.openId = state.openId === id ? null : id;
    writeUrl();
    renderRows({ data: state.rows, meta: state.meta });
  }

  // ---------- controls ----------
  function onFilter() {
    state.filters = {
      q: $('err-q').value.trim(), severity: $('err-severity').value, state: $('err-state').value,
      source: $('err-source').value, since: $('err-since').value, sort: $('err-sort').value, page: '1'
    };
    state.openId = null;
    writeUrl();
    load();
  }

  function purgeResolved(btn) {
    if (!window.confirm('Delete every resolved error? Errors that occur again are recorded again.')) return;
    btn.disabled = true;
    call('?state=resolved', { method: 'DELETE' }).then(function (d) {
      $('err-status').textContent = d.deleted + ' resolved error(s) deleted';
      return load();
    }, function (e) {
      $('err-status').textContent = 'Could not delete: ' + e.message;
    }).then(function () { btn.disabled = false; });
  }

  /** The URL changed (Back/Forward, the navbar, app.js): follow it. */
  function onNav() {
    if ($('err-card').hidden) return;
    var id = routeId();
    var f = readFilters();
    var want = id ? id : null;
    var changed = JSON.stringify(f) !== JSON.stringify(state.filters) || (id !== null && want !== state.openId);
    if (id === null) return; // another status URL: the card keeps its state
    if (!changed) return;
    state.filters = f;
    state.openId = want;
    syncControls();
    load();
  }

  function onStatusVisible() {
    return !$('status-page').hidden && !document.hidden && !($('status-pause') && $('status-pause').checked);
  }

  function init() {
    var card = $('err-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me || !me.isAdmin) return;
      card.hidden = false;
      state.filters = readFilters();
      var id = routeId();
      state.openId = id && ID_RE.test(id) ? id : null;
      syncControls();
      var debounce = null;
      $('err-q').addEventListener('input', function () { clearTimeout(debounce); debounce = setTimeout(onFilter, 300); });
      ['err-severity', 'err-state', 'err-source', 'err-since', 'err-sort'].forEach(function (k) { $(k).addEventListener('change', onFilter); });
      $('err-filters').addEventListener('submit', function (e) { e.preventDefault(); onFilter(); });
      $('err-refresh').addEventListener('click', function () { load(); });
      $('err-purge').addEventListener('click', function () { purgeResolved($('err-purge')); });
      $('err-prev').addEventListener('click', function () { state.filters.page = String(Math.max(Number(state.filters.page) - 1, 1)); writeUrl(); load(); });
      $('err-next').addEventListener('click', function () { state.filters.page = String(Number(state.filters.page) + 1); writeUrl(); load(); });
      window.addEventListener('popstate', onNav);
      window.addEventListener('edr:navchange', onNav);
      load();
      // A background refresh (refresh.js): quiet retries when there is no answer, nothing while hidden / signed out
      state.timer = window.EdrRefresh.poller({
        name: 'error log', intervalMs: REFRESH_MS, api: API,
        enabled: function () { return (!state.openId || state.linkPending === state.openId) && onStatusVisible(); },
        run: function (bg) { return load(bg); },
        hint: function () { return $('err-pageinfo'); },
        showError: function (msg) { $('err-error').textContent = msg || ''; $('err-error').hidden = !msg; }
      });
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
