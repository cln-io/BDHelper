/* global document, window, setTimeout, clearTimeout, history, console, URLSearchParams */
/* Quarantine tab (/dashboard/quarantine, /dashboard/quarantine/<record id>): the console's quarantine
 * (Computers and virtual machines) through GET /dashboard/api/quarantine, with Retrieve (the console builds a
 * password-protected archive of the file, the endpoint has to upload it) and Download (that archive, always a
 * password ZIP). Listing and downloading only. All view state is in the URL: filters, sort and page in the
 * query string, an opened record in the path (its quarantine day as ?on=). app.js owns routing and exposes
 * its helpers as window.EdrDashboard; all text goes in via textContent. */
(function () {
  'use strict';

  var BASE = '/dashboard/quarantine';
  var PARAMS = ['from', 'to', 'q', 'host', 'threat', 'status', 'sort', 'dir', 'page'];
  var SORTS = { date: 1, host: 1, file: 1, path: 1, threat: 1, size: 1, status: 1 };
  var POLL_MS = 15000; // an item the console is retrieving (the list view itself refreshes at most every 60 s)
  var POLL_MAX_MS = 45 * 60000;
  var MAX_POLLS = 5;
  var LIST_REFRESH_MS = 60000;
  var SPINNER_DELAY_MS = 400; // a stored list answers at once: the spinner only shows when the console is really read
  var FOLLOW_MS = 5000; // the server re-reads a stale list in the background: ask again for the newer one
  var FOLLOW_MAX = 24;
  var LOADING_FOLLOW_MS = 10000; // the lane's first pass adds a batch every 15 s: take the longer list as it grows
  var UPDATED_TICK_MS = 30000;
  var STATUS_BADGE = { quarantined: 'neutral', retrieving: 'info', retrieved: 'success', failed: 'danger', pending: 'warning', other: 'secondary' };

  var state = {
    built: false, seq: 0, openSeq: 0, lastQs: null, lastAt: 0, data: null, password: null,
    rows: {}, polls: {}, notes: {}, listTimer: null, active: false, openId: null, drawer: null,
    followTimer: null, follows: 0, updatedTimer: null, fetchedAt: null,
    inflight: 0, inflightAt: 0 // the list read on its way (its seq) and since when
  };

  /** A list read is on its way (one that hangs for over a minute no longer counts: the refresh must not stop). */
  function listReading() { return !!state.inflight && Date.now() - state.inflightAt < 60000; }

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function el(tag, attrs, children) { return D().el(tag, attrs, children); }

  // ---------------------------------------------------------------- URL state

  function readUrl() {
    var sp = new URLSearchParams(window.location.search);
    var v = {};
    PARAMS.forEach(function (k) { v[k] = sp.get(k) || ''; });
    if (!SORTS[v.sort]) v.sort = '';
    if (v.dir !== 'asc' && v.dir !== 'desc') v.dir = '';
    v.page = Math.max(parseInt(v.page, 10) || 1, 1);
    var m = /^\/dashboard\/quarantine\/([0-9a-fA-F]{24})\/?$/.exec(window.location.pathname);
    v.item = m ? m[1].toLowerCase() : null;
    v.on = /^\d{4}-\d{2}-\d{2}$/.test(sp.get('on') || '') ? sp.get('on') : '';
    return v;
  }

  /** The list query string of view state `v` (empty values and defaults left out: short, shareable links). */
  function listQs(v) {
    var sp = new URLSearchParams();
    PARAMS.forEach(function (k) {
      var val = v[k];
      if (k === 'page' && val === 1) return;
      if (val !== '' && val !== null && val !== undefined) sp.set(k, String(val));
    });
    return sp.toString();
  }

  function url(v, item, on) {
    var qs = listQs(v);
    if (item && on) qs += (qs ? '&' : '') + 'on=' + on;
    return BASE + (item ? '/' + item : '') + (qs ? '?' + qs : '');
  }

  /** push: a step Back/Forward walks through (sort, page, a filter picked); replace: typing in a box. */
  function go(v, mode, item, on) {
    var u = url(v, item === undefined ? state.openId : item, on === undefined ? currentOn() : on);
    if (window.location.pathname + window.location.search === u) return;
    if (mode === 'push') history.pushState(item ? { qOpened: true } : null, '', u);
    else history.replaceState(history.state, '', u);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function currentOn() { return readUrl().on; }

  /** The filter inputs → view state (page as given). */
  function fromInputs(page) {
    var v = readUrl();
    v.q = $('q-q').value.trim();
    v.host = $('q-host').value.trim();
    v.threat = $('q-threat').value.trim();
    v.status = $('q-status').value;
    v.from = $('q-from').value;
    v.to = $('q-to').value;
    v.page = page || 1;
    return v;
  }

  /** URL → inputs; a box being typed in keeps its text unless the URL itself changed (Back / Forward / a link). */
  function toInputs(v, all) {
    if (all || document.activeElement !== $('q-q')) $('q-q').value = v.q;
    if (all || document.activeElement !== $('q-host')) $('q-host').value = v.host;
    if (all || document.activeElement !== $('q-threat')) $('q-threat').value = v.threat;
    $('q-status').value = v.status;
    $('q-from').value = v.from;
    $('q-to').value = v.to;
    paintSort(v);
  }

  // ---------------------------------------------------------------- formatting

  /** Console time without offset ("2026-11-16T09:41:07") as wall time, the way the console shows it. */
  function consoleDate(s, withYear) {
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(s || '');
    if (!m) return s || '';
    var now = new Date();
    return (withYear || Number(m[1]) !== now.getFullYear() ? m[3] + '/' + m[2] + '/' + m[1] : m[3] + '/' + m[2]) + ', ' + m[4] + ':' + m[5];
  }

  function dayOf(s) { var m = /^(\d{4}-\d{2}-\d{2})/.exec(s || ''); return m ? m[1] : ''; }

  function badge(it) {
    return el('span', { className: 'badge badge-muted-' + (STATUS_BADGE[it.statusGroup] || 'neutral'), text: it.statusLabel, title: 'Console action status ' + it.actionStatus });
  }

  function retrievalLine(it) {
    var r = it.retrieval || {};
    if (r.state === 'ready') return 'archive ready' + (r.expiresAt ? ' · until ' + consoleDate(r.expiresAt) : '');
    if (r.state === 'in_progress') return 'the endpoint uploads it when online';
    if (r.state === 'foreign') return 'archive made elsewhere (password unknown)';
    return '';
  }

  function passwordHint(compact) {
    var pw = state.password;
    if (!pw) return null;
    var icon = el('i', { className: 'lu lu-copy', 'aria-hidden': 'true' });
    var btn = el('button', {
      type: 'button', className: 'btn btn-link btn-sm copy-btn', title: 'Copy archive password', 'aria-label': 'Copy archive password',
      onclick: function (ev) {
        ev.stopPropagation();
        D().copyText(pw).then(function () {
          icon.className = 'lu lu-check';
          setTimeout(function () { icon.className = 'lu lu-copy'; }, 1500);
        }, function (e) { console.error('[quarantine] copy failed:', e); btn.title = 'Copy failed: select the password manually'; });
      }
    }, [icon]);
    return el('span', { className: 'archive-hint small text-muted' + (compact ? ' compact' : ''), title: 'The download is a ZIP archive, password: ' + pw }, [
      el('i', { className: 'lu lu-lock me-1', 'aria-hidden': 'true' }),
      compact ? null : el('span', { className: 'archive-label', text: 'ZIP · password: ' }),
      el('code', { className: 'archive-pw', text: pw }), btn
    ]);
  }

  // ---------------------------------------------------------------- page skeleton

  function th(label, key, cls) {
    var b = el('button', { type: 'button', className: 'q-sort', 'data-sort': key, text: label, onclick: function () { sortBy(key); } });
    return el('th', { className: cls || null, 'aria-sort': 'none' }, [b]);
  }

  function build() {
    if (state.built) return;
    state.built = true;
    var page = $('quarantine-page');
    var opt = function (v, t) { return el('option', { value: v, text: t }); };
    page.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-shield-alert me-2', 'aria-hidden': 'true' }), 'Quarantine']),
      el('span', { id: 'q-window', className: 'small text-muted ms-2' }),
      el('div', { className: 'ms-auto d-flex align-items-center gap-2' }, [
        el('span', { id: 'q-updated', className: 'small text-muted' }),
        el('button', { id: 'q-refresh', type: 'button', className: 'btn btn-outline-secondary btn-sm', title: 'Read the quarantine from the console now', onclick: function () { load(true); } },
          [el('i', { className: 'lu lu-refresh-cw me-1', 'aria-hidden': 'true' }), 'Refresh'])
      ])
    ]));
    page.appendChild(el('div', { id: 'q-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    var hostList = el('datalist', { id: 'q-hosts' });
    var threatList = el('datalist', { id: 'q-threats' });
    page.appendChild(el('div', { className: 'card' }, [el('div', { className: 'card-body' }, [
      el('form', { id: 'q-filters', className: 'q-filters d-flex flex-wrap gap-2 mb-2', role: 'search', novalidate: true }, [
        el('input', { id: 'q-q', className: 'form-control form-control-sm q-search', type: 'search', maxlength: '200', spellcheck: 'false', placeholder: 'Search file, path, host, IP or threat', 'aria-label': 'Search quarantine' }),
        el('input', { id: 'q-host', className: 'form-control form-control-sm q-pick', type: 'search', maxlength: '256', spellcheck: 'false', list: 'q-hosts', placeholder: 'Host', 'aria-label': 'Host (exact name)' }),
        el('input', { id: 'q-threat', className: 'form-control form-control-sm q-pick', type: 'search', maxlength: '256', spellcheck: 'false', list: 'q-threats', placeholder: 'Threat', 'aria-label': 'Threat (exact name)' }),
        el('select', { id: 'q-status', className: 'form-select form-select-sm w-auto', 'aria-label': 'Status' }, [
          opt('', 'All statuses'), opt('quarantined', 'Quarantined'), opt('retrieving', 'Retrieving'), opt('retrieved', 'Retrieved'),
          opt('failed', 'Failed actions'), opt('pending', 'Delete / restore pending')
        ]),
        el('label', { className: 'q-date small text-muted' }, ['From', el('input', { id: 'q-from', className: 'form-control form-control-sm', type: 'date', 'aria-label': 'Quarantined from' })]),
        el('label', { className: 'q-date small text-muted' }, ['To', el('input', { id: 'q-to', className: 'form-control form-control-sm', type: 'date', 'aria-label': 'Quarantined until' })]),
        hostList, threatList
      ]),
      el('div', { className: 'small text-muted mb-3' }, [
        'Files the console quarantined on computers and virtual machines (dates in console time, default the last 30 days). ',
        el('strong', { text: 'Retrieve' }), ' asks the console to pull the file from the endpoint into a password-protected archive (the endpoint must be online; usually under a minute); ',
        el('strong', { text: 'Download' }), ' then appears. Restore, delete and exclusions stay in the GravityZone console.'
      ]),
      el('div', { className: 'table-responsive' }, [
        el('table', { id: 'q-table', className: 'table table-hover table-sm edr-table edr-selectable q-table mb-0' }, [
          el('thead', null, [el('tr', null, [
            th('Quarantined', 'date', 'date'), th('Host', 'host', 'col-host'), th('File', 'path', 'path'), th('Threat', 'threat', 'col-threat'),
            th('Status', 'status', 'col-status'), th('Size', 'size', 'num'), el('th', { className: 'actions', text: 'Actions' })
          ])]),
          el('tbody', { id: 'q-body' })
        ]),
        el('div', { id: 'q-loading', className: 'edr-empty', hidden: true }, [el('span', { className: 'spinner-border spinner-border-sm me-2', 'aria-hidden': 'true' }), 'Reading the console\'s quarantine…']),
        el('div', { id: 'q-empty', className: 'edr-empty', hidden: true })
      ]),
      el('div', { className: 'd-flex align-items-center justify-content-end gap-3 mt-3' }, [
        el('span', { id: 'q-pageinfo', className: 'small text-muted' }),
        el('ul', { className: 'pagination pagination-sm mb-0' }, [
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'q-prev', onclick: function () { pageBy(-1); } }, [el('i', { className: 'lu lu-chevron-left' }), ' Prev'])]),
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'q-next', onclick: function () { pageBy(1); } }, ['Next ', el('i', { className: 'lu lu-chevron-right' })])])
        ])
      ])
    ])]));
    buildDrawer();
    wire();
  }

  function buildDrawer() {
    var d = el('div', { id: 'q-drawer', className: 'offcanvas offcanvas-end edr-drawer q-drawer', tabindex: '-1', 'aria-labelledby': 'q-drawer-title' }, [
      el('div', { className: 'offcanvas-header border-bottom' }, [
        el('h2', { id: 'q-drawer-title', className: 'offcanvas-title h5 text-truncate' }, ['Quarantined file']),
        el('button', { type: 'button', className: 'btn-close', 'data-bs-dismiss': 'offcanvas', 'aria-label': 'Close' })
      ]),
      el('div', { className: 'offcanvas-body' }, [
        el('div', { id: 'q-drawer-error', className: 'alert alert-danger py-2 small', role: 'alert', hidden: true }),
        el('div', { id: 'q-drawer-actions', className: 'd-flex flex-wrap align-items-center gap-2 mb-3' }),
        el('dl', { id: 'q-drawer-fields', className: 'edr-kv' }),
        el('h3', { className: 'h6 mt-4 mb-2' }, [el('i', { className: 'lu lu-history me-1', 'aria-hidden': 'true' }), 'Retrievals and downloads']),
        el('ul', { id: 'q-drawer-history', className: 'q-history small list-unstyled mb-0' })
      ])
    ]);
    document.body.appendChild(d);
    d.addEventListener('hidden.bs.offcanvas', function () {
      state.openSeq++;
      var wasOpen = state.openId;
      state.openId = null;
      if (!wasOpen || !/^\/dashboard\/quarantine\/[0-9a-fA-F]{24}/.test(window.location.pathname)) return;
      // Closed by the user: back to the list (Back if the record was opened from it, else replace the address)
      if (history.state && history.state.qOpened) history.back();
      else go(readUrl(), 'replace', null, '');
    });
  }

  function wire() {
    var t = null;
    var typed = function () {
      clearTimeout(t);
      t = setTimeout(function () { go(fromInputs(1), 'replace'); load(false); }, 300);
    };
    $('q-q').addEventListener('input', typed);
    ['q-host', 'q-threat'].forEach(function (id) {
      $(id).addEventListener('input', typed);
      $(id).addEventListener('change', function () { clearTimeout(t); go(fromInputs(1), 'push'); load(false); });
    });
    ['q-status', 'q-from', 'q-to'].forEach(function (id) {
      $(id).addEventListener('change', function () { go(fromInputs(1), 'push'); load(false); });
    });
    $('q-filters').addEventListener('submit', function (e) { e.preventDefault(); clearTimeout(t); go(fromInputs(1), 'push'); load(false); });
    window.addEventListener('resize', function () { if (state.active) D().fitPaths($('q-body')); });
  }

  function sortBy(key) {
    var v = readUrl();
    var cur = v.sort || 'date', dir = v.dir || 'desc';
    v.dir = cur === key ? (dir === 'desc' ? 'asc' : 'desc') : (key === 'date' || key === 'size' ? 'desc' : 'asc');
    v.sort = key === 'date' && v.dir === 'desc' ? '' : key;
    if (!v.sort) v.dir = '';
    v.page = 1;
    go(v, 'push');
    load(false);
  }

  function paintSort(v) {
    var key = v.sort || 'date', dir = v.dir || (key === 'date' || key === 'size' ? 'desc' : 'asc');
    Array.prototype.forEach.call(document.querySelectorAll('#q-table th'), function (h) {
      var b = h.querySelector('.q-sort');
      if (!b) return;
      var on = b.getAttribute('data-sort') === key;
      h.setAttribute('aria-sort', on ? (dir === 'asc' ? 'ascending' : 'descending') : 'none');
      b.classList.toggle('on', on);
      b.classList.toggle('asc', on && dir === 'asc');
    });
  }

  function pageBy(n) {
    var v = readUrl();
    v.page = Math.max(v.page + n, 1);
    go(v, 'push');
    load(false);
    var top = $('quarantine-page');
    if (top && top.getBoundingClientRect().top < 0) top.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // ---------------------------------------------------------------- list

  /** A call that failed because the SSO session ended (session.js): not shown as a failure. */
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }
  function signedOut() { return !!(window.EdrSession && window.EdrSession.expired()); }

  function showError(msg) {
    var b = $('q-error');
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  function errorText(e) {
    var d = e && e.data;
    var t = (d && d.error) || (e && e.message) || 'unknown error';
    if (d && d.message && d.message !== t) t += ': ' + d.message;
    if (d && d.hint) t += ' (' + d.hint + ')';
    return t;
  }

  /**
   * force: the Refresh button (re-read from the console, the table stays as it is meanwhile); follow: the
   * server is re-reading a stale list in the background, take the newer one quietly when it is there.
   */
  function load(force, follow, bg) {
    var v = readUrl();
    toInputs(v);
    var qs = listQs(v);
    if (!force && !follow && state.lastQs === qs && state.data && Date.now() - state.lastAt < 5000) { render(state.data, v); if (bg) bg.skip(); return Promise.resolve(); }
    // A background refresh never overlaps a list read on its way (e.g. a follow-up read): that answer is the newer list
    if (bg && listReading()) { bg.skip(); return Promise.resolve(); }
    var seq = ++state.seq;
    state.inflight = seq;
    state.inflightAt = Date.now();
    var first = !state.data;
    if (!follow) { clearTimeout(state.followTimer); state.follows = 0; }
    // Only a request that really waits for the console shows the spinner (a stored list answers at once)
    var spin = first ? setTimeout(function () { if (seq === state.seq) $('q-loading').hidden = false; }, SPINNER_DELAY_MS) : null;
    if (!first && !follow) $('q-table').classList.add('is-loading');
    if (!follow) $('q-refresh').disabled = true;
    if (force) $('q-updated').textContent = 'Updating…';
    return D().api('quarantine?' + qs + (force ? (qs ? '&' : '') + 'refresh=1' : '')).then(function (resp) {
      if (seq !== state.seq) return;
      state.lastQs = qs;
      state.lastAt = Date.now();
      state.data = resp;
      state.password = resp.archivePassword || null;
      showError('');
      if (listPoller) listPoller.ok();
      render(resp, v);
      followRefresh(resp);
    }).catch(function (e) {
      if (seq !== state.seq) return;
      if (sessionEnded(e)) return; // the session dialog says why; the list reloads after the sign-in
      if (listPoller && listPoller.quiet(e, bg)) return; // no answer during a background refresh: the list stays, retried quietly
      if (follow && window.EdrRefresh.transient(e)) { followRefresh(state.data || {}); return; } // no answer: the list stays, asked again (bounded)
      console.error('[quarantine] list failed:', e);
      if (follow) return; // the list on screen stays; the next view change or Refresh asks again
      showError('Could not read the console\'s quarantine: ' + errorText(e));
      if (first) { D().clear($('q-body')); $('q-empty').hidden = true; }
      paintUpdated();
    }).then(function () {
      clearTimeout(spin);
      if (state.inflight === seq) state.inflight = 0;
      if (seq !== state.seq) return;
      $('q-loading').hidden = true;
      $('q-table').classList.remove('is-loading');
      $('q-refresh').disabled = false;
      scheduleList();
    });
  }

  /** The server answered from a stale stored list and is re-reading it: ask again shortly (bounded). */
  function followRefresh(resp) {
    clearTimeout(state.followTimer);
    var w = resp.window || {};
    if (!w.refreshing || !state.active) { state.follows = 0; return; }
    // While the first pass loads, keep following (it may take minutes); a re-read is followed for FOLLOW_MAX tries
    if (!w.loading && state.follows >= FOLLOW_MAX) return;
    if (!w.loading) state.follows++;
    var fire = function () {
      if (!state.active) return;
      // A hidden tab waits (without spending a try) and takes the newer list when shown again
      if (document.hidden || signedOut()) { state.followTimer = setTimeout(fire, FOLLOW_MS); return; }
      // A list read is on its way (the 60 s refresh, a user action): no second one beside it; its answer re-arms this
      if (listReading()) { state.followTimer = setTimeout(fire, FOLLOW_MS); return; }
      window.EdrRefresh.background(function () { load(false, true); });
    };
    state.followTimer = setTimeout(fire, w.loading ? LOADING_FOLLOW_MS : FOLLOW_MS);
  }

  /** "Updated 3m ago" next to Refresh (the age of the list on screen), kept current while the tab is open. */
  function paintUpdated() {
    var n = $('q-updated');
    if (!n) return;
    var at = state.fetchedAt;
    var w = state.data && state.data.window;
    var progress = w && w.loading && typeof w.stored === 'number'
      ? ' · still loading: ' + fmtN(w.stored) + (typeof w.expected === 'number' && w.expected > w.stored ? ' of ~' + fmtN(w.expected) : '') + ' read'
      : (w && w.refreshing ? ' · updating…' : '');
    n.textContent = at ? 'Updated ' + D().relTime(at) + progress : '';
    n.title = at ? 'Read from the console ' + D().fmtDate(at) + (w && w.source === 'snapshot' ? ' (kept up to date in the background)' : '') : '';
    clearTimeout(state.updatedTimer);
    if (at && state.active) state.updatedTimer = setTimeout(paintUpdated, UPDATED_TICK_MS);
  }

  function fill(list, values) {
    D().clear(list);
    (values || []).forEach(function (x) { list.appendChild(el('option', { value: x })); });
  }

  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }

  /**
   * The line above the table: the period and how many records it holds. While the background lane's first pass is
   * still reading the window it says so ("Showing 2,000 of about 7,400 — still loading the rest"), never presenting
   * a partial list as complete; a list cut at the safety bound (or an on-demand read at its page cap) says that too.
   */
  function windowText(w) {
    var period = w.from && w.to ? w.from + ' to ' + w.to + ' · ' : '';
    if (w.loading) {
      return period + 'Showing ' + fmtN(w.records) + (typeof w.expected === 'number' && w.expected > w.records ? ' of about ' + fmtN(w.expected) : '') +
        ' — still loading the rest';
    }
    var t = period + fmtN(w.records) + ' in quarantine' +
      (typeof w.consoleTotal === 'number' && w.consoleTotal !== w.records ? ' (console: ' + fmtN(w.consoleTotal) + ')' : '');
    if (w.truncated) {
      t += w.source === 'snapshot'
        ? ' · only the newest ' + fmtN(w.records) + ' kept (safety bound QUARANTINE_MAX_RECORDS reached)'
        : ' · only the newest ' + fmtN(w.records) + ' read: narrow the dates';
    }
    return t;
  }

  function render(resp, v) {
    var body = $('q-body');
    D().clear(body);
    state.rows = {};
    var rows = resp.data || [];
    rows.forEach(function (it) { body.appendChild(row(it)); });
    D().fitPaths(body);
    var filtered = v.q || v.host || v.threat || v.status;
    $('q-empty').hidden = rows.length > 0;
    $('q-empty').textContent = filtered ? 'Nothing in the quarantine matches these filters.' : 'The console has nothing in quarantine for this period.';
    var meta = resp.meta || {};
    D().setPages($('q-pageinfo'), $('q-prev'), $('q-next'), meta.page || 1, meta.total_pages || 1, meta.total || 0, 'item');
    var w = resp.window || {};
    $('q-window').textContent = windowText(w);
    state.fetchedAt = w.fetchedAt || null;
    paintUpdated();
    if (resp.facets) { fill($('q-hosts'), resp.facets.hosts); fill($('q-threats'), resp.facets.threats); }
    if (!$('q-from').value && w.from) $('q-from').placeholder = w.from;
    rows.forEach(function (it) { if (it.retrieval && it.retrieval.state === 'in_progress') poll(it); });
  }

  function row(it) {
    var tr = el('tr', { className: 'q-row', 'data-id': it.id }, cells(it));
    tr.addEventListener('click', function (e) {
      if (e.target.closest && e.target.closest('a, button, input, code')) return;
      openItem(it.id, dayOf(it.quarantinedDate), true);
    });
    state.rows[it.id] = { tr: tr, item: it };
    return tr;
  }

  function cells(it) {
    var d = D();
    var threats = it.threats && it.threats.length > 1 ? ' (+' + (it.threats.length - 1) + ')' : '';
    var sub = retrievalLine(it);
    return [
      el('td', { className: 'date', text: consoleDate(it.quarantinedDate), title: consoleDate(it.quarantinedDate, true) + ' (console time)' }),
      el('td', { className: 'col-host', title: (it.endpointName || '') + (it.endpointIp ? ' · ' + it.endpointIp : '') }, [
        el('span', { className: 'cell-trunc' }, [it.endpointName ? d.hostLink(it.endpointName) : el('span', { className: 'text-muted', text: it.endpointId })])
      ]),
      el('td', { className: 'path', title: it.filePath }, [d.pathSplit(it.filePath)]),
      el('td', { className: 'col-threat', title: (it.threats || []).map(function (t) { return t.name; }).join(', ') }, [
        el('span', { className: 'cell-trunc', text: (it.threatName || '') + threats })
      ]),
      el('td', { className: 'col-status status-cell' }, [badge(it), sub ? el('div', { className: 'status-sub', text: sub, title: sub }) : null]),
      el('td', { className: 'num', text: d.fmtSize(it.size) }),
      el('td', { className: 'actions' }, [el('div', { className: 'row-actions' }, actions(it, false))])
    ];
  }

  /** Swap one row (and the open drawer) to a newer copy of the record. */
  function update(it) {
    var r = state.rows[it.id];
    if (r) {
      var fresh = el('tr', { className: 'q-row', 'data-id': it.id }, cells(it));
      fresh.addEventListener('click', function (e) {
        if (e.target.closest && e.target.closest('a, button, input, code')) return;
        openItem(it.id, dayOf(it.quarantinedDate), true);
      });
      if (r.tr.isConnected) r.tr.replaceWith(fresh);
      r.tr = fresh;
      r.item = it;
      D().fitPaths($('q-body')); // a wider Actions cell (a note) narrows every path cell: fit them all again
      if (r.prevState === 'in_progress' && it.retrieval.state === 'ready') fresh.classList.add('q-ready-flash');
      r.prevState = it.retrieval.state;
    }
    if (state.data && state.data.data) {
      state.data.data = state.data.data.map(function (x) { return x.id === it.id ? it : x; });
    }
    if (state.openId === it.id) paintDrawerActions(it);
  }

  // ---------------------------------------------------------------- actions

  function note(id, text, tone) {
    state.notes[id] = text ? { text: text, tone: tone || 'muted', until: Date.now() + 60000 } : null;
  }

  /** The note of record `id`: errors in the row and the panel, other notes only in the panel (the row keeps its width). */
  function noteEl(id, inDrawer) {
    var n = state.notes[id];
    if (!n || n.until < Date.now() || (!inDrawer && n.tone !== 'danger')) return null;
    return el('span', { className: 'q-note small ' + (n.tone === 'danger' ? 'text-danger-muted' : 'text-muted'), role: 'status', text: n.text, title: n.text });
  }

  function actions(it, inDrawer) {
    var out = [];
    var r = it.retrieval || {};
    var d = D();
    var on = dayOf(it.quarantinedDate);
    if (r.state === 'ready') {
      out.push(passwordHint(!inDrawer));
      var href = '/dashboard/api/quarantine/' + it.id + '/download' + (on ? '?on=' + on : '');
      var btn = d.downloadBtn({ id: it.id }, href);
      btn.title = 'Download the archive the console built: a ZIP, password ' + (state.password || '') + (r.expiresAt ? '; on the console until ' + consoleDate(r.expiresAt, true) + ' (console time)' : '');
      out.push(btn);
      out.push(d.dlNote(it.id));
      if (inDrawer) out.push(retrieveBtn(it, 'Retrieve again', true));
    } else if (r.state === 'in_progress') {
      out.push(el('span', { className: 'q-busy small text-muted', title: 'The console asked the endpoint for the file; it is uploaded when the endpoint is online. Download appears here then.' }, [
        el('span', { className: 'spinner-border spinner-border-sm me-1', 'aria-hidden': 'true' }), 'Retrieving…'
      ]));
    } else if (r.state === 'blocked') {
      out.push(el('span', { className: 'small text-muted', text: '—', title: it.statusLabel + ': another action is pending on the console' }));
    } else {
      out.push(retrieveBtn(it, r.state === 'none' ? 'Retrieve' : 'Retrieve again', false));
    }
    out.push(noteEl(it.id, inDrawer));
    return out;
  }

  function retrieveBtn(it, label, force) {
    var why = it.retrieval.state === 'foreign' ? 'An archive was made outside this dashboard (its password is unknown). '
      : it.retrieval.state === 'failed' ? 'The last retrieval failed. ' : '';
    var b = el('button', {
      type: 'button', className: 'btn btn-sm btn-outline-secondary q-retrieve',
      title: why + 'Ask the console to retrieve this file from the endpoint into a ZIP with password ' + (state.password || 'infected') + ' (the endpoint must be online). It is recorded in the audit log.',
      onclick: function (e) { e.stopPropagation(); retrieve(it, force, b); }
    }, [el('i', { className: 'lu lu-archive me-1', 'aria-hidden': 'true' }), label]);
    return b;
  }

  function retrieve(it, force, btn) {
    btn.disabled = true;
    var on = dayOf(it.quarantinedDate);
    return D().api('quarantine/' + it.id + '/retrieve' + (on ? '?on=' + on : ''), { method: 'POST', body: force ? { force: true } : {} }).then(function (resp) {
      note(it.id, 'Retrieval requested: Download appears here when the endpoint has uploaded the file.');
      update(resp.item);
      poll(resp.item);
      if (state.openId === it.id) loadDrawer(it.id, on, false);
    }).catch(function (e) {
      if (sessionEnded(e)) return; // nothing was sent; the dialog offers the sign-in
      console.error('[quarantine] retrieve ' + it.id + ' failed:', e);
      var d = e && e.data;
      if (d && d.item) update(d.item); // the console's current state (already retrieving / ready)
      note(it.id, 'Retrieve failed: ' + errorText(e) + (d && d.reason ? ' (' + d.reason + ')' : ''), 'danger');
      var r = state.rows[it.id];
      update((d && d.item) || (r && r.item) || it);
      if (d && d.item && d.item.retrieval.state === 'in_progress') poll(d.item);
    }).then(function () { btn.disabled = false; });
  }

  /** Follow a record the console is retrieving (one read per item every 15 s, shared server-side). */
  function poll(it) {
    if (state.polls[it.id]) return;
    // At most MAX_POLLS records followed at once (each poll is a console read); the rest catch up with the 60 s list refresh
    if (Object.keys(state.polls).length >= MAX_POLLS && state.openId !== it.id) return;
    var started = Date.now();
    var on = dayOf(it.quarantinedDate);
    var stop = function () { window.EdrRefresh.drop(state.polls[it.id]); delete state.polls[it.id]; };
    // A background refresh (refresh.js): nothing is asked while the tab is hidden or signed out (that time does
    // not count toward the 45 min), no answer is retried quietly with backoff, and it reads at once when shown again.
    state.polls[it.id] = window.EdrRefresh.poller({
      name: 'quarantine retrieval', intervalMs: POLL_MS, api: '/dashboard/api/quarantine/:id',
      onIdle: function () { started += POLL_MS; },
      run: function (bg) {
        if (!state.active) { stop(); return null; }
        return D().api('quarantine/' + it.id + (on ? '?on=' + on : '')).then(function (resp) {
          if (bg.stale) return; // replaced by a newer read of this record
          update(resp.item);
          if (state.openId === it.id) paintDrawer(resp);
          if (resp.item.retrieval.state === 'in_progress' && Date.now() - started < POLL_MAX_MS) return;
          stop();
          if (resp.item.retrieval.state === 'ready') note(it.id, 'Archive ready.');
          else if (resp.item.retrieval.state === 'in_progress') note(it.id, 'Still retrieving after ' + Math.round(POLL_MAX_MS / 60000) + ' min: the endpoint is probably offline. Refresh later.');
          update(resp.item);
        }).catch(function (e) {
          if (sessionEnded(e)) { started += POLL_MS; return; } // resumes after the sign-in
          if (bg.quiet(e)) return; // no answer: the row stays as it is, retried quietly
          console.error('[quarantine] status of ' + it.id + ' failed:', e);
          stop();
          note(it.id, 'Could not follow the retrieval: ' + errorText(e), 'danger');
          var r = state.rows[it.id];
          if (r) update(r.item);
        });
      }
    });
  }

  function stopPolls() {
    Object.keys(state.polls).forEach(function (k) { window.EdrRefresh.drop(state.polls[k]); });
    state.polls = {};
  }

  /**
   * While something is being retrieved, the list re-reads at most every 60 s (the server caches 60 s anyway): a
   * background refresh (refresh.js) that keeps the list when there is no answer and waits while hidden / signed out.
   */
  var listPoller = null;
  function busy() { return !!(state.data && (state.data.data || []).some(function (x) { return x.retrieval && x.retrieval.state === 'in_progress'; })); }
  function scheduleList() {
    if (!listPoller) {
      listPoller = window.EdrRefresh.poller({
        name: 'quarantine', intervalMs: LIST_REFRESH_MS, api: '/dashboard/api/quarantine',
        enabled: function () { return state.active && busy(); },
        run: function (bg) { return load(false, false, bg); },
        hint: function () { return $('q-updated'); },
        showError: showError
      });
    }
    listPoller.later();
  }

  // ---------------------------------------------------------------- drawer

  function drawer() {
    var node = $('q-drawer');
    return window.bootstrap ? window.bootstrap.Offcanvas.getOrCreateInstance(node) : null;
  }

  function openItem(id, on, push) {
    if (push) go(readUrl(), 'push', id, on || '');
    else go(readUrl(), 'replace', id, on || '');
    loadDrawer(id, on, true);
  }

  function loadDrawer(id, on, show) {
    var seq = ++state.openSeq;
    state.openId = id;
    var known = state.rows[id] && state.rows[id].item;
    if (show) {
      $('q-drawer-error').hidden = true;
      if (known) paintDrawer({ item: known, history: null, archivePassword: state.password });
      else { $('q-drawer-title').textContent = 'Quarantined file'; D().clear($('q-drawer-fields')); D().clear($('q-drawer-actions')); D().clear($('q-drawer-history')); }
      var inst = drawer();
      if (inst) inst.show(); else console.error('[quarantine] bootstrap is not loaded: cannot open the panel');
    }
    var qs = new URLSearchParams();
    if (on) qs.set('on', on);
    var v = readUrl();
    if (v.from) qs.set('from', v.from);
    if (v.to) qs.set('to', v.to);
    return D().api('quarantine/' + id + (qs.toString() ? '?' + qs.toString() : '')).then(function (resp) {
      if (seq !== state.openSeq) return;
      if (resp.archivePassword) state.password = resp.archivePassword;
      paintDrawer(resp);
      update(resp.item);
      if (resp.item.retrieval.state === 'in_progress') poll(resp.item);
    }).catch(function (e) {
      if (seq !== state.openSeq) return;
      if (sessionEnded(e)) return;
      console.error('[quarantine] record ' + id + ' failed:', e);
      var b = $('q-drawer-error');
      b.hidden = false;
      b.textContent = 'Could not read this record from the console: ' + errorText(e);
    });
  }

  function paintDrawerActions(it) {
    var a = $('q-drawer-actions');
    D().clear(a);
    actions(it, true).forEach(function (n) { if (n) a.appendChild(n); });
  }

  function historyLine(e) {
    var d = e.detail || {};
    var what = e.type === 'quarantine_download'
      ? 'downloaded the archive' + (typeof d.bytes === 'number' ? ' (' + D().fmtSize(d.bytes) + ')' : '') + (d.sha256 ? ' · sha256 ' + d.sha256 : '')
      : e.type === 'quarantine_retrieve' ? 'requested a retrieval' + (d.archiveName ? ' (' + d.archiveName + ')' : '') : e.type;
    if (d.via === 'mcp') what += ' via MCP';
    return el('li', { className: 'q-history-item' }, [
      el('span', { className: 'text-muted', text: D().fmtDate(e.at) + ' · ' }),
      el('strong', { text: e.actorUsername || 'unknown' }), ' ' + what
    ]);
  }

  function paintDrawer(resp) {
    var it = resp.item;
    var d = D();
    $('q-drawer-error').hidden = true;
    $('q-drawer-title').textContent = it.fileName || 'Quarantined file';
    $('q-drawer-title').title = it.filePath;
    paintDrawerActions(it);
    var dl = $('q-drawer-fields');
    d.clear(dl);
    var add = function (label, value) { d.field(dl, label, value); };
    dl.appendChild(el('dt', { text: 'Path' }));
    dl.appendChild(el('dd', null, [d.pathBlock(it.filePath)]));
    dl.appendChild(el('dt', { text: 'Host' }));
    dl.appendChild(el('dd', null, [it.endpointName ? d.hostLink(it.endpointName) : el('span', { text: '—' }), it.endpointIp ? el('span', { className: 'text-muted ms-2 font-mono', text: it.endpointIp }) : null]));
    dl.appendChild(el('dt', { text: 'Threat' }));
    dl.appendChild(el('dd', null, (it.threats && it.threats.length ? it.threats : [{ name: '—' }]).map(function (t) { return el('div', { text: t.name }); })));
    add('Status', it.statusLabel);
    var r = it.retrieval || {};
    add('Archive', r.state === 'ready' ? (r.archiveName || 'ready') + (r.expiresAt ? ' · on the console until ' + consoleDate(r.expiresAt, true) : '')
      : r.state === 'foreign' ? (r.archiveName || '') + ' (made outside this dashboard; retrieve again to download)'
      : r.state === 'in_progress' ? 'being built: the endpoint uploads the file when it is online' : r.state === 'failed' ? 'the last retrieval failed' : 'none');
    add('Quarantined', consoleDate(it.quarantinedDate, true) + ' (console time)');
    add('Detected by', it.moduleLabel);
    add('Size', it.size === null ? null : d.fmtSize(it.size) + ' (' + it.size + ' bytes)');
    add('Company', it.company);
    add('Sandbox submission', it.canSubmitToSandbox ? 'possible (in the console)' : 'no');
    add('Record ID', it.id);
    add('Endpoint ID', it.endpointId);
    var h = $('q-drawer-history');
    d.clear(h);
    if (resp.history) {
      if (!resp.history.length) h.appendChild(el('li', { className: 'text-muted', text: 'None from this dashboard yet.' }));
      resp.history.forEach(function (e) { h.appendChild(historyLine(e)); });
    }
  }

  function closeDrawer() {
    state.openSeq++;
    state.openId = null;
    var node = $('q-drawer');
    if (node && node.classList.contains('show') && window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance(node).hide();
  }

  // ---------------------------------------------------------------- entry points (app.js)

  // Signed in again (session.js): reload the list on screen
  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && state.active) load(false);
  });

  window.EdrQuarantine = {
    /** The URL is (now) a Quarantine path: list from its query string, open / close the record it names. */
    route: function () {
      if (!D()) return;
      build();
      state.active = true;
      var v = readUrl();
      toInputs(v, true);
      load(false);
      if (v.item) { if (state.openId !== v.item) loadDrawer(v.item, v.on, true); }
      else if (state.openId) closeDrawer();
    },
    /** Another view took over. */
    hide: function () {
      state.active = false;
      clearTimeout(state.followTimer);
      clearTimeout(state.updatedTimer);
      stopPolls();
      closeDrawer();
    },
    /** After a download (count / state), from app.js reloadView. */
    reload: function () {
      if (!state.active) return Promise.resolve();
      return load(false).then(function () {
        if (state.openId) return loadDrawer(state.openId, readUrl().on, false);
        return null;
      });
    }
  };
})();
