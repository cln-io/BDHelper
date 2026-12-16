/* global document, window, history, console, setTimeout, clearTimeout, URLSearchParams */
/* Console tasks (/dashboard/tasks; navbar Console tasks): the GravityZone console's Network > Tasks list, read live
 * (GET /dashboard/api/tasks: Tasks.readRecords over the held session, cached 20 s). Read-only: the console's
 * RESTART / DELETE are never offered here. Response actions (isolate endpoint, kill process) show up as tasks; when a
 * bdhelper action approved on /dashboard/actions likely created one, the row names its proposer and approver
 * ("matched by time", never certain). While any task is pending or in progress the list refreshes every 30 s
 * (refresh.js: no request while the tab is hidden). All view state (days, status, type, owner) is in the query
 * string and restored on load. app.js owns routing and exposes its helpers as window.EdrDashboard; all text goes in
 * via textContent. */
(function () {
  'use strict';

  var BASE = '/dashboard/tasks';
  var PARAMS = ['days', 'status', 'type', 'owner'];
  var DAYS = ['1', '3', '7', '14', '31'];
  var STATUSES = ['pending', 'in_progress', 'finished'];
  var STATUS_LABEL = { pending: 'Pending', in_progress: 'In progress', finished: 'Finished' };
  var STATUS_TONE = { pending: 'warning', in_progress: 'info', finished: 'success' };
  var REFRESH_MS = 30000;

  var state = { built: false, active: false, seq: 0, dseq: 0, anyPending: false, poller: null, typing: null, detailNode: null, detailFor: null };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function el(tag, attrs, children) { return D().el(tag, attrs, children); }

  // ---------------------------------------------------------------- URL state

  function readUrl() {
    var sp = new URLSearchParams(window.location.search);
    var v = {};
    PARAMS.forEach(function (k) { v[k] = (sp.get(k) || '').trim(); });
    // Any period the API takes (1-31 days); the select gains an option for a value it does not list
    if (!/^\d{1,2}$/.test(v.days) || +v.days < 1 || +v.days > 31) v.days = '';
    else v.days = String(+v.days);
    if (STATUSES.indexOf(v.status) < 0) v.status = '';
    v.type = v.type.slice(0, 100);
    v.owner = v.owner.slice(0, 200);
    var m = /^\/dashboard\/tasks\/([0-9a-fA-F]{24})\/?$/.exec(window.location.pathname);
    v.task = m ? m[1].toLowerCase() : null;
    return v;
  }

  function listQs(v) {
    var sp = new URLSearchParams();
    PARAMS.forEach(function (k) { if (v[k] && !(k === 'days' && v[k] === '7')) sp.set(k, v[k]); });
    return sp.toString();
  }

  function go(v, mode) {
    var qs = listQs(v);
    var u = BASE + (v.task ? '/' + v.task : '') + (qs ? '?' + qs : '');
    if (window.location.pathname + window.location.search === u) return;
    if (mode === 'push') history.pushState(null, '', u); else history.replaceState(history.state, '', u);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function fromInputs() {
    return { days: $('t-days').value, status: $('t-status').value, type: $('t-type').value.trim(), owner: $('t-owner').value.trim(), task: readUrl().task };
  }

  function toInputs(v) {
    var days = v.days || '7';
    var sel = $('t-days');
    if (!Array.prototype.some.call(sel.options, function (o) { return o.value === days; })) {
      sel.appendChild(el('option', { value: days, text: days === '1' ? 'Last day' : 'Last ' + days + ' days' }));
    }
    sel.value = days;
    $('t-status').value = v.status;
    if (document.activeElement !== $('t-type')) $('t-type').value = v.type;
    if (document.activeElement !== $('t-owner')) $('t-owner').value = v.owner;
  }

  // ---------------------------------------------------------------- helpers

  function errorText(e) {
    var d = e && e.data;
    var t = (d && d.message) || (e && e.message) || 'unknown error';
    return t;
  }

  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }

  function showError(msg) {
    var b = $('t-error');
    if (!b) return;
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  /** "2026-12-10T19:32:03" (console time, no offset) → "10/12/2026, 19:32"; shown as given, never converted. */
  function consoleDate(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(s || '');
    return m ? m[3] + '/' + m[2] + '/' + m[1] + ', ' + m[4] + ':' + m[5] : (s || '');
  }

  // ---------------------------------------------------------------- skeleton

  function build() {
    if (state.built) return;
    state.built = true;
    var page = $('tasks-page');
    var opt = function (v, t) { return el('option', { value: v, text: t }); };
    page.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-list-checks me-2', 'aria-hidden': 'true' }), 'Console tasks']),
      el('span', { className: 'small text-muted ms-2', text: 'The console\'s Network > Tasks, read live. Response actions (isolate, kill process) appear here with their state.' }),
      el('div', { className: 'ms-auto d-flex align-items-center gap-2' }, [
        el('span', { id: 't-updated', className: 'small text-muted' }),
        el('a', { id: 't-console', className: 'btn btn-outline-secondary btn-sm', target: '_blank', rel: 'noopener noreferrer', hidden: true, title: 'The console\'s Tasks page (its Restart / Delete buttons change tasks)' },
          ['Open in the console ', el('i', { className: 'lu lu-external-link', 'aria-hidden': 'true' })]),
        el('button', { id: 't-refresh', type: 'button', className: 'btn btn-outline-secondary btn-sm', onclick: function () { load(); } },
          [el('i', { className: 'lu lu-refresh-cw me-1', 'aria-hidden': 'true' }), 'Refresh'])
      ])
    ]));
    page.appendChild(el('div', { id: 't-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    page.appendChild(el('div', { id: 't-warn', className: 'alert alert-warning py-2 small', role: 'status', hidden: true }));
    page.appendChild(el('div', { className: 'card' }, [el('div', { className: 'card-body' }, [
      el('form', { id: 't-filters', className: 'd-flex flex-wrap align-items-center gap-2 mb-2', role: 'search', novalidate: true }, [
        el('select', { id: 't-days', className: 'form-select form-select-sm w-auto', 'aria-label': 'Start period' },
          DAYS.map(function (d) { return opt(d, d === '1' ? 'Last day' : 'Last ' + d + ' days'); })),
        el('select', { id: 't-status', className: 'form-select form-select-sm w-auto', 'aria-label': 'Status' },
          [opt('', 'All states')].concat(STATUSES.map(function (s) { return opt(s, STATUS_LABEL[s]); }))),
        el('input', { id: 't-type', className: 'form-control form-control-sm w-auto', type: 'search', maxlength: '100', spellcheck: 'false', placeholder: 'Task type or name', 'aria-label': 'Task type or name' }),
        el('input', { id: 't-owner', className: 'form-control form-control-sm w-auto', type: 'search', maxlength: '200', spellcheck: 'false', placeholder: 'Owner', 'aria-label': 'Owner' })
      ]),
      el('div', { id: 't-note', className: 'small text-muted mb-3' }),
      el('div', { className: 'table-responsive' }, [
        el('table', { id: 't-table', className: 'table table-hover table-sm edr-table mb-0' }, [
          el('thead', null, [el('tr', null, ['Task name', 'Owner', 'Task type', 'Status', 'Started (console time)', 'Likely from bdhelper action'].map(function (h) { return el('th', { text: h }); }))]),
          el('tbody', { id: 't-body' })
        ])
      ]),
      el('div', { id: 't-empty', className: 'text-muted small py-3 text-center', hidden: true }),
      el('div', { id: 't-count', className: 'small text-muted mt-2' })
    ])]));
    wire();
  }

  function wire() {
    ['t-days', 't-status'].forEach(function (id) {
      $(id).addEventListener('change', function () { go(fromInputs(), 'push'); load(); });
    });
    ['t-type', 't-owner'].forEach(function (id) {
      $(id).addEventListener('input', function () {
        clearTimeout(state.typing);
        state.typing = setTimeout(function () { if (state.active) { go(fromInputs(), 'replace'); load(); } }, 300);
      });
    });
    $('t-filters').addEventListener('submit', function (e) { e.preventDefault(); clearTimeout(state.typing); go(fromInputs(), 'push'); load(); });
  }

  // ---------------------------------------------------------------- list

  function load(bg) {
    var v = readUrl();
    var seq = ++state.seq;
    var qs = listQs(v);
    $('t-table').classList.add('is-loading');
    return D().api('tasks' + (qs ? '?' + qs : '')).then(function (resp) {
      if (seq !== state.seq) return;
      showError('');
      if (state.detailFor && state.detailFor !== v.task) { state.detailNode = null; state.detailFor = null; }
      render(resp || {}, v);
      if (state.poller) state.poller.ok();
      if (v.task) return loadDetail(v.task, bg);
    }).catch(function (e) {
      if (seq !== state.seq) return;
      if (bg && bg.quiet(e)) return;
      if (sessionEnded(e)) return;
      console.error('[tasks] list failed:', e);
      showError((e && e.status === 503 ? 'The console cannot be read right now: ' : 'Could not load the console\'s tasks: ') + errorText(e));
    }).then(function () {
      if (seq === state.seq) $('t-table').classList.remove('is-loading');
    });
  }

  function statusCell(t) {
    var tone = STATUS_TONE[t.status] || 'secondary';
    var kids = [D().badge(tone, t.statusText || t.status)];
    if (t.failed === true) kids.push(el('i', { className: 'lu lu-triangle-alert text-warning ms-1', title: 'hasFailedTasks: presumably some part of this task failed (check the console)', 'aria-label': 'failed' }));
    return el('td', { className: 'text-nowrap' }, kids);
  }

  function matchCell(t) {
    var m = t.matchedAction;
    if (!m) return el('td', { className: 'text-muted', text: '—' });
    // Another user's action: only that a bdhelper action likely started it (its details are the owner's and admins')
    if (!m.dashboardUrl) return el('td', { title: m.note }, [el('span', { text: 'via bdhelper' }), el('div', { className: 'small text-muted', text: 'another user\'s action; matched by time' })]);
    return el('td', null, [
      el('a', { href: m.dashboardUrl, title: m.note, text: (m.proposer || '?') + ' → ' + (m.approver || '?') }),
      el('div', { className: 'small text-muted', text: 'matched by time, not certain' })
    ]);
  }

  function render(resp, v) {
    var body = $('t-body');
    D().clear(body);
    var rows = resp.tasks || [];
    rows.forEach(function (t) {
      var open = !!t.id && t.id.toLowerCase() === v.task;
      var toggle = function () { if (t.id) openTask(open ? null : t.id.toLowerCase()); };
      body.appendChild(el('tr', { className: 'clickable' + (open ? ' table-active' : ''), tabindex: '0', 'aria-expanded': open ? 'true' : 'false', title: 'Show the target hosts of this task',
        onclick: function (e) { if (e.target.closest && e.target.closest('a')) return; toggle(); }, onkeydown: function (e) { if (e.key === 'Enter') toggle(); } }, [
        el('td', null, [el('span', { text: t.name || '—' }), t.specifics && t.specifics.isolate === true ? el('span', { className: 'small text-muted ms-1', text: '(isolate)' }) : null]),
        el('td', { text: t.owner || '—', className: t.ownerIsServiceAccount ? 'fst-italic' : null }),
        el('td', { title: t.typeLabelSource !== 'verified' ? 'Type code not captured yet; the name in brackets comes from the task name' : 'Type code ' + t.typeCode },
          [document.createTextNode(t.type || '—'), t.typeLabelSource !== 'verified' && t.typeFromName ? el('span', { className: 'small text-muted ms-1', text: '(' + t.typeFromName + ', from the name)' }) : null]),
        statusCell(t),
        el('td', { className: 'text-nowrap', title: t.startDate ? t.startDate + ' (console time, zone not stated by the console)' : '', text: t.startDate ? consoleDate(t.startDate) : '—' }),
        matchCell(t)
      ]));
      if (open) body.appendChild(el('tr', { className: 't-detail' }, [el('td', { colSpan: 6, id: 't-detail-cell' }, [el('div', { className: 't-slot' }, [state.detailNode || el('div', { className: 'small text-muted', text: 'Loading the target hosts…' })])])]));
    });
    if (v.task && !rows.some(function (t) { return t.id && t.id.toLowerCase() === v.task; })) {
      // Opened by link, the task is outside the period or the filters: its hosts above the list
      body.insertBefore(el('tr', { className: 't-detail' }, [el('td', { colSpan: 6, id: 't-detail-cell' }, [
        el('div', { className: 'small text-muted mb-1', text: 'Task ' + v.task + ' (not in the list with these filters / this period)' }),
        el('div', { className: 't-slot' }, [state.detailNode || el('div', { className: 'small text-muted', text: 'Loading the target hosts…' })])])]), body.firstChild);
    }
    state.anyPending = !!resp.anyPending;
    var filtered = !!(v.status || v.type || v.owner);
    $('t-empty').hidden = rows.length > 0;
    $('t-empty').textContent = filtered ? 'No task matches these filters.' : 'No console tasks started in this period.';
    $('t-count').textContent = rows.length ? rows.length + ' task' + (rows.length === 1 ? '' : 's') + (resp.read !== rows.length ? ' of ' + resp.read + ' in the period' : '') + (state.anyPending ? ' · refreshing every 30 s while a task is pending' : '') : '';
    var notes = resp.notes || {};
    $('t-note').textContent = [notes.target, notes.match, notes.times].filter(Boolean).join(' ');
    var warn = [];
    var scan = resp.scan || {};
    if (scan.complete === false) warn.push('The list may be incomplete: ' + ((scan.problems || []).join('; ') || 'not every page was read') + '.');
    if (resp.matchingProblem) warn.push(resp.matchingProblem + '.');
    $('t-warn').hidden = !warn.length;
    $('t-warn').textContent = warn.join(' ');
    var link = $('t-console');
    if (resp.consoleUrl) { link.href = resp.consoleUrl; link.hidden = false; } else link.hidden = true;
    $('t-updated').textContent = scan.readAt ? 'Read ' + D().relTime(scan.readAt) : '';
    toInputs(v);
  }

  // ---------------------------------------------------------------- one task: its target hosts (Tasks.readSubTasks)

  /** Open (id) or close (null) a task: the path follows (/dashboard/tasks/<id>), the filters stay. */
  function openTask(id) {
    var v = readUrl();
    v.task = id;
    state.detailNode = null;
    state.detailFor = null;
    go(v, 'push');
    load();
  }

  function loadDetail(id, bg) {
    var seq = ++state.dseq;
    var v = readUrl();
    return D().api('tasks/' + id + (v.days && v.days !== '7' ? '?days=' + v.days : '')).then(function (resp) {
      if (seq !== state.dseq) return;
      state.detailFor = id;
      state.detailNode = detailTable(resp || {});
      paintDetail();
      if ((resp.subtasks || []).some(function (s) { return s.status === 'pending' || s.status === 'in_progress'; })) state.anyPending = true;
    }).catch(function (e) {
      if (seq !== state.dseq) return;
      if (bg && bg.quiet(e)) return;
      if (sessionEnded(e)) return;
      console.error('[tasks] task ' + id + ' failed:', e);
      state.detailNode = el('div', { className: 'text-danger small', text: 'Could not load the target hosts: ' + errorText(e) });
      paintDetail();
    });
  }

  function paintDetail() {
    var cell = $('t-detail-cell');
    var slot = cell && cell.querySelector('.t-slot');
    if (!slot || !state.detailNode) return;
    D().clear(slot);
    slot.appendChild(state.detailNode);
  }

  function detailTable(resp) {
    var subs = resp.subtasks || [];
    if (!subs.length) return el('div', { className: 'small text-muted', text: 'The console lists no target host for this task.' });
    var tbody = el('tbody');
    subs.forEach(function (s) {
      tbody.appendChild(el('tr', null, [
        el('td', null, [
          s.host ? el('span', { text: s.host }) : el('span', { className: 'text-muted', text: '—' }),
          s.hostConsoleUrl ? el('a', { className: 'ms-2 small', href: s.hostConsoleUrl, target: '_blank', rel: 'noopener noreferrer', title: 'The host in the console' }, [el('i', { className: 'lu lu-external-link', 'aria-hidden': 'true' })]) : null,
          s.moreTargets ? el('span', { className: 'small text-muted ms-1', text: '+' + s.moreTargets + ' more' }) : null
        ]),
        el('td', { className: 'text-nowrap' }, [D().badge(STATUS_TONE[s.status] || 'secondary', s.statusText || s.status)]),
        el('td', { className: s.error || s.errorCode ? 'text-danger small' : 'text-muted small', text: s.error || (s.errorCode ? 'error code ' + s.errorCode : '—') }),
        el('td', { className: 'text-nowrap small', title: s.startDate ? s.startDate + ' (console time)' : '', text: s.startDate ? consoleDate(s.startDate) : '—' })
      ]));
    });
    return el('div', { className: 'ps-3' }, [
      el('div', { className: 'small fw-semibold mb-1', text: 'Target hosts (' + subs.length + (resp.complete === false ? ', not all read' : '') + ')' }),
      el('table', { className: 'table table-sm mb-1' }, [
        el('thead', null, [el('tr', null, ['Computer name', 'Status', 'Error', 'Started (console time)'].map(function (h) { return el('th', { text: h }); }))]),
        tbody
      ])
    ]);
  }

  function ensurePoller() {
    if (state.poller || !window.EdrRefresh) return;
    state.poller = window.EdrRefresh.poller({
      name: 'tasks',
      intervalMs: REFRESH_MS,
      // Auto-refresh only while a task is pending or in progress (refresh.js skips hidden tabs)
      enabled: function () { return state.active && state.anyPending; },
      run: function (bg) { return load(bg); },
      hint: function () { return $('t-updated'); },
      showError: function (msg) { showError(msg); },
      api: function (p) { return D().api(p); }
    });
  }

  // ---------------------------------------------------------------- entry points (app.js)

  function route() {
    if (!D()) return;
    build();
    state.active = true;
    document.title = 'Console tasks · BitDefender Helper tool';
    toInputs(readUrl());
    load();
    ensurePoller();
  }

  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && state.active) load();
  });

  window.EdrTasks = {
    route: route,
    hide: function () { state.active = false; clearTimeout(state.typing); },
    reload: function () { return state.active ? load() : Promise.resolve(); },
    // pure helpers, for the tests
    _readUrl: readUrl,
    _listQs: listQs,
    _consoleDate: consoleDate
  };
})();
