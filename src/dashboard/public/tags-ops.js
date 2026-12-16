/* global document, window, console, history, URLSearchParams */
/* Tag operations (admins): the list (/dashboard/tags/operations?page=N) and one operation
 * (/dashboard/tags/operations/<id>?result=failed&page=N): state, progress, the current batch, the canary, cancel, the
 * safety stop with the host that caused it (expected vs observed tags), per-host results, the CSV report and Revert.
 * While an operation is in progress the view on screen is refreshed every 3 s through the shared background refresh
 * policy (refresh.js: nothing while the tab is hidden or signed out, a missed answer keeps what is shown and is retried
 * quietly with a "Reconnecting…" hint, an outage is only shown after ~30 s); the polling stops once it is finished.
 * A reload of its URL shows it again. Data: /dashboard/api/tags/operations…
 * (src/tags/routes.ts). Built into #tags-ops by tags.js's router; text via textContent only. */
(function () {
  'use strict';

  // ---------- URL state + labels (pure; tests/dashboard/tags-editor.test.ts evaluates this block) ----------
  var RESULTS = ['pending', 'ok', 'skipped', 'mismatch', 'failed'];
  var ACTIVE = ['queued', 'running', 'verifying'];
  var STATE_LABELS = {
    queued: 'Queued', running: 'Writing', verifying: 'Verifying', done: 'Done', stopped: 'Stopped (safety)', cancelled: 'Cancelled',
    failed: 'Failed', 'preview-expired': 'Preview expired'
  };
  var KIND_LABELS = { add: 'Add tags', remove: 'Remove tags', mixed: 'Add and remove tags', revert: 'Revert', rename: 'Tag edited', delete: 'Tag deleted' };
  var STOP_LABELS = {
    canary_mismatch: 'Console result differs from expected on the first host',
    mismatch: 'Console result differs from expected',
    canary_timeout: 'The first host did not show the change in time',
    verify_timeout: 'The change did not show on the console in time',
    tag_changed: 'A tag changed on the console during the operation',
    new_tag_unresolved: 'The new tag could not be found after its creation',
    restart_unverified: 'The service restarted before a batch was verified',
    console_write_failed: 'The console refused or failed a write',
    console_read_failed: 'The console could not be read',
    tag_limit_reached: 'The tag limit was reached',
    tag_name_taken: 'A tag with that name exists already',
    guard_refused: 'The payload guard refused the write',
    internal_error: 'Internal error',
    cancelled: 'Cancelled'
  };

  function isActive(op) { return !!op && ACTIVE.indexOf(op.state) >= 0; }

  function parseOpQuery(search) {
    var p = new URLSearchParams(search || '');
    var result = String(p.get('result') || '').toLowerCase();
    var page = parseInt(p.get('page'), 10);
    return { result: RESULTS.indexOf(result) >= 0 ? result : '', page: page >= 1 && page <= 100000 ? page : 1 };
  }

  function opQueryString(v) {
    var out = new URLSearchParams();
    if (v.result) out.set('result', v.result);
    if (v.page > 1) out.set('page', String(v.page));
    var s = out.toString();
    return s ? '?' + s : '';
  }

  /** Hosts done (any final result) out of all, as a 0..1 fraction. */
  function progressOf(op) {
    var c = (op && op.counts) || {};
    var done = (c.ok || 0) + (c.skipped || 0) + (c.mismatch || 0) + (c.failed || 0);
    return c.hosts ? Math.min(1, done / c.hosts) : 0;
  }

  /** The tag ids an expected / observed pair disagrees on: { missing: in expected only, extra: in observed only }. */
  function tagDiff(expected, observed) {
    var key = function (t) { return t.id || t.name; };
    var e = (expected || []).map(key);
    var o = (observed || []).map(key);
    return { missing: e.filter(function (k) { return o.indexOf(k) < 0; }), extra: o.filter(function (k) { return e.indexOf(k) < 0; }) };
  }
  // ---------- end URL state ----------

  var state = { route: null, view: { result: '', page: 1 }, poller: null, seq: 0, hostSeq: 0, op: null, enabled: false, hostsStale: false };
  /** Refresh cadence of a running operation (and of the list while one runs). */
  var POLL_MS = 3000;

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }
  function api(path, opts) { return D().api('tags/' + path, opts); }
  function E() { return window.EdrTagEditor; }

  function stopPolling() { if (state.poller) window.EdrRefresh.drop(state.poller); state.poller = null; }

  /**
   * Keep the view on screen refreshed in the background (refresh.js) while something runs: one poller per view,
   * run(bg) reloads it. A user load that just answered pushes the next background refresh a full interval away.
   */
  function follow(route, run, hint) {
    if (state.poller) { state.poller.later(); return state.poller; }
    var op = route.page === 'op';
    state.poller = window.EdrRefresh.poller({
      name: op ? 'tag operation' : 'tag operations', intervalMs: POLL_MS,
      api: op ? '/dashboard/api/tags/operations/:id' : '/dashboard/api/tags/operations',
      enabled: function () { return state.route === route; },
      run: run, hint: hint, showError: showError
    });
    return state.poller;
  }

  function box() { return $('tags-ops'); }

  function header(title, back) {
    var el = D().el;
    return el('div', { className: 'd-flex align-items-center mb-3 gap-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-history me-2', 'aria-hidden': 'true' }), title]),
      back ? el('a', { href: back.href, className: 'small' }, [el('i', { className: 'lu lu-chevron-left', 'aria-hidden': 'true' }), back.label]) : null
    ]);
  }

  function showError(msg) {
    var b = $('ops-error');
    if (!b) return;
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  function stateBadge(op) {
    var el = D().el;
    var cls = op.state === 'done' ? 'badge-muted-success' : op.state === 'stopped' || op.state === 'failed' ? 'badge-muted-danger'
      : isActive(op) ? 'badge-muted-info' : 'badge-muted-neutral';
    return el('span', { className: 'badge ' + cls + ' ops-state', text: (STATE_LABELS[op.state] || op.state) + (op.cancelRequested && isActive(op) ? ' · cancel requested' : '') });
  }

  function tagsOf(op) {
    var p = op.parameters || {};
    var out = [];
    (p.add || []).forEach(function (t) { out.push({ t: t, a: 'add' }); });
    (p.addNew || []).forEach(function (n) { if (!(p.add || []).some(function (t) { return n.id && t.id === n.id; })) out.push({ t: { id: n.id, name: n.name, type: 0, new: !n.id }, a: 'add' }); });
    (p.remove || []).forEach(function (t) { out.push({ t: t, a: op.kind === 'rename' || op.kind === 'delete' ? '' : 'remove' }); });
    return out;
  }

  function tagSummary(op) {
    var el = D().el;
    var wrap = el('span', { className: 'tag-chips tag-chips-wrap' });
    tagsOf(op).forEach(function (x) {
      wrap.appendChild(el('span', { className: 'ops-tagpair' }, [
        x.a ? el('span', { className: 'te-act te-' + x.a, text: x.a === 'add' ? '+' : '−', title: x.a }) : null, E().tagChip(x.t)
      ]));
    });
    return wrap;
  }

  // ---------- list ----------
  function showList() {
    var d = D();
    var el = d.el;
    var b = box();
    d.clear(b);
    b.appendChild(header('Tag operations', { href: '/dashboard/tags', label: 'Tags' }));
    b.appendChild(el('div', { id: 'ops-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    b.appendChild(el('div', { className: 'card' }, [el('div', { className: 'card-body' }, [
      el('div', { className: 'table-responsive' }, [el('table', { className: 'table table-hover table-sm edr-table ops-table mb-0' }, [
        el('thead', null, [el('tr', null, ['Started', 'What', 'Tags', 'State', 'By', 'Hosts', 'OK', 'Skipped', 'Mismatch', 'Failed'].map(function (h, i) { return el('th', { text: h, className: i >= 5 ? 'num' : '' }); }))]),
        el('tbody', { id: 'ops-body' })
      ])]),
      el('div', { id: 'ops-empty', className: 'edr-empty', hidden: true, text: 'No tag operations yet. Pick hosts on the Hosts page, then Edit tags.' }),
      el('div', { className: 'd-flex align-items-center justify-content-end gap-3 mt-3' }, [
        el('span', { id: 'ops-pageinfo', className: 'small text-muted' }),
        el('span', { className: 'pagination pagination-sm mb-0' }, [
          el('span', { className: 'page-item' }, [el('button', { type: 'button', id: 'ops-prev', className: 'page-link', onclick: function () { go(state.view.page - 1); } }, ['Prev'])]),
          el('span', { className: 'page-item' }, [el('button', { type: 'button', id: 'ops-next', className: 'page-link', onclick: function () { go(state.view.page + 1); } }, ['Next'])])
        ])
      ])
    ])]));
    loadList();
  }

  function go(page) {
    state.view.page = Math.max(1, page);
    history.pushState(null, '', window.location.pathname + opQueryString(state.view));
    window.dispatchEvent(new window.Event('edr:navchange'));
    if (state.route.page === 'ops') loadList(); else loadHosts();
  }

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function loadList(bg) {
    var seq = ++state.seq;
    var route = state.route;
    var listPoll = function () { return follow(route, function (t) { return loadList(t); }, function () { return $('ops-pageinfo'); }); };
    return api('operations?page=' + state.view.page + '&per_page=25').then(function (r) {
      if (seq !== state.seq) return;
      showError('');
      var d = D();
      var el = d.el;
      var tb = $('ops-body');
      d.clear(tb);
      var rows = r.data || [];
      var anyActive = false;
      rows.forEach(function (op) {
        if (isActive(op)) anyActive = true;
        var href = '/dashboard/tags/operations/' + op.id;
        var c = op.counts || {};
        var tr = el('tr', { tabindex: '0', 'aria-label': (KIND_LABELS[op.kind] || op.kind) + ', ' + (STATE_LABELS[op.state] || op.state) + ': open',
          onclick: function () { d.navigate(href); },
          onkeydown: function (e) { if (e.target === tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); d.navigate(href); } } }, [
          el('td', { className: 'date', text: d.fmtDate(op.startedAt || op.createdAt), title: op.createdAt }),
          el('td', null, [el('a', { href: href, text: KIND_LABELS[op.kind] || op.kind, onclick: function (e) { e.stopPropagation(); } })]),
          el('td', null, [tagSummary(op)]),
          el('td', null, [stateBadge(op), (op.warnings || []).length ? el('i', { className: 'lu lu-triangle-alert ops-warn ms-1', title: op.warnings.map(function (w) { return w.message || w.code; }).join('\n'), 'aria-label': op.warnings.length + ' warning(s)' }) : null]),
          el('td', { text: op.requestedBy || '' }),
          el('td', { className: 'num', text: fmtN(c.hosts) }),
          el('td', { className: 'num', text: fmtN(c.ok) }),
          el('td', { className: 'num', text: fmtN(c.skipped) }),
          el('td', { className: 'num' + (c.mismatch ? ' text-danger' : ''), text: fmtN(c.mismatch) }),
          el('td', { className: 'num' + (c.failed ? ' text-danger' : ''), text: fmtN(c.failed) })
        ]);
        tb.appendChild(tr);
      });
      $('ops-empty').hidden = rows.length > 0;
      var meta = r.meta || {};
      var pages = Math.max(1, meta.total_pages || 1);
      $('ops-pageinfo').textContent = pages > 1 ? 'Page ' + state.view.page + ' of ' + pages + ' · ' + fmtN(meta.total) + ' operations' : fmtN(meta.total) + (meta.total === 1 ? ' operation' : ' operations');
      $('ops-prev').disabled = state.view.page <= 1;
      $('ops-next').disabled = state.view.page >= pages;
      $('ops-prev').closest('.pagination').hidden = pages <= 1;
      // Refreshed while an operation runs; nothing to follow once all are finished
      if (anyActive) listPoll(); else stopPolling();
      if (state.poller) state.poller.ok(); // an answer: an outage is over, the data shown is this fresh
    }).catch(function (e) {
      if (seq !== state.seq || sessionEnded(e)) return;
      var shown = $('ops-body') && $('ops-body').children.length > 0;
      if (!shown) listPoll(); // nothing on screen yet: keep asking
      if (state.poller && state.poller.quiet(e, bg)) return; // no answer during a background refresh: the list stays, retried quietly
      console.error('[tags] could not load the tag operations:', e);
      showError('Could not load the tag operations: ' + E().errText(e) + (state.poller ? ' (retrying)' : ''));
    });
  }

  // ---------- one operation ----------
  function showOp(id) {
    var d = D();
    var el = d.el;
    var b = box();
    d.clear(b);
    b.appendChild(header('Tag operation', { href: '/dashboard/tags/operations', label: 'All operations' }));
    b.appendChild(el('div', { id: 'ops-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    b.appendChild(el('div', { id: 'op-head', className: 'card mb-3' }));
    b.appendChild(el('div', { className: 'card' }, [el('div', { className: 'card-body' }, [
      el('div', { className: 'ops-tabs mb-2', id: 'op-tabs', role: 'tablist', 'aria-label': 'Hosts by result' }),
      el('div', { className: 'table-responsive' }, [el('table', { className: 'table table-sm edr-table op-hosts mb-0' }, [
        el('thead', null, [el('tr', null, ['Host', 'Batch', 'Result', 'Before', 'Expected', 'Observed', 'Verified'].map(function (h) { return el('th', { text: h, className: h === 'Batch' ? 'num' : '' }); }))]),
        el('tbody', { id: 'op-hosts' })
      ])]),
      el('div', { className: 'd-flex align-items-center justify-content-end gap-3 mt-3' }, [
        el('span', { id: 'ops-pageinfo', className: 'small text-muted' }),
        el('span', { className: 'pagination pagination-sm mb-0' }, [
          el('span', { className: 'page-item' }, [el('button', { type: 'button', id: 'ops-prev', className: 'page-link', onclick: function () { go(state.view.page - 1); } }, ['Prev'])]),
          el('span', { className: 'page-item' }, [el('button', { type: 'button', id: 'ops-next', className: 'page-link', onclick: function () { go(state.view.page + 1); } }, ['Next'])])
        ])
      ])
    ])]));
    loadOp(id, true);
  }

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function loadOp(id, withHosts, bg) {
    var seq = ++state.seq;
    var route = state.route;
    var opPoll = function () { return follow(route, function (t) { return loadOp(id, false, t); }, function () { return $('op-state'); }); };
    return api('operations/' + encodeURIComponent(id)).then(function (r) {
      if (seq !== state.seq) return;
      showError('');
      var prev = state.op;
      state.op = r.operation;
      renderHead(state.op);
      renderTabs(state.op);
      // Refreshed every 3 s while it runs; finished: no more polling once the view is complete (its last host read
      // included, so a host read without an answer is still retried quietly)
      var active = isActive(state.op);
      if (active) opPoll();
      var settle = function () {
        if (!active) stopPolling();
        else if (state.poller) state.poller.ok(); // an answer: an outage is over, the data shown is this fresh
      };
      // hosts: on open, whenever the counts moved, and after a host read that got no answer
      if (withHosts || state.hostsStale || !prev || JSON.stringify(prev.counts) !== JSON.stringify(state.op.counts)) {
        var hosts = function () { return loadHosts(bg).then(function (ok) { if (ok) settle(); }); };
        return bg ? bg.calls(hosts) : hosts();
      }
      settle();
    }).catch(function (e) {
      if (seq !== state.seq || sessionEnded(e)) return;
      if (e.status === 404) { stopPolling(); console.error('[tags] could not load tag operation ' + id + ':', e); showError('No such tag operation.'); return; }
      if (!state.op) opPoll(); // nothing on screen yet: keep asking
      if (state.poller && state.poller.quiet(e, bg)) return; // no answer during a background refresh: what is shown stays, retried quietly
      console.error('[tags] could not load tag operation ' + id + ':', e);
      showError('Could not load the operation: ' + E().errText(e) + (state.poller ? ' (retrying)' : ''));
    });
  }

  /** Operation warnings (e.g. a new tag whose description could not be set): amber, with the server's text. */
  function warningsBox(op) {
    var el = D().el;
    var list = Array.isArray(op.warnings) ? op.warnings : [];
    if (!list.length) return null;
    return el('div', { className: 'alert alert-warning py-2 small mt-2 mb-0 op-warnings', role: 'status' }, [
      el('strong', { text: list.length === 1 ? 'Warning: ' : list.length + ' warnings: ' }),
      el('ul', { className: 'mb-0 ps-3' }, list.map(function (w) {
        return el('li', { text: (w.message || w.code || 'warning') + (w.at ? ' (' + D().relTime(w.at) + ')' : ''), title: w.code || '' });
      }))
    ]);
  }

  function renderHead(op) {
    var d = D();
    var el = d.el;
    var head = $('op-head');
    d.clear(head);
    var c = op.counts || {};
    var pct = Math.round(progressOf(op) * 100);
    var bar = el('span', { className: 'ops-progress-fill' + (op.state === 'stopped' || op.state === 'failed' ? ' is-bad' : '') });
    bar.style.setProperty('--pct', pct + '%');
    var sel = (op.parameters && op.parameters.selection) || {};
    var actions = [];
    if (state.enabled && isActive(op) && !op.cancelRequested) {
      actions.push(el('button', { type: 'button', className: 'btn btn-sm btn-outline-danger', id: 'op-cancel', onclick: function () { cancel(op); } },
        [el('i', { className: 'lu lu-ban me-1', 'aria-hidden': 'true' }), 'Cancel']));
    }
    if (op.kind !== 'rename' && op.kind !== 'delete') {
      actions.push(el('a', { className: 'btn btn-sm btn-outline-secondary', href: '/dashboard/api/tags/operations/' + encodeURIComponent(op.id) + '/report.csv', download: 'tag-operation-' + op.id + '.csv' },
        [el('i', { className: 'lu lu-download me-1', 'aria-hidden': 'true' }), 'CSV report']));
    }
    if (state.enabled && !isActive(op) && op.kind !== 'rename' && op.kind !== 'delete' && ((c.ok || 0) > 0)) {
      actions.push(el('button', { type: 'button', className: 'btn btn-sm btn-outline-secondary', onclick: function () { E().openRevert(op.id); } },
        [el('i', { className: 'lu lu-undo-2 me-1', 'aria-hidden': 'true' }), 'Revert…']));
    }
    var body = el('div', { className: 'card-body' }, [
      el('div', { className: 'op-title' }, [
        el('strong', { className: 'me-2', text: KIND_LABELS[op.kind] || op.kind }), headBadge(op),
        el('span', { className: 'small text-muted ms-2', text: 'by ' + (op.requestedBy || '?') + ' · ' + d.fmtDate(op.createdAt) + (op.parameters && op.parameters.revertOf ? ' · reverts an earlier operation' : '') }),
        el('span', { className: 'op-actions ms-auto' }, actions)
      ]),
      el('div', { className: 'mt-2' }, [tagSummary(op)]),
      el('p', { className: 'small text-muted mt-2 mb-2', text: fmtN(c.hosts) + ' host(s)' + (sel.type === 'filter' ? ' matching a Hosts filter' : sel.type === 'revert' ? ' of the reverted operation' : '') + ' · batches of ' + ((op.batches && op.batches.size) || '?')
        + ' · ' + ((op.batches && op.batches.done) || 0) + ' batch(es) done' + (op.canaryVerified ? ' · first host verified' : isActive(op) ? ' · first host not verified yet' : '') }),
      el('div', { className: 'ops-progress', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct), 'aria-label': 'Hosts done' }, [bar]),
      el('div', { className: 'ops-counts' }, [
        count('pending', c.pending), count('ok', c.ok), count('skipped', c.skipped), count('mismatch', c.mismatch, 'is-bad'), count('failed', c.failed, 'is-bad')
      ])
    ]);
    if (op.waitingForSession) body.appendChild(el('div', { className: 'alert alert-warning py-2 small mt-2 mb-0', text: 'Waiting for a console session: the operation goes on after the next login of the service (it never logs in itself).' }));
    if (op.nextTryAt && isActive(op)) body.appendChild(el('div', { className: 'alert alert-warning py-2 small mt-2 mb-0', text: 'The console could not be read: next try ' + d.relTime(op.nextTryAt) + '.' }));
    if (op.state === 'stopped' || op.state === 'failed' || (op.stopReason && op.stopReason !== 'cancelled')) body.appendChild(stopBox(op));
    var warn = warningsBox(op);
    if (warn) body.appendChild(warn);
    if (op.state === 'cancelled') body.appendChild(el('div', { className: 'alert alert-secondary py-2 small mt-2 mb-0', text: 'Cancelled: hosts written before the cancel keep their change (see OK); nothing after it was written.' }));
    if (op.policyNotice && op.kind !== 'rename' && op.kind !== 'delete') body.appendChild(el('p', { className: 'small text-muted mt-2 mb-0' }, [el('i', { className: 'lu lu-triangle-alert me-1', 'aria-hidden': 'true' }), 'Console policy assignment rules can match on tags: this change can change which policy these hosts get.']));
    head.appendChild(body);
  }

  /** The state badge of the operation page: refresh.js puts its "Reconnecting…" hint right after it. */
  function headBadge(op) {
    var b = stateBadge(op);
    b.id = 'op-state';
    return b;
  }

  function count(result, n, cls) {
    var el = D().el;
    return el('button', { type: 'button', className: 'ops-count ' + (n && cls ? cls : '') + (state.view.result === result ? ' is-on' : ''),
      onclick: function () { state.view.result = state.view.result === result ? '' : result; state.view.page = 1; writeUrl(); renderTabs(state.op); loadHosts(); } },
    [el('span', { className: 'ops-count-v', text: fmtN(n) }), el('span', { className: 'ops-count-l', text: result })]);
  }

  /** Why it stopped and, for a read-back difference, the host with what was expected and what the console showed. */
  function stopBox(op) {
    var d = D();
    var el = d.el;
    var label = STOP_LABELS[op.stopReason] || 'Stopped';
    var box2 = el('div', { className: 'alert alert-danger py-2 small mt-2 mb-0 op-stop', role: 'alert' }, [
      el('strong', { text: label + '. ' }),
      op.stopMessage ? el('span', { text: op.stopMessage + ' ' }) : null,
      op.state === 'stopped' ? el('span', { text: 'Nothing after it was written.' }) : null
    ]);
    var det = op.stopDetail;
    if (det) {
      var diff = tagDiff(det.expected, det.observed);
      var mark = function (keys, cls) { return function (t) { return keys.indexOf(t.id || t.name) >= 0 ? cls : ''; }; };
      box2.appendChild(el('dl', { className: 'op-stop-detail mt-2 mb-0' }, [
        el('dt', { text: 'Host' }), el('dd', { text: det.name || det.protectedEntityId }),
        el('dt', { text: 'Expected' }), el('dd', null, [E().chipList(det.expected, mark(diff.missing, 'tag-missing'))]),
        el('dt', { text: 'Observed' }), el('dd', null, [E().chipList(det.observed, mark(diff.extra, 'tag-extra'))])
      ]));
    }
    return box2;
  }

  function renderTabs(op) {
    var d = D();
    var el = d.el;
    var tabs = $('op-tabs');
    if (!tabs) return;
    d.clear(tabs);
    var c = (op && op.counts) || {};
    [''].concat(RESULTS).forEach(function (r) {
      var on = state.view.result === r;
      tabs.appendChild(el('button', { type: 'button', role: 'tab', 'aria-selected': on ? 'true' : 'false', className: 'btn btn-sm ' + (on ? 'btn-edr' : 'btn-outline-secondary'),
        onclick: function () { state.view.result = r; state.view.page = 1; writeUrl(); renderTabs(state.op); loadHosts(); } },
      [(r || 'all') + (r ? ' (' + fmtN(c[r]) + ')' : ' (' + fmtN(c.hosts) + ')')]));
    });
  }

  function writeUrl() {
    var url = window.location.pathname + opQueryString(state.view);
    if (url === window.location.pathname + window.location.search) return;
    history.replaceState(history.state, '', url);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  /** bg: the background refresh's token when a background refresh of the operation reloads its hosts. */
  function loadHosts(bg) {
    var op = state.op;
    if (!op) return Promise.resolve(false);
    var hseq = ++state.hostSeq; // a newer host read (another page / result filter, a refresh) wins
    var q = 'page=' + state.view.page + '&per_page=50' + (state.view.result ? '&result=' + state.view.result : '');
    return api('operations/' + encodeURIComponent(op.id) + '/hosts?' + q).then(function (r) {
      if (hseq !== state.hostSeq || !state.op || state.op.id !== op.id) return false;
      state.hostsStale = false;
      var d = D();
      var el = d.el;
      var tb = $('op-hosts');
      if (!tb) return false;
      d.clear(tb);
      (r.data || []).forEach(function (h) {
        var diff = h.observed ? tagDiff(h.expected, h.observed) : { missing: [], extra: [] };
        var addKeys = (h.adds || []).map(function (t) { return t.id || t.name; });
        var rmKeys = (h.removes || []).map(function (t) { return t.id || t.name; });
        tb.appendChild(el('tr', { className: 'op-r-' + h.result }, [
          el('td', null, [el('span', { className: 'cell-trunc', text: h.name || h.protectedEntityId, title: h.protectedEntityId })]),
          el('td', { className: 'num', text: h.batch === null || h.batch === undefined ? '' : String(h.batch + 1) }),
          el('td', null, [el('span', { className: 'op-result op-result-' + h.result, text: h.result }),
            h.skipReason ? el('span', { className: 'small text-muted ms-1', text: E().skipLabel(h.skipReason) }) : null,
            h.errorClass ? el('span', { className: 'small text-danger ms-1', text: h.errorClass }) : null]),
          el('td', null, [h.before ? E().chipList(h.before, function (t) { return rmKeys.indexOf(t.id || t.name) >= 0 ? 'tag-removed' : ''; }) : el('span', { className: 'text-muted', text: 'not read yet' })]),
          el('td', null, [h.expected ? E().chipList(h.expected, function (t) { return diff.missing.indexOf(t.id || t.name) >= 0 ? 'tag-missing' : addKeys.indexOf(t.id || t.name) >= 0 ? 'tag-added' : ''; }) : el('span', { className: 'text-muted', text: '—' })]),
          el('td', null, [h.observed ? E().chipList(h.observed, function (t) { return diff.extra.indexOf(t.id || t.name) >= 0 ? 'tag-extra' : ''; }) : el('span', { className: 'text-muted', text: '—' })]),
          el('td', { className: 'date', text: h.verifiedAt ? d.relTime(h.verifiedAt) : '', title: h.verifiedAt || '' })
        ]));
      });
      if (!(r.data || []).length) tb.appendChild(el('tr', null, [el('td', { colspan: '7', className: 'text-muted small', text: 'No hosts with this result.' })]));
      var meta = r.meta || {};
      var pages = Math.max(1, meta.total_pages || 1);
      $('ops-pageinfo').textContent = pages > 1 ? 'Page ' + state.view.page + ' of ' + pages + ' · ' + fmtN(meta.total) + ' hosts' : fmtN(meta.total) + (meta.total === 1 ? ' host' : ' hosts');
      $('ops-prev').disabled = state.view.page <= 1;
      $('ops-next').disabled = state.view.page >= pages;
      $('ops-prev').closest('.pagination').hidden = pages <= 1;
      return true;
    }).catch(function (e) {
      if (hseq !== state.hostSeq || sessionEnded(e)) return false;
      state.hostsStale = true; // the next refresh reads them again
      if (bg && state.poller && state.poller.quiet(e, bg)) return false; // no answer during a background refresh: the table stays, retried quietly
      console.error('[tags] could not load the hosts of the operation:', e);
      showError('Could not load the hosts of the operation: ' + E().errText(e));
      return false;
    });
  }

  function cancel(op) {
    var btn = $('op-cancel');
    if (btn) btn.disabled = true;
    api('operations/' + encodeURIComponent(op.id) + '/cancel', { method: 'POST', body: {} }).then(function () {
      loadOp(op.id, true);
    }).catch(function (e) {
      if (btn) btn.disabled = false;
      if (sessionEnded(e)) return;
      console.error('[tags] cancel failed:', e);
      showError('Cancel failed: ' + E().errText(e));
      loadOp(op.id, true);
    });
  }

  window.addEventListener('edr:session', function (e) {
    if (!(e.detail && e.detail.signedIn) || !state.route) return;
    if (state.route.page === 'op') loadOp(state.route.id, true);
    else if (state.route.page === 'ops') loadList();
  });

  window.EdrTagOps = {
    show: function (route) {
      state.route = route;
      stopPolling(); // one poller per view: a new view starts its own
      state.view = parseOpQuery(window.location.search);
      state.op = null;
      state.hostsStale = false;
      if (!window.EdrTagEditor) { console.error('[tags] tags-editor.js is not loaded'); return; }
      window.EdrTagEditor.status(true).then(function (s) {
        if (!state.route || state.route !== route) return;
        if (!s || !s.isAdmin) {
          var d = D();
          d.clear(box());
          box().appendChild(header('Tag operations', { href: '/dashboard/tags', label: 'Tags' }));
          box().appendChild(d.el('div', { className: 'edr-empty', text: 'Tag operations are shown to dashboard admins only.' }));
          return;
        }
        state.enabled = !!s.enabled;
        if (route.page === 'op') showOp(route.id); else showList();
      });
    },
    hide: function () { stopPolling(); state.route = null; state.seq++; }
  };
})();
