/* global document, window, history, console, fetch, URLSearchParams */
/* MCP write actions (/dashboard/actions, /dashboard/actions/<id>): proposals an assistant made through the MCP
 * endpoint (an analyst note, an incident status / assignee change, ...), waiting for a person. The page shows EXACTLY the console request an
 * approval sends (model, method, data, the note text in full) and approves or rejects with a POST (header
 * X-Bdhelper-Confirm, the id repeated in the body). Opening the page never changes anything, and nothing approves
 * by itself. All text goes in via textContent. The list's status filter is in the query string, an opened action
 * in the path. app.js owns routing and exposes its helpers as window.EdrDashboard. */
(function () {
  'use strict';

  var BASE = '/dashboard/actions';
  var API = '/dashboard/api/actions';
  var STATUSES = ['pending', 'done', 'failed', 'unknown', 'rejected', 'expired', 'executing'];
  var TONE = { pending: 'warning', executing: 'info', done: 'success', failed: 'danger', unknown: 'danger', rejected: 'neutral', expired: 'secondary' };
  var LABEL = { pending: 'Waiting for approval', executing: 'Sending', done: 'Done', failed: 'Failed', unknown: 'Outcome unknown', rejected: 'Rejected', expired: 'Expired' };

  var state = { built: false, active: false, seq: 0, busy: false };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function el(tag, attrs, children) { return D().el(tag, attrs, children); }

  function readUrl() {
    var sp = new URLSearchParams(window.location.search);
    var status = sp.get('status') || '';
    if (STATUSES.indexOf(status) < 0) status = '';
    var m = /^\/dashboard\/actions\/([0-9a-f-]{36})\/?$/.exec(window.location.pathname);
    return { status: status, id: m ? m[1] : null, page: Math.max(parseInt(sp.get('page'), 10) || 1, 1) };
  }

  function go(u, mode) {
    if (window.location.pathname + window.location.search === u) return;
    if (mode === 'push') history.pushState(null, '', u); else history.replaceState(history.state, '', u);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function call(path, method, body) {
    var headers = { 'Accept': 'application/json' };
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; headers['X-Bdhelper-Confirm'] = '1'; }
    return fetch(API + path, { method: method || 'GET', headers: headers, credentials: 'same-origin', cache: 'no-store', body: body !== undefined ? JSON.stringify(body) : undefined })
      .then(function (resp) {
        return resp.text().then(function (t) {
          var data = null;
          try { data = t ? JSON.parse(t) : null; } catch { data = null; }
          if (!resp.ok) {
            var err = new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
            err.status = resp.status;
            err.code = data && data.error;
            if (!(resp.status === 404 && err.code === 'disabled')) console.warn('[actions] ' + (method || 'GET') + ' ' + API + path + ' failed: HTTP ' + resp.status + ': ' + err.message);
            throw err;
          }
          return data;
        });
      });
  }

  /** An error in the page's alert box; `off`: the feature is switched off on this server (a calm notice, not an error). */
  function showError(msg, off) {
    var b = $('ac-error');
    if (!msg) { b.hidden = true; return; }
    b.className = off ? 'alert alert-secondary py-2' : 'alert alert-danger py-2';
    b.setAttribute('role', off ? 'status' : 'alert');
    b.textContent = msg;
    b.hidden = false;
  }

  var OFF_TEXT = 'Assistant write actions are off on this server (MCP_WRITE_ACTIONS_ENABLED is not true): assistants cannot propose changes, so there is nothing to approve here.';

  /** Write actions are off: the notice alone (list, filters and any earlier detail hidden, nothing to click). */
  function showOff() {
    console.info('[actions] write actions are off on this server');
    $('ac-list').hidden = true;
    $('ac-detail').hidden = true;
    D().clear($('ac-detail'));
    showError(OFF_TEXT, true);
  }

  function badge(status) { return D().badge(TONE[status] || 'secondary', LABEL[status] || status); }

  function build() {
    if (state.built) return;
    state.built = true;
    var page = $('actions-page');
    var opt = function (v, t) { return el('option', { value: v, text: t }); };
    page.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-clipboard-check me-2', 'aria-hidden': 'true' }), 'Assistant actions']),
      el('span', { className: 'small text-muted ms-2', text: 'Changes an assistant proposed through MCP. Nothing is written to the console until you approve it here.' })
    ]));
    page.appendChild(el('div', { id: 'ac-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    page.appendChild(el('div', { id: 'ac-list', className: 'card' }, [el('div', { className: 'card-body' }, [
      el('div', { className: 'd-flex flex-wrap align-items-center gap-2 mb-2' }, [
        el('select', { id: 'ac-status', className: 'form-select form-select-sm w-auto', 'aria-label': 'Status', onchange: function () { go(BASE + listQs({ status: this.value, page: 1 }), 'push'); route(); } },
          [opt('', 'All states')].concat(STATUSES.map(function (s) { return opt(s, LABEL[s]); }))),
        el('span', { id: 'ac-scope', className: 'small text-muted' })
      ]),
      el('div', { className: 'table-responsive' }, [
        el('table', { className: 'table table-hover table-sm edr-table edr-selectable mb-0' }, [
          el('thead', null, [el('tr', null, ['Proposed', 'Action', 'Target', 'By', 'State', 'Expires'].map(function (h) { return el('th', { text: h }); }))]),
          el('tbody', { id: 'ac-body' })
        ])
      ]),
      el('div', { id: 'ac-empty', className: 'text-muted small py-3 text-center', hidden: true }),
      el('div', { className: 'd-flex align-items-center justify-content-between mt-2' }, [
        el('span', { id: 'ac-pageinfo', className: 'small text-muted' }),
        el('ul', { className: 'pagination pagination-sm mb-0' }, [
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'ac-prev', onclick: function () { pageBy(-1); } }, [el('i', { className: 'lu lu-chevron-left' }), ' Prev'])]),
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'ac-next', onclick: function () { pageBy(1); } }, ['Next ', el('i', { className: 'lu lu-chevron-right' })])])
        ])
      ])
    ])]));
    page.appendChild(el('div', { id: 'ac-detail', hidden: true }));
  }

  function listQs(v) {
    var sp = new URLSearchParams();
    if (v.status) sp.set('status', v.status);
    if (v.page > 1) sp.set('page', String(v.page));
    var s = sp.toString();
    return s ? '?' + s : '';
  }

  function pageBy(d) {
    var v = readUrl();
    go(BASE + listQs({ status: v.status, page: Math.max(v.page + d, 1) }), 'push');
    route();
  }

  function openAction(id) {
    go(BASE + '/' + id, 'push');
    route();
  }

  function renderList(out, v) {
    var body = $('ac-body');
    D().clear(body);
    $('ac-status').value = v.status;
    $('ac-scope').textContent = out.all ? 'Every user\'s proposals (administrator view).' : 'Your proposals.';
    (out.actions || []).forEach(function (a) {
      var tr = el('tr', { className: 'clickable', tabindex: '0', onclick: function () { openAction(a.id); }, onkeydown: function (e) { if (e.key === 'Enter') openAction(a.id); } }, [
        el('td', { title: a.createdAt, text: D().fmtDate(a.createdAt) }),
        el('td', { text: a.typeTitle }),
        el('td', { text: a.target && a.target.label }),
        el('td', { text: a.proposer && a.proposer.username }),
        el('td', null, [badge(a.status)]),
        el('td', { title: a.expiresAt, text: a.status === 'pending' ? D().relTime(a.expiresAt) : '' })
      ]);
      body.appendChild(tr);
    });
    var empty = !out.actions || out.actions.length === 0;
    $('ac-empty').hidden = !empty;
    $('ac-empty').textContent = v.status ? 'No actions in this state.' : 'No proposals yet. When an assistant proposes a change through MCP, it appears here.';
    var from = (out.page - 1) * out.perPage;
    $('ac-pageinfo').textContent = out.total ? (from + 1) + '–' + Math.min(from + out.perPage, out.total) + ' of ' + out.total : '';
    $('ac-prev').disabled = out.page <= 1;
    $('ac-next').disabled = from + out.perPage >= out.total;
  }

  function kv(dl, k, v) {
    dl.appendChild(el('dt', { className: 'col-sm-3', text: k }));
    dl.appendChild(el('dd', { className: 'col-sm-9' }, [typeof v === 'string' || v === null || v === undefined ? document.createTextNode(v || '–') : v]));
  }

  function renderDetail(a) {
    var box = $('ac-detail');
    D().clear(box);
    box.appendChild(el('button', { type: 'button', className: 'btn btn-link btn-sm px-0 mb-2', onclick: function () { go(BASE, 'push'); route(); } },
      [el('i', { className: 'lu lu-arrow-left me-1', 'aria-hidden': 'true' }), 'All actions']));
    var card = el('div', { className: 'card' });
    var cb = el('div', { className: 'card-body' });
    card.appendChild(cb);
    box.appendChild(card);
    cb.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h3', { className: 'h6 mb-0', text: a.typeTitle }), badge(a.status)
    ]));
    if (a.status === 'pending') {
      cb.appendChild(el('div', { className: 'alert alert-warning py-2 small' }, [
        el('i', { className: 'lu lu-circle-alert me-1', 'aria-hidden': 'true' }),
        'An assistant proposed this. Incident content (alert names, command lines, notes) can try to steer an assistant: check that this is what you asked for. Nothing has been sent yet.'
      ]));
    }
    if (a.effect) {
      // Response actions: what approving does, in plain words, before anything else
      cb.appendChild(el('div', { id: 'ac-effect', className: 'alert alert-danger py-2' }, [
        el('div', { className: 'fw-semibold mb-1' }, [el('i', { className: 'lu lu-triangle-alert me-1', 'aria-hidden': 'true' }), a.status === 'pending' ? 'What approving does' : 'What this action does']),
        el('div', { text: a.effect })
      ]));
    }
    var dl = el('dl', { className: 'row small mb-3' });
    var target = a.target || {};
    kv(dl, 'Target', target.consoleUrl
      ? el('span', null, [target.label + ' ', el('a', { href: target.consoleUrl, target: '_blank', rel: 'noopener noreferrer' }, ['open in the console ', el('i', { className: 'lu lu-external-link', 'aria-hidden': 'true' })])])
      : target.label);
    kv(dl, 'Console id', el('code', { text: target.id }));
    kv(dl, 'Proposed by', (a.proposer && a.proposer.username) + ' (through MCP), ' + D().fmtDate(a.createdAt));
    kv(dl, 'Reason given', a.reason || 'none');
    if (a.status === 'pending') kv(dl, 'Expires', D().fmtDate(a.expiresAt) + ' (' + D().relTime(a.expiresAt) + ')');
    if (a.approver) kv(dl, a.status === 'rejected' ? 'Rejected by' : 'Approved by', a.approver.username + (a.decidedAt ? ', ' + D().fmtDate(a.decidedAt) : ''));
    if (a.finishedAt && a.status !== 'rejected') kv(dl, 'Finished', D().fmtDate(a.finishedAt));
    if (a.error) kv(dl, 'Error', el('span', { className: 'text-danger', text: a.error }));
    if (a.result && Object.keys(a.result).length) kv(dl, 'Console answer', el('code', { text: JSON.stringify(a.result) }));
    // Host, process / file path, PID, hashes (hidden characters arrive as <U+XXXX>), shown as text
    (a.facts || []).forEach(function (f) { kv(dl, f.label, el('code', { className: 'ac-fact', text: f.value })); });
    cb.appendChild(dl);

    (a.changes || []).forEach(function (c) {
      cb.appendChild(el('div', { className: 'mb-2 small fw-semibold', text: c.label + (c.from !== null && c.from !== undefined ? ': ' + c.from + ' → ' + c.to : '') }));
      if (c.from === null || c.from === undefined) cb.appendChild(el('pre', { className: 'ac-text', text: c.to }));
    });

    if (a.request && typeof a.consoleText === 'string') {
      // The console shows bdhelper's service account as the actor: this text (first line = who proposed / approved)
      // is how the people are recorded in the console. Taken from the request below, so it is what is sent.
      cb.appendChild(el('div', { className: 'mt-3 mb-1 small fw-semibold', text: 'Text the console will show (first line: who proposed and who approves)' }));
      cb.appendChild(el('pre', { id: 'ac-console-text', className: 'ac-text', text: a.consoleText }));
    }

    if (a.request) {
      cb.appendChild(el('div', { className: 'mt-3 mb-1 small fw-semibold', text: 'Exact console request your approval sends (once, not retried)' }));
      cb.appendChild(el('pre', { className: 'ac-text ac-request', text: a.request.service + ' ' + a.request.model + '.' + a.request.method + '\n' + JSON.stringify(a.request.data, null, 2) }));
    }

    if (a.followUp) {
      // Response actions naming an incident: the analyst note sent only AFTER the console accepted the action above;
      // its failure is shown afterwards and never changes the action's outcome
      cb.appendChild(el('div', { className: 'mt-3 mb-1 small fw-semibold', text: 'Then, only if the console accepts the action: this analyst note is added to the incident (first line: who proposed and who approves)' }));
      cb.appendChild(el('pre', { id: 'ac-followup-text', className: 'ac-text', text: a.followUp.service + ' ' + a.followUp.model + '.' + a.followUp.method + '\n' + JSON.stringify(a.followUp.data, null, 2) }));
    }
    if (a.result && a.result.followUpNote && a.result.followUpNote.status !== 'done') {
      kv(dl, 'Follow-up note', el('span', { className: 'text-danger', text: String(a.result.followUpNote.error || a.result.followUpNote.status) }));
    }

    if (a.status === 'pending') {
      var actions = el('div', { className: 'd-flex align-items-center gap-2 mt-3' });
      if (a.canDecide) {
        if (a.confirmPhrase) {
          // Extra friction for response actions: type the host name; the server checks it again
          var input = el('input', { id: 'ac-confirm', type: 'text', className: 'form-control form-control-sm w-auto', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Type the host name to approve',
            oninput: function () { var b = $('ac-approve'); if (b) b.disabled = this.value.trim().toLowerCase() !== String(a.confirmPhrase).trim().toLowerCase(); } });
          cb.appendChild(el('label', { className: 'form-label small mt-3 mb-1', 'for': 'ac-confirm' }, ['To approve, type the host name ', el('code', { text: a.confirmPhrase }), ':']));
          actions.appendChild(input);
        }
        actions.appendChild(el('button', { id: 'ac-approve', type: 'button', className: 'btn btn-' + (a.group === 'response' ? 'danger' : 'primary') + ' btn-sm', disabled: !!a.confirmPhrase, onclick: function () { decide(a, 'approve'); } },
          [el('i', { className: 'lu lu-check me-1', 'aria-hidden': 'true' }), 'Approve and send']));
        actions.appendChild(el('button', { id: 'ac-reject', type: 'button', className: 'btn btn-outline-secondary btn-sm', onclick: function () { decide(a, 'reject'); } },
          [el('i', { className: 'lu lu-x me-1', 'aria-hidden': 'true' }), 'Reject']));
      } else {
        actions.appendChild(el('span', { className: 'small text-muted', text: a.decideHint || 'You cannot decide this action.' }));
      }
      cb.appendChild(actions);
    }
  }

  function decide(a, what) {
    if (state.busy) return;
    state.busy = true;
    var btns = [$('ac-approve'), $('ac-reject')];
    btns.forEach(function (b) { if (b) b.disabled = true; });
    showError(null);
    var body = { id: a.id };
    if (what === 'approve' && a.confirmPhrase) body.confirm = ($('ac-confirm') || {}).value || '';
    // The digest of the request this page showed: the server refuses to send a different one
    if (what === 'approve' && a.requestSha256) body.shown = a.requestSha256;
    call('/' + a.id + '/' + what, 'POST', body).then(function (done) {
      state.busy = false;
      renderDetail(done);
      if (window.EdrNavbar && window.EdrNavbar.refreshCounts) window.EdrNavbar.refreshCounts(); // the navbar's pending badge
    }, function (e) {
      state.busy = false;
      btns.forEach(function (b) { if (b) b.disabled = false; });
      // Switched off meanwhile: the calm notice, nothing left to decide
      if (e.status === 404 && e.code === 'disabled') { showOff(); return; }
      console.error('[actions] ' + what + ' of ' + a.id + ' failed: ' + e.message);
      var msg = (what === 'approve' ? 'Approval' : 'Rejection') + ' failed: ' + e.message;
      showError(msg);
      // Reload the action (state changed, or the request to send changed): keep the message visible
      if (e.status === 409 || e.status === 404) route().then(function () { showError(msg); });
    });
  }

  function route() {
    build();
    state.active = true;
    var v = readUrl();
    var seq = ++state.seq;
    showError(null);
    $('ac-list').hidden = !!v.id;
    $('ac-detail').hidden = !v.id;
    if (v.id) {
      document.title = 'Assistant action · BitDefender Helper tool';
      return call('/' + v.id).then(function (a) { if (seq === state.seq) renderDetail(a); }, function (e) {
        if (seq !== state.seq) return;
        D().clear($('ac-detail'));
        if (e.status === 404 && e.code === 'disabled') { showOff(); return; }
        console.error('[actions] could not load action ' + v.id + ': ' + e.message);
        showError(e.status === 404 ? 'No such action (or it is not yours).' : 'Could not load the action: ' + e.message);
      });
    }
    document.title = 'Assistant actions · BitDefender Helper tool';
    return call(listQs(v) ).then(function (out) { if (seq === state.seq) renderList(out, v); }, function (e) {
      if (seq !== state.seq) return;
      if (e.status === 404 && e.code === 'disabled') { showOff(); return; }
      console.error('[actions] could not load the list: ' + e.message);
      showError('Could not load the actions: ' + e.message);
    });
  }

  window.EdrActions = {
    route: route,
    hide: function () { state.active = false; },
    reload: function () { return state.active ? route() : Promise.resolve(); },
    _readUrl: readUrl,
    _listQs: listQs
  };
})();
