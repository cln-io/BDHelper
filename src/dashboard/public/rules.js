/* global document, window, history, console, setTimeout, clearTimeout, URLSearchParams */
/* Rules page (/dashboard/rules, /dashboard/rules/<rule id>; navbar Rules): the GravityZone console's custom detection
 * rules as the rules lane stored them (GET /dashboard/api/rules) and the incidents linked to each rule. Read-only:
 * rules are created and changed in the console. All view state is in the URL: list filters, sort and page in the
 * query string, an opened rule in the path (its incident page as ?ipage=). app.js owns routing and exposes its
 * helpers as window.EdrDashboard; all text goes in via textContent. */
(function () {
  'use strict';

  var BASE = '/dashboard/rules';
  var PARAMS = ['q', 'enabled', 'severity', 'kind', 'hits', 'sort', 'dir', 'page'];
  var SORTS = { name: 'asc', kind: 'asc', severity: 'desc', enabled: 'desc', open: 'desc', total: 'desc', hit: 'desc', modified: 'desc' };
  var REFRESH_MS = 60000;
  var SEV_BADGE = { 1: 'secondary', 2: 'warning', 3: 'danger' };
  var METHOD_LABEL = {
    rule_id_filter: ['Rule ID filter', 'The console\'s per-rule incident filter (Detection Rule ID, exact)'],
    alert_rule_id: ['Alert rule ID', 'An alert of the incident carries this rule\'s id'],
    alert_name: ['Alert name', 'Fallback: an alert\'s name equals this rule\'s name']
  };
  var STATUS_BADGE = { open: 'danger', investigating: 'warning', closed: 'success', 'false positive': 'neutral' };
  var ACTION_HINT = {
    not_enabled: 'The Public API key does not have the Incidents API enabled.',
    not_configured: 'The Public API is not configured for RULES_SOURCE=public-api.',
    waiting_session: 'Waiting for a console session: the list appears after the service has signed in to the console.',
    failing: 'The last read of the rule list failed; the stored list is shown.'
  };

  var state = { built: false, active: false, seq: 0, dseq: 0, data: null, detail: null, poller: null, listQs: '', openId: null, refreshAt: 0, typing: null };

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
    if (v.enabled !== 'on' && v.enabled !== 'off') v.enabled = '';
    if (!/^\d{1,3}$/.test(v.severity)) v.severity = '';
    if (['basic', 'yara', 'advanced'].indexOf(v.kind) < 0) v.kind = '';
    v.hits = v.hits === '1' ? '1' : '';
    v.page = Math.max(parseInt(v.page, 10) || 1, 1);
    var m = /^\/dashboard\/rules\/([0-9a-fA-F]{24})\/?$/.exec(window.location.pathname);
    v.rule = m ? m[1].toLowerCase() : null;
    v.ipage = Math.max(parseInt(sp.get('ipage'), 10) || 1, 1);
    return v;
  }

  function listQs(v) {
    var sp = new URLSearchParams();
    PARAMS.forEach(function (k) {
      var val = v[k];
      if (k === 'page' && val === 1) return;
      if (val !== '' && val !== null && val !== undefined) sp.set(k, String(val));
    });
    return sp.toString();
  }

  /** push: a step Back walks through (a filter picked, sort, page, a rule opened); replace: typing. `hs`: the entry's history state. */
  function go(u, mode, hs) {
    if (window.location.pathname + window.location.search === u) return;
    if (mode === 'push') history.pushState(hs === undefined ? null : hs, '', u);
    else history.replaceState(hs === undefined ? history.state : hs, '', u);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function goList(v, mode) {
    var qs = listQs(v);
    go(BASE + (qs ? '?' + qs : ''), mode);
  }

  /** The list a rule was opened from travels in its history entries (reload, Back / Forward keep the right one). */
  function returnQs() {
    var hs = history.state;
    return hs && typeof hs.rulesList === 'string' ? hs.rulesList : state.listQs;
  }

  function openRule(id) {
    clearTimeout(state.typing);
    state.listQs = window.location.search;
    go(BASE + '/' + id, 'push', { rulesList: window.location.search });
    route();
  }

  function backToList() {
    clearTimeout(state.typing);
    go(BASE + (returnQs() || ''), 'push');
    route();
  }

  function fromInputs() {
    var v = readUrl();
    v.q = $('r-q').value.trim();
    v.enabled = $('r-enabled').value;
    v.severity = $('r-severity').value;
    v.kind = $('r-kind').value;
    v.hits = $('r-hits').checked ? '1' : '';
    v.page = 1;
    return v;
  }

  function toInputs(v) {
    if (document.activeElement !== $('r-q')) $('r-q').value = v.q;
    $('r-enabled').value = v.enabled;
    $('r-severity').value = v.severity;
    $('r-kind').value = v.kind;
    $('r-hits').checked = v.hits === '1';
    paintSort(v);
  }

  // ---------------------------------------------------------------- formatting

  /** Console time without offset ("2026-12-03T11:34:05") as the console shows it. */
  function consoleDate(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(s || '');
    return m ? m[3] + '/' + m[2] + '/' + m[1] + ', ' + m[4] + ':' + m[5] : (s || '');
  }

  function sevBadge(r) {
    if (r.severity === null || r.severity === undefined) return el('span', { className: 'text-muted', text: '—' });
    return el('span', { className: 'badge badge-muted-' + (SEV_BADGE[r.severity] || 'neutral'), text: r.severityLabel || String(r.severity) });
  }

  function onBadge(enabled) {
    return enabled === null || enabled === undefined ? el('span', { className: 'text-muted', text: '—' })
      : el('span', { className: 'badge badge-muted-' + (enabled ? 'success' : 'neutral'), text: enabled ? 'On' : 'Off' });
  }

  function errorText(e) {
    var d = e && e.data;
    var t = (d && d.error) || (e && e.message) || 'unknown error';
    if (d && d.message && d.message !== t) t += ': ' + d.message;
    return t;
  }

  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }

  function showError(id, msg) {
    var b = $(id);
    if (!b) return;
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  // ---------------------------------------------------------------- skeleton

  function th(label, key, cls) {
    var b = el('button', { type: 'button', className: 'r-sort', 'data-sort': key, text: label, onclick: function () { sortBy(key); } });
    return el('th', { className: cls || null, 'aria-sort': 'none' }, [b]);
  }

  function build() {
    if (state.built) return;
    state.built = true;
    var page = $('rules-page');
    var opt = function (v, t) { return el('option', { value: v, text: t }); };
    page.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-scan-search me-2', 'aria-hidden': 'true' }), 'Custom detection rules']),
      el('span', { id: 'r-window', className: 'small text-muted ms-2' }),
      el('div', { className: 'ms-auto d-flex align-items-center gap-2' }, [
        el('span', { id: 'r-updated', className: 'small text-muted' }),
        el('button', { id: 'r-refresh', type: 'button', className: 'btn btn-outline-secondary btn-sm', title: 'Ask the background read to re-read the rules and incidents now', onclick: requestRefresh },
          [el('i', { className: 'lu lu-refresh-cw me-1', 'aria-hidden': 'true' }), 'Refresh'])
      ])
    ]));
    page.appendChild(el('div', { id: 'r-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    page.appendChild(el('div', { id: 'r-sync', className: 'alert alert-warning py-2 small', role: 'status', hidden: true }));

    // List
    page.appendChild(el('div', { id: 'r-list', className: 'card' }, [el('div', { className: 'card-body' }, [
      el('form', { id: 'r-filters', className: 'r-filters d-flex flex-wrap align-items-center gap-2 mb-2', role: 'search', novalidate: true }, [
        el('input', { id: 'r-q', className: 'form-control form-control-sm r-search', type: 'search', maxlength: '200', spellcheck: 'false', placeholder: 'Search name, description, criteria, YARA, owner, tags', 'aria-label': 'Search rules' }),
        el('select', { id: 'r-enabled', className: 'form-select form-select-sm w-auto', 'aria-label': 'Enabled' }, [opt('', 'On and off'), opt('on', 'On'), opt('off', 'Off')]),
        el('select', { id: 'r-severity', className: 'form-select form-select-sm w-auto', 'aria-label': 'Severity' }, [opt('', 'All severities'), opt('3', 'High'), opt('2', 'Medium'), opt('1', 'Low')]),
        el('select', { id: 'r-kind', className: 'form-select form-select-sm w-auto', 'aria-label': 'Type' }, [opt('', 'All types'), opt('basic', 'Basic'), opt('yara', 'YARA'), opt('advanced', 'Advanced')]),
        el('label', { className: 'form-check form-check-inline small mb-0 ms-1' }, [
          el('input', { id: 'r-hits', className: 'form-check-input', type: 'checkbox' }), el('span', { className: 'form-check-label', text: 'With incidents' })
        ])
      ]),
      el('div', { id: 'r-note', className: 'small text-muted mb-3' }),
      el('div', { className: 'table-responsive' }, [
        el('table', { id: 'r-table', className: 'table table-hover table-sm edr-table edr-selectable r-table mb-0' }, [
          el('thead', null, [el('tr', null, [
            th('Rule', 'name', 'col-name'), th('Type', 'kind', 'col-kind'), th('Severity', 'severity', 'col-sev'), th('State', 'enabled', 'col-on'),
            th('Open', 'open', 'num'), th('Incidents', 'total', 'num'), th('Last hit', 'hit', 'date'), th('Modified', 'modified', 'date')
          ])]),
          el('tbody', { id: 'r-body' })
        ])
      ]),
      el('div', { id: 'r-empty', className: 'text-muted small py-3 text-center', hidden: true }),
      el('div', { className: 'd-flex align-items-center justify-content-between mt-2' }, [
        el('span', { id: 'r-pageinfo', className: 'small text-muted' }),
        el('ul', { className: 'pagination pagination-sm mb-0' }, [
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'r-prev', onclick: function () { pageBy(-1); } }, [el('i', { className: 'lu lu-chevron-left' }), ' Prev'])]),
          el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'r-next', onclick: function () { pageBy(1); } }, ['Next ', el('i', { className: 'lu lu-chevron-right' })])])
        ])
      ])
    ])]));

    // Detail
    page.appendChild(el('div', { id: 'r-detail', hidden: true }, [
      el('div', { className: 'mb-2' }, [el('a', { id: 'r-back', href: BASE, className: 'small', onclick: function (e) { e.preventDefault(); backToList(); } }, [
        el('i', { className: 'lu lu-arrow-left me-1', 'aria-hidden': 'true' }), 'All rules'])]),
      el('div', { id: 'r-detail-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }),
      el('div', { id: 'r-detail-body' })
    ]));
    wire();
  }

  function wire() {
    $('r-q').addEventListener('input', function () {
      clearTimeout(state.typing);
      // Typing, then opening a rule or another view within the delay: the timer must not take the URL back
      state.typing = setTimeout(function () { if (state.active && !readUrl().rule) { goList(fromInputs(), 'replace'); load(); } }, 300);
    });
    ['r-enabled', 'r-severity', 'r-kind', 'r-hits'].forEach(function (id) {
      $(id).addEventListener('change', function () { goList(fromInputs(), 'push'); load(); });
    });
    $('r-filters').addEventListener('submit', function (e) { e.preventDefault(); clearTimeout(state.typing); goList(fromInputs(), 'push'); load(); });
  }

  function sortBy(key) {
    var v = readUrl();
    var cur = v.sort || 'name';
    var dir = v.dir || SORTS[cur];
    if (cur === key) v.dir = dir === 'asc' ? 'desc' : 'asc';
    else { v.sort = key; v.dir = SORTS[key]; }
    if (v.sort === 'name' && v.dir === 'asc') { v.sort = ''; v.dir = ''; }
    v.page = 1;
    goList(v, 'push');
    load();
  }

  function paintSort(v) {
    var key = v.sort || 'name';
    var dir = v.dir || SORTS[key];
    Array.prototype.forEach.call(document.querySelectorAll('#r-table th'), function (h) {
      var b = h.querySelector('.r-sort');
      var on = !!b && b.getAttribute('data-sort') === key;
      if (b) { b.classList.toggle('on', on); b.classList.toggle('asc', on && dir === 'asc'); }
      h.setAttribute('aria-sort', on ? (dir === 'asc' ? 'ascending' : 'descending') : 'none');
    });
  }

  function pageBy(n) {
    var v = readUrl();
    var pages = (state.data && state.data.meta && state.data.meta.total_pages) || 1;
    var p = Math.min(Math.max(v.page + n, 1), pages);
    if (p === v.page) return;
    v.page = p;
    goList(v, 'push');
    load();
  }

  // ---------------------------------------------------------------- sync state

  function paintSync(sync) {
    var box = $('r-sync');
    var d = D();
    if (!sync) { box.hidden = true; return; }
    var rl = sync.rules || {};
    var lk = sync.links || {};
    $('r-window').textContent = 'Incidents of the last ' + sync.windowDays + ' days' + (lk.complete === false && lk.scannedAt ? ' (newest only: the window holds more than the scan cap)' : '');
    var upd = rl.fetchedAt ? 'List read ' + d.relTime(rl.fetchedAt) : '';
    if (lk.scannedAt) upd += (upd ? ' · ' : '') + 'incidents scanned ' + d.relTime(lk.scannedAt);
    $('r-updated').textContent = upd;
    $('r-updated').title = (rl.fetchedAt ? 'Rule list: ' + d.fmtDate(rl.fetchedAt) : '') + (lk.scannedAt ? '\nIncident links: ' + d.fmtDate(lk.scannedAt) : '');
    var msgs = [];
    if (!sync.enabled) msgs.push('The background read of the rules is off (RULES_SYNC_INTERVAL_SEC=0).');
    else if (rl.state && rl.state !== 'ok' && ACTION_HINT[rl.state]) msgs.push(ACTION_HINT[rl.state] + (rl.message ? ' ' + rl.message : rl.error ? ' ' + rl.error : ''));
    else if (!rl.state) msgs.push('The rule list has not been read yet: it appears after the first background read (Status page, card Custom rules).');
    if (lk.state === 'failing' && lk.error) msgs.push('The last incident scan failed: ' + lk.error);
    box.hidden = !msgs.length;
    d.clear(box);
    msgs.forEach(function (m) { box.appendChild(el('div', { text: m })); });
    var note = $('r-note');
    d.clear(note);
    note.appendChild(el('span', { text: 'Rules are created and changed in the GravityZone console; this page reads them' + (sync.source === 'public-api' ? ' through the Public API.' : ' from the console.') + ' Open and incident counts cover the last ' + sync.windowDays + ' days. ' }));
    note.appendChild(el('span', { className: 'r-link-note', text: sync.note || '' }));
  }

  // ---------------------------------------------------------------- list

  function load(bg) {
    var v = readUrl();
    var seq = ++state.seq;
    var qs = listQs(v);
    $('r-table').classList.add('is-loading');
    return D().api('rules' + (qs ? '?' + qs : '')).then(function (resp) {
      if (seq !== state.seq) return;
      showError('r-error', '');
      state.data = resp;
      render(resp, v);
      if (state.poller) state.poller.ok();
    }).catch(function (e) {
      if (seq !== state.seq) return;
      if (bg && bg.quiet(e)) return;
      if (sessionEnded(e)) return;
      console.error('[rules] list failed:', e);
      showError('r-error', 'Could not load the rules: ' + errorText(e));
    }).then(function () {
      if (seq === state.seq) $('r-table').classList.remove('is-loading');
    });
  }

  function render(resp, v) {
    var d = D();
    var body = $('r-body');
    d.clear(body);
    var rows = resp.data || [];
    rows.forEach(function (r) { body.appendChild(row(r)); });
    var filtered = !!(v.q || v.enabled || v.severity || v.kind || v.hits);
    $('r-empty').hidden = rows.length > 0;
    $('r-empty').textContent = filtered ? 'No rule matches these filters.' : 'No custom detection rules stored yet.';
    var meta = resp.meta || {};
    d.setPages($('r-pageinfo'), $('r-prev'), $('r-next'), meta.page || 1, meta.total_pages || 1, meta.total || 0, 'rule');
    paintSync(resp.sync);
    toInputs(v);
  }

  function row(r) {
    var tr = el('tr', { className: 'r-row', tabindex: '0', 'data-id': r.id }, [
      el('td', { className: 'col-name' }, [
        el('a', { href: BASE + '/' + r.id, className: 'r-name', text: r.name, onclick: function (e) { e.preventDefault(); e.stopPropagation(); openRule(r.id); } }),
        r.description ? el('div', { className: 'r-desc small text-muted', text: r.description, title: r.description }) : null
      ]),
      el('td', { className: 'col-kind' }, [el('span', { className: 'badge badge-muted-info', text: r.kindLabel || '—' }), r.target ? el('span', { className: 'small text-muted ms-1', text: r.target }) : null]),
      el('td', { className: 'col-sev' }, [sevBadge(r)]),
      el('td', { className: 'col-on' }, [onBadge(r.enabled)]),
      el('td', { className: 'num' + (r.counts.open ? ' fw-semibold' : ' text-muted'), text: String(r.counts.open) }),
      el('td', { className: 'num' + (r.counts.total ? '' : ' text-muted'), text: String(r.counts.total) }),
      el('td', { className: 'date', title: r.counts.lastHit ? r.counts.lastHit + ' (console time)' : '' , text: r.counts.lastHit ? consoleDate(r.counts.lastHit) : '—' }),
      el('td', { className: 'date', title: r.lastModified ? r.lastModified + ' (console time)' : '', text: r.lastModified ? consoleDate(r.lastModified) : '—' })
    ]);
    tr.addEventListener('click', function (e) { if (e.target.closest('a')) return; openRule(r.id); });
    tr.addEventListener('keydown', function (e) { if (e.key === 'Enter') openRule(r.id); });
    return tr;
  }

  // ---------------------------------------------------------------- detail

  function loadDetail(id, ipage, bg) {
    var seq = ++state.dseq;
    var first = state.openId !== id;
    state.openId = id;
    if (first) { D().clear($('r-detail-body')); $('r-detail-body').appendChild(el('div', { className: 'text-muted small py-3', text: 'Loading…' })); }
    return D().api('rules/' + id + (ipage > 1 ? '?page=' + ipage : '')).then(function (resp) {
      if (seq !== state.dseq) return;
      showError('r-detail-error', '');
      state.detail = resp;
      paintDetail(resp, ipage);
      paintSync(resp.sync);
      if (state.poller) state.poller.ok();
    }).catch(function (e) {
      if (seq !== state.dseq) return;
      if (bg && bg.quiet(e)) return;
      if (sessionEnded(e)) return;
      console.error('[rules] rule ' + id + ' failed:', e);
      if (first) D().clear($('r-detail-body'));
      showError('r-detail-error', e && e.status === 404 ? 'No custom detection rule with this id in the stored list (it may have been deleted in the console).' : 'Could not load the rule: ' + errorText(e));
    });
  }

  function section(title, children) {
    return el('div', { className: 'card mb-3' }, [el('div', { className: 'card-body' }, [el('h3', { className: 'h6 mb-2', text: title })].concat(children))]);
  }

  function criteriaTable(list) {
    return el('table', { className: 'table table-sm edr-table r-criteria mb-0' }, [
      el('thead', null, [el('tr', null, [el('th', { text: 'Field' }), el('th', { text: 'Condition' }), el('th', { text: 'Values' })])]),
      el('tbody', null, list.map(function (c, i) {
        return el('tr', null, [
          el('td', { className: 'font-mono' }, [i > 0 && c.operator ? el('span', { className: 'badge badge-muted-secondary me-1', text: c.operator }) : null, c.field]),
          el('td', { text: c.relation || '' }),
          el('td', null, (c.values.length ? c.values : ['']).map(function (x) { return el('code', { className: 'r-value', text: x }); }))
        ]);
      }))
    ]);
  }

  function pre(text, cls) { return el('pre', { className: 'r-pre font-mono small mb-0 ' + (cls || ''), text: text }); }

  function paintDetail(resp, ipage) {
    var d = D();
    var body = $('r-detail-body');
    d.clear(body);
    var r = resp.rule;
    var title = r ? r.name : (resp.name || 'Rule ' + state.openId);
    document.title = title + ' · Rules · BitDefender Helper tool';
    body.appendChild(el('div', { className: 'd-flex align-items-center flex-wrap gap-2 mb-3' }, [
      el('h2', { className: 'h5 mb-0 r-title', text: title }),
      r ? sevBadge(r) : null, r ? onBadge(r.enabled) : null,
      r ? el('span', { className: 'badge badge-muted-info', text: r.kindLabel || '' }) : el('span', { className: 'badge badge-muted-warning', text: 'No longer in the rule list' })
    ]));
    if (!r) body.appendChild(el('div', { className: 'alert alert-secondary py-2 small', text: 'Incident alerts name this rule id, but the console no longer lists it (deleted, or not readable by this service). The name shown is the one the alerts carried.' }));

    if (r) {
      var dl = el('dl', { className: 'edr-kv mb-0' });
      var add = function (k, v) { d.field(dl, k, v); };
      if (r.description) add('Description', r.description);
      add('Watches', r.target);
      add('Owner', r.owner);
      add('Created', r.created ? consoleDate(r.created) + ' (console time)' : null);
      add('Modified', r.lastModified ? consoleDate(r.lastModified) + ' (console time)' : null);
      if (r.criteriaModified && r.criteriaModified !== r.lastModified) add('Criteria changed', consoleDate(r.criteriaModified) + ' (console time)');
      add('Applies to', (r.targetCompanies || []).join(', ') + (r.targetTags ? (r.targetCompanies && r.targetCompanies.length ? ' · ' : '') + r.targetTags + ' endpoint tag(s)' : '') || null);
      if (r.tags && r.tags.length) add('Tags', r.tags.join(', '));
      if (r.generateRca !== null && r.generateRca !== undefined) add('Root cause analysis', r.generateRca ? 'generated' : 'no');
      add('Rule ID', r.id);
      var rf = resp.refreshed || {};
      if (rf.listedAt) add('Last refreshed', d.fmtDate(rf.listedAt) + (rf.filterAt ? ' · incidents by rule ID ' + d.relTime(rf.filterAt) : ''));
      var actions = (r.automaticActions || []);
      var on = actions.filter(function (a) { return a.enabled; });
      var actionsEl = el('div', null, !r.automaticActionsEnabled || !on.length ? [el('span', { className: 'text-muted', text: r.automaticActionsEnabled ? 'On, but no action selected' : 'Off' })]
        : on.map(function (a) { return el('span', { className: 'badge me-1 badge-muted-success', text: a.label }); }));
      dl.appendChild(el('dt', { text: 'Automatic actions' }));
      dl.appendChild(el('dd', null, [actionsEl]));

      var cond = [];
      if (r.criteria && r.criteria.length) cond.push(criteriaTable(r.criteria));
      if (r.alertName) cond.push(el('div', { className: 'small mt-2' }, ['Alert name: ', el('code', { text: r.alertName })]));
      if (r.edrql) cond.push(el('div', { className: 'mt-3' }, [el('div', { className: 'small text-muted mb-1', text: 'EDR query (as the console stores it)' }), pre(r.edrql)]));
      if (r.yara) cond.push(pre(r.yara, 'r-yara'));
      if (r.advancedQuery) cond.push(pre(r.advancedQuery));
      if (!cond.length) cond.push(el('div', { className: 'text-muted small', text: 'No conditions in the stored record.' }));

      body.appendChild(el('div', { className: 'row g-3' }, [
        el('div', { className: 'col-xl-5' }, [section('Rule', [dl])]),
        el('div', { className: 'col-xl-7' }, [section(r.kind === 'yara' ? 'YARA rule' : r.kind === 'advanced' ? 'Advanced query' : 'Conditions', cond)])
      ]));
    }

    var inc = resp.incidents || { data: [], meta: {} };
    var c = resp.counts || {};
    var sync = resp.sync || {};
    var rows = inc.data || [];
    var tbl = el('div', { className: 'table-responsive' }, [el('table', { className: 'table table-hover table-sm edr-table r-incidents mb-0' }, [
      el('thead', null, [el('tr', null, [
        el('th', { text: 'Incident' }), el('th', { text: 'Status' }), el('th', { className: 'num', text: 'Score' }), el('th', { text: 'Host' }),
        el('th', { className: 'date', text: 'Last alert' }), el('th', { className: 'num', text: 'Alerts' }), el('th', { text: 'Matched' }), el('th', { text: 'Linked by' })
      ])]),
      el('tbody', null, rows.map(incidentRow))
    ])]);
    var pager = el('div', { className: 'd-flex align-items-center justify-content-between mt-2' }, [
      el('span', { id: 'r-ipageinfo', className: 'small text-muted' }),
      el('ul', { className: 'pagination pagination-sm mb-0' }, [
        el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'r-iprev', onclick: function () { incidentPage(ipage - 1); } }, [el('i', { className: 'lu lu-chevron-left' }), ' Prev'])]),
        el('li', { className: 'page-item' }, [el('button', { type: 'button', className: 'page-link', id: 'r-inext', onclick: function () { incidentPage(ipage + 1); } }, ['Next ', el('i', { className: 'lu lu-chevron-right' })])])
      ])
    ]);
    body.appendChild(section('Incidents of the last ' + (sync.windowDays || '?') + ' days', [
      el('div', { className: 'd-flex flex-wrap gap-3 small mb-2' }, [
        el('span', null, ['Open ', el('strong', { text: String(c.open || 0) })]),
        el('span', null, ['Total ', el('strong', { text: String(c.total || 0) })]),
        c.lastHit ? el('span', null, ['Last hit ', el('strong', { text: consoleDate(c.lastHit) })]) : null
      ]),
      el('div', { className: 'small text-muted mb-2 r-link-note', text: sync.note || '' }),
      rows.length ? tbl : el('div', { className: 'text-muted small py-2', text: 'No incident of the window is linked to this rule.' }),
      rows.length ? pager : null
    ]));
    if (rows.length) d.setPages($('r-ipageinfo'), $('r-iprev'), $('r-inext'), (inc.meta && inc.meta.page) || 1, (inc.meta && inc.meta.total_pages) || 1, (inc.meta && inc.meta.total) || 0, 'incident');
  }

  /** "Open in GravityZone": the incident's console page (built server-side from BITDEFENDER_BASE_URL; only http(s) is shown). */
  function consoleLink(url) {
    if (typeof url !== 'string' || !/^https?:\/\//i.test(url)) return null;
    return el('a', { className: 'ms-2 r-console-link', href: url, target: '_blank', rel: 'noopener noreferrer', title: 'Open in GravityZone', 'aria-label': 'Open in GravityZone' },
      [el('i', { className: 'lu lu-external-link', 'aria-hidden': 'true' })]);
  }

  function incidentRow(i) {
    var d = D();
    var matched;
    if (i.criteriaState === 'ok' && i.criteria) {
      matched = el('span', { className: 'small', title: (i.criteria.criteria || []).map(function (c) { return c.field + ' ' + c.relation + ' ' + c.values.join(', '); }).join('\n'),
        text: (i.criteria.criteria || []).map(function (c) { return c.field; }).join(', ') || i.criteria.alertName || '—' });
    } else if (i.criteriaState === 'unavailable') {
      matched = el('span', { className: 'small text-muted', title: 'The alert carried matched criteria that could not be decoded', text: 'unavailable' });
    } else {
      matched = el('span', { className: 'small text-muted', text: '—' });
    }
    var methods = (i.methods || []).map(function (m) {
      var l = METHOD_LABEL[m] || [m, m];
      return el('span', { className: 'badge me-1 badge-muted-' + (m === 'alert_name' ? 'warning' : 'info'), title: l[1], text: l[0] });
    });
    var filterOnly = (i.methods || []).length === 1 && i.methods[0] === 'rule_id_filter';
    return el('tr', null, [
      el('td', { className: 'font-mono text-nowrap' }, [el('a', {
        href: '/api/incidents/' + encodeURIComponent(i.id), target: '_blank', rel: 'noopener',
        title: 'Incident ' + i.id + ': open its details (GET /api/incidents/' + i.id + ')', text: i.number !== null && i.number !== undefined ? '#' + i.number : i.id
      }), consoleLink(i.consoleUrl)]),
      el('td', null, [el('span', { className: 'badge badge-muted-' + (STATUS_BADGE[i.statusLabel] || 'neutral'), text: i.statusLabel || '—' })]),
      el('td', { className: 'num', text: i.score === null || i.score === undefined ? '—' : String(i.score) }),
      el('td', null, [i.host ? d.hostLink(i.host) : el('span', { className: 'text-muted', text: '—' })]),
      el('td', { className: 'date', title: (i.lastAt || i.lastUpdated || '') + ' (console time)', text: consoleDate(i.lastAt || i.lastUpdated) }),
      el('td', { className: 'num', title: i.alertsPartial ? 'Only the first alerts of this incident were read' : '', text: filterOnly ? '—' : String(i.alerts) + (i.alertsPartial ? '+' : '') }),
      el('td', null, [matched]),
      el('td', { className: 'text-nowrap' }, methods)
    ]);
  }

  function incidentPage(p) {
    if (p < 1 || !state.openId) return;
    var meta = state.detail && state.detail.incidents && state.detail.incidents.meta;
    if (meta && p > (meta.total_pages || 1)) return;
    go(BASE + '/' + state.openId + (p > 1 ? '?ipage=' + p : ''), 'push', { rulesList: returnQs() });
    loadDetail(state.openId, p);
  }

  // ---------------------------------------------------------------- refresh

  function requestRefresh() {
    var btn = $('r-refresh');
    btn.disabled = true;
    D().api('rules/refresh', { method: 'POST', body: {} }).then(function () {
      state.refreshAt = Date.now();
      $('r-updated').textContent = 'Re-read requested: the page updates when it is done (about 15 s for the rule list)';
      setTimeout(function () { if (state.active) reloadCurrent(); }, 20000);
    }).catch(function (e) {
      if (sessionEnded(e)) return;
      console.error('[rules] refresh request failed:', e);
      showError('r-error', 'Could not request a re-read: ' + errorText(e));
    }).then(function () { btn.disabled = false; });
  }

  function reloadCurrent(bg) {
    var v = readUrl();
    return v.rule ? loadDetail(v.rule, v.ipage, bg) : load(bg);
  }

  function ensurePoller() {
    if (state.poller || !window.EdrRefresh) return;
    state.poller = window.EdrRefresh.poller({
      name: 'rules',
      intervalMs: REFRESH_MS,
      enabled: function () { return state.active; },
      run: function (bg) { return reloadCurrent(bg); },
      hint: function () { return $('r-updated'); },
      showError: function (msg) { showError(readUrl().rule ? 'r-detail-error' : 'r-error', msg); },
      api: function (p) { return D().api(p); }
    });
  }

  // ---------------------------------------------------------------- entry points (app.js)

  function route() {
    if (!D()) return;
    build();
    state.active = true;
    var v = readUrl();
    $('r-list').hidden = !!v.rule;
    $('r-detail').hidden = !v.rule;
    if (v.rule) {
      $('r-back').href = BASE + (returnQs() || '');
      loadDetail(v.rule, v.ipage);
    } else {
      state.openId = null;
      document.title = 'Rules · BitDefender Helper tool';
      toInputs(v);
      load();
    }
    ensurePoller();
  }

  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && state.active) reloadCurrent();
  });

  window.EdrRules = {
    /** The URL is (now) a Rules path: the list from its query string, or the rule it names. */
    route: route,
    /** Another view took over. */
    hide: function () { state.active = false; clearTimeout(state.typing); },
    reload: function () { return state.active ? reloadCurrent() : Promise.resolve(); },
    // pure helpers, for the tests
    _readUrl: readUrl,
    _listQs: listQs,
    _consoleDate: consoleDate
  };
})();
