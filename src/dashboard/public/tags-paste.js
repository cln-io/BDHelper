/* global document, window, console, history, sessionStorage, URLSearchParams */
/* Bulk tag editor, third way to choose hosts: "Paste a host list" (/dashboard/tags/host-list; admins with tag changes
 * on). The admin pastes host names, FQDNs or IPs (one per line; commas, semicolons and tabs also separate, quotes and
 * # comment lines are ignored), presses Validate (POST /dashboard/api/tags/host-list/validate: the server resolves
 * every entry on the local host index, never on the console) and sees per entry: matched, not found, ambiguous (pick
 * the hosts meant, or leave the entry out), duplicate, not eligible, invalid. The text can be fixed and validated
 * again. "Edit tags on N hosts…" then opens the normal editor (tags-editor.js) with the resolved host ids: the same
 * mandatory preview, typed host count and operation as a selection on the Hosts page.
 * The result filter and page are in the query string (?show=…&page=…, plus ?edit=add:<tag id> / remove:<tag id> from
 * the Tags page or the Hosts page); the pasted text never goes in the URL: it stays in this tab's sessionStorage with
 * the last validation, so a reload or a sign-in popup loses nothing. Built into #tags-paste by tags.js's router; all
 * text via textContent. */
(function () {
  'use strict';

  // ---------- URL state + list rules (pure; tests/dashboard/tags-paste.test.ts evaluates this block) ----------
  var PASTE_SHOW = ['all', 'problems', 'matched', 'not_found', 'ambiguous', 'duplicate', 'not_eligible', 'invalid'];
  var PASTE_EDIT_RE = /^(add|remove):([A-Za-z0-9_-]{1,64})$/;
  var PAGE_ROWS = 200;
  var STATUS_LABELS = {
    matched: 'Matched', not_found: 'Not found', ambiguous: 'Ambiguous', duplicate: 'Duplicate', not_eligible: 'Not eligible', invalid: 'Invalid'
  };
  var STATUS_BADGE = {
    matched: 'badge-muted-success', not_found: 'badge-muted-danger', ambiguous: 'badge-muted-warning', duplicate: 'badge-muted-neutral',
    not_eligible: 'badge-muted-secondary', invalid: 'badge-muted-danger'
  };
  var VIA_LABELS = {
    name: 'by name', fqdn: 'by FQDN', ip: 'by IP address', short_name: 'by the short name of this FQDN', domain_name: 'by the name with its domain'
  };
  var REASON_LABELS = {
    too_long: 'longer than 255 characters', control_characters: 'contains control characters', not_a_name: 'not a host name',
    mac_address: 'MAC addresses are not in the host index: use the name, FQDN or IP', ip_not_found: 'no host has this IP address in the index'
  };

  function parsePasteQuery(search) {
    var p = new URLSearchParams(search || '');
    var show = String(p.get('show') || '').toLowerCase();
    var page = parseInt(p.get('page'), 10);
    var edit = String(p.get('edit') || '');
    return { show: PASTE_SHOW.indexOf(show) >= 0 && show !== 'all' ? show : '', page: page >= 1 && page <= 100000 ? page : 1, edit: PASTE_EDIT_RE.test(edit) ? edit : '' };
  }

  function pasteQueryString(v) {
    var out = new URLSearchParams();
    if (v.edit) out.set('edit', v.edit);
    if (v.show) out.set('show', v.show);
    if (v.page > 1) out.set('page', String(v.page));
    var s = out.toString();
    return s ? '?' + s : '';
  }

  /** The editor preset of ?edit=add:<id> / remove:<id>, or null. */
  function presetOf(edit) {
    var m = PASTE_EDIT_RE.exec(edit || '');
    return m ? (m[1] === 'add' ? { add: [m[2]], remove: [] } : { add: [], remove: [m[2]] }) : null;
  }

  function linesOf(text) { return String(text || '').split(/\r\n|\r|\n/); }

  /** Lines that hold something (not blank, not a # comment): the counter under the text field. */
  function filledLines(text) {
    return linesOf(text).filter(function (l) { var t = l.trim(); return t && t.charAt(0) !== '#'; }).length;
  }

  /** Results the view shows: all, the problems (everything but matched), or one status. */
  function filterResults(results, show) {
    return (results || []).filter(function (r) {
      if (!show || show === 'all') return true;
      if (show === 'problems') return r.status !== 'matched';
      return r.status === show;
    });
  }

  /**
   * The hosts the editor gets: the matched hosts, then the candidates ticked for ambiguous entries (eligible ones
   * only), each once, in list order. picks = { <line>: { <protected entity id>: true } }.
   */
  function readyIds(result, picks) {
    var out = [];
    var seen = {};
    var add = function (id) { if (id && !seen[id]) { seen[id] = true; out.push(id); } };
    ((result && result.hostIds) || []).forEach(add);
    ((result && result.results) || []).forEach(function (r) {
      if (r.status !== 'ambiguous' || !r.candidates) return;
      var p = (picks && picks[r.line]) || {};
      r.candidates.forEach(function (c) { if (p[c.protectedEntityId] && !c.skipReason) add(c.protectedEntityId); });
    });
    return out;
  }

  /** The not-found entries as typed, one per line (the "copy" button), each once. */
  function notFoundText(result) {
    var seen = {};
    return ((result && result.results) || []).filter(function (r) {
      if (r.status !== 'not_found' || seen[r.input]) return false;
      seen[r.input] = true;
      return true;
    }).map(function (r) { return r.input; }).join('\n');
  }
  // ---------- end URL state ----------

  var DRAFT_KEY = 'edr-tag-hostlist-draft';
  /** A stored validation is shown again for this long; after that (or for another user) only the text is kept. */
  var RESULT_TTL_MS = 30 * 60000;
  var state = { built: false, active: false, view: { show: '', page: 1, edit: '' }, text: '', result: null, resultText: null, resultAt: 0, picks: {}, busy: false, write: null, seq: 0, user: '' };

  function D() { return window.EdrDashboard; }
  function E() { return window.EdrTagEditor; }
  function $(id) { return document.getElementById(id); }
  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }
  function box() { return $('tags-paste'); }

  // ---------- draft (sessionStorage only: the text never goes in the URL) ----------
  function saveDraft() {
    try {
      sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ user: state.user, text: state.text, result: state.result, resultText: state.resultText, resultAt: state.resultAt, picks: state.picks }));
    } catch (e) {
      // Too big for this tab's storage or private mode: keep the text alone
      try { sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ user: state.user, text: state.text })); } catch (e2) { /* nothing kept */ }
    }
  }
  /** The draft of this user only (another sign-in in this tab drops it); a validation older than RESULT_TTL_MS is not restored. */
  function readDraft(user) {
    var d;
    try { d = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null'); } catch (e) { d = null; }
    if (!d || typeof d.text !== 'string') return null;
    if ((d.user || '') !== (user || '')) {
      try { sessionStorage.removeItem(DRAFT_KEY); } catch (e) { /* ignore */ }
      return null;
    }
    if (!(typeof d.resultAt === 'number' && Date.now() - d.resultAt < RESULT_TTL_MS)) { d.result = null; d.resultText = null; d.picks = {}; }
    return d;
  }

  /** Who is signed in (the navbar's /dashboard/api/me answer), '' for direct access or when it cannot be read. */
  function whoAmI() {
    var p = window.EdrNavbar && window.EdrNavbar.loadMe ? window.EdrNavbar.loadMe() : D().api('me');
    return Promise.resolve(p).then(function (me) { return (me && me.user && me.user.username) || ''; }, function () { return ''; });
  }

  function writeUrl() {
    var url = window.location.pathname + pasteQueryString(state.view);
    if (url === window.location.pathname + window.location.search) return;
    try { history.replaceState(history.state, '', url); } catch (e) { console.error('[tags] could not put the host list view in the URL:', e); return; }
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function showError(msg) {
    var b = $('paste-error');
    if (!b) return;
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  function header() {
    var el = D().el;
    return el('div', { className: 'd-flex align-items-center mb-3 gap-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-clipboard-list me-2', 'aria-hidden': 'true' }), 'Paste a host list']),
      el('a', { href: '/dashboard/tags', className: 'small' }, [el('i', { className: 'lu lu-chevron-left', 'aria-hidden': 'true' }), 'Tags'])
    ]);
  }

  function build() {
    var d = D();
    var el = d.el;
    var b = box();
    d.clear(b);
    b.appendChild(header());
    b.appendChild(el('div', { id: 'paste-session', className: 'alert alert-warning py-2 small', role: 'status', hidden: true,
      text: 'Your sign-in ended. Sign in again in the window that opened; the list stays here, then press Validate again.' }));
    b.appendChild(el('div', { id: 'paste-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    b.appendChild(el('div', { id: 'paste-intent', className: 'hosts-intent', role: 'status', hidden: true }));
    b.appendChild(el('div', { className: 'card mb-3' }, [el('div', { className: 'card-body' }, [
      el('label', { className: 'form-label', for: 'paste-text', text: 'Hosts, one per line' }),
      el('textarea', {
        id: 'paste-text', className: 'form-control paste-text', rows: '10', spellcheck: 'false', autocomplete: 'off', 'aria-describedby': 'paste-help paste-counter',
        placeholder: 'ws-0142\nsrv-db-03.corp.example\n10.20.30.40',
        oninput: function (e) { state.text = e.target.value; saveDraft(); renderCounter(); renderChanged(); renderContinue(); },
        onkeydown: function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); validate(); } }
      }),
      el('div', { id: 'paste-help', className: 'form-text' }, [
        'Host name, FQDN or IP address. Commas, semicolons and tabs also separate entries (a column copied from a spreadsheet works); quotes, blank lines and lines starting with # are ignored. ',
        'Checked against the local host index only (nothing is sent to the console and nothing changes until you start an operation).'
      ]),
      el('div', { className: 'paste-actions' }, [
        el('span', { id: 'paste-counter', className: 'small text-muted me-auto', 'aria-live': 'polite' }),
        el('button', { type: 'button', className: 'btn btn-sm btn-outline-secondary', id: 'paste-clear', onclick: clearAll }, ['Clear']),
        el('button', { type: 'button', className: 'btn btn-sm btn-edr', id: 'paste-validate', onclick: validate }, [el('i', { className: 'lu lu-list-checks me-1', 'aria-hidden': 'true' }), 'Validate'])
      ])
    ])]));
    b.appendChild(el('div', { id: 'paste-results', className: 'card', hidden: true }, [el('div', { className: 'card-body' }, [
      el('div', { id: 'paste-changed', className: 'alert alert-warning py-2 small', role: 'status', hidden: true,
        text: 'The list changed since it was validated: validate again before editing tags.' }),
      el('div', { id: 'paste-tiles', className: 'paste-tiles mb-3' }),
      el('div', { className: 'paste-toolbar' }, [
        el('label', { className: 'small text-muted', for: 'paste-show', text: 'Show' }),
        el('select', { id: 'paste-show', className: 'form-select form-select-sm w-auto', onchange: function (e) { apply({ show: e.target.value === 'all' ? '' : e.target.value, page: 1 }); } },
          PASTE_SHOW.map(function (s) { return el('option', { value: s, text: s === 'all' ? 'All entries' : s === 'problems' ? 'Everything but matched' : STATUS_LABELS[s] }); })),
        el('button', { type: 'button', className: 'btn btn-sm btn-outline-secondary', id: 'paste-copy-missing', onclick: copyMissing },
          [el('i', { className: 'lu lu-copy me-1', 'aria-hidden': 'true' }), 'Copy the not-found entries']),
        el('span', { id: 'paste-copy-status', className: 'small text-muted', 'aria-live': 'polite' }),
        el('span', { id: 'paste-index', className: 'small text-muted ms-auto' })
      ]),
      el('div', { className: 'table-responsive' }, [el('table', { id: 'paste-table', className: 'table table-sm edr-table paste-table mb-0' }, [
        el('thead', null, [el('tr', null, [
          el('th', { className: 'col-line', text: 'Line' }), el('th', { className: 'col-input', text: 'Entry' }), el('th', { className: 'col-status', text: 'Result' }),
          el('th', { className: 'col-host', text: 'Host' })
        ])]),
        el('tbody', { id: 'paste-body' })
      ])]),
      el('div', { id: 'paste-pager', className: 'te-pager' })
    ])]));
    b.appendChild(el('div', { id: 'paste-continue', className: 'paste-continue', role: 'status', 'aria-live': 'polite', hidden: true }));
    state.built = true;
  }

  function apply(changes) {
    Object.keys(changes).forEach(function (k) { state.view[k] = changes[k]; });
    writeUrl();
    renderResults();
  }

  function renderCounter() {
    var c = $('paste-counter');
    if (c) c.textContent = fmtN(filledLines(state.text)) + ' line' + (filledLines(state.text) === 1 ? '' : 's') + ' with hosts';
  }

  function changed() { return !!state.result && state.resultText !== state.text; }
  function renderChanged() { var c = $('paste-changed'); if (c) c.hidden = !changed(); }

  function renderIntent() {
    var d = D();
    var b = $('paste-intent');
    if (!b) return;
    d.clear(b);
    var p = presetOf(state.view.edit);
    b.hidden = !p;
    if (!p) return;
    var id = (p.add[0] || p.remove[0]);
    b.appendChild(d.el('i', { className: 'lu lu-tag me-1', 'aria-hidden': 'true' }));
    b.appendChild(d.el('span', { id: 'paste-intent-text', text: 'The tag editor opens with this tag ' + (p.add.length ? 'to add' : 'to remove') + ' already picked.' }));
    b.appendChild(d.el('button', { type: 'button', className: 'btn btn-link btn-sm p-0 ms-2', onclick: function () { state.view.edit = ''; writeUrl(); renderIntent(); } }, ['Dismiss']));
    D().inventoryApi('tags').then(function (r) {
      var t = ((r && r.data) || []).filter(function (x) { return x.id === id; })[0];
      var s = $('paste-intent-text');
      if (t && s && state.view.edit) s.textContent = 'The tag editor opens with ' + t.name + ' ' + (p.add.length ? 'to add' : 'to remove') + ' already picked.';
    }).catch(function (e) { if (!sessionEnded(e)) console.error('[tags] could not read the tag names for the host list:', e); });
  }

  function clearAll() {
    state.text = '';
    state.result = null;
    state.resultText = null;
    state.resultAt = 0;
    state.picks = {};
    $('paste-text').value = '';
    showError('');
    saveDraft();
    state.view.show = '';
    state.view.page = 1;
    writeUrl();
    renderCounter();
    renderResults();
    $('paste-text').focus();
  }

  function errText(e) {
    if (e && e.status === 413 && !(e.data && e.data.code === 'host_list_too_large')) return 'The list is too long (at most 200,000 characters)';
    return E().errText(e);
  }

  function validate() {
    if (state.busy) return;
    if (!filledLines(state.text)) { showError('Paste at least one host first.'); return; }
    state.busy = true;
    showError('');
    $('paste-session').hidden = true;
    var btn = $('paste-validate');
    btn.disabled = true;
    var text = state.text;
    var seq = ++state.seq;
    D().api('tags/host-list/validate', { method: 'POST', body: { lines: linesOf(text) } }).then(function (r) {
      state.busy = false;
      btn.disabled = false;
      if (seq !== state.seq) return;
      state.result = r;
      state.resultText = text;
      state.resultAt = Date.now();
      state.picks = {};
      state.view.page = 1;
      writeUrl();
      saveDraft();
      renderResults();
    }).catch(function (e) {
      state.busy = false;
      btn.disabled = false;
      if (seq !== state.seq) return;
      if (sessionEnded(e)) { $('paste-session').hidden = false; return; }
      console.error('[tags] validating the host list failed:', e);
      showError('Validate: ' + errText(e));
    });
  }

  function copyMissing() {
    var text = notFoundText(state.result);
    var s = $('paste-copy-status');
    if (!text) { s.textContent = 'No entry was not found.'; return; }
    D().copyText(text).then(function () {
      s.textContent = 'Copied ' + fmtN(text.split('\n').length) + ' entr' + (text.split('\n').length === 1 ? 'y' : 'ies') + '.';
    }, function (e) {
      console.warn('[tags] copying the not-found entries to the clipboard was refused:', e);
      s.textContent = 'The browser refused the clipboard: shown below the table to copy by hand.';
      var pager = $('paste-pager');
      var ta = D().el('textarea', { className: 'form-control form-control-sm mt-2 paste-copy-fallback', rows: '4', readonly: true, 'aria-label': 'Not-found entries' });
      ta.value = text;
      pager.appendChild(ta);
      ta.select();
    });
  }

  function tile(status, n, label) {
    var el = D().el;
    var on = state.view.show === status;
    return el('button', {
      type: 'button', className: 'paste-tile' + (on ? ' is-on' : '') + (n ? '' : ' is-zero') + ' paste-' + status, 'aria-pressed': on ? 'true' : 'false',
      title: on ? 'Show every entry' : 'Show only these entries',
      onclick: function () { apply({ show: on ? '' : status, page: 1 }); }
    }, [el('span', { className: 'paste-tile-v', text: fmtN(n) }), el('span', { className: 'paste-tile-l', text: label })]);
  }

  function hostLine(h) {
    var el = D().el;
    // Enough to tell same-named hosts apart: FQDN, IP, group, online state, last sync (console time)
    var bits = [h.fqdn && h.fqdn !== String(h.name).toLowerCase() ? h.fqdn : null, h.ip, h.group,
      h.online === true ? 'online' : h.online === false ? 'offline' : null, h.lastSync ? 'last sync ' + String(h.lastSync).replace('T', ' ').slice(0, 16) : null].filter(Boolean);
    return el('span', { className: 'paste-host' }, [
      el('a', { href: '/dashboard/hosts/' + encodeURIComponent(h.protectedEntityId), target: '_blank', rel: 'noopener', className: 'paste-host-name', text: h.name, title: 'Open the host in a new tab' }),
      bits.length ? el('span', { className: 'paste-host-meta', text: bits.join(' · ') }) : null
    ]);
  }

  function noteOf(r) {
    if (r.status === 'duplicate') return 'same host as line ' + r.duplicateOf + ': counted once';
    if (r.status === 'not_eligible') return E().skipLabel(r.reason) + ': the editor would skip it';
    if (r.status === 'invalid') return REASON_LABELS[r.reason] || 'not a host name';
    if (r.status === 'not_found') return REASON_LABELS[r.reason] || 'no host with this name or FQDN in the index';
    if (r.status === 'matched') return VIA_LABELS[r.via] || '';
    return '';
  }

  function candidateList(r) {
    var el = D().el;
    var picks = state.picks[r.line] || {};
    var list = el('div', { className: 'paste-cands', role: 'group', 'aria-label': 'Hosts matching ' + r.input });
    list.appendChild(el('div', { className: 'small text-muted mb-1', text: fmtN(r.candidates.length) + (r.moreCandidates ? '+' : '') + ' hosts match ' + (VIA_LABELS[r.via] || '') + ': tick the ones you mean, or leave all unticked to leave this entry out.' }));
    r.candidates.forEach(function (c) {
      var off = !!c.skipReason || !!c.listedOnLine;
      var id = 'paste-c-' + r.line + '-' + c.protectedEntityId;
      list.appendChild(el('div', { className: 'form-check paste-cand' }, [
        el('input', {
          id: id, className: 'form-check-input', type: 'checkbox', disabled: off ? true : null, checked: (picks[c.protectedEntityId] && !off) || c.listedOnLine ? true : null,
          onchange: function (e) {
            var p = state.picks[r.line] || (state.picks[r.line] = {});
            if (e.target.checked) p[c.protectedEntityId] = true; else delete p[c.protectedEntityId];
            saveDraft();
            renderContinue();
          }
        }),
        el('label', { className: 'form-check-label', for: id }, [hostLine(c),
          c.skipReason ? el('span', { className: 'small text-muted ms-2', text: 'not eligible: ' + E().skipLabel(c.skipReason) }) : null,
          c.listedOnLine ? el('span', { className: 'small text-muted ms-2', text: 'already in the list (line ' + c.listedOnLine + ')' }) : null])
      ]));
    });
    if (r.moreCandidates) list.appendChild(el('div', { className: 'small text-muted', text: 'More hosts match than listed here: enter the FQDN or the IP address instead.' }));
    return list;
  }

  function renderResults() {
    var d = D();
    var el = d.el;
    var res = state.result;
    var card = $('paste-results');
    if (!card) return;
    card.hidden = !res;
    renderChanged();
    renderContinue();
    if (!res) return;
    var s = res.summary || {};
    var tiles = $('paste-tiles');
    d.clear(tiles);
    [['matched', s.matched, 'matched'], ['not_found', s.notFound, 'not found'], ['ambiguous', s.ambiguous, 'ambiguous'], ['duplicate', s.duplicates, 'duplicates'],
      ['not_eligible', s.notEligible, 'not eligible'], ['invalid', s.invalid, 'invalid']].forEach(function (t) { tiles.appendChild(tile(t[0], t[1], t[2])); });
    tiles.appendChild(el('span', { className: 'small text-muted paste-tiles-note', text: fmtN(s.entries) + ' entries on ' + fmtN(s.lines - s.ignoredLines) + ' lines' + (s.ignoredLines ? ' (' + fmtN(s.ignoredLines) + ' blank or comment lines ignored)' : '') }));
    $('paste-show').value = state.view.show || 'all';
    $('paste-copy-missing').disabled = !s.notFound;
    $('paste-copy-status').textContent = '';
    var idx = res.index || {};
    $('paste-index').textContent = (idx.lastSyncAt ? 'Host index as of ' + d.relTime(idx.lastSyncAt) : 'Host index not synced yet') + (idx.stale ? ' (stale)' : '');
    var rows = filterResults(res.results, state.view.show);
    var pages = Math.max(1, Math.ceil(rows.length / PAGE_ROWS));
    if (state.view.page > pages) { state.view.page = pages; writeUrl(); }
    var tb = $('paste-body');
    d.clear(tb);
    rows.slice((state.view.page - 1) * PAGE_ROWS, state.view.page * PAGE_ROWS).forEach(function (r) {
      tb.appendChild(el('tr', { className: 'paste-row is-' + r.status }, [
        el('td', { className: 'col-line', text: String(r.line) }),
        el('td', { className: 'col-input' }, [el('span', { className: 'cell-trunc font-mono', text: r.input, title: r.input })]),
        el('td', { className: 'col-status' }, [el('span', { className: 'badge ' + (STATUS_BADGE[r.status] || 'badge-muted-neutral'), text: STATUS_LABELS[r.status] || r.status })]),
        el('td', { className: 'col-host' }, r.status === 'ambiguous' && r.candidates ? [candidateList(r)]
          : [r.host ? hostLine(r.host) : null, el('span', { className: 'paste-note small text-muted', text: noteOf(r) })])
      ]));
    });
    if (!rows.length) tb.appendChild(el('tr', null, [el('td', { colspan: '4', className: 'text-muted small', text: 'No entries with this result.' })]));
    var pager = $('paste-pager');
    d.clear(pager);
    if (pages > 1) {
      var btn = function (label, page, off) { return el('button', { type: 'button', className: 'btn btn-sm btn-outline-secondary', disabled: off ? true : null, onclick: function () { apply({ page: page }); } }, [label]); };
      pager.appendChild(btn('Prev', state.view.page - 1, state.view.page <= 1));
      pager.appendChild(el('span', { className: 'small text-muted', text: 'Page ' + state.view.page + ' of ' + pages + ' · ' + fmtN(rows.length) + ' entries' }));
      pager.appendChild(btn('Next', state.view.page + 1, state.view.page >= pages));
    }
  }

  function renderContinue() {
    var d = D();
    var el = d.el;
    var bar = $('paste-continue');
    if (!bar) return;
    d.clear(bar);
    bar.hidden = !state.result;
    if (!state.result) return;
    var ids = readyIds(state.result, state.picks);
    var max = (state.result.limits && state.result.limits.maxHosts) || (state.write && state.write.limits && state.write.limits.maxHosts) || 2000;
    var stale = changed() || Date.now() - state.resultAt >= RESULT_TTL_MS;
    var tooMany = ids.length > max;
    bar.appendChild(el('i', { className: 'lu lu-check-circle', 'aria-hidden': 'true' }));
    bar.appendChild(el('strong', { text: fmtN(ids.length) + (ids.length === 1 ? ' host' : ' hosts') + ' ready' }));
    bar.appendChild(el('span', { className: 'small text-muted', text: stale ? (changed() ? 'validate the changed list first' : 'validated over 30 minutes ago: validate again')
      : tooMany ? 'at most ' + fmtN(max) + ' hosts per operation: split the list' : 'the editor shows the preview before anything is written' }));
    bar.appendChild(el('button', {
      type: 'button', className: 'btn btn-sm btn-edr ms-auto', id: 'paste-edit-tags', disabled: !ids.length || stale || tooMany ? true : null,
      onclick: function () { openEditor(ids); }
    }, [el('i', { className: 'lu lu-tag me-1', 'aria-hidden': 'true' }), 'Edit tags on ' + fmtN(ids.length) + (ids.length === 1 ? ' host…' : ' hosts…')]));
  }

  function openEditor(ids) {
    if (!ids.length || changed() || Date.now() - state.resultAt >= RESULT_TTL_MS) return;
    E().open({ hosts: { ids: ids }, count: ids.length, label: fmtN(ids.length) + (ids.length === 1 ? ' host' : ' hosts') + ' from the pasted list', source: 'hosts of the validated list', preset: presetOf(state.view.edit) });
  }

  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && $('paste-session')) $('paste-session').hidden = true;
  });

  window.EdrTagPaste = {
    show: function () {
      state.active = true;
      state.view = parsePasteQuery(window.location.search);
      if (!E()) { console.error('[tags] tags-editor.js is not loaded'); return; }
      Promise.all([E().status(true), whoAmI()]).then(function (r) {
        var s = r[0];
        if (!state.active) return;
        var d = D();
        if (!E().canWrite(s)) {
          state.built = false;
          d.clear(box());
          box().appendChild(header());
          box().appendChild(d.el('div', { className: 'edr-empty', text: s && !s.enabled ? 'Tag changes are switched off on this server.' : 'Pasting a host list to change tags is for dashboard admins only.' }));
          return;
        }
        state.write = s;
        if (!state.built || !$('paste-text')) build();
        if (state.user !== r[1]) { state.text = ''; state.result = null; state.resultText = null; state.resultAt = 0; state.picks = {}; }
        state.user = r[1];
        var draft = readDraft(state.user);
        if (draft) {
          state.text = draft.text;
          state.result = draft.result || null;
          state.resultText = typeof draft.resultText === 'string' ? draft.resultText : null;
          state.resultAt = draft.result ? draft.resultAt : 0;
          state.picks = draft.picks && typeof draft.picks === 'object' ? draft.picks : {};
        } else if (!state.result || Date.now() - state.resultAt >= RESULT_TTL_MS) { state.result = null; state.resultText = null; state.picks = {}; }
        $('paste-text').value = state.text;
        writeUrl(); // drop invalid values from a hand-edited or old link
        renderCounter();
        renderIntent();
        renderResults();
      });
    },
    hide: function () { state.active = false; state.seq++; state.busy = false; }
  };
})();
