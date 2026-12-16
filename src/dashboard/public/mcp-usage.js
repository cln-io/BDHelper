/* global document, fetch, window, console, history, URLSearchParams */
/* MCP usage card on the Status page (every dashboard user): GET /dashboard/api/mcp/usage?days=1|7|31
 * (src/dashboard/mcp-usage.ts). Calls over time, per tool (calls, failure rate, top error codes, p50 / p95 latency,
 * users), never-used tools, per user (admins only), the slowest and the recent failed calls with their truncated
 * argument preview (admins: everyone's; others: their own).
 * The open report follows the URL: /dashboard/status/mcp/usage, the window in ?days= (7 is the default and not
 * written), replaceState; restored on load and on Back/Forward. Failures are shown on the card and logged
 * (console.error; client-errors.js reports the failed API call to the service log). Text via textContent only. */
(function () {
  'use strict';

  var API = '/dashboard/api/mcp/usage';
  var PATH = '/dashboard/status/mcp/usage';
  var DAYS = [1, 7, 31];
  var state = { open: false, days: 7, data: null, loading: false, loadingDays: null, seq: 0 };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function onRoute() { return /^\/dashboard\/status\/mcp\/usage\/?$/.test(window.location.pathname); }
  /** The Status page or one of its card views (/dashboard/status/mcp, /verify, /errors...). */
  function onStatus() { return /^\/dashboard\/status(\/|$)/.test(window.location.pathname); }

  function daysFromUrl() {
    var d = Number(new URLSearchParams(window.location.search).get('days'));
    return DAYS.indexOf(d) >= 0 ? d : 7;
  }

  function showError(msg) {
    var b = $('mu-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function pct(r) { return (Math.round(r * 1000) / 10) + ' %'; }
  function ms(v) { return v === null || v === undefined ? '–' : v >= 10000 ? (Math.round(v / 100) / 10) + ' s' : v + ' ms'; }
  function when(iso) {
    if (!iso) return '–';
    var d = new Date(iso);
    return isNaN(d.getTime()) ? iso : d.toLocaleString();
  }

  function td(text, cls) { return el('td', cls, text); }

  function codes(list) {
    var c = el('td');
    (list || []).forEach(function (x) {
      c.appendChild(el('span', 'badge badge-muted-danger me-1', x.code + ' ×' + x.count));
    });
    if (!list || !list.length) c.textContent = '–';
    return c;
  }

  function outcomeBadge(o, code) {
    var cls = o === 'ok' ? 'badge-muted-success' : o === 'refused' ? 'badge-muted-warning' : 'badge-muted-danger';
    return el('span', 'badge ' + cls, o === 'ok' ? 'ok' : (code || o));
  }

  function renderTotals(d) {
    var t = d.totals;
    var box = $('mu-totals');
    clear(box);
    [
      ['Calls', String(t.calls)],
      ['Failed', (t.errors + t.refused) + ' (' + pct(t.failureRate) + ')'],
      ['p50 / p95', ms(t.p50Ms) + ' / ' + ms(t.p95Ms)],
      ['Tools used', t.usedTools + ' of ' + t.registeredTools],
      ['Users', String(t.users)],
    ].forEach(function (kv) {
      var tile = el('div', 'mu-tile');
      tile.appendChild(el('div', 'mu-tile-label', kv[0]));
      tile.appendChild(el('div', 'mu-tile-value', kv[1]));
      box.appendChild(tile);
    });
  }

  function renderTimeline(d) {
    var box = $('mu-timeline');
    clear(box);
    var max = 0;
    d.timeline.forEach(function (b) { if (b.calls > max) max = b.calls; });
    $('mu-bucket').textContent = '(per ' + d.bucket + ', UTC)';
    box.setAttribute('aria-label', 'Calls per ' + d.bucket + ': ' + d.totals.calls + ' in total');
    d.timeline.forEach(function (b) {
      var col = el('div', 'mu-col');
      col.title = (d.bucket === 'hour' ? b.t.slice(0, 13).replace('T', ' ') + ':00' : b.t.slice(0, 10)) + ' UTC: ' + b.calls + ' call(s), ' + b.errors + ' failed';
      var h = max ? (b.calls / max) * 100 : 0;
      var stack = el('div', 'mu-stack');
      stack.style.height = h + '%';
      var ok = el('div', 'mu-ok');
      ok.style.flexGrow = String(b.calls - b.errors);
      var err = el('div', 'mu-err');
      err.style.flexGrow = String(b.errors);
      stack.appendChild(err);
      stack.appendChild(ok);
      col.appendChild(stack);
      box.appendChild(col);
    });
  }

  function renderTools(d) {
    var body = $('mu-tools');
    clear(body);
    var max = 0;
    d.tools.forEach(function (t) { if (t.calls > max) max = t.calls; });
    d.tools.forEach(function (t) {
      var tr = el('tr', t.calls ? '' : 'mu-unused');
      var name = el('td');
      name.appendChild(el('code', 'mu-tool', t.tool));
      if (!t.registered) name.appendChild(el('span', 'badge badge-muted-warning ms-1', 'not registered'));
      if (t.role === 'admin') name.appendChild(el('span', 'badge badge-muted-secondary ms-1', 'admin'));
      if (t.title) name.title = t.title;
      tr.appendChild(name);
      tr.appendChild(td(t.calls, 'num'));
      var barTd = el('td', 'mu-barcol');
      var bar = el('div', 'mu-bar');
      var okSeg = el('div', 'mu-ok');
      okSeg.style.width = (max ? (t.ok / max) * 100 : 0) + '%';
      var errSeg = el('div', 'mu-err');
      errSeg.style.width = (max ? ((t.errors + t.refused) / max) * 100 : 0) + '%';
      bar.appendChild(okSeg);
      bar.appendChild(errSeg);
      barTd.appendChild(bar);
      tr.appendChild(barTd);
      var failed = t.errors + t.refused;
      tr.appendChild(td(failed ? failed + ' (' + pct(t.failureRate) + ')' : '–', 'num' + (t.failureRate >= 0.2 && t.calls >= 3 ? ' text-danger fw-semibold' : '')));
      tr.appendChild(codes(t.topCodes));
      tr.appendChild(td(ms(t.p50Ms), 'num'));
      tr.appendChild(td(ms(t.p95Ms), 'num'));
      tr.appendChild(td(t.users || '–', 'num'));
      tr.appendChild(td(when(t.lastAt)));
      body.appendChild(tr);
    });
  }

  function renderNever(d) {
    var box = $('mu-never');
    clear(box);
    d.neverUsed.forEach(function (n) { box.appendChild(el('code', 'badge badge-muted-neutral mu-tool', n)); });
    $('mu-never-wrap').hidden = !d.neverUsed.length;
  }

  function renderUsers(d) {
    var wrap = $('mu-users-wrap');
    wrap.hidden = !d.users;
    if (!d.users) return;
    var body = $('mu-users');
    clear(body);
    d.users.forEach(function (u) {
      var tr = el('tr');
      tr.appendChild(td(u.user));
      tr.appendChild(td(u.calls, 'num'));
      tr.appendChild(td(u.tools, 'num'));
      tr.appendChild(td((u.errors + u.refused) ? (u.errors + u.refused) + ' (' + pct(u.failureRate) + ')' : '–', 'num'));
      tr.appendChild(codes(u.topCodes));
      tr.appendChild(td(ms(u.p95Ms), 'num'));
      tr.appendChild(td(when(u.lastAt)));
      body.appendChild(tr);
    });
    if (!d.users.length) body.appendChild(emptyRow(7, 'No calls in this window.'));
  }

  function emptyRow(cols, text) {
    var tr = el('tr');
    var c = el('td', 'text-muted small', text);
    c.colSpan = cols;
    tr.appendChild(c);
    return tr;
  }

  function renderCalls(d) {
    var scope = d.scope === 'all' ? '' : '(your own calls)';
    $('mu-scope-slow').textContent = scope;
    $('mu-scope-fail').textContent = scope;
    var slow = $('mu-slow');
    clear(slow);
    d.slowest.forEach(function (c) {
      var tr = el('tr');
      tr.appendChild(td(when(c.at)));
      var t = el('td');
      t.appendChild(el('code', 'mu-tool', c.tool));
      tr.appendChild(t);
      tr.appendChild(td(c.user || '–'));
      var o = el('td');
      o.appendChild(outcomeBadge(c.outcome, c.code));
      tr.appendChild(o);
      tr.appendChild(td(c.ms, 'num'));
      slow.appendChild(tr);
    });
    if (!d.slowest.length) slow.appendChild(emptyRow(5, 'No calls in this window.'));

    var fail = $('mu-fail');
    clear(fail);
    d.recentFailures.forEach(function (c) {
      var tr = el('tr');
      tr.appendChild(td(when(c.at)));
      var t = el('td');
      t.appendChild(el('code', 'mu-tool', c.tool));
      tr.appendChild(t);
      tr.appendChild(td(c.user || '–'));
      var o = el('td');
      o.appendChild(outcomeBadge(c.outcome, c.code));
      tr.appendChild(o);
      tr.appendChild(td(c.ms === null ? '–' : c.ms, 'num'));
      var a = el('td', 'mu-args');
      if (c.args) a.appendChild(el('pre', 'mu-pre font-mono mb-0', c.args));
      else a.appendChild(el('span', 'text-muted small', '(not kept)'));
      (c.issues || []).forEach(function (i) { a.appendChild(el('div', 'mu-issue small', i)); });
      tr.appendChild(a);
      fail.appendChild(tr);
    });
    if (!d.recentFailures.length) fail.appendChild(emptyRow(6, 'No failed calls in this window.'));
  }

  function render(d) {
    var pill = $('mu-pill');
    pill.hidden = false;
    var failed = d.totals.errors + d.totals.refused;
    pill.className = 'badge ' + (failed && d.totals.failureRate >= 0.1 ? 'badge-muted-warning' : 'badge-muted-info');
    pill.textContent = d.totals.calls + ' call' + (d.totals.calls === 1 ? '' : 's') + ' · ' + pct(d.totals.failureRate) + ' failed';
    $('mu-meta').textContent = 'since ' + when(d.since);
    renderTotals(d);
    renderTimeline(d);
    renderTools(d);
    renderNever(d);
    renderUsers(d);
    renderCalls(d);
    var notes = [];
    notes.push(d.scope === 'all' ? 'Admin view: every user\'s calls.' : 'Counts cover every user; the call lists show your own calls only.');
    notes.push(d.retentionDays ? 'Argument previews are kept ' + d.retentionDays + ' days (MCP_USAGE_RETENTION_DAYS), truncated and redacted.' : 'Argument previews are kept without an age limit, truncated and redacted.');
    notes.push('Code invalid_arguments / unknown_tool: the model\'s call did not match the tool\'s schema, so the tool never ran.');
    if (d.truncated) notes.push('Only the newest 100,000 calls of the window are counted.');
    if (!d.liveSearchEnabled) notes.push('Live Search is off on this server: its tools are not listed.');
    $('mu-notes').textContent = notes.join(' ');
  }

  function markDays() {
    var btns = document.querySelectorAll('#mu-card .mu-days');
    for (var i = 0; i < btns.length; i++) {
      var on = Number(btns[i].getAttribute('data-days')) === state.days;
      btns[i].classList.toggle('active', on);
      btns[i].setAttribute('aria-pressed', on ? 'true' : 'false');
    }
  }

  function load() {
    var seq = ++state.seq;
    state.loading = true;
    state.loadingDays = state.days;
    $('mu-status').textContent = 'loading…';
    return fetch(API + '?days=' + state.days, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
      .then(function (resp) {
        if (!resp.ok) {
          return resp.json().catch(function () { return null; }).then(function (b) {
            throw new Error((b && (b.error || b.message)) || ('HTTP ' + resp.status));
          });
        }
        return resp.json();
      })
      .then(function (d) {
        if (seq !== state.seq) return;
        state.data = d;
        state.loading = false;
        $('mu-status').textContent = '';
        showError('');
        render(d);
        $('mu-body').hidden = !state.open;
        $('mu-empty').hidden = state.open;
      }, function (err) {
        if (seq !== state.seq) return;
        state.loading = false;
        $('mu-status').textContent = '';
        console.error('[mcp-usage] the MCP usage report could not be loaded: ' + err.message);
        showError('The MCP usage report could not be loaded: ' + err.message);
      });
  }

  /** Follow the UI in the URL (replaceState: opening the report is not a Back step). */
  function writeUrl() {
    var p = state.open ? PATH : '/dashboard/status';
    var q = state.open && state.days !== 7 ? '?days=' + state.days : '';
    if (window.location.pathname === p && window.location.search === q) return;
    if (!state.open && !onRoute()) return; // closing: only when this view is the address
    if (!onStatus()) return; // only on the Status page and its card views
    history.replaceState(null, '', p + q);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function setOpen(open, fromUrl) {
    state.open = open;
    var btn = $('mu-show');
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.lastChild.textContent = open ? 'Hide usage' : 'Show usage';
    $('mu-body').hidden = !open || !state.data;
    $('mu-empty').hidden = open && !!state.data;
    if (open && (!state.data || state.data.days !== state.days)) load();
    if (!fromUrl) writeUrl();
  }

  function pickDays(d) {
    state.days = d;
    markDays();
    if (!state.open) { setOpen(true); return; }
    load();
    writeUrl();
  }

  function onNav() {
    if ($('mu-card').hidden) return;
    if (onRoute()) {
      var d = daysFromUrl();
      if (d !== state.days) { state.days = d; markDays(); }
      if (!state.open) setOpen(true, true);
      else if (state.loading ? state.loadingDays !== state.days : (!state.data || state.data.days !== state.days)) load();
      $('mu-card').scrollIntoView({ block: 'start' });
    } else if (state.open) setOpen(false, true);
  }

  function init() {
    var card = $('mu-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me) return;
      card.hidden = false;
      state.days = onRoute() ? daysFromUrl() : 7;
      markDays();
      $('mu-show').addEventListener('click', function () { setOpen(!state.open); });
      $('mu-refresh').addEventListener('click', function () { if (!state.open) setOpen(true); else load(); });
      var btns = document.querySelectorAll('#mu-card .mu-days');
      for (var i = 0; i < btns.length; i++) {
        btns[i].addEventListener('click', function (e) { pickDays(Number(e.currentTarget.getAttribute('data-days'))); });
      }
      window.addEventListener('popstate', onNav);
      window.addEventListener('edr:navchange', onNav);
      if (onRoute()) window.setTimeout(onNav, 0);
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
