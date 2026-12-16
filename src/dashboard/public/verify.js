/* global document, fetch, window, console, navigator, history */
/* Verification report card on the Status page (admins): GET /dashboard/api/verify (passive: the service sends
 * nothing to the console). "Run check" lists the checks with status dots, "Copy report" copies the plain-text
 * version (?format=text) for pasting. /dashboard/status/verify brings the card into view and runs it once.
 * Text is inserted via textContent only (CSP: no inline scripts or handlers). */
(function () {
  'use strict';

  var API = '/dashboard/api/verify';
  var PATH = '/dashboard/status/verify';
  var ORDER = { fail: 0, warn: 1, pending: 2, ok: 3, off: 4 };
  var PILL = { ok: 'badge-muted-success', warn: 'badge-muted-warning', fail: 'badge-muted-danger', pending: 'badge-muted-info', off: 'badge-muted-secondary' };
  var state = { text: '', running: false };
  var deepLink = false;

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function onRoute() { return /^\/dashboard\/status\/verify\/?$/.test(window.location.pathname); }

  function showError(msg) {
    var b = $('ver-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function get(format) {
    return fetch(API + (format === 'text' ? '?format=text' : ''), { headers: { Accept: format === 'text' ? 'text/plain' : 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
      .then(function (resp) {
        if (format === 'text' && resp.ok) return resp.text();
        return resp.json().catch(function () { return null; }).then(function (data) {
          if (!resp.ok) throw new Error((data && (data.error || data.message)) || ('HTTP ' + resp.status));
          return data;
        });
      });
  }

  function render(rep) {
    var list = $('ver-list');
    clear(list);
    var checks = (rep.checks || []).slice().sort(function (a, b) { return (ORDER[a.status] - ORDER[b.status]); });
    checks.forEach(function (c) {
      var li = el('li');
      li.setAttribute('data-check', c.id);
      li.appendChild(el('span', 'ver-dot ' + c.status, ''));
      li.lastChild.setAttribute('aria-hidden', 'true');
      var main = el('div', 'ver-main');
      var head = el('div');
      head.appendChild(el('span', 'ver-state', c.status));
      head.appendChild(el('span', 'ver-id', c.id));
      head.appendChild(el('span', 'ver-summary', c.summary));
      main.appendChild(head);
      if (c.hint) main.appendChild(el('div', 'ver-hint', c.hint));
      if (c.facts && Object.keys(c.facts).length) {
        var d = el('details', 'ver-facts');
        d.appendChild(el('summary', null, 'facts'));
        d.appendChild(el('pre', null, JSON.stringify(c.facts, null, 2)));
        main.appendChild(d);
      }
      li.appendChild(main);
      list.appendChild(li);
    });
    list.hidden = false;
    $('ver-empty').hidden = true;
    var pill = $('ver-pill');
    pill.hidden = false;
    pill.className = 'badge ' + (PILL[rep.verdict] || 'badge-muted-secondary');
    pill.textContent = rep.verdict;
    var c = rep.counts || {};
    $('ver-meta').textContent = ['ok', 'warn', 'fail', 'pending', 'off'].map(function (s) { return (c[s] || 0) + ' ' + s; }).join(' · ') +
      ' · ' + new Date(rep.generatedAt).toLocaleTimeString();
  }

  /** Follow the UI in the URL (replaceState: running the check is not a Back step). */
  function writeUrl() {
    if (onRoute() || !/^\/dashboard\/status\/?$/.test(window.location.pathname)) return;
    history.replaceState(null, '', PATH + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function run() {
    if (state.running) return;
    state.running = true;
    var btn = $('ver-run');
    btn.disabled = true;
    showError('');
    $('ver-status').textContent = 'checking…';
    writeUrl();
    Promise.all([get('json'), get('text')])
      .then(function (r) {
        render(r[0]);
        state.text = r[1];
        $('ver-text').value = r[1];
        $('ver-copy').disabled = false;
        $('ver-status').textContent = '';
        // a deep link: the Status cards above have rendered by now, bring the card back into view
        if (deepLink) { deepLink = false; $('ver-card').scrollIntoView({ block: 'start' }); }
      }, function (err) {
        $('ver-status').textContent = '';
        console.warn('[verify] verification report failed: ' + err.message);
        showError('Verification report failed: ' + err.message);
      })
      .then(function () { state.running = false; btn.disabled = false; });
  }

  /** Clipboard API, else the selected text area (execCommand, else the user presses Ctrl+C). */
  function copy() {
    if (!state.text) return;
    var status = $('ver-status');
    var fallback = function (why) {
      var ta = $('ver-text');
      ta.hidden = false;
      ta.focus();
      ta.select();
      var ok = false;
      try { ok = document.execCommand && document.execCommand('copy'); } catch (e) { ok = false; }
      if (!ok) console.warn('[verify] copying the report to the clipboard was refused' + (why ? ': ' + why : '') + '; the text is selected for a manual copy');
      status.textContent = ok ? 'Copied.' : 'Text selected: press Ctrl+C (⌘C) to copy.';
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(state.text).then(function () { status.textContent = 'Copied to the clipboard.'; },
        function (e) { fallback(e && e.message); });
    } else fallback('no clipboard API');
  }

  function onNav() {
    if ($('ver-card').hidden || !onRoute()) return;
    $('ver-card').scrollIntoView({ block: 'start' });
    if (!state.text && !state.running) { deepLink = true; run(); }
  }

  function init() {
    var card = $('ver-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me || !me.isAdmin) return;
      card.hidden = false;
      $('ver-run').addEventListener('click', run);
      $('ver-copy').addEventListener('click', copy);
      window.addEventListener('popstate', onNav);
      window.addEventListener('edr:navchange', onNav);
      if (onRoute()) window.setTimeout(onNav, 0);
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
