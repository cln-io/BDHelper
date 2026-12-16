/* global document, fetch, window, console */
/* Firewall check card on the Status page (admins): GET /dashboard/api/network, the verdict per
 * GravityZone destination. Text is
 * inserted via textContent only (CSP: no inline scripts or handlers). */
(function () {
  'use strict';

  var BADGE = {
    reachable: 'badge-muted-success', blocked: 'badge-muted-danger', refused: 'badge-muted-danger',
    'dns-failed': 'badge-muted-warning', 'tls-error': 'badge-muted-warning', unknown: 'badge-muted-secondary'
  };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function fmtMs(ms) {
    if (typeof ms !== 'number' || !isFinite(ms)) return '';
    return ms < 1000 ? ms + ' ms' : (ms / 1000).toFixed(1) + ' s';
  }

  function showError(msg) {
    var b = $('net-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function render(rep) {
    var body = $('net-body');
    clear(body);
    var targets = (rep && rep.targets) || [];
    $('net-empty').hidden = true;
    $('net-table-wrap').hidden = false;
    targets.forEach(function (t) {
      var tr = el('tr');
      var dest = el('td');
      dest.appendChild(el('div', 'net-host font-mono', t.host));
      dest.appendChild(el('div', 'small text-muted', t.label + (t.via === 'proxy' ? ' · via proxy' : '')));
      tr.appendChild(dest);
      tr.appendChild(el('td', 'font-mono', t.addresses && t.addresses.length ? t.addresses.join(', ') : '–'));
      tr.appendChild(el('td', 'font-mono', t.port));
      tr.appendChild(el('td', null, t.purpose));
      var v = el('td');
      v.appendChild(el('span', 'badge ' + (BADGE[t.status] || 'badge-muted-secondary'), t.status));
      tr.appendChild(v);
      tr.appendChild(el('td', 'text-end text-muted', t.tcpMs === null || t.tcpMs === undefined ? '' : fmtMs(t.tcpMs)));
      var parts = [];
      if (t.tlsAuthorized !== null && t.tlsAuthorized !== undefined) parts.push('TLS ' + (t.tlsAuthorized ? 'trusted' : 'untrusted'));
      if (t.httpStatus) parts.push('HTTP ' + t.httpStatus + (t.server ? ' (' + t.server + ')' : ''));
      if (t.error) parts.push(t.error);
      var d = el('td', 'net-detail', parts.join(' · ') || '–');
      if (t.hint) d.appendChild(el('div', 'net-hint', t.hint));
      tr.appendChild(d);
      body.appendChild(tr);
    });
    var bad = targets.filter(function (t) { return t.status !== 'reachable'; });
    var sum = $('net-summary');
    clear(sum);
    sum.hidden = false;
    sum.className = 'net-summary ' + (bad.length || !targets.length ? 'fail' : 'ok');
    sum.appendChild(el('i', 'lu ' + (bad.length ? 'lu-shield-alert' : 'lu-shield-check') + ' me-2'));
    sum.appendChild(el('span', null, !targets.length ? 'No destination could be derived from the running configuration.'
      : bad.length ? bad.length + ' of ' + targets.length + ' unreachable: ' + bad.map(function (t) { return t.host + ':' + t.port + ' (' + t.status + ')'; }).join(', ')
        : 'All ' + targets.length + ' destinations are reachable from this container.'));
    var pill = $('net-pill');
    pill.hidden = false;
    pill.className = 'badge ' + (bad.length ? 'badge-muted-danger' : 'badge-muted-success');
    pill.textContent = bad.length ? bad.length + ' unreachable' : 'all reachable';
    $('net-meta').textContent = 'from ' + (rep.sourceNode || '?') + ' · ' + fmtMs(rep.durationMs) + ' · ' + new Date(rep.generatedAt).toLocaleTimeString();
    var notes = $('net-notes');
    clear(notes);
    (rep.notes || []).forEach(function (n) { notes.appendChild(el('div', null, n)); });
    notes.hidden = !(rep.notes && rep.notes.length);
  }

  function check() {
    var btn = $('net-check');
    var status = $('net-status');
    btn.disabled = true;
    showError('');
    var t0 = Date.now();
    status.textContent = 'checking…';
    var timer = window.setInterval(function () { status.textContent = 'checking… ' + Math.floor((Date.now() - t0) / 1000) + ' s'; }, 250);
    fetch('/dashboard/api/network', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
      .then(function (resp) {
        return resp.json().catch(function () { return null; }).then(function (data) {
          if (!resp.ok) throw new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
          return data;
        });
      })
      .then(function (rep) { render(rep); status.textContent = ''; },
        function (err) { status.textContent = ''; console.warn('[network] firewall check failed: ' + err.message); showError('Firewall check failed: ' + err.message); })
      .then(function () { window.clearInterval(timer); btn.disabled = false; });
  }

  function init() {
    var card = $('net-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me || !me.isAdmin) return;
      card.hidden = false;
      $('net-check').addEventListener('click', check);
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
