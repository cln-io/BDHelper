/* global document, fetch, window, console */
/* Mail card on the Status page (admins): the effective relay settings (GET /dashboard/api/mail, no
 * secrets) and configuration warnings. A test mail is sent via POST /dashboard/api/mail/test (API docs).
 * Text is inserted via textContent only (CSP: no inline scripts or handlers). */
(function () {
  'use strict';

  var API = '/dashboard/api/';

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function call(path) {
    return fetch(API + path, {
      method: 'GET', headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store'
    }).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) console.warn('[mail] GET ' + API + path + ' failed: HTTP ' + resp.status + ': ' + ((data && (data.error || data.message)) || resp.statusText) + (data && data.hint ? ' | hint: ' + data.hint : ''));
        return { status: resp.status, ok: resp.ok, data: data };
      });
    }, function (e) {
      console.warn('[mail] GET ' + API + path + ' failed (no answer): ' + (e && e.message));
      throw e;
    });
  }

  var SWITCH = { 'true': 'MAIL_ENABLED=true', 'false': 'MAIL_ENABLED=false', unset: 'MAIL_ENABLED unset: on while SMTP_SERVER is set' };

  function renderConfig(m) {
    var dl = $('mail-config');
    clear(dl);
    function row(k, v) { dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', 'font-mono', v)); }
    row('Notifications', (m.enabled ? 'on' : 'off') + ' (' + (SWITCH[m.enabledSetting] || m.enabledSetting) + ')');
    row('Relay', m.host ? m.host + ':' + m.port : 'not set (SMTP_SERVER)');
    row('Authentication', m.authentication + (m.authentication !== 'none' ? (m.hasUser ? ' (user set)' : ' (no SMTP_USER_NAME)') : ''));
    row('TLS', m.secure ? 'implicit TLS' : 'STARTTLS ' + (m.startTlsAuto ? 'auto' : 'off') + (m.tlsInsecure ? ', certificate not verified' : ''));
    row('EHLO name', m.domain || '(default)');
    row('From', m.from);
    row('Link base', m.baseUrl || '(MAIL_BASE_URL not set)');
    row('Bcc', m.bcc ? 'MAIL_BCC set' : 'none');
    if (m.lastSend) row('Last send', new Date(m.lastSend.at).toLocaleString() + (m.lastSend.ok ? ' ok' : ' failed: ' + (m.lastSend.error || '')));

    var w = $('mail-warnings');
    clear(w);
    (m.warnings || []).forEach(function (t) { w.appendChild(el('div', null, t)); });
    w.hidden = !(m.warnings && m.warnings.length);

    var pill = $('mail-pill');
    pill.hidden = false;
    pill.className = 'badge ' + (m.enabled ? 'badge-muted-success' : m.configured ? 'badge-muted-warning' : 'badge-muted-secondary');
    pill.textContent = m.enabled ? 'notifications on' : m.configured ? 'notifications off' : 'not configured';
  }

  function load() {
    return call('mail').then(function (r) {
      if (r.ok && r.data) renderConfig(r.data);
      else $('mail-meta').textContent = 'Could not read the mail settings (HTTP ' + r.status + ')';
    }, function () { $('mail-meta').textContent = 'Could not read the mail settings'; });
  }

  function init() {
    var card = $('mail-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me || !me.isAdmin) return;
      card.hidden = false;
      load();
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
