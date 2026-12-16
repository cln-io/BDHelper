/* global document, fetch, window, console, history */
/* Daily digest card on the Status page (admins): the DIGEST_* settings and the stored outcome of the last days
 * (GET /dashboard/api/digest, read from digest.db; no console request), and two buttons that ask the digest lane
 * for a preview or a send now (POST /dashboard/api/digest/run; the lane runs it at its next tick, this card polls
 * GET /dashboard/api/digest/requests/<id>). The preview is shown in a sandboxed frame (the mail's HTML, served with
 * its own policy) and as plain text.
 * The shown preview follows the URL: /dashboard/status/digest (replaceState), restored on load and on Back/Forward.
 * Failures are shown on the card and logged (console.error; client-errors.js reports failed API calls to the
 * service log). Text is inserted via textContent only (CSP: no inline scripts or handlers). */
(function () {
  'use strict';

  var API = '/dashboard/api/digest';
  var PATH = '/dashboard/status/digest';
  var POLL_MS = 3000;
  var POLL_MAX = 200; // ~10 minutes
  var state = { status: null, open: false, polling: null, shownId: null };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function onRoute() { return /^\/dashboard\/status\/digest\/?$/.test(window.location.pathname); }
  function onStatus() { return /^\/dashboard\/status\/?$/.test(window.location.pathname); }

  function showError(msg) {
    var b = $('digest-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function call(method, path, body) {
    return fetch(API + path, {
      method: method,
      headers: body ? { Accept: 'application/json', 'Content-Type': 'application/json' } : { Accept: 'application/json' },
      credentials: 'same-origin', cache: 'no-store', body: body ? JSON.stringify(body) : undefined
    }).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) {
          var why = (data && (data.error || data.message)) || resp.statusText || ('HTTP ' + resp.status);
          console.error('[digest] ' + method + ' ' + API + path + ' failed: HTTP ' + resp.status + ': ' + why);
          var e = new Error(why);
          e.status = resp.status;
          throw e;
        }
        return data;
      });
    }, function (e) {
      console.error('[digest] ' + method + ' ' + API + path + ' failed (no answer): ' + (e && e.message));
      throw e;
    });
  }

  function when(iso) { return iso ? new Date(iso).toLocaleString() : '-'; }

  var DAY_STATE = {
    claimed: 'being built', sending: 'being sent', sent: 'sent', notice_sent: '"unavailable" notice sent', failed: 'failed, will retry',
    gave_up: 'not sent', skipped: 'skipped', interrupted: 'interrupted while sending (not resent)'
  };

  function renderStatus(s) {
    state.status = s;
    var dl = $('digest-config');
    clear(dl);
    function row(k, v) { dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', 'font-mono', v)); }
    row('Daily mail', s.enabled ? 'on (DIGEST_ENABLED=true)' : 'off (DIGEST_ENABLED is not true)');
    row('Time', s.time + ' ' + s.timeZone + (s.skipWeekends ? ', not on weekends' : ''));
    row('Recipients', s.recipients + ' (DIGEST_RECIPIENTS)');
    row('Incidents', s.includeOrganizationIncidents ? 'endpoint and organization (' + s.includeOrganizationSource + ')' : 'endpoint only (' + s.includeOrganizationSource + ')');
    row('Retries', s.maxAttempts + ' tries, ' + s.retryMinutes + ' min apart, within ' + s.catchUpHours + ' h; then ' + (s.onFailure === 'skip' ? 'nothing is sent' : 'an "unavailable" notice'));
    row('Lane', s.lane.active ? 'running (last tick ' + when(s.lane.lastTick) + ')' : s.lane.lastTick ? 'not ticking since ' + when(s.lane.lastTick) : 'not started (starts after the first console login)');
    if (s.enabled) row('Next digest', when(s.nextAt));
    if (s.today) row('Today', (DAY_STATE[s.today.state] || s.today.state) + (s.today.attempts ? ' (' + s.today.attempts + ' attempt' + (s.today.attempts === 1 ? '' : 's') + ')' : '') + (s.today.reason ? ': ' + s.today.reason : ''));

    var w = $('digest-warnings');
    clear(w);
    (s.warnings || []).forEach(function (t) { w.appendChild(el('div', null, t)); });
    w.hidden = !(s.warnings && s.warnings.length);

    var days = $('digest-days');
    clear(days);
    (s.recentDays || []).forEach(function (d) {
      var li = el('li', 'text-muted');
      li.textContent = d.day + ': ' + (DAY_STATE[d.state] || d.state) + (d.recipients ? ' to ' + d.recipients + ' recipient' + (d.recipients === 1 ? '' : 's') : '') + (d.reason && d.state !== 'sent' ? ' (' + d.reason + ')' : '');
      days.appendChild(li);
    });
    days.hidden = !(s.recentDays && s.recentDays.length);

    var pill = $('digest-pill');
    pill.hidden = false;
    var bad = s.enabled && (!s.mailConfigured || !s.recipients || (s.today && (s.today.state === 'gave_up' || s.today.state === 'interrupted')));
    pill.className = 'badge ' + (bad ? 'badge-muted-warning' : s.enabled ? 'badge-muted-success' : 'badge-muted-secondary');
    pill.textContent = s.enabled ? (bad ? 'needs attention' : 'on') : 'off';
    $('digest-meta').textContent = s.enabled && s.nextAt ? 'next ' + when(s.nextAt) : '';
    $('digest-send').disabled = !s.recipients || !s.mailConfigured;
    $('digest-send').title = !s.recipients ? 'DIGEST_RECIPIENTS has no valid address' : !s.mailConfigured ? 'SMTP_SERVER is not set' : 'Mail the digest of the last 24 h to the ' + s.recipients + ' configured recipient(s) now';
  }

  function load() {
    return call('GET', '').then(function (s) {
      renderStatus(s);
      return s;
    }, function (e) {
      $('digest-meta').textContent = 'Could not read the digest settings: ' + e.message;
      throw e;
    });
  }

  /** Follow the UI in the URL (replaceState: showing the preview is not a Back step). */
  function writeUrl(open) {
    var p = open ? PATH : '/dashboard/status';
    if (window.location.pathname === p) return;
    if (open ? !onStatus() : !onRoute()) return; // only between the Status page and its digest view
    history.replaceState(null, '', p + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function hideResult(fromUrl) {
    state.open = false;
    $('digest-result').hidden = true;
    $('digest-frame').removeAttribute('src');
    $('digest-empty').hidden = false;
    if (!fromUrl) writeUrl(false);
  }

  /** Show a finished request: subject, the HTML in the sandboxed frame, the plain text. */
  function showRequest(r, fromUrl) {
    if (!r) return;
    var st = $('digest-status');
    if (r.state === 'failed') {
      st.textContent = '';
      showError((r.mode === 'send' ? 'Send now' : 'Preview') + ' failed: ' + (r.error || 'unknown error'));
      return;
    }
    if (r.state !== 'done') return;
    showError('');
    st.textContent = r.mode === 'send' ? 'Sent to ' + (r.recipients || 0) + ' recipient(s) at ' + when(r.finishedAt) + '.' : 'Preview built at ' + when(r.finishedAt) + '.';
    $('digest-subject').textContent = r.subject || '';
    var frame = $('digest-frame');
    if (r.hasHtml) {
      if (state.shownId !== r.id) frame.src = API + '/requests/' + encodeURIComponent(r.id) + '/preview.html';
      frame.hidden = false;
    } else frame.hidden = true;
    $('digest-text').textContent = r.text || '';
    $('digest-text').hidden = !r.text;
    $('digest-result').hidden = false;
    $('digest-empty').hidden = true;
    state.shownId = r.id;
    state.open = true;
    if (!fromUrl) writeUrl(true);
  }

  function busy(on) {
    $('digest-preview').disabled = on;
    $('digest-send').disabled = on || !(state.status && state.status.recipients && state.status.mailConfigured);
  }

  /** Poll one request until it is done or failed (the lane runs it at its next tick). */
  function poll(id, n) {
    state.polling = id;
    call('GET', '/requests/' + encodeURIComponent(id)).then(function (d) {
      if (state.polling !== id) return;
      var r = d.request;
      if (r.state === 'pending' || r.state === 'running' || r.state === 'sending') {
        $('digest-status').textContent = r.state === 'pending' ? 'waiting for the digest lane (next tick)…' : r.state === 'sending' ? 'sending…' : 'reading the console…';
        if (n >= POLL_MAX) {
          busy(false);
          state.polling = null;
          console.error('[digest] request ' + id + ' still ' + r.state + ' after ' + Math.round(POLL_MAX * POLL_MS / 60000) + ' min: the digest lane may not be running');
          showError('No result yet: the digest lane may not be running (see Lane above). The request stays queued.');
          return;
        }
        window.setTimeout(function () { poll(id, n + 1); }, POLL_MS);
        return;
      }
      state.polling = null;
      busy(false);
      if (r.state === 'failed') console.error('[digest] ' + r.mode + ' failed: ' + (r.error || 'unknown error'));
      showRequest(r, false);
      load().catch(function () { /* shown */ });
    }, function (e) {
      state.polling = null;
      busy(false);
      $('digest-status').textContent = '';
      showError('Could not read the request: ' + e.message);
    });
  }

  function run(mode) {
    if (mode === 'send') {
      var n = state.status ? state.status.recipients : 0;
      if (!window.confirm('Mail the digest of the last 24 hours to the ' + n + ' configured recipient(s) now?')) return;
    }
    showError('');
    busy(true);
    $('digest-status').textContent = 'requested…';
    call('POST', '/run', { mode: mode }).then(function (d) {
      poll(d.request.id, 0);
    }, function (e) {
      busy(false);
      $('digest-status').textContent = '';
      showError((mode === 'send' ? 'Send now' : 'Preview') + ' refused: ' + e.message);
    });
  }

  function bringIntoView() {
    var card = $('digest-card');
    card.scrollIntoView({ block: 'start' });
    var at = window.scrollY;
    [250, 700, 1500].forEach(function (ms) {
      window.setTimeout(function () {
        if (!onRoute() || window.scrollY !== at) return; // the user moved on
        card.scrollIntoView({ block: 'start' });
        at = window.scrollY;
      }, ms);
    });
  }

  /** The URL decides whether the latest result is shown: /dashboard/status/digest shows it (load, Back/Forward, a link). */
  function onNav() {
    if ($('digest-card').hidden) return;
    if (onRoute()) {
      bringIntoView();
      if (!state.open) {
        var r = state.status && state.status.latestRequest;
        if (r && r.state === 'done') {
          call('GET', '/requests/' + encodeURIComponent(r.id)).then(function (d) { if (onRoute()) showRequest(d.request, true); }, function () { /* logged */ });
        } else if (r && (r.state === 'pending' || r.state === 'running' || r.state === 'sending') && !state.polling) {
          busy(true);
          poll(r.id, 0);
        }
      }
    } else if (state.open) hideResult(true);
  }

  function init() {
    var card = $('digest-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me || !me.isAdmin) return;
      card.hidden = false;
      $('digest-preview').addEventListener('click', function () { run('preview'); });
      $('digest-send').addEventListener('click', function () { run('send'); });
      window.addEventListener('popstate', onNav);
      window.addEventListener('edr:navchange', onNav);
      load().then(function (s) {
        var r = s.latestRequest;
        // A request still running from before the reload: follow it
        if (r && (r.state === 'pending' || r.state === 'running' || r.state === 'sending') && !state.polling) { busy(true); poll(r.id, 0); }
        if (onRoute()) onNav();
      }, function () { /* shown */ });
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
