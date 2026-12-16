/* global window, navigator, console, URL */
/* Browser-side errors of the dashboard pages go to the service's error log (POST /dashboard/api/client-errors):
 * window.onerror, unhandled promise rejections, and every failed same-origin API call (the fetch of every
 * page helper, wrapped here once, so app.js / mail.js / network.js / inventory.js need no change). Loaded
 * before the other scripts. The server takes the user from the SSO headers and keeps only URL paths; this
 * side caps the size, sends at most MAX_REPORTS per page load and each distinct error once a minute.
 * An ended sign-in session (session.js: SessionExpiredError, or any answer while it is known to have ended)
 * is not an application error and is never reported. Neither is a transient failure (no answer, 502 / 503 / 504)
 * of a background refresh (refresh.js) or of any call while the tab is hidden: refresh.js reports an outage
 * that lasted long enough to be shown once, with its duration, when it ends. Nor is the actions API's 404
 * `disabled` answer (MCP write actions switched off on this server): the server does not record it either. */
(function () {
  'use strict';

  var ENDPOINT = '/dashboard/api/client-errors';
  var MAX_REPORTS = 25;
  var REPEAT_MS = 60000;
  var sent = 0;
  var seen = {};
  var realFetch = window.fetch ? window.fetch.bind(window) : null;

  function clip(s, n) {
    s = s === null || s === undefined ? '' : String(s);
    return s.length > n ? s.slice(0, n) : s;
  }

  function pathOf(u) {
    try { return new URL(String(u), window.location.href).pathname; } catch { return clip(String(u).split(/[?#]/)[0], 200); }
  }

  function signedOut() { return !!(window.EdrSession && window.EdrSession.expired()); }

  function isSessionError(e) { return !!(window.EdrSession && window.EdrSession.isSessionError(e)); }

  function report(r) {
    if (!realFetch || sent >= MAX_REPORTS || signedOut()) return;
    var key = [r.kind, r.message, r.api || '', r.status || ''].join('|');
    var now = Date.now();
    if (seen[key] && now - seen[key] < REPEAT_MS) return;
    seen[key] = now;
    sent++;
    var body = {
      kind: r.kind,
      message: clip(r.message || '(no message)', 1000),
      page: window.location.pathname
    };
    if (r.stack) body.stack = clip(r.stack, 2000);
    if (r.script) body.script = pathOf(r.script);
    if (typeof r.line === 'number') body.line = r.line;
    if (typeof r.col === 'number') body.col = r.col;
    if (r.api) body.api = r.api;
    if (r.method) body.method = r.method;
    if (typeof r.status === 'number') body.status = r.status;
    try {
      realFetch(ENDPOINT, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', keepalive: true,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(body)
      }).catch(function () { /* nowhere left to report to */ });
    } catch { /* never throw from the reporter */ }
  }

  window.addEventListener('error', function (ev) {
    // Resource load errors (img/script) have no message; only script errors are reported
    if (!ev || !ev.message) return;
    report({ kind: 'error', message: ev.message, script: ev.filename, line: ev.lineno, col: ev.colno, stack: ev.error && ev.error.stack });
  });

  window.addEventListener('unhandledrejection', function (ev) {
    var r = ev ? ev.reason : null;
    if (r && r.name === 'AbortError') return;
    if (isSessionError(r)) return;
    var msg = r && r.message ? (r.name ? r.name + ': ' : '') + r.message : String(r);
    report({ kind: 'unhandledrejection', message: msg, stack: r && r.stack });
  });

  /** A transient failure (no answer, 502 / 503 / 504) of a background call, or of any call in a hidden tab. */
  function quiet(bg, status) {
    var transient = window.EdrRefresh ? window.EdrRefresh.transientStatus(status) : (!status || status === 502 || status === 503 || status === 504);
    var hidden = !!(window.document && window.document.hidden);
    return transient && (bg || hidden);
  }

  /** Same-origin API calls only: /dashboard/api/... and /api/... (not the reporter's own POST). */
  function isApi(path) {
    return path !== ENDPOINT && (path.indexOf('/dashboard/api/') === 0 || path.indexOf('/api/') === 0);
  }

  if (realFetch) {
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : input && input.url ? input.url : String(input);
      var method = (init && init.method) || (input && input.method) || 'GET';
      var path;
      var sameOrigin = false;
      try {
        var u = new URL(url, window.location.href);
        path = u.pathname;
        sameOrigin = u.origin === window.location.origin;
      } catch { path = ''; }
      // A background refresh (refresh.js) that gets no answer / a gateway error is a service restart or a
      // sleeping network, not an application error: refresh.js reports an outage once, when it ends.
      var bg = !!(window.EdrRefresh && window.EdrRefresh.backgroundCall());
      var p = realFetch(input, init);
      if (!sameOrigin || !isApi(path)) return p;
      return p.then(function (resp) {
        if (!resp.ok && !(resp.status === 401 && signedOut()) && !quiet(bg, resp.status)) {
          // The body is read from a clone: the caller still gets the untouched response
          resp.clone().text().then(function (t) {
            var detail = '';
            var d = null;
            try { d = JSON.parse(t); detail = (d && (d.error || d.message)) || ''; if (d && d.code) detail += ' (' + d.code + ')'; } catch { detail = ''; }
            // MCP write actions switched off on this server (the actions API's 404 {error: 'disabled'}) is an
            // expected state, not an error; the server does not record it either
            if (resp.status === 404 && d && d.error === 'disabled' && /^\/dashboard\/api\/actions(\/|$)/.test(path)) return;
            report({ kind: 'fetch', message: method.toUpperCase() + ' ' + path + ' failed: HTTP ' + resp.status + (detail ? ': ' + detail : ''), api: path, method: method, status: resp.status });
          }, function () {
            report({ kind: 'fetch', message: method.toUpperCase() + ' ' + path + ' failed: HTTP ' + resp.status, api: path, method: method, status: resp.status });
          });
        }
        return resp;
      }, function (err) {
        if (!(err && err.name === 'AbortError') && !isSessionError(err) && navigator.onLine !== false && !quiet(bg, 0)) {
          report({ kind: 'fetch', message: method.toUpperCase() + ' ' + path + ' failed (no answer): ' + (err && err.message), api: path, method: method });
        }
        throw err;
      });
    };
  }

  /** For scripts that want to report something explicitly: window.EdrReportError({ kind, message, ... }). */
  window.EdrReportError = function (r) {
    try { report(r || {}); } catch (e) { console.warn('[client-errors] report failed: ' + (e && e.message)); }
  };
})();
