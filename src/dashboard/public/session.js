/* global window, document, console, setTimeout, clearTimeout, setInterval, clearInterval, AbortController, URL, navigator */
/* Session-ended detection (the Authentik forward-auth session behind Traefik timed out).
 *
 * Once the outpost session is gone, the proxy answers EVERY request with a 302 to the identity provider.
 * A followed fetch turns that cross-origin hop into a CORS TypeError, which reads exactly like a network
 * outage; some outposts answer 401, or serve the login page inline (HTML where JSON was expected). So:
 *  - The probe, GET /dashboard/api/session, goes out with redirect:'manual': the 302 surfaces as an
 *    `opaqueredirect`. The service itself never redirects that route, so that shape (or a 401, or an
 *    Authentik HTML page) can only be the auth layer. Only the route's own JSON ({ session: 'active' })
 *    counts as signed in; anything else (no answer, 5xx, an unknown page) is NOT a sign-out.
 *  - The probe runs on a heartbeat (idle views make no calls), on focus / visibility / 'online', and
 *    whenever a same-origin API call fails without an answer, answers 401, comes back as a redirect, or
 *    answers HTML instead of JSON. That call then waits for the probe's verdict: signed out, it rejects
 *    with a SessionExpiredError (callers and client-errors.js keep quiet about it), otherwise the caller
 *    gets the original answer / error, so a real outage or 5xx is reported as before.
 *  - Signed out: one dialog ("Sign in again" in a popup so the page, the form and the URL stay as they
 *    are; "Reload page"; "Not now" leaves a pill in the corner), every same-origin API call is answered
 *    locally with a SessionExpiredError (the polling loops also skip their ticks), and the probe retries
 *    with backoff. The first probe that gets the JSON again closes it all and says "Signed back in".
 * Loaded before client-errors.js, so the error reporter wraps this fetch. Text via textContent only (CSP). */
(function () {
  'use strict';
  if (window.EdrSession) return;

  var PROBE = '/dashboard/api/session';
  var SIGNED_IN_PAGE = '/dashboard/signed-in.html?popup=1';
  var CFG = window.__EDR_SESSION__ || {};
  var HEARTBEAT_MS = CFG.heartbeatMs || 30000;
  var PROBE_TIMEOUT_MS = CFG.probeTimeoutMs || 4000;
  var RETRY_START_MS = CFG.retryStartMs || 2000;
  var RETRY_MAX_MS = CFG.retryMaxMs || 30000;
  var RETRY_FACTOR = 1.5;

  var origFetch = window.fetch ? window.fetch.bind(window) : null;
  var expired = false;
  var since = null;
  var inFlight = null;
  var inFlightAt = 0;
  var heartbeat = null;
  var retryTimer = null;
  var retryDelay = RETRY_START_MS;
  var reauthWin = null;

  // ---------------------------------------------------------------- classification (pure)

  /** An Authentik page (login flow served inline): HTML only, the JSON may legitimately say "authentik". */
  function looksLikeLoginPage(text) {
    var head = String(text || '').slice(0, 2000);
    return /<html|<!doctype/i.test(head) && /goauthentik|authentik/i.test(head);
  }

  /** The probe's answer: 'signed-out', 'signed-in' or 'unknown' (no answer, 5xx, someone else's page). */
  function classify(res, bodyText) {
    if (!res) return 'unknown';
    if (res.type === 'opaqueredirect' || res.status === 401) return 'signed-out';
    if (res.ok) {
      var body = null;
      try { body = JSON.parse(bodyText); } catch (e) { body = null; }
      if (body && typeof body === 'object' && body.session === 'active') return 'signed-in';
      if (looksLikeLoginPage(bodyText)) return 'signed-out';
    }
    return 'unknown';
  }

  /** An API answer that may be the proxy's sign-in hop rather than the service: worth a probe. */
  function suspicious(res) {
    if (!res) return false;
    if (res.type === 'opaqueredirect' || res.status === 401) return true;
    var ct = res.headers && typeof res.headers.get === 'function' ? String(res.headers.get('content-type') || '') : '';
    return res.ok && /text\/html/i.test(ct); // the API only answers JSON (or files): HTML is a login page
  }

  function isSessionError(e) { return !!(e && (e.sessionExpired === true || e.name === 'SessionExpiredError')); }

  function sessionError(method, path) {
    var e = new Error('Signed out: sign in again to continue');
    e.name = 'SessionExpiredError';
    e.sessionExpired = true;
    e.api = path;
    e.method = method;
    return e;
  }

  // ---------------------------------------------------------------- probe

  function probe() {
    if (!origFetch) return Promise.resolve('unknown');
    var ctl = typeof AbortController === 'function' ? new AbortController() : null;
    var timer = null;
    // The bound covers the body too (headers can arrive and the body then stall), and holds without
    // AbortController: a probe never stays pending, so no caller waiting on its verdict hangs.
    var bound = new Promise(function (resolve) {
      timer = setTimeout(function () { if (ctl) ctl.abort(); resolve('unknown'); }, PROBE_TIMEOUT_MS);
    });
    var answer = origFetch(PROBE, { method: 'GET', cache: 'no-store', credentials: 'same-origin', redirect: 'manual',
      headers: { Accept: 'application/json' }, signal: ctl ? ctl.signal : undefined })
      .then(function (res) {
        if (res.type === 'opaqueredirect') return classify(res, '');
        return res.text().then(function (t) { return classify(res, t); }, function () { return classify(res, ''); });
      }, function () { return 'unknown'; });
    return Promise.race([answer, bound]).then(function (st) { clearTimeout(timer); return st; });
  }

  /**
   * One probe at a time; every caller shares its verdict, which is applied to the page state.
   * notBefore (ms): when the failed call was sent; a probe that left before it may predate the sign-out,
   * so the caller waits for it and then for a probe of its own.
   */
  function check(notBefore) {
    if (inFlight) {
      if (notBefore && inFlightAt < notBefore) return inFlight.then(function () { return check(notBefore); });
      return inFlight;
    }
    inFlightAt = Date.now();
    inFlight = probe().then(function (st) {
      inFlight = null;
      try { apply(st); } catch (e) { console.error('[session] could not update the page:', e); }
      return st;
    });
    return inFlight;
  }

  function apply(st) {
    if (st === 'signed-out') enter();
    else if (st === 'signed-in') leave(true);
    else if (expired) leave(false); // no answer says nothing about the session: an outage is not a sign-out
    if (expired) scheduleRetry();
  }

  function scheduleRetry() {
    if (retryTimer) return;
    retryTimer = setTimeout(function () {
      retryTimer = null;
      retryDelay = Math.min(retryDelay * RETRY_FACTOR, RETRY_MAX_MS);
      check();
    }, retryDelay);
  }

  function checkNow() {
    retryDelay = RETRY_START_MS;
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    return check();
  }

  function startHeartbeat() {
    if (heartbeat) return;
    heartbeat = setInterval(function () { if (!document.hidden) check(); }, HEARTBEAT_MS);
  }

  function stopHeartbeat() {
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = null;
  }

  function emit(signedIn) {
    try { window.dispatchEvent(new window.CustomEvent('edr:session', { detail: { signedIn: signedIn } })); } catch (e) { /* old browser */ }
  }

  function enter() {
    if (expired) return;
    expired = true;
    since = new Date();
    stopHeartbeat();
    console.warn('[session] the sign-in session has ended (the proxy answers with its sign-in step): polling paused until signed in again');
    showDialog();
    emit(false);
  }

  /** signedIn: the probe got the route's JSON again ("Signed back in"); false: dropped for an outage, silently. */
  function leave(signedIn) {
    if (!expired) { if (signedIn) startHeartbeat(); return; }
    expired = false;
    since = null;
    retryDelay = RETRY_START_MS;
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    hideDialog();
    hidePill();
    var selfClosing = false;
    try { selfClosing = !!(reauthWin && reauthWin.__edrSignedIn); } catch (e) { /* cross-origin mid-login */ }
    if (reauthWin && !reauthWin.closed && !selfClosing) { try { reauthWin.close(); } catch (e) { /* cross-origin mid-login */ } }
    reauthWin = null;
    // Dropped for an outage (no answer says nothing about the session), the
    // heartbeat watches again and re-enters the signed-out state if the proxy still answers that way.
    startHeartbeat();
    if (signedIn) {
      console.info('[session] signed in again: polling resumes');
      toast('Signed back in');
      emit(true);
    }
  }

  // ---------------------------------------------------------------- UI

  function node(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function byId(id) { return document.getElementById(id); }

  function startReauth() {
    // Popup first: the sign-in completes there, the outpost sets its cookie on this origin, and the next
    // probe gets the JSON again; this page (URL, open views, the request form) stays as it is. The popup
    // lands on signed-in.html, which closes itself. Blocked popup: reload this very URL through the sign-in.
    var w = null;
    try { w = window.open(SIGNED_IN_PAGE, 'edr-reauth', 'popup,width=520,height=720'); } catch (e) { w = null; }
    if (!w) { window.location.reload(); return; }
    reauthWin = w;
    hideDialog();
    var t = byId('edr-session-pill-text');
    if (t) t.textContent = 'Waiting for sign-in…';
    checkNow();
  }

  function showDialog() {
    if (!document.body) return;
    hidePill();
    if (byId('edr-session-overlay')) return;
    var overlay = node('div', 'edr-session-overlay');
    overlay.id = 'edr-session-overlay';
    var box = node('div', 'edr-session-dialog');
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-labelledby', 'edr-session-title');
    var ico = node('div', 'edr-session-icon');
    ico.appendChild(node('i', 'lu lu-lock'));
    box.appendChild(ico);
    var h = node('h2', 'edr-session-title', 'Your session has ended');
    h.id = 'edr-session-title';
    box.appendChild(h);
    box.appendChild(node('p', 'edr-session-text', 'BitDefender Helper tool is still running, but your sign-in has timed out. Sign in again to carry on: this page and what you typed stay as they are.'));
    var actions = node('div', 'edr-session-actions');
    var signin = node('button', 'btn btn-edr btn-sm', 'Sign in again');
    signin.type = 'button';
    signin.id = 'edr-session-signin';
    signin.addEventListener('click', startReauth);
    var reload = node('button', 'btn btn-outline-secondary btn-sm', 'Reload page');
    reload.type = 'button';
    reload.addEventListener('click', function () { window.location.reload(); });
    actions.appendChild(signin);
    actions.appendChild(reload);
    box.appendChild(actions);
    var later = node('button', 'btn btn-link btn-sm edr-session-later', 'Not now');
    later.type = 'button';
    later.addEventListener('click', hideDialog);
    box.appendChild(later);
    overlay.appendChild(box);
    overlay.addEventListener('click', function (e) { if (e.target === overlay) hideDialog(); });
    document.body.appendChild(overlay);
    try { signin.focus(); } catch (e) { /* not focusable yet */ }
  }

  function hideDialog() {
    var o = byId('edr-session-overlay');
    if (o) o.remove();
    if (expired) showPill();
  }

  function showPill() {
    if (!document.body || byId('edr-session-pill')) return;
    var pill = node('button', 'edr-session-pill');
    pill.type = 'button';
    pill.id = 'edr-session-pill';
    pill.setAttribute('aria-label', 'Session ended: sign in again');
    pill.appendChild(node('span', 'edr-session-dot'));
    var t = node('span', null, 'Session ended');
    t.id = 'edr-session-pill-text';
    pill.appendChild(t);
    pill.appendChild(node('span', 'edr-session-more', 'sign in'));
    pill.addEventListener('click', showDialog);
    document.body.appendChild(pill);
  }

  function hidePill() {
    var p = byId('edr-session-pill');
    if (p) p.remove();
  }

  function toast(text) {
    if (!document.body) return;
    var t = node('div', 'edr-session-toast', text);
    t.setAttribute('role', 'status');
    t.insertBefore(node('i', 'lu lu-check me-1'), t.firstChild);
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, 3000);
  }

  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && byId('edr-session-overlay')) hideDialog(); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) checkNow(); });
  window.addEventListener('focus', function () { checkNow(); });
  window.addEventListener('online', function () { checkNow(); });
  window.addEventListener('pageshow', function (e) { if (e && e.persisted) checkNow(); });

  // ---------------------------------------------------------------- fetch

  function target(input) {
    var url = typeof input === 'string' ? input : input && input.url ? input.url : String(input);
    try {
      var u = new URL(url, window.location.href);
      return { sameOrigin: u.origin === window.location.origin, path: u.pathname };
    } catch (e) { return { sameOrigin: false, path: '' }; }
  }

  function isApi(path) { return path.indexOf('/dashboard/api/') === 0 || path.indexOf('/api/') === 0; }

  if (origFetch) {
    window.fetch = function (input, init) {
      var t = target(input);
      if (!t.sameOrigin || !isApi(t.path) || t.path === PROBE) return origFetch(input, init);
      var method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      if (expired) {
        // Signed out: nothing goes to the proxy. A user action (anything but a read) brings the dialog back.
        if (method !== 'GET' && method !== 'HEAD') showDialog();
        return Promise.reject(sessionError(method, t.path));
      }
      var sentAt = Date.now();
      return origFetch(input, init).then(function (res) {
        if (!suspicious(res)) return res;
        return check(sentAt).then(function (st) {
          if (st === 'signed-out') throw sessionError(method, t.path);
          return res;
        });
      }, function (err) {
        if (err && err.name === 'AbortError') throw err;
        if (navigator && navigator.onLine === false) throw err; // the browser knows: no network, not a sign-out
        return check(sentAt).then(function (st) {
          if (st === 'signed-out') throw sessionError(method, t.path);
          throw err;
        });
      });
    };
  }

  window.EdrSession = {
    /** True while the sign-in session is known to have ended. */
    expired: function () { return expired; },
    since: function () { return since; },
    /** Probe now (shared with a probe already running); resolves 'signed-in' | 'signed-out' | 'unknown'. */
    check: checkNow,
    /** Bring the dialog back (e.g. a download clicked while signed out). */
    show: function () { if (expired) showDialog(); },
    isSessionError: isSessionError,
    // pure helpers, for the tests
    classify: classify,
    suspicious: suspicious
  };

  // A page that loaded fine is signed in; the heartbeat catches a session that ends while it sits idle.
  startHeartbeat();
})();
