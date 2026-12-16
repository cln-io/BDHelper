/* global window, document, console, setTimeout, clearTimeout */
/* Background refresh policy, shared by every polling view (window.EdrRefresh).
 *
 * A background refresh (a timer tick, a tab shown again, the network back) is not a user action: when it
 * gets no answer (network error, the proxy's 502 / 503 / 504 while the service restarts, an aborted
 * request) the data on screen stays, nothing red appears, and the poller retries quietly with backoff
 * (2 s, 5 s, 10 s, 15 s, then the normal interval, at most 30 s while it keeps failing). After the first
 * failure a small "Reconnecting…" hint sits next to the view's "Updated …" text (which keeps telling the
 * data's real age); only after ESCALATE_MS of consecutive failures (and at least ESCALATE_FAILS attempts)
 * does the view show an error, and it says what is true: "No answer from the server since 14:05 — showing
 * data from 3 min ago. Retrying…". The first answer clears hint and error at once.
 *  - Hidden tabs start no background request; a failure of a request that was in flight while the tab was
 *    hidden never shows anything: the tab refreshes when shown. Shown again (visibilitychange), restored from
 *    the back/forward cache (pageshow) or back online: every active poller refreshes once at once (the three
 *    events within WAKE_WINDOW_MS count once), with one retry after WAKE_RETRY_MS if that first request gets
 *    no answer (the network stack is often not ready in the first instant after a wake).
 *  - One run per poller at a time (one setTimeout chain, no interval to burst after a suspended period);
 *    the views ignore an answer that a newer load superseded (their seq counters).
 *  - Signed out (session.js): no tick sends anything; the session dialog speaks, the "Signed back in" event
 *    reloads the view (app.js / the views' edr:session listeners).
 *  - A user action (opening a view, a filter, Refresh, paging) is not a background refresh: its failure is
 *    shown as before.
 * client-errors.js asks backgroundCall() while a fetch starts: a transient failure of a background call is
 * not reported; an escalated outage is reported once, with its duration, when it ends.
 *
 * Contract for a view: R.poller({ name, intervalMs, enabled(), run(bg), hint(), showError(msg), api }).
 * run(bg) starts the load and returns its promise; on failure the view calls bg.quiet(e) first and stops
 * there when it answers true (a user load has no bg: it shows its error as before). On success it may call
 * poller.ok() (a background run that did not fail counts as an answer anyway). */
(function () {
  'use strict';
  if (window.EdrRefresh) return;

  var CFG = window.__EDR_REFRESH__ || {};
  var BACKOFF_MS = CFG.backoffMs || [2000, 5000, 10000, 15000];
  var OUTAGE_RETRY_MAX_MS = CFG.outageRetryMaxMs || 30000;
  var ESCALATE_MS = CFG.escalateMs || 30000;
  var ESCALATE_FAILS = CFG.escalateFails || 3;
  var WAKE_WINDOW_MS = CFG.wakeWindowMs || 1000;
  var WAKE_RETRY_MS = CFG.wakeRetryMs || 1500;
  var REPORT_REPEAT_MS = 60000;
  var OUTAGE_TICK_MS = 15000;

  var bgDepth = 0;      // > 0 while a background run starts its requests (synchronously)
  var visGen = 0;       // +1 on every hide: a run that started before it was in flight while hidden
  var pollers = [];
  var lastWake = 0;
  var lastOutageReport = 0;

  // ---------------------------------------------------------------- classification (pure)

  var NETWORK_RE = /failed to fetch|networkerror|network error|load failed|network connection was lost|err_[a-z_]+/i;

  /** No answer, the proxy's gateway error, or an aborted request: the service may simply be restarting. */
  function transient(e) {
    if (!e) return false;
    if (e.name === 'AbortError') return true;
    var s = e.status;
    if (s === 502 || s === 503 || s === 504) return true;
    if (typeof s === 'number' && s !== 0) return false;
    // A TypeError with a network message is fetch's "no answer"; any other TypeError is a bug in the page
    return (e.name === 'TypeError' || e instanceof TypeError) && NETWORK_RE.test(String(e.message || ''));
  }

  /** Same for a bare HTTP status (client-errors.js): 0 = no answer. */
  function transientStatus(status) { return !status || status === 502 || status === 503 || status === 504; }

  function sessionGone(e) {
    var S = window.EdrSession;
    return !!(S && (S.isSessionError(e) || S.expired()));
  }

  function signedOut() { return !!(window.EdrSession && window.EdrSession.expired()); }

  function hidden() { return !!document.hidden; }

  /** "45 s", "3 min", "2 h 5 min". */
  function age(ms) {
    var s = Math.max(Math.round(ms / 1000), 0);
    if (s < 60) return s + ' s';
    var m = Math.round(s / 60);
    if (m < 60) return m + ' min';
    return Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
  }

  function clock(t) {
    try { return new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); } catch { return new Date(t).toISOString().slice(11, 16); }
  }

  /** The escalated message: when the answers stopped, and how old the data on screen is. */
  function outageText(since, lastOkAt, err, now) {
    var why = err && typeof err.status === 'number' && err.status ? ' (HTTP ' + err.status + ')' : '';
    var data = lastOkAt ? ' — showing data from ' + age((now || Date.now()) - lastOkAt) + ' ago' : '';
    return 'No answer from the server since ' + clock(since) + why + data + '. Retrying…';
  }

  /** Delay before the next try after `failures` consecutive transient failures (interval: the normal cadence). */
  function retryDelay(failures, intervalMs) {
    var cap = intervalMs > 0 ? intervalMs : OUTAGE_RETRY_MAX_MS;
    if (failures <= BACKOFF_MS.length) return Math.min(BACKOFF_MS[Math.max(failures - 1, 0)], cap);
    return Math.min(cap, OUTAGE_RETRY_MAX_MS);
  }

  // ---------------------------------------------------------------- the hint

  function showHint(p) {
    var anchor = p.opts.hint ? p.opts.hint() : null;
    if (!anchor || !anchor.parentNode) return;
    var h = p.hintEl;
    if (!h || h.parentNode !== anchor.parentNode) {
      if (h && h.parentNode) h.parentNode.removeChild(h);
      h = document.createElement('span');
      h.className = 'edr-reconnect small';
      h.setAttribute('role', 'status');
      h.textContent = 'Reconnecting…';
      anchor.parentNode.insertBefore(h, anchor.nextSibling);
      p.hintEl = h;
    }
    h.title = 'The last background refresh got no answer from the server (' + errText(p.lastErr) + '): the data shown is kept and the refresh is retried automatically.';
  }

  function hideHint(p) {
    if (p.hintEl && p.hintEl.parentNode) p.hintEl.parentNode.removeChild(p.hintEl);
    p.hintEl = null;
  }

  function errText(e) {
    if (!e) return 'no answer';
    if (typeof e.status === 'number' && e.status) return 'HTTP ' + e.status;
    return String(e.message || e.name || 'no answer');
  }

  // ---------------------------------------------------------------- poller

  /** A run pending this long is given up (its late answer is ignored by the view's seq) and replaced. */
  function staleMs(p) { return Math.max(2 * p.intervalMs, CFG.staleMs || 30000); }

  function makePoller(opts) {
    var p = {
      opts: opts,
      name: opts.name || 'view',
      intervalMs: opts.intervalMs || 0,
      on: false,
      timer: null,
      inFlight: null,   // the running run's token
      failures: 0,      // consecutive background runs without an answer
      firstFailAt: 0,
      lastErr: null,
      lastOkAt: 0,
      escalated: false,
      hintEl: null
    };

    function enabled() {
      try { return opts.enabled ? !!opts.enabled() : true; } catch (e) { console.error('[refresh] ' + p.name + ': enabled() failed:', e); return false; }
    }

    function schedule(ms, fn) {
      clearTimeout(p.timer);
      p.timer = null;
      if (!p.on || !(ms > 0)) return;
      p.timer = setTimeout(function () { p.timer = null; (fn || tick)(false); }, ms);
    }

    /** wake: the tab was shown / restored / back online. */
    function tick(wake) {
      if (!p.on) return;
      var t = p.inFlight;
      // One run at a time; a run pending from before the tab was hidden (suspended, maybe hung) or for too long is replaced
      if (t && !(wake && t.vis !== visGen) && Date.now() - t.at < staleMs(p)) return;
      if (hidden() || signedOut() || !enabled()) {
        if (opts.onIdle && enabled()) { try { opts.onIdle(); } catch (e) { console.error('[refresh] ' + p.name + ': onIdle failed:', e); } }
        schedule(p.intervalMs);
        return;
      }
      fire(!!wake, false);
    }

    function fire(wake, retry) {
      clearTimeout(p.timer);
      p.timer = null;
      var t = new Token(p, wake, retry);
      if (p.inFlight) p.inFlight.stale = true; // replaced: its late answer / failure no longer counts
      p.inFlight = t;
      var r;
      bgDepth++;
      try { r = opts.run(t); } catch (e) { r = Promise.reject(e); } finally { bgDepth--; }
      // Watchdog: a request that never answers (half-open connection) must not stop the refreshes
      if (p.inFlight === t) schedule(staleMs(p));
      Promise.resolve(r).then(null, function (e) {
        console.error('[refresh] ' + p.name + ': the refresh failed unexpectedly:', e);
        t.failed = true;
      }).then(function () { done(t); });
    }

    function done(t) {
      t.finished = true;
      if (p.inFlight !== t) return; // replaced by a newer run: that one schedules
      p.inFlight = null;
      if (!p.on) return;
      if (t.skipped && !t.failed) { schedule(p.intervalMs); return; } // the view asked nothing (cached / busy)
      if (!t.failed) p.ok();
      if (!t.transient || t.hiddenFail) { schedule(p.intervalMs); return; }
      // The first refresh after a wake got no answer: one retry shortly (the network is often not up yet)
      if (t.wake && !t.retry) { schedule(WAKE_RETRY_MS, retryWake); return; }
      schedule(retryDelay(p.failures, p.intervalMs));
    }

    function retryWake() {
      if (!p.on || p.inFlight) return;
      if (hidden() || signedOut() || !enabled()) { schedule(p.intervalMs); return; }
      fire(false, true);
    }

    p.start = function () {
      if (p.on) return p;
      p.on = true;
      schedule(p.intervalMs);
      return p;
    };

    p.stop = function () {
      p.on = false;
      clearTimeout(p.timer);
      p.timer = null;
      clearTimeout(p.ageTimer);
      if (p.inFlight) p.inFlight.stale = true;
      p.inFlight = null;
      hideHint(p);
      return p;
    };

    p.tick = tick;

    /** Refresh now in the background (e.g. a view that wants the newer state soon). */
    p.now = function () { tick(true); };

    /** A user load just ran: the next background refresh is a full interval away (unless it is retrying). */
    p.later = function () {
      if (!p.inFlight && !p.failures) schedule(p.intervalMs);
    };

    /** Any load of this view got its answer: the outage (if any) is over. */
    p.ok = function () {
      var now = Date.now();
      if (p.failures) {
        var dur = now - p.firstFailAt;
        console.info('[refresh] ' + p.name + ': the server answers again after ' + age(dur) + ' (' + p.failures + ' background refresh' + (p.failures === 1 ? '' : 'es') + ' without an answer)');
        if (p.escalated) {
          if (opts.showError) { try { opts.showError(''); } catch (e) { console.error('[refresh] ' + p.name + ': clearing the error failed:', e); } }
          report(p, dur);
        }
      }
      p.failures = 0;
      p.firstFailAt = 0;
      p.escalated = false;
      p.lastErr = null;
      p.lastOkAt = now;
      clearTimeout(p.ageTimer);
      hideHint(p);
    };

    /** The escalated message, kept current (the data's age grows while the retries wait). */
    function paintOutage() {
      clearTimeout(p.ageTimer);
      if (!p.escalated || !opts.showError) return;
      try { opts.showError(outageText(p.firstFailAt, p.lastOkAt, p.lastErr, Date.now())); } catch (x) { console.error('[refresh] ' + p.name + ': showing the outage failed:', x); }
      p.ageTimer = setTimeout(paintOutage, OUTAGE_TICK_MS);
    }

    /**
     * A load of this view failed. t: the background run's token (absent: a user action).
     * true = the view keeps what it shows and says nothing (this module did what had to be done).
     */
    p.quiet = function (e, t) {
      if (sessionGone(e)) { if (t) t.failed = true; return true; } // the session dialog says why; reloaded after the sign-in
      var wasHidden = hidden() || (t ? t.vis !== visGen : false);
      if (!transient(e)) {
        if (t) t.failed = true;
        return false; // a real error (500, 404, a bug): shown as before
      }
      if (!t) return wasHidden; // a user load: shown as before, unless nobody was looking (refreshed when shown)
      if (t.stale || !p.on) return true; // a replaced run: its failure says nothing about now
      if (t.counted) return true;
      t.counted = true;
      t.failed = true;
      t.transient = true;
      if (wasHidden) { t.hiddenFail = true; return true; } // the tab refreshes when it is shown again
      var now = Date.now();
      if (!p.failures) {
        p.firstFailAt = now;
        console.warn('[refresh] ' + p.name + ': background refresh got no answer (' + errText(e) + '): keeping the data on screen, retrying quietly');
      }
      p.failures++;
      p.lastErr = e;
      showHint(p);
      if (!p.escalated && p.failures >= ESCALATE_FAILS && now - p.firstFailAt >= ESCALATE_MS) {
        p.escalated = true;
        console.warn('[refresh] ' + p.name + ': no answer from the server since ' + clock(p.firstFailAt) + ' (' + p.failures + ' attempts, last: ' + errText(e) + '): showing the outage, still retrying');
      }
      paintOutage();
      // A request the run started later (a detail reload from its render) failed after the run was done: retry
      if (t.finished && !p.inFlight) schedule(retryDelay(p.failures, p.intervalMs));
      return true;
    };

    /** True while this poller is in an outage. */
    p.failing = function () { return p.failures > 0; };

    return p;
  }

  /** One background run: handed to opts.run, its quiet() counts one failure however many requests of the run fail. */
  function Token(p, wake, retry) {
    this.p = p;
    this.background = true;
    this.wake = !!wake;
    this.retry = !!retry;
    this.vis = visGen;
    this.at = Date.now();
    this.failed = false;
    this.transient = false;
    this.counted = false;
    this.hiddenFail = false;
    this.finished = false;
    this.stale = false;    // replaced by a newer run (or the poller stopped): ignore what it brings
    this.skipped = false;
  }
  /** The view sent nothing this time (a fresh cached answer, a load already running): no outcome either way. */
  Token.prototype.skip = function () { this.skipped = true; };
  Token.prototype.quiet = function (e) { return this.p.quiet(e, this); };
  /** Marks requests started inside fn (later, e.g. from a render) as background calls (client-errors.js). */
  Token.prototype.calls = function (fn) { return background(fn); };

  function report(p, dur) {
    var now = Date.now();
    if (now - lastOutageReport < REPORT_REPEAT_MS || !window.EdrReportError) return;
    lastOutageReport = now;
    window.EdrReportError({
      kind: 'fetch',
      message: 'Background refresh of ' + p.name + ': no answer from the server for ' + age(dur) + ' (' + p.failures + ' attempts, last: ' + errText(p.lastErr) + '); recovered',
      api: p.opts.api || undefined,
      method: 'GET'
    });
  }

  // ---------------------------------------------------------------- wake (visible / restored / online)

  function wake(why) {
    var now = Date.now();
    if (hidden()) return; // 'online' while hidden: the refresh waits for the tab to be shown (and must not use up the window)
    if (now - lastWake < WAKE_WINDOW_MS) return; // visibilitychange + pageshow + online of one wake count once
    lastWake = now;
    pollers.forEach(function (p) {
      try { p.tick(true); } catch (e) { console.error('[refresh] ' + p.name + ': refresh on ' + why + ' failed:', e); }
    });
  }

  document.addEventListener('visibilitychange', function () {
    if (document.hidden) visGen++;
    else wake('visible');
  });
  window.addEventListener('pageshow', function (e) { if (e && e.persisted) { visGen++; wake('pageshow'); } });
  window.addEventListener('online', function () { wake('online'); });

  /** Runs fn with its fetches marked as background calls (client-errors.js keeps quiet about their outages). */
  function background(fn) {
    bgDepth++;
    try { return fn(); } finally { bgDepth--; }
  }

  window.EdrRefresh = {
    /** A started poller (see the contract above). */
    poller: function (opts) {
      var p = makePoller(opts || {});
      pollers.push(p);
      if (opts.start !== false) p.start();
      return p;
    },
    /** Remove a poller for good (a followed quarantine record that is done). */
    drop: function (p) {
      if (!p) return;
      p.stop();
      var i = pollers.indexOf(p);
      if (i >= 0) pollers.splice(i, 1);
    },
    background: background,
    /** client-errors.js: is the fetch being started right now a background call? */
    backgroundCall: function () { return bgDepth > 0; },
    transient: transient,
    transientStatus: transientStatus,
    // pure helpers and internals, for the tests
    outageText: outageText,
    retryDelay: retryDelay,
    age: age,
    _pollers: pollers
  };
})();
