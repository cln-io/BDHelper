/* global document, window, fetch, setTimeout, clearTimeout, setInterval, clearInterval, navigator, TextEncoder, TextDecoder, btoa, performance, console */
/* /setup page. Vanilla JS, no build step. All dynamic text goes through textContent.
 * Secrets (password, seed) stay in this page: the server never echoes them back, so the
 * .env block and the docker secret commands are composed here from the form values. */
(function () {
  'use strict';

  var API = '/setup/api/';
  var RING = 106.81; // 2 * PI * r (r = 17)
  var state = {
    totp: null, totpAt: 0, totpTimer: null, seedTimer: null, seedSeq: 0,
    validated: null, reveal: { env: false, swarm: false }, running: false
  };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function showError(msg) {
    var g = $('global-error');
    g.textContent = msg || '';
    g.hidden = !msg;
  }

  function api(path, body) {
    var opts = {
      method: body === undefined ? 'GET' : 'POST',
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store'
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(API + path, opts).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) {
          var err = new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
          err.status = resp.status;
          err.data = data;
          console.warn('[setup] ' + opts.method + ' ' + API + path + ' failed: HTTP ' + resp.status + ': ' + err.message);
          throw err;
        }
        return data;
      });
    }, function (e) {
      console.warn('[setup] ' + opts.method + ' ' + API + path + ' failed (no answer): ' + (e && e.message));
      throw e;
    });
  }

  function forbidden(err) {
    if (err && (err.status === 403 || err.status === 401)) {
      var hint = err.data && err.data.hint ? ' ' + err.data.hint : '';
      var text = (err.status === 401 ? 'Not authenticated (HTTP 401): ' : 'Administrators only (HTTP 403): ') + err.message + hint;
      showError(text);
      setStatus(text, 'err');
      var g = $('global-error');
      if (g && g.scrollIntoView) g.scrollIntoView({ block: 'nearest' });
      return true;
    }
    return false;
  }

  // ------------------------------------------------------------ form helpers

  /** Same normalization as the server (src/setup/totp.ts normalizeSeed). */
  function normalizeSeed(raw) {
    var s = (raw || '').trim();
    if (/^otpauth:\/\//i.test(s)) {
      try { s = new window.URL(s).searchParams.get('secret') || ''; } catch { s = ''; }
    }
    return s.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  }

  function originOf(raw) {
    try { return new window.URL((raw || '').trim()).origin; } catch { return (raw || '').trim(); }
  }

  function b64utf8(s) {
    var bytes = new TextEncoder().encode(s);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function formValues() {
    return {
      baseUrl: $('baseUrl').value.trim(),
      username: $('username').value.trim(),
      password: $('password').value,
      passwordIsBase64: $('passwordIsBase64').checked,
      mfaSeed: $('mfaSeed').value,
      wsUrl: $('wsUrl').value.trim(),
      tlsInsecure: $('tlsInsecure').checked,
      plaintextLogin: $('plaintextLogin').checked,
      apiUrl: $('apiUrl').value.trim(),
      apiKey: $('apiKey').value.trim()
    };
  }

  function fingerprint(v) { return JSON.stringify(v); }

  function setFieldErrors(fields) {
    Array.prototype.forEach.call(document.querySelectorAll('.field-error'), function (n) {
      var msg = fields && fields[n.getAttribute('data-for')];
      n.textContent = msg || '';
      var input = $(n.getAttribute('data-for'));
      if (input) input.classList.toggle('is-invalid', !!msg);
    });
  }

  function setStatus(text, kind) {
    var s = $('form-status');
    s.textContent = text || '';
    s.className = 'form-status small' + (kind ? ' ' + kind : '');
  }

  function bindToggle(btnId, inputId, label) {
    var btn = $(btnId);
    var input = $(inputId);
    btn.addEventListener('click', function () {
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.firstChild.className = 'lu ' + (show ? 'lu-eye-off' : 'lu-eye');
      btn.title = (show ? 'Hide ' : 'Show ') + label;
      btn.setAttribute('aria-label', btn.title);
    });
  }

  // ------------------------------------------------------------ MFA seed check

  function fmtCode(c) { return c ? c.slice(0, 3) + ' ' + c.slice(3) : ''; }

  function renderTotp() {
    var t = state.totp;
    var badge = $('seed-badge');
    if (!t) {
      $('totp-box').hidden = true;
      $('totp-reason').hidden = true;
      $('totp-empty').hidden = false;
      badge.className = 'badge badge-muted-secondary ms-auto';
      badge.textContent = 'no seed';
      return;
    }
    $('totp-empty').hidden = true;
    if (!t.valid) {
      $('totp-box').hidden = true;
      $('totp-reason').hidden = false;
      $('totp-reason').textContent = t.reason || 'Invalid seed';
      badge.className = 'badge badge-muted-danger ms-auto';
      badge.textContent = 'invalid seed';
      return;
    }
    $('totp-reason').hidden = true;
    $('totp-box').hidden = false;
    badge.className = 'badge badge-muted-success ms-auto';
    badge.textContent = 'valid base32';
    tick();
  }

  function tick() {
    var t = state.totp;
    if (!t || !t.valid) return;
    var elapsed = (performance.now() - state.totpAt) / 1000;
    var left = t.secondsLeft - elapsed;
    var code = t.code;
    var next = t.next;
    if (left <= 0) {
      // Rolled over: the "next" code is current now; fetch the new pair once.
      code = t.next;
      next = '…';
      left += t.period;
      if (!t.refetching) {
        t.refetching = true;
        fetchTotp();
      }
    }
    var secs = Math.max(0, Math.ceil(left));
    $('totp-code').textContent = fmtCode(code);
    $('totp-next').textContent = next === '…' ? next : fmtCode(next);
    $('totp-left').textContent = String(secs);
    var frac = Math.max(0, Math.min(1, left / t.period));
    var ring = $('totp-ring-fg');
    ring.style.strokeDashoffset = String(RING * (1 - frac));
    ring.classList.toggle('low', secs <= 5);
    var bar = $('totp-bar');
    bar.style.width = (frac * 100).toFixed(1) + '%';
    bar.classList.toggle('low', secs <= 5);
  }

  function fetchTotp() {
    var seed = $('mfaSeed').value;
    var seq = ++state.seedSeq;
    if (!seed.trim()) {
      state.totp = null;
      renderTotp();
      return;
    }
    api('totp', { seed: seed }).then(function (t) {
      if (seq !== state.seedSeq) return;
      state.totp = t;
      state.totpAt = performance.now();
      renderTotp();
    }, function (err) {
      if (seq !== state.seedSeq) return;
      if (forbidden(err)) return;
      state.totp = { valid: false, reason: err.status === 429 ? 'Too many seed checks, retrying shortly' : err.message };
      renderTotp();
      if (err.status === 429) setTimeout(fetchTotp, 5000);
    });
  }

  function onSeedInput() {
    clearTimeout(state.seedTimer);
    state.seedTimer = setTimeout(fetchTotp, 400);
  }

  // ------------------------------------------------------------ diagnose (connectivity chain)
  /*
   * WIRE (src/diagnose, /setup/api/connectivity):
   *   GET  ?stream=1  EventSource, running configuration
   *   POST            fetch with Accept: text/event-stream, form values; body read as an SSE stream
   *   events: plan {steps,state,target,source} → step DiagStep … → state → report DiagReport | error {error}
   *   An EventSource that errors before its first event, or a POST answered with JSON, falls back
   *   to the plain JSON report (which also surfaces 401/403/429 with their messages).
   */

  var CHAIN = [['config', 'Config'], ['dns', 'DNS'], ['tcp', 'TCP'], ['tls', 'TLS'], ['http', 'HTTP'], ['auth', 'Login'], ['probe', 'Device read'], ['ws', 'WebSocket']];
  var STEP_ICON = { ok: 'lu-circle-check', warn: 'lu-triangle-alert', fail: 'lu-circle-x', skipped: 'lu-minus', running: 'lu-loader-2 spin', pending: 'lu-circle' };
  var VERDICT = {
    healthy: ['badge-muted-success', 'Healthy'], degraded: ['badge-muted-warning', 'Degraded'], failed: ['badge-muted-danger', 'Failed'],
    not_configured: ['badge-muted-secondary', 'Not configured'], running: ['badge-muted-info', 'Running'], error: ['badge-muted-danger', 'Error']
  };
  var SEVERITY = { critical: 'badge-muted-danger', warning: 'badge-muted-warning', info: 'badge-muted-info', ok: 'badge-muted-success' };
  var PROXY_TEXT = { proxy: 'proxy applies (console host not in NO_PROXY)', bypassed: 'proxy bypassed (NO_PROXY)', disabled: 'proxy off', none: 'no proxy configured' };
  var RUN_CAP_MS = 150000;
  var diag = { run: 0, kind: null, rows: [], report: null, t0: 0, tick: null, es: null, abort: null, expanded: {}, bundle: null, safety: null };

  function fmtMs(ms) {
    var n = Number(ms);
    if (!isFinite(n) || n < 0) return '';
    return n < 1000 ? Math.round(n) + ' ms' : (n / 1000).toFixed(n < 10000 ? 1 : 0) + ' s';
  }

  function fmtValue(v) {
    if (v === null || v === undefined || v === '') return '–';
    if (v === true) return 'yes';
    if (v === false) return 'no';
    if (typeof v === 'object') { var s = JSON.stringify(v); return s.length > 300 ? s.slice(0, 300) + '…' : s; }
    return String(v);
  }

  function verbose() { return $('diag-verbose').checked; }

  /** Message of a failed API call, with the actionable part (group name, retry-after, hint). */
  function errorText(err) {
    var d = (err && err.data) || {};
    if (err && err.status === 403) {
      var groups = d.userGroups && d.userGroups.length ? ' (your groups: ' + d.userGroups.join(', ') + ')' : '';
      return 'Administrators only (HTTP 403): ' + (d.message || err.message) + '. You are not in DASHBOARD_ADMIN_GROUP' + groups + '.';
    }
    if (err && err.status === 401) return 'Not authenticated (HTTP 401): ' + (d.message || err.message) + (d.hint ? ' ' + d.hint : '');
    if (err && err.status === 429) return 'Rate limited (5 connectivity runs per minute): retry in ' + (d.retryAfterSeconds || 60) + ' s.';
    if (err && err.status === 400 && d.fields) {
      return 'Fix the form first: ' + Object.keys(d.fields).map(function (k) { return k + ': ' + d.fields[k]; }).join('; ');
    }
    if (err && err.status) return 'HTTP ' + err.status + ': ' + (d.message || d.error || err.message);
    return 'Network error: ' + ((err && err.message) || String(err)) + ' (is the server reachable?)';
  }

  function toast(kind, title, msg) {
    var box = $('toasts');
    var t = el('div', 'edr-toast ' + kind);
    t.setAttribute('role', kind === 'err' ? 'alert' : 'status');
    var head = el('div', 'edr-toast-head');
    head.appendChild(el('i', 'lu ' + (kind === 'err' ? 'lu-circle-x' : kind === 'ok' ? 'lu-circle-check' : 'lu-info') + ' me-1'));
    head.appendChild(el('strong', null, title));
    var close = el('button', 'btn-close btn-close-sm ms-auto');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close');
    close.addEventListener('click', function () { if (t.parentNode) box.removeChild(t); });
    head.appendChild(close);
    t.appendChild(head);
    if (msg) t.appendChild(el('div', 'edr-toast-body', msg));
    box.appendChild(t);
    setTimeout(function () { if (t.parentNode) box.removeChild(t); }, kind === 'err' ? 12000 : 5000);
  }

  function diagError(msg) {
    var b = $('diag-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function setButtons() {
    var running = diag.kind !== null;
    var secs = running ? Math.floor((Date.now() - diag.t0) / 1000) : 0;
    Array.prototype.forEach.call(document.querySelectorAll('[data-diag]'), function (b) {
      var kind = b.getAttribute('data-diag');
      b.disabled = running;
      clear(b);
      if (running && kind === diag.kind) {
        b.appendChild(el('i', 'lu lu-loader-2 spin me-1'));
        b.appendChild(document.createTextNode('Running… ' + secs + ' s'));
      } else {
        b.appendChild(el('i', 'lu ' + (kind === 'form' ? 'lu-play' : 'lu-server') + ' me-1'));
        b.appendChild(document.createTextNode(kind === 'form' ? 'Check the form values' : 'Check the running configuration'));
      }
    });
    $('diag-elapsed').textContent = running ? fmtMs(Date.now() - diag.t0) : diag.report ? fmtMs(diag.report.durationMs) : '';
  }

  function setPill(key) {
    var p = $('diag-pill');
    var v = VERDICT[key];
    p.hidden = !v;
    if (v) { p.className = 'badge ' + v[0]; p.textContent = v[1]; }
  }

  function renderTarget(t, source) {
    var box = $('diag-target');
    clear(box);
    if (!t || !t.host) { box.hidden = true; return; }
    box.hidden = false;
    box.appendChild(el('i', 'lu lu-globe me-1'));
    box.appendChild(el('span', 'font-mono', (t.scheme ? t.scheme + '://' : '') + t.host + (t.port ? ':' + t.port : '')));
    box.appendChild(el('span', 'diag-chip ' + (t.proxyMode === 'proxy' ? 'warn' : ''), 'connects direct · ' + (PROXY_TEXT[t.proxyMode] || 'direct') + (t.proxyMode === 'proxy' && t.proxy ? ' ' + t.proxy : '')));
    if (source) box.appendChild(el('span', 'diag-chip', source === 'form' ? 'form values' : 'running configuration'));
  }

  function renderSteps() {
    var list = $('diag-steps');
    clear(list);
    $('diag-empty').hidden = diag.rows.length > 0;
    list.hidden = diag.rows.length === 0;
    var runningAt = diag.kind ? diag.rows.findIndex(function (r) { return r.status === 'pending'; }) : -1;
    diag.rows.forEach(function (r, i) {
      var view = i === runningAt ? 'running' : r.status;
      var li = el('li', 'diag-step ' + view);
      li.setAttribute('data-step', r.key);
      var ev = r.evidence && typeof r.evidence === 'object' ? Object.keys(r.evidence) : [];
      var more = ev.length > 0 || !!r.excerpt;
      var open = more && (diag.expanded[r.key] !== undefined ? diag.expanded[r.key] : verbose());
      var row = el('button', 'diag-row');
      row.type = 'button';
      row.disabled = !more;
      if (more) row.setAttribute('aria-expanded', open ? 'true' : 'false');
      row.addEventListener('click', function () { diag.expanded[r.key] = !open; renderSteps(); });
      row.appendChild(el('i', 'lu ' + (STEP_ICON[view] || 'lu-circle') + ' diag-glyph'));
      row.appendChild(el('span', 'diag-label', r.label || r.key));
      var text = view === 'running' ? 'checking…' : view === 'pending' ? (diag.kind ? '' : 'not run') : (r.detail || (r.skippedBecause ? 'skipped: ' + r.skippedBecause : ''));
      row.appendChild(el('span', 'diag-detail', text));
      row.appendChild(el('span', 'diag-ms', view !== 'pending' && view !== 'running' && view !== 'skipped' ? fmtMs(r.durationMs) : ''));
      var chev = el('span', 'diag-chev');
      if (more) chev.appendChild(el('i', 'lu ' + (open ? 'lu-chevron-down' : 'lu-chevron-right')));
      row.appendChild(chev);
      li.appendChild(row);
      if (r.hint && (view === 'warn' || view === 'fail')) {
        var hint = el('div', 'diag-hint');
        hint.appendChild(el('i', 'lu lu-wrench me-1'));
        hint.appendChild(document.createTextNode(r.hint));
        li.appendChild(hint);
      }
      if (open) {
        var body = el('div', 'diag-evidence');
        if (ev.length) {
          var dl = el('dl', 'diag-kv');
          ev.forEach(function (k) {
            dl.appendChild(el('dt', null, k));
            dl.appendChild(el('dd', 'font-mono', fmtValue(r.evidence[k])));
          });
          body.appendChild(dl);
        }
        if (r.excerpt) {
          var det = el('details', 'diag-excerpt');
          det.appendChild(el('summary', null, 'details: request / response excerpt (redacted)'));
          det.appendChild(el('pre', 'font-mono', r.excerpt));
          body.appendChild(det);
        }
        li.appendChild(body);
      }
      list.appendChild(li);
    });
  }

  function renderCause(rep) {
    var c = $('diag-cause');
    clear(c);
    var cause = rep && rep.verdict !== 'healthy' && rep.likelyCause;
    c.hidden = !cause;
    if (!cause) return;
    c.className = 'diag-cause ' + (rep.verdict === 'degraded' ? 'warn' : 'fail');
    c.appendChild(el('i', 'lu lu-circle-alert me-2'));
    var d = el('div');
    d.appendChild(el('strong', null, cause.title));
    if (cause.hint) d.appendChild(el('div', 'small', cause.hint));
    c.appendChild(d);
  }

  function applyPlan(plan) {
    if (!plan || !plan.steps) return;
    var done = {};
    diag.rows.forEach(function (r) { if (r.status !== 'pending') done[r.key] = r; });
    diag.rows = plan.steps.map(function (p) { return done[p.key] || { key: p.key, label: p.label, status: 'pending' }; });
    renderTarget(plan.target, plan.source);
    renderSteps();
  }

  function applyStep(s) {
    if (!s || !s.key) return;
    var i = diag.rows.findIndex(function (r) { return r.key === s.key; });
    if (i >= 0) diag.rows[i] = s; else diag.rows.push(s);
    renderSteps();
  }

  function applyReport(rep) {
    diag.report = rep;
    diag.rows = (rep.steps || []).slice();
    renderTarget(rep.target, rep.source);
    renderSteps();
    renderCause(rep);
    var h = $('diag-headline');
    h.hidden = !rep.headline;
    h.className = 'diag-headline ' + rep.verdict;
    h.textContent = rep.headline || '';
    var w = $('diag-warnings');
    w.textContent = (rep.warnings || []).join(' ');
    w.hidden = !(rep.warnings && rep.warnings.length);
    $('diag-copy').disabled = false;
    if (rep.state) renderState(rep.state);
    setPill(rep.verdict);
  }

  function finish(token, outcome, msg) {
    if (token !== diag.run || diag.kind === null) return;
    var kind = diag.kind;
    if (diag.es) { try { diag.es.close(); } catch { /* closed */ } diag.es = null; }
    if (diag.abort) { try { diag.abort.abort(); } catch { /* done */ } diag.abort = null; }
    clearInterval(diag.tick);
    clearTimeout(diag.safety);
    diag.kind = null;
    // Rows still pending after an error are "not run", never a spinner.
    if (outcome === 'error') {
      console.warn('[setup] ' + (kind === 'form' ? 'check of the form values' : 'check of the running configuration') + ' failed: ' + msg);
      diag.rows = diag.rows.map(function (r) { return r.status === 'pending' ? { key: r.key, label: r.label, status: 'pending' } : r; });
      setPill('error');
      diagError(msg);
      toast('err', kind === 'form' ? 'Check of the form values failed' : 'Check of the running configuration failed', msg);
      setStatus(msg, 'err');
    }
    renderSteps();
    setButtons();
    if (outcome === 'report' && diag.report) {
      var rep = diag.report;
      var auth = (rep.steps || []).filter(function (s) { return s.key === 'auth'; })[0];
      var ok = auth && (auth.status === 'ok' || auth.status === 'warn');
      if (kind === 'form' && ok) {
        state.validated = { values: diag.formValues, fp: fingerprint(diag.formValues) };
        renderApply();
      }
      var tone = rep.verdict === 'healthy' ? 'ok' : rep.verdict === 'degraded' ? 'info' : 'err';
      setStatus(rep.headline, tone === 'err' ? 'err' : 'ok');
      toast(tone, (VERDICT[rep.verdict] || ['', rep.verdict])[1], rep.headline);
    }
  }

  /** Parse an SSE byte stream from fetch (POST cannot use EventSource). */
  function readSse(resp, token, onEvent) {
    var reader = resp.body.getReader();
    var dec = new TextDecoder();
    var buf = '';
    function pump() {
      return reader.read().then(function (r) {
        if (token !== diag.run) { try { reader.cancel(); } catch { /* gone */ } return; }
        if (r.done) return;
        buf += dec.decode(r.value, { stream: true });
        var i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          var frame = buf.slice(0, i);
          buf = buf.slice(i + 2);
          var ev = 'message';
          var data = '';
          frame.split('\n').forEach(function (line) {
            if (line.indexOf('event: ') === 0) ev = line.slice(7);
            else if (line.indexOf('data: ') === 0) data += line.slice(6);
          });
          if (data) { try { onEvent(ev, JSON.parse(data)); } catch { /* bad frame */ } }
        }
        return pump();
      });
    }
    return pump();
  }

  function onEvent(token) {
    return function (ev, data) {
      if (token !== diag.run) return;
      if (ev === 'plan') applyPlan(data);
      else if (ev === 'step') applyStep(data);
      else if (ev === 'state') renderState(data);
      else if (ev === 'report') { applyReport(data); finish(token, 'report'); }
      else if (ev === 'error') finish(token, 'error', (data && data.error) || 'The diagnose run failed');
    };
  }

  function fetchJson(path, body, token) {
    var opts = { method: body ? 'POST' : 'GET', headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' };
    if (body) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    if (diag.abort) opts.signal = diag.abort.signal;
    return fetch(path, opts).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (token !== diag.run) return;
        if (!resp.ok) { var e = new Error((data && (data.message || data.error)) || 'HTTP ' + resp.status); e.status = resp.status; e.data = data; throw e; }
        if (!data || !data.steps) throw new Error('unexpected answer (not a diagnose report)');
        applyReport(data);
        finish(token, 'report');
      });
    });
  }

  function startDiag(kind) {
    if (diag.kind !== null) return;
    var token = ++diag.run;
    var body = null;
    if (kind === 'form') {
      body = formValues();
      body.wsProbe = $('wsProbe').checked;
      diag.formValues = formValues();
      setFieldErrors(null);
    }
    diag.kind = kind;
    diag.t0 = Date.now();
    diag.report = null;
    diag.expanded = {};
    diag.abort = window.AbortController ? new window.AbortController() : null;
    diag.rows = CHAIN.map(function (c) { return { key: c[0], label: c[1], status: 'pending' }; });
    diagError('');
    showError('');
    $('diag-cause').hidden = true;
    $('diag-headline').hidden = true;
    $('diag-warnings').hidden = true;
    $('diag-source').textContent = kind === 'form' ? '· form values' : '· running configuration';
    setPill('running');
    setStatus(kind === 'form' ? 'Checking the form values… (up to 90 s)' : 'Checking the running configuration… (up to 90 s)');
    renderSteps();
    setButtons();
    diag.tick = setInterval(setButtons, 250);
    diag.safety = setTimeout(function () { finish(token, 'error', 'No report after ' + RUN_CAP_MS / 1000 + ' s: the server or a proxy in front of it stopped answering.'); }, RUN_CAP_MS);
    var card = $('diagnose');
    if (card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    var ws = $('wsProbe').checked ? '' : 'ws=false';
    var fail = function (err) {
      if (token !== diag.run) return;
      if (err && err.name === 'AbortError') return;
      if (err && err.status === 400 && err.data && err.data.fields) setFieldErrors(err.data.fields);
      finish(token, 'error', errorText(err));
    };

    if (kind === 'running') {
      var url = API + 'connectivity?stream=1' + (ws ? '&' + ws : '');
      var seen = false;
      if (typeof window.EventSource !== 'function') { fetchJson(API + 'connectivity' + (ws ? '?' + ws : ''), null, token).catch(fail); return; }
      var es = new window.EventSource(url);
      diag.es = es;
      var handle = onEvent(token);
      ['plan', 'step', 'state', 'report'].forEach(function (name) {
        es.addEventListener(name, function (ev) {
          seen = true;
          var data = null;
          try { data = JSON.parse(ev.data); } catch { data = null; }
          handle(name, data);
        });
      });
      es.addEventListener('error', function (ev) {
        if (token !== diag.run) return;
        var sent = null;
        if (ev && typeof ev.data === 'string') { try { sent = JSON.parse(ev.data); } catch { sent = null; } }
        try { es.close(); } catch { /* closed */ }
        diag.es = null;
        if (sent) { finish(token, 'error', sent.error || 'The diagnose run failed'); return; }
        // EventSource hides the HTTP status: retry as plain JSON to get the real answer (401/403/429…).
        if (!seen) { fetchJson(API + 'connectivity' + (ws ? '?' + ws : ''), null, token).catch(fail); return; }
        finish(token, 'error', 'The diagnose stream closed before the report arrived: run it again.');
      });
      return;
    }

    var opts = { method: 'POST', headers: { Accept: 'text/event-stream', 'Content-Type': 'application/json' }, credentials: 'same-origin', cache: 'no-store', body: JSON.stringify(body) };
    if (diag.abort) opts.signal = diag.abort.signal;
    fetch(API + 'connectivity' + (ws ? '?' + ws : ''), opts).then(function (resp) {
      if (token !== diag.run) return;
      var ct = resp.headers.get('content-type') || '';
      if (resp.ok && ct.indexOf('text/event-stream') >= 0 && resp.body && resp.body.getReader) {
        return readSse(resp, token, onEvent(token)).then(function () {
          if (token === diag.run && diag.kind !== null) finish(token, 'error', 'The diagnose stream closed before the report arrived: run it again.');
        });
      }
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) { var e = new Error((data && (data.message || data.error)) || 'HTTP ' + resp.status); e.status = resp.status; e.data = data; throw e; }
        if (!data || !data.steps) throw new Error('unexpected answer (not a diagnose report)');
        applyReport(data);
        finish(token, 'report');
      });
    }).catch(fail);
  }

  // ------------------------------------------------------------ state report

  function renderLines(holder, title, lines, fmt) {
    if (!lines || !lines.length) return;
    var det = el('details', 'state-lines');
    det.appendChild(el('summary', null, title + ' (' + lines.length + ')'));
    var ol = el('ol', 'font-mono');
    lines.forEach(function (l) { ol.appendChild(el('li', null, fmt(l))); });
    det.appendChild(ol);
    holder.appendChild(det);
  }

  function renderState(st) {
    var body = $('state-body');
    clear(body);
    var pill = $('state-pill');
    if (!st) return;
    if (st.unavailable) {
      pill.className = 'badge badge-muted-danger';
      pill.textContent = 'unavailable';
      body.appendChild(el('div', 'text-danger-muted small', 'State report unavailable: ' + st.unavailable));
      return;
    }
    pill.className = 'badge ' + (SEVERITY[st.severity] || 'badge-muted-secondary');
    pill.textContent = st.severity;
    $('state-generated').textContent = st.generatedAt ? 'generated ' + new Date(st.generatedAt).toLocaleTimeString() : '';
    body.appendChild(el('div', 'state-headline', st.headline));
    var ol = el('ol', 'state-findings');
    (st.findings || []).forEach(function (f) {
      var li = el('li', 'state-finding ' + f.severity);
      var head = el('div', 'state-finding-head');
      head.appendChild(el('span', 'badge ' + (SEVERITY[f.severity] || 'badge-muted-secondary'), f.severity));
      head.appendChild(el('span', 'state-code font-mono', f.code));
      head.appendChild(el('span', 'state-title', f.title));
      li.appendChild(head);
      if (f.detail) li.appendChild(el('div', 'state-detail', f.detail));
      if (f.remediation) {
        var rem = el('div', 'state-remedy');
        rem.appendChild(el('i', 'lu lu-wrench me-1'));
        rem.appendChild(document.createTextNode(f.remediation));
        li.appendChild(rem);
      }
      var ev = f.evidence ? Object.keys(f.evidence) : [];
      if (ev.length && verbose()) {
        var dl = el('dl', 'diag-kv');
        ev.forEach(function (k) { dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', 'font-mono', fmtValue(f.evidence[k]))); });
        li.appendChild(dl);
      }
      ol.appendChild(li);
    });
    body.appendChild(ol);
    renderLines(body, 'Error shapes', st.errorShapes, function (s) { return s.count + '× [' + s.source + '] ' + s.shape + (s.lastSeen ? ' · last ' + s.lastSeen : ''); });
    renderLines(body, 'Recent errors', st.recentErrors, function (l) { return l.ts + ' ' + l.level + ' ' + l.msg; });
    renderLines(body, 'Timeline', st.timeline, function (l) { return l.ts + ' ' + l.level + ' ' + l.msg; });
  }

  function loadState() {
    api('state').then(renderState, function (err) {
      if (forbidden(err)) return;
      renderState({ unavailable: errorText(err) });
    });
  }

  // ------------------------------------------------------------ diagnostics bundle

  function bundleName(b) { return 'edr-diagnostics-' + String((b && b.generatedAt) || new Date().toISOString()).replace(/[:.]/g, '-') + '.json'; }

  function getBundle() {
    var status = $('bundle-status');
    var t0 = Date.now();
    var timer = setInterval(function () { status.textContent = 'Collecting (runs the connectivity check)… ' + Math.floor((Date.now() - t0) / 1000) + ' s'; }, 250);
    $('bundle-copy').disabled = true;
    $('bundle-download').disabled = true;
    var done = function () { clearInterval(timer); $('bundle-copy').disabled = false; $('bundle-download').disabled = false; };
    return api('bundle' + ($('wsProbe').checked ? '' : '?ws=false')).then(function (b) { done(); diag.bundle = b; return b; }, function (err) {
      done();
      var msg = errorText(err);
      status.textContent = msg;
      toast('err', 'Diagnostics bundle failed', msg);
      throw err;
    });
  }

  function copyBundle() {
    getBundle().then(function (b) {
      var text = JSON.stringify(b, null, 2);
      return copyText(text).then(function () {
        $('bundle-status').textContent = 'Copied ' + Math.round(text.length / 1024) + ' KB of redacted JSON to the clipboard.';
        toast('ok', 'Diagnostics copied', 'Redacted JSON is on the clipboard.');
      }, function () {
        $('bundle-status').textContent = 'Clipboard blocked by the browser: use Download instead.';
      });
    }).catch(function () { /* reported */ });
  }

  function downloadJson(obj, name) {
    var blob = new window.Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
    var url = window.URL.createObjectURL(blob);
    var a = el('a', 'copy-buffer');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { window.URL.revokeObjectURL(url); }, 5000);
  }

  function downloadBundle() {
    (diag.bundle ? Promise.resolve(diag.bundle) : getBundle()).then(function (b) {
      downloadJson(b, bundleName(b));
      $('bundle-status').textContent = 'Downloaded ' + bundleName(b);
    }).catch(function () { /* reported */ });
  }

  function copyReport() {
    if (!diag.report) return;
    copyText(JSON.stringify(diag.report, null, 2)).then(function () { toast('ok', 'Report copied', 'This run as JSON is on the clipboard.'); }, function () { downloadJson(diag.report, 'edr-connectivity.json'); });
  }

  // ------------------------------------------------------------ apply (client-side only)

  function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

  /** Lines of [text, secret?]; secret parts are masked unless revealed. */
  function buildConfig(v) {
    var pwB64 = v.passwordIsBase64 ? v.password.trim() : b64utf8(v.password);
    var seed = normalizeSeed(v.mfaSeed);
    var base = originOf(v.baseUrl);
    var env = [
      [['BITDEFENDER_BASE_URL=' + base]],
      [['BITDEFENDER_USERNAME=' + v.username]],
      [['BITDEFENDER_PASSWORD='], [pwB64, true]],
      [['BITDEFENDER_MFA_SEED='], [seed, true]]
    ];
    if (v.wsUrl) env.push([['BITDEFENDER_WS_URL=' + v.wsUrl]]);
    env.push([['BITDEFENDER_TLS_INSECURE=' + (v.tlsInsecure ? 'true' : 'false')]]);
    if (v.plaintextLogin) env.push([['BITDEFENDER_PLAINTEXT_LOGIN=true']]);
    if (v.apiKey) {
      if (v.apiUrl) env.push([['BITDEFENDER_API_URL=' + originOf(v.apiUrl)]]);
      env.push([['BITDEFENDER_API_KEY='], [v.apiKey, true]]);
    }

    var swarm = [
      [['# Docker secrets are immutable. Replacing existing ones stops the stack first:', 'cmt']],
      [['#   sudo docker stack rm bdhelper', 'cmt']],
      [['#   sudo docker secret rm BITDEFENDER_USERNAME BITDEFENDER_PASSWORD BITDEFENDER_MFA_SEED', 'cmt']],
      [['printf \'%s\' ' + shq(v.username) + ' | sudo docker secret create BITDEFENDER_USERNAME -']],
      [['# BITDEFENDER_PASSWORD holds the password base64-encoded (computed here, so the plain password stays out of shell history)', 'cmt']],
      [['printf \'%s\' '], [shq(pwB64), true], [' | sudo docker secret create BITDEFENDER_PASSWORD -']],
      [['printf \'%s\' '], [shq(seed), true], [' | sudo docker secret create BITDEFENDER_MFA_SEED -']],
    ].concat(v.apiKey ? [
      [['# Public API key: reuse an existing secret (source: bitdefender_api_key, target: BITDEFENDER_API_KEY in bdhelper.yml) or create our own', 'cmt']],
      [['printf \'%s\' '], [shq(v.apiKey), true], [' | sudo docker secret create BITDEFENDER_API_KEY -']]
    ] : []).concat([
      [['sudo docker stack deploy -c /opt/bdhelper/bdhelper.yml bdhelper']],
      [['# Only the non-secret environment in bdhelper.yml changed (base URL, WS URL, TLS):', 'cmt']],
      [['sudo docker service update --force bdhelper_web']]
    ]);

    var yml = [[['      BITDEFENDER_BASE_URL: ' + JSON.stringify(base)]]];
    if (v.wsUrl) yml.push([['      BITDEFENDER_WS_URL: ' + JSON.stringify(v.wsUrl)]]);
    yml.push([['      BITDEFENDER_TLS_INSECURE: ' + JSON.stringify(v.tlsInsecure ? 'true' : 'false')]]);
    if (v.plaintextLogin) yml.push([['      BITDEFENDER_PLAINTEXT_LOGIN: "true"']]);
    yml.push([['      # Left empty on purpose: filled from the Swarm secret of the same name (/run/secrets/<NAME>)', 'cmt']]);
    yml.push([['      BITDEFENDER_USERNAME: ""']]);
    yml.push([['      BITDEFENDER_PASSWORD: ""            # base64 of the password']]);
    yml.push([['      BITDEFENDER_MFA_SEED: ""            # base32 TOTP seed']]);
    if (v.apiKey) {
      if (v.apiUrl) yml.push([['      BITDEFENDER_API_URL: ' + JSON.stringify(originOf(v.apiUrl))]]);
      yml.push([['      BITDEFENDER_API_KEY: ""             # from /run/secrets/BITDEFENDER_API_KEY']]);
    }
    return { env: env, swarm: swarm, yml: yml };
  }

  function plain(lines) {
    return lines.map(function (parts) { return parts.map(function (p) { return p[0]; }).join(''); }).join('\n') + '\n';
  }

  function renderBlock(pre, lines, reveal) {
    clear(pre);
    lines.forEach(function (parts, i) {
      parts.forEach(function (p) {
        if (p[1] === 'cmt') { pre.appendChild(el('span', 'cmt', p[0])); return; }
        var text = p[1] === true && !reveal ? '•'.repeat(Math.min(Math.max(p[0].length, 8), 24)) : p[0];
        pre.appendChild(document.createTextNode(text));
      });
      if (i < lines.length - 1) pre.appendChild(document.createTextNode('\n'));
    });
  }

  function renderApply() {
    var card = $('apply-card');
    if (!state.validated) { card.hidden = true; return; }
    var cfg = buildConfig(state.validated.values);
    state.config = cfg;
    renderBlock($('out-env'), cfg.env, state.reveal.env);
    renderBlock($('out-swarm'), cfg.swarm, state.reveal.swarm);
    renderBlock($('out-yml'), cfg.yml, true);
    Array.prototype.forEach.call(document.querySelectorAll('[data-reveal]'), function (b) {
      var on = state.reveal[b.getAttribute('data-reveal')];
      clear(b);
      b.appendChild(el('i', 'lu ' + (on ? 'lu-eye-off' : 'lu-eye') + ' me-1'));
      b.appendChild(document.createTextNode(on ? 'Mask' : 'Reveal'));
    });
    $('apply-stale').hidden = fingerprint(formValues()) === state.validated.fp;
    card.hidden = false;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = el('textarea', 'copy-buffer');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      document.body.removeChild(ta);
      if (ok) resolve(); else reject(new Error('copy failed'));
    });
  }

  function onApplyClick(ev) {
    var btn = ev.target.closest('button');
    if (!btn || !state.config) return;
    var reveal = btn.getAttribute('data-reveal');
    if (reveal) {
      state.reveal[reveal] = !state.reveal[reveal];
      renderApply();
      return;
    }
    var which = btn.getAttribute('data-copy');
    if (!which) return;
    copyText(plain(state.config[which])).then(function () {
      var icon = btn.querySelector('.lu');
      icon.className = 'lu lu-check me-1';
      setTimeout(function () { icon.className = 'lu lu-copy me-1'; }, 1500);
    }, function () { showError('Copy failed: reveal the block and copy it manually.'); });
  }

  // ------------------------------------------------------------ current configuration

  var SESSION_BADGE = { ok: 'badge-muted-success', pending2fa: 'badge-muted-warning', none: 'badge-muted-secondary' };

  function loadCurrent() {
    api('current').then(function (data) {
      $('current-host').textContent = data.baseUrlHost ? '· ' + data.baseUrlHost : '';
      var s = (data.session && data.session.state) || 'none';
      var badge = $('current-session');
      badge.className = 'badge ' + (SESSION_BADGE[s] || 'badge-muted-secondary');
      badge.textContent = s === 'ok' ? 'logged in' : s === 'pending2fa' ? 'waiting for 2FA' : 'no session';
      badge.title = (data.session && data.session.error) || '';
      $('current-checked').textContent = data.session && data.session.checkedAt ? 'checked ' + new Date(data.session.checkedAt).toLocaleTimeString() : '';
      var body = $('current-body');
      clear(body);
      (data.variables || []).forEach(function (v) {
        var tr = el('tr');
        tr.appendChild(el('td', 'font-mono', v.name));
        var st = el('td');
        st.appendChild(el('span', 'badge ' + (v.set ? 'badge-muted-success' : 'badge-muted-secondary'), v.set ? 'set' : 'unset'));
        tr.appendChild(st);
        tr.appendChild(el('td', 'font-mono', v.source === 'file' ? '/run/secrets' : v.source));
        tr.appendChild(el('td', 'font-mono text-muted', v.set ? '<len=' + v.length + '>' : '–'));
        body.appendChild(tr);
      });
    }, function (err) {
      if (forbidden(err)) return;
      showError('Could not load the current configuration: ' + err.message);
    });
  }

  // ------------------------------------------------------------ Public API key (POST /setup/api/apikey)

  var STEP_BADGE = { ok: ['badge-muted-success', 'ok'], warn: ['badge-muted-warning', 'warn'], fail: ['badge-muted-danger', 'fail'], skipped: ['badge-muted-secondary', 'skipped'] };

  function renderApiKeyStep(res) {
    var box = $('apikey-result');
    clear(box);
    box.hidden = false;
    var s = (res && res.step) || {};
    var b = STEP_BADGE[s.status] || STEP_BADGE.skipped;
    var head = el('div', 'd-flex align-items-center gap-2');
    head.appendChild(el('span', 'badge ' + b[0], b[1]));
    head.appendChild(el('span', null, (res.source === 'form' ? 'form values · ' : 'running configuration · ') + (s.detail || '')));
    box.appendChild(head);
    if (s.hint) box.appendChild(el('div', 'text-muted mt-1', s.hint));
    var ev = s.evidence ? Object.keys(s.evidence) : [];
    if (ev.length) {
      var dl = el('dl', 'diag-kv mt-1 mb-0');
      ev.forEach(function (k) { dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', 'font-mono', fmtValue(s.evidence[k]))); });
      box.appendChild(dl);
    }
  }

  function testApiKey() {
    var v = formValues();
    var body = v.apiKey ? { apiUrl: v.apiUrl, apiKey: v.apiKey, baseUrl: v.baseUrl, tlsInsecure: v.tlsInsecure } : {};
    var btn = $('apikey-test');
    btn.disabled = true;
    $('apikey-status').textContent = 'testing…';
    setFieldErrors(null);
    api('apikey', body).then(function (res) {
      $('apikey-status').textContent = '';
      renderApiKeyStep(res);
    }, function (err) {
      if (forbidden(err)) { $('apikey-status').textContent = ''; return; }
      if (err.data && err.data.fields) setFieldErrors(err.data.fields);
      $('apikey-status').textContent = errorText(err);
    }).then(function () { btn.disabled = false; });
  }

  // ------------------------------------------------------------ wiring

  // ---- form persistence (survives a refresh; sessionStorage = cleared when the tab closes) ----
  var FORM_KEY = 'bdhelper.setup.form';
  // Secrets (password, MFA seed, API key) are deliberately NOT persisted in browser storage.
  var FORM_FIELDS = ['baseUrl', 'username', 'passwordIsBase64', 'wsUrl', 'tlsInsecure', 'plaintextLogin', 'apiUrl', 'wsProbe'];
  function saveForm() {
    try {
      var o = {};
      FORM_FIELDS.forEach(function (id) { var e = $(id); if (!e) return; o[id] = e.type === 'checkbox' ? e.checked : e.value; });
      window.sessionStorage.setItem(FORM_KEY, JSON.stringify(o));
    } catch { /* storage blocked */ }
  }
  function restoreForm() {
    try {
      var o = JSON.parse(window.sessionStorage.getItem(FORM_KEY) || 'null');
      if (!o) return;
      FORM_FIELDS.forEach(function (id) { var e = $(id); if (!e || !(id in o)) return; if (e.type === 'checkbox') e.checked = !!o[id]; else e.value = o[id]; });
      var seedEl = $('mfaSeed'); if (seedEl && seedEl.value) seedEl.dispatchEvent(new window.Event('input', { bubbles: true }));
    } catch { /* ignore */ }
  }

  function resetLogin() {
    var btn = $('reset-login'); if (!btn) return;
    btn.disabled = true; var label = btn.textContent; btn.textContent = 'Logging in…';
    api('reset-login', {}).then(function (r) {
      btn.disabled = false; btn.textContent = label;
      showError(r && r.ok ? '' : 'Login failed: ' + (r && r.error ? r.error : 'unknown'));
      setStatus(r && r.ok ? 'Logged in with the running configuration' + (r.backgroundStarted ? '; scheduled work is running.' : '.') : 'Login failed: ' + (r && r.error ? r.error : 'unknown'), r && r.ok ? 'ok' : 'err');
      if (typeof loadCurrent === 'function') loadCurrent();
    }, function (err) { btn.disabled = false; btn.textContent = label; showError(err && err.message ? err.message : 'Request failed'); });
  }

  function init() {
    restoreForm();
    var cf = $('cred-form');
    if (cf) { cf.addEventListener('input', saveForm); cf.addEventListener('change', saveForm); }
    if ($('reset-login')) $('reset-login').addEventListener('click', resetLogin);
    bindToggle('pw-toggle', 'password', 'password');
    bindToggle('seed-toggle', 'mfaSeed', 'MFA seed');
    bindToggle('apikey-toggle', 'apiKey', 'API key');
    $('apikey-test').addEventListener('click', function (ev) { ev.preventDefault(); testApiKey(); });
    $('mfaSeed').addEventListener('input', onSeedInput);
    $('cred-form').addEventListener('submit', function (ev) { ev.preventDefault(); startDiag('form'); });
    $('cred-form').addEventListener('input', function () { if (state.validated) renderApply(); });
    $('cred-form').addEventListener('change', function () { if (state.validated) renderApply(); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-diag]'), function (b) {
      b.addEventListener('click', function (ev) { ev.preventDefault(); startDiag(b.getAttribute('data-diag')); });
    });
    $('diag-verbose').checked = window.localStorage ? window.localStorage.getItem('setup.diag.verbose') !== '0' : true;
    $('diag-verbose').addEventListener('change', function () {
      try { window.localStorage.setItem('setup.diag.verbose', $('diag-verbose').checked ? '1' : '0'); } catch { /* private mode */ }
      diag.expanded = {};
      renderSteps();
    });
    $('diag-copy').addEventListener('click', copyReport);
    $('bundle-copy').addEventListener('click', copyBundle);
    $('bundle-download').addEventListener('click', downloadBundle);
    $('state-refresh').addEventListener('click', loadState);
    loadState();
    if (window.location.hash === '#diagnose') startDiag('running');
    $('current-refresh').addEventListener('click', loadCurrent);
    $('apply-card').addEventListener('click', onApplyClick);
    state.totpTimer = setInterval(tick, 250);
    loadCurrent();
    if ($('mfaSeed').value) fetchTotp();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
