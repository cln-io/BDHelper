/* global document, window, fetch, setTimeout, clearTimeout, setInterval, clearInterval, history, navigator, console, URL, URLSearchParams */
/* EDR file request dashboard. Vanilla JS, no build step, no external assets
 * (Bootstrap + lucide are vendored same-origin; the navbar is <edr-navbar>).
 * All dynamic text is inserted via textContent (never innerHTML). */
(function () {
  'use strict';

  // Absolute: the page is also served from deep paths (/dashboard/status/requests/<id>), where a
  // relative 'api/' would resolve under the view's path. (No <base href>: the CSP has base-uri 'none'.)
  var BASE = '/dashboard/';
  var API = BASE + 'api/';
  var REFRESH_MS = 5000;
  var STATUS_REFRESH_MS = 3000;
  var CANCELLABLE = { queued: 1, waiting_for_host: 1, retrieving: 1 };
  var STATUS_LABEL = {
    queued: 'Queued', waiting_for_host: 'Waiting for host', retrieving: 'Retrieving',
    ready: 'Ready', failed: 'Failed', cancelled: 'Cancelled', expired: 'Expired', evicted: 'Evicted'
  };
  // Muted badge hue per status (the badge palette of style.css).
  var STATUS_BADGE = {
    ready: 'success', failed: 'danger', expired: 'danger', waiting_for_host: 'warning',
    retrieving: 'info', queued: 'info', cancelled: 'secondary', evicted: 'secondary'
  };

  var state = {
    me: null, tab: 'mine', page: 1, perPage: 25, total: 0,
    auditPage: 1, auditTotal: 0, selectedHost: null, expandedId: null, panel: null, panelSig: null, timer: null,
    view: 'requests', statusTimer: null, statusSeq: 0, panelAnim: null, panelClosing: null, panelFresh: false
  };

  function $(id) { return document.getElementById(id); }

  function el(tag, attrs, children) {
    var n = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'text') n.textContent = String(v);
        else if (k === 'className') n.className = v;
        else if (k.slice(0, 2) === 'on') n.addEventListener(k.slice(2), v);
        else n.setAttribute(k, v === true ? '' : String(v));
      });
    }
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  // ---------- ended sign-in session (session.js) ----------
  /** True while the SSO session is known to have ended: polling ticks skip, nothing is shown as a failure. */
  function signedOut() { return !!(window.EdrSession && window.EdrSession.expired()); }
  /** A call that failed because the session ended (or while it is): the session dialog already says so. */
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }

  function api(path, opts) {
    opts = opts || {};
    var headers = { 'Accept': 'application/json' };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    // A background refresh's outage is logged once by refresh.js, not on every retry
    var bg = !!(window.EdrRefresh && window.EdrRefresh.backgroundCall());
    var quietFail = function (status) { return bg && window.EdrRefresh.transientStatus(status); };
    return fetch(API + path, {
      method: opts.method || 'GET',
      headers: headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
    }).then(function (resp) {
      return resp.text().then(function (t) {
        var data = null;
        try { data = t ? JSON.parse(t) : null; } catch { data = null; }
        if (!resp.ok) {
          var err = new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
          err.status = resp.status;
          err.data = data;
          if (!quietFail(resp.status)) console.warn('[dashboard] ' + (opts.method || 'GET') + ' ' + API + path + ' failed: HTTP ' + resp.status + ': ' + err.message);
          throw err;
        }
        return data;
      });
    }, function (e) {
      if (!sessionEnded(e) && !quietFail(0)) console.warn('[dashboard] ' + (opts.method || 'GET') + ' ' + API + path + ' failed (no answer): ' + (e && e.message));
      throw e;
    });
  }

  function showGlobalError(msg) {
    var b = $('global-error');
    if (!msg) { b.hidden = true; return; }
    b.textContent = msg;
    b.hidden = false;
  }

  // ---------- formatting ----------
  function fmtDate(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  /** Compact list date: "17/11, 14:05" this year (the cell title has the full timestamp), the full date otherwise. */
  function fmtListDate(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    if (d.getFullYear() !== new Date().getFullYear()) return fmtDate(iso);
    return d.toLocaleString(undefined, { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  /** Clock time for today ("14:05"), the full date otherwise. */
  function fmtClock(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso || '');
    if (d.toDateString() !== new Date().toDateString()) return fmtDate(iso);
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  }

  function relTime(iso) {
    if (!iso) return '';
    var t = new Date(iso).getTime();
    if (isNaN(t)) return '';
    var s = Math.round((t - Date.now()) / 1000);
    var abs = Math.abs(s);
    if (abs < 5) return s >= 0 ? 'now' : 'just now'; // a few seconds of clock skew must not read "in 0s"
    var unit = abs < 60 ? [abs, 's'] : abs < 3600 ? [Math.round(abs / 60), 'm'] : abs < 86400 ? [Math.round(abs / 3600), 'h'] : [Math.round(abs / 86400), 'd'];
    return s >= 0 ? 'in ' + unit[0] + unit[1] : unit[0] + unit[1] + ' ago';
  }

  function fmtSize(n) {
    if (n === null || n === undefined) return '';
    if (n < 1024) return n + ' B';
    var units = ['KB', 'MB', 'GB'];
    var v = n / 1024, i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v < 10 ? 1 : 0) + ' ' + units[i];
  }

  function dot(online) {
    var cls = online === true ? 'dot online' : online === false ? 'dot offline' : 'dot';
    var title = online === true ? 'online' : online === false ? 'offline' : 'unknown';
    return el('span', { className: cls, title: title });
  }

  /** Precheck failure from the orchestrator: the path is not on the endpoint. */
  function pathMissing(r) {
    return !!(r && r.status === 'failed' && typeof r.lastError === 'string' && /^Path does not exist/i.test(r.lastError));
  }

  /** Status badge; pass the request to get "File not found" for a failed existence check. */
  function pill(status, r) {
    var label = pathMissing(r) ? 'File not found' : (STATUS_LABEL[status] || status);
    return el('span', {
      className: 'badge badge-muted-' + (STATUS_BADGE[status] || 'neutral') + ' status-' + status,
      text: label,
      title: r && r.lastError ? r.lastError : null
    });
  }

  /** Same rule as the server: trim, strip ONE pair of matching surrounding quotes, nothing else. */
  function normalizePath(p) {
    // The path field is a textarea for readability; paths never contain newlines.
    var t = String(p || '').replace(/[\r\n]+/g, '').trim();
    if (t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0]) return t.slice(1, -1);
    return t;
  }

  function iconBtn(cls, icon, label, onclick) {
    return el('button', { type: 'button', className: 'btn btn-sm ' + cls, onclick: onclick },
      [el('i', { className: 'lu ' + icon + ' me-1' }), label]);
  }

  function setPager(btn, disabled) {
    btn.disabled = disabled;
    btn.parentNode.classList.toggle('disabled', disabled);
  }

  /** Pager line: "Page 2 of 3 · 61 total" with Prev / Next, or just "4 requests" (no buttons) on a single page. */
  function setPages(info, prev, next, page, pages, total, noun) {
    info.textContent = pages > 1 ? 'Page ' + page + ' of ' + pages + ' · ' + total + ' total' : total + ' ' + noun + (total === 1 ? '' : 's');
    setPager(prev, page <= 1);
    setPager(next, page >= pages);
    prev.closest('.pagination').hidden = pages <= 1;
  }

  /** "C:\Users\a\notes.txt" → { dir: 'C:\Users\a', sep: '\', file: 'notes.txt' } (a trailing separator stays on the name). */
  function splitPath(p) {
    var i = Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/'));
    if (i === p.length - 1 && i > 0) i = Math.max(p.lastIndexOf('\\', i - 1), p.lastIndexOf('/', i - 1)); // "C:\dir\": the folder is the name
    return { dir: i > 0 ? p.slice(0, i) : '', sep: i >= 0 ? p.charAt(i) : '', file: p.slice(i + 1) };
  }

  /**
   * The path shortened to at most `max` characters, by priority: the whole path; the folder shortened in
   * the middle, keeping its start (drive + first folder, or \\server\share) and as many folders as fit
   * from both ends, nearest the file first ("C:\Users\…\Desktop\notes.txt"); only the first folder
   * ("\\fileser…\name"); "…\name"; and only when the file name alone is too long, the name shortened
   * in the middle with its end and extension kept ("quarterly re…(copy).docx").
   */
  function shortenPath(p, max) {
    var parts = splitPath(p);
    var dir = parts.dir, sep = parts.sep, file = parts.file;
    if (p.length <= max) return parts;
    var tail = sep + file;
    var segs = [], re = /([\\/]*)([^\\/]+)/g, m; // folders with the separator(s) before each
    while ((m = re.exec(dir))) segs.push({ s: m[1], n: m[2] });
    var str = function (list) { return list.map(function (x) { return x.s + x.n; }).join(''); };
    if (segs.length) {
      var head = /^[A-Za-z]:$/.test(segs[0].n) || /^[\\/]{2}/.test(segs[0].s) ? 2 : 1; // drive or UNC server: keep the next folder too
      head = Math.min(head, segs.length);
      var mid = segs.slice(head);
      var build = function (a, b) {
        if (a + b >= mid.length) return dir;
        return str(segs.slice(0, head)) + str(mid.slice(0, a)) + (mid[a].s || sep) + '…' + str(mid.slice(mid.length - b));
      };
      if (mid.length && build(0, 0).length + tail.length <= max) {
        var a = 0, b = 0, best = build(0, 0), grew = true;
        while (grew) { // add folders from the end first (nearest the file), then from the start
          grew = false;
          var cands = [[a, b + 1], [a + 1, b]];
          for (var c = 0; c < cands.length; c++) {
            if (cands[c][0] + cands[c][1] >= mid.length) continue;
            var t = build(cands[c][0], cands[c][1]);
            if (t.length + tail.length <= max) { best = t; a = cands[c][0]; b = cands[c][1]; grew = true; break; }
          }
        }
        return { dir: best, sep: sep, file: file };
      }
      var first = segs[0].s + segs[0].n;
      if (segs.length > 1 && first.length + 2 + tail.length <= max) return { dir: first + (segs[1].s || sep) + '…', sep: sep, file: file };
      var room = max - tail.length - 1 - segs[0].s.length; // "\\fileser…" + "\name"
      if (room >= 3) return { dir: segs[0].s + segs[0].n.slice(0, room) + '…', sep: sep, file: file };
    }
    if (dir && 1 + tail.length <= max) return { dir: '…', sep: sep, file: file };
    if (file.length <= max) return { dir: '', sep: '', file: file }; // just the whole name
    // the file name alone does not fit: shorten it in the middle, keeping its end and extension
    var dot = file.lastIndexOf('.');
    var ext = dot > 0 && file.length - dot <= 8 ? file.length - dot : 0;
    var keepEnd = Math.min(file.length, Math.max(ext + 6, Math.floor(max / 3)));
    var keepStart = max - 1 - keepEnd;
    if (keepStart < 1) return { dir: '', sep: '', file: file.slice(0, Math.max(max - 1, 1)) + '…' };
    return { dir: '', sep: '', file: file.slice(0, keepStart) + '…' + file.slice(file.length - keepEnd) };
  }

  function pathPieces(pc) {
    return [
      pc.dir ? el('span', { className: 'path-dir', text: pc.dir }) : null,
      pc.sep ? el('span', { className: 'path-sep', text: pc.sep }) : null,
      el('span', { className: 'path-file', text: pc.file })
    ];
  }

  /**
   * A file path on one line (folder muted, file name emphasised). fitPaths() shortens it to its cell after
   * each render and on resize; the full path is in the cell's title and in the details panel.
   */
  function pathSplit(path) {
    var p = String(path || '');
    var n = el('span', { className: 'path-split' }, pathPieces(splitPath(p)));
    n.edrPath = p;
    return n;
  }

  /**
   * Shorten every path under `root` to the characters its cell has room for (monospace: room = width /
   * glyph width, measured once per font size). All widths are read first, then the text is written, so
   * a render costs one layout; a path already fitted to the same room is left alone.
   */
  function fitPaths(root) {
    var splits = Array.prototype.slice.call((root || document).querySelectorAll('.path-split'));
    var glyphs = {};
    var jobs = splits.map(function (sp) {
      if (typeof sp.edrPath !== 'string' || !sp.getClientRects().length) return null;
      var fs = window.getComputedStyle(sp).fontSize;
      if (!glyphs[fs]) {
        var probe = sp.appendChild(el('span', { className: 'path-probe', text: '0000000000' }));
        glyphs[fs] = probe.getBoundingClientRect().width / 10;
        probe.remove();
      }
      return { sp: sp, max: glyphs[fs] > 0 ? Math.floor((sp.getBoundingClientRect().width + 0.5) / glyphs[fs]) : 0 };
    });
    jobs.forEach(function (j) {
      if (!j || j.max < 2 || j.sp.edrFit === j.max) return;
      j.sp.edrFit = j.max;
      clear(j.sp);
      pathPieces(shortenPath(j.sp.edrPath, j.max)).forEach(function (c) { if (c) j.sp.appendChild(c); });
      j.sp.classList.add('fitted');
    });
  }

  /** Text cell that truncates with an ellipsis; the full text is the tooltip. */
  function truncCell(cls, text, title) {
    return el('td', { className: cls || null, title: title || text || '' }, [el('span', { className: 'cell-trunc', text: text || '' })]);
  }

  // ---------- identity ----------
  function loadMe() {
    // <edr-navbar> already fetches /dashboard/api/me; share that one request.
    var p = window.EdrNavbar && window.EdrNavbar.loadMe ? window.EdrNavbar.loadMe() : api('me');
    return p.then(function (me) {
      state.me = me;
      document.querySelector('.tab[data-tab="all"]').hidden = !me.isAdmin;
      document.querySelector('.tab[data-tab="audit"]').hidden = !me.isAdmin;
    });
  }

  // ---------- host search ----------
  var searchTimer = null;
  var searchSeq = 0;
  var lastHostResults = { q: null, hosts: [] }; // the suggestions on screen and the typed value they answer
  var typedLookup = null; // { q, p }: the lookup resolveTypedHost is waiting on

  function renderHostResults(hosts, note) {
    var ul = $('host-results');
    clear(ul);
    if (note) {
      ul.appendChild(el('div', { className: 'list-group-item note', text: note }));
    }
    (hosts || []).forEach(function (h) {
      var meta = [h.os, h.ip, h.lastUser ? 'user ' + h.lastUser : null, h.lastSeen ? 'last seen ' + relTime(h.lastSeen) : null].filter(Boolean).join(' · ');
      ul.appendChild(el('button', {
        type: 'button',
        className: 'list-group-item list-group-item-action',
        role: 'option',
        onclick: function () { selectHost(h); }
      }, [dot(h.isOnline), el('span', { text: h.fqdn && h.fqdn !== h.name ? h.name + '  (' + h.fqdn + ')' : h.name }), el('span', { className: 'meta', text: meta || h.endpointId }),
        /* presence hook */ window.EdrPresence && h.isOnline !== true ? window.EdrPresence.line(h.presence) : null]));
    });
    ul.hidden = !note && (!hosts || hosts.length === 0);
  }

  function onHostInput() {
    var q = $('host-search').value.trim();
    clearTimeout(searchTimer);
    lastHostResults = { q: null, hosts: [] }; // only the answer to the current value counts
    if (q.length < 2) { renderHostResults([], null); return; }
    searchTimer = setTimeout(function () {
      var seq = ++searchSeq;
      renderHostResults([], 'Searching…');
      searchHosts(q).then(function (hosts) {
        if (seq !== searchSeq) return;
        lastHostResults = { q: q, hosts: hosts };
        renderHostResults(hosts, hosts.length ? null : 'No matching hosts');
      }).catch(function (e) {
        if (seq !== searchSeq) return;
        if (sessionEnded(e)) { renderHostResults([], 'Signed out: sign in again to search'); return; }
        renderHostResults([], 'Lookup failed: ' + e.message);
      });
    }, 300);
  }

  // ---------- hostname index (inventory) ----------
  /** GET /api/inventory/<path> (the local hostname index; same SSO session as the dashboard). */
  function inventoryApi(path) {
    return fetch('/api/inventory/' + path, {
      headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store'
    }).then(function (resp) {
      return resp.json().catch(function () { return null; }).then(function (data) {
        if (!resp.ok) {
          var err = new Error((data && (data.message || data.error)) || ('HTTP ' + resp.status));
          err.status = resp.status;
          console.warn('[dashboard] GET /api/inventory/' + path + ' failed: HTTP ' + resp.status + ': ' + err.message);
          throw err;
        }
        return data;
      });
    }, function (e) {
      if (!sessionEnded(e)) console.warn('[dashboard] GET /api/inventory/' + path + ' failed (no answer): ' + (e && e.message));
      throw e;
    });
  }

  /** Index row → the host shape the request form uses. */
  function hostFromIndex(r) {
    return {
      id: r.protectedEntityId, endpointId: r.endpointId, name: r.name, fqdn: r.fqdn, ip: r.ip, os: r.os,
      isOnline: r.isOnline, lastSeen: r.lastSync, lastUser: r.lastUser, matchedBy: r.matchedBy,
      presence: r.presence /* presence hook */
    };
  }

  /** Host search: the hostname index first (instant, fuzzy); empty or failing index → live lookup. */
  function searchHosts(q) {
    return inventoryApi('hosts?per_page=25&q=' + encodeURIComponent(q)).then(function (resp) {
      var rows = (resp && resp.data || []).filter(function (r) { return r.endpointId; }).map(hostFromIndex);
      return rows.length ? rows : api('hosts?q=' + encodeURIComponent(q));
    }, function () { return api('hosts?q=' + encodeURIComponent(q)); });
  }

  /** Hosts whose name or FQDN equals the typed value (case-insensitive). */
  function exactHostMatches(hosts, q) {
    var t = q.toLowerCase();
    return (hosts || []).filter(function (h) {
      return (h.name && h.name.toLowerCase() === t) || (h.fqdn && h.fqdn.toLowerCase() === t);
    });
  }

  /**
   * Typed but not picked: select the host when exactly one suggestion matches the typed value.
   * Uses the suggestions on screen when they answer the current value, else looks it up first.
   * Resolves true when a host is selected.
   */
  function resolveTypedHost(keepFocus) {
    if (state.selectedHost) return Promise.resolve(true);
    var q = $('host-search').value.trim();
    if (q.length < 2) return Promise.resolve(false);
    var apply = function (hosts) {
      // The box changed (or a host was picked) while the lookup ran: this answer is stale.
      if (state.selectedHost) return true;
      if ($('host-search').value.trim() !== q) return false;
      var m = exactHostMatches(hosts, q);
      if (m.length !== 1) return false;
      selectHost(m[0], keepFocus);
      return true;
    };
    if (lastHostResults.q === q) return Promise.resolve(apply(lastHostResults.hosts));
    // Blur then submit (a click on the button) share one lookup for the same value.
    if (!typedLookup || typedLookup.q !== q) {
      var p = searchHosts(q);
      typedLookup = { q: q, p: p };
      p.then(function () { if (typedLookup && typedLookup.p === p) typedLookup = null; },
        function () { if (typedLookup && typedLookup.p === p) typedLookup = null; });
    }
    return typedLookup.p.then(apply, function (e) {
      window.console.error('Host lookup failed for "' + q + '":', e);
      if ($('host-search').value.trim() === q && !state.selectedHost) renderHostResults([], 'Lookup failed: ' + e.message);
      return false;
    });
  }

  function selectHost(h, keepFocus) {
    clearTimeout(searchTimer); // a pending suggestion lookup must not reopen the list under the chip
    searchSeq++;
    state.selectedHost = h;
    $('host-results').hidden = true;
    $('host-search').hidden = true;
    var chip = $('host-chip');
    var d = chip.querySelector('.dot');
    d.className = h.isOnline === true ? 'dot online' : h.isOnline === false ? 'dot offline' : 'dot';
    chip.querySelector('.chip-label').textContent = h.name + (h.os ? ' — ' + h.os : '') + (h.isOnline === false ? ' (offline: will be fetched when it comes online)' : '');
    chip.hidden = false;
    setFieldError('hostId', '');
    if (!keepFocus) $('file-path').focus();
    // Selected on blur: Tab may have moved the focus into the suggestions just hidden. Keep the
    // keyboard user in the form instead of dropping the focus to the page.
    else setTimeout(function () {
      var a = document.activeElement;
      if (!a || a === document.body || $('host-results').contains(a)) $('file-path').focus();
    }, 0);
  }

  function clearHost() {
    state.selectedHost = null;
    $('host-chip').hidden = true;
    $('host-search').value = ''; // else leaving the box would select the cleared host again
    renderHostResults([], null);
    $('host-search').hidden = false;
    $('host-search').focus();
  }

  // ---------- submit ----------
  function setFieldError(field, msg) {
    var n = document.querySelector('.field-error[data-for="' + field + '"]');
    if (n) n.textContent = msg || '';
  }

  function validateForm(path) {
    var ok = true;
    ['hostId', 'filePath', 'reason'].forEach(function (f) { setFieldError(f, ''); });
    if (!state.selectedHost) { setFieldError('hostId', 'Select a host from the search results.'); ok = false; }
    if (!path) { setFieldError('filePath', 'Enter the full path of the file.'); ok = false; }
    else if (path.length > 1024) { setFieldError('filePath', 'Path is longer than 1024 characters.'); ok = false; }
    else if (/[\r\n\0]/.test(path)) { setFieldError('filePath', 'Path must be a single line.'); ok = false; }
    else if (/<user>/i.test(path)) { setFieldError('filePath', 'Replace <user> with the actual user name.'); ok = false; }
    return ok;
  }

  // ---------- remote-shell readiness (file requests are refused while the websocket rejects the session) ----------
  function applyRemoteShell(rs) {
    var b = $('remote-shell-banner');
    if (!b) return;
    var blocked = !!(rs && rs.ok === false && rs.enforced !== false);
    state.remoteShellBlocked = blocked;
    if (blocked) {
      clear(b);
      b.appendChild(el('i', { className: 'lu lu-plug-zap me-1' }));
      b.appendChild(el('strong', { text: 'File retrieval is unavailable: ' }));
      b.appendChild(document.createTextNode(rs.error ? 'the remote shell websocket refused the session (' + rs.error + ').' : 'the remote shell websocket is not reachable.'));
      b.appendChild(document.createTextNode(' New requests are refused until it passes; existing ones stay queued.'));
      b.appendChild(document.createTextNode(' '));
      b.appendChild(el('a', { href: BASE + 'status' }, ['See Status']));
      if (rs.checkedAt) b.appendChild(el('span', { className: 'text-muted ms-1', text: '(checked ' + relTime(rs.checkedAt) + ')' }));
      b.hidden = false;
    } else {
      b.hidden = true;
    }
    if ($('submit')) $('submit').disabled = blocked;
  }

  function loadRemoteShell(bg) {
    return api('status').then(function (st) { applyRemoteShell(st.remoteShell); }).catch(function (e) { if (bg) bg.quiet(e); /* banner stays as it was */ });
  }

  var submitResolving = false;
  function onSubmit(ev, hostResolved) {
    ev.preventDefault();
    if (submitResolving) return;
    if (!hostResolved && !state.selectedHost && $('host-search').value.trim()) {
      submitResolving = true; // typed host: try the exact match, then submit as usual
      resolveTypedHost().then(function () {
        submitResolving = false;
        onSubmit(ev, true);
      });
      return;
    }
    if (state.remoteShellBlocked) {
      var s0 = $('form-status');
      s0.className = 'form-status small err';
      s0.textContent = 'File retrieval is unavailable right now (remote shell websocket). See the notice above.';
      return;
    }
    var path = normalizePath($('file-path').value);
    if (path !== $('file-path').value) { $('file-path').value = path; autoGrow($('file-path')); } // show what is submitted
    var reason = $('reason').value.trim();
    var status = $('form-status');
    status.className = 'form-status small';
    status.textContent = '';
    if (!validateForm(path)) return;
    var btn = $('submit');
    btn.disabled = true;
    btn.classList.add('is-busy');
    status.textContent = 'Submitting…';
    api('requests', {
      method: 'POST',
      body: { hostQuery: state.selectedHost.name, hostId: state.selectedHost.id, filePath: path, reason: reason || undefined }
    }).then(function (fr) {
      status.className = 'form-status small ok';
      status.textContent = 'Request queued.';
      $('file-path').value = '';
      autoGrow($('file-path'));
      $('reason').value = '';
      submitDone(btn);
      if (fr && fr.id) {
        state.arrivingId = fr.id; // the new row: the ticket flies to it on the next render
        state.pipeId = fr.id;     // the pipeline under the button follows this request
        pipeShow(fr);
      }
      setTab('mine');
    }).catch(function (e) {
      btn.classList.remove('is-busy');
      if (sessionEnded(e)) {
        // Nothing was sent; the form keeps what was typed (the sign-in popup leaves this page as it is)
        status.className = 'form-status small';
        status.textContent = 'Not submitted: your session has ended. Sign in again, then submit.';
        return;
      }
      status.className = 'form-status small err';
      status.textContent = e.message;
      if (e.status === 503 && e.data && e.data.code === 'remote_shell_unavailable') {
        // Remote shell gate closed: why, what to do, and the banner from the probe the server sent
        var rs = e.data.remoteShell || null;
        if (e.data.action) status.textContent = e.message + ' What to do: ' + e.data.action;
        console.warn('[dashboard] file request refused: remote shell unavailable', {
          reason: rs && rs.reason, error: rs && rs.error, host: rs && rs.host, checkedAt: rs && rs.checkedAt, action: e.data.action || null
        });
        if (rs) applyRemoteShell(Object.assign({}, rs, { enforced: true }));
      }
      var fields = e.data && e.data.fields;
      if (fields) Object.keys(fields).forEach(function (f) { setFieldError(f, fields[f]); });
    }).then(function () { btn.disabled = !!state.remoteShellBlocked; });
  }

  // ---------- request animation: hand-off (ticket flies into the list) + pipeline (stages under the button) ----------
  var PIPE_STAGE = { queued: 0, waiting_for_host: 1, retrieving: 2, ready: 3 };
  var PIPE_LINGER_MS = 30000; // a finished request stays in the pipeline this long

  function baseName(path) {
    var parts = String(path || '').split(/[\\/]/).filter(Boolean);
    return parts.length ? parts[parts.length - 1] : 'file';
  }

  function submitDone(btn) {
    var icon = btn.querySelector('.lu');
    btn.classList.remove('is-busy');
    btn.classList.add('is-done');
    if (icon) icon.className = 'lu lu-check me-1';
    setTimeout(function () {
      btn.classList.remove('is-done');
      if (icon) icon.className = 'lu lu-download me-1';
    }, 1400);
  }

  function pipeHide() {
    clearTimeout(state.pipeTimer);
    state.pipeId = null;
    var box = $('req-pipe');
    if (box) box.hidden = true;
  }

  function pipeSteps(box, stage) {
    Array.prototype.forEach.call(box.querySelectorAll('.pipe-step'), function (n, i) {
      n.classList.toggle('done', i < stage);
      n.classList.toggle('on', i === stage);
    });
  }

  /** Show request `r` in the pipeline under the button; a finished request stays PIPE_LINGER_MS, then the bar goes. */
  function pipeShow(r) {
    var box = $('req-pipe');
    var fill = $('req-pipe-fill');
    var run = $('req-pipe-run');
    if (!box || !fill) return;
    clearTimeout(state.pipeTimer);
    var stage = PIPE_STAGE[r.status];
    var ended = stage === undefined; // failed, cancelled, expired: the lit stage is where it stopped
    if (box.hidden || state.pipeShownId !== r.id) {
      // A new request starts at the left with the box already laid out, so the move to its
      // stage below is a width transition and not a jump (a hidden element has no start value).
      state.pipeShownId = r.id;
      box.classList.remove('ready', 'bad');
      pipeSteps(box, 0);
      fill.style.width = '0%';
      if (run) run.style.left = '12.5%';
      box.hidden = false;
      void fill.getBoundingClientRect(); // commit the start position
    }
    if (!ended) {
      pipeSteps(box, stage);
      // The fill reaches the current stage and leans a little into the next segment, so even a
      // brand-new queued request grows visibly from the left on its first show.
      fill.style.width = (stage * 25 + (stage < 3 ? 6 : 0)) + '%';
      if (run) run.style.left = (12.5 + Math.min(stage, 2) * 25) + '%';
    } else {
      // Stopped: the fill ends exactly at the stage it failed on (no lean into the next one).
      var lit = Array.prototype.indexOf.call(box.querySelectorAll('.pipe-step'), box.querySelector('.pipe-step.on'));
      fill.style.width = (Math.max(lit, 0) * 25) + '%';
    }
    box.classList.toggle('ready', stage === 3);
    box.classList.toggle('bad', ended);
    $('req-pipe-label').textContent = (r.hostname || r.hostQuery || '') + ' · ' + baseName(r.filePath) + (ended ? ' · ' + (pathMissing(r) ? 'File not found' : (STATUS_LABEL[r.status] || r.status)) : '');
    if (stage === 3 || ended) {
      state.pipeId = null;
      state.pipeTimer = setTimeout(pipeHide, PIPE_LINGER_MS);
    }
  }

  /** The submitted request's ticket flies from the button to its new row, which then lights up. */
  function handOff(tr, r) {
    var btn = $('submit');
    if (!tr.animate || !btn || !btn.offsetParent) return;
    var a = btn.getBoundingClientRect();
    var b = tr.getBoundingClientRect();
    if (b.bottom < 0 || b.top > window.innerHeight) return; // row is off screen: nothing to fly to
    var dx = b.left + Math.min(b.width / 2, 280) - (a.left + a.width / 2);
    var dy = b.top + b.height / 2 - (a.top + a.height / 2);
    var t = el('div', { className: 'req-ticket', text: baseName(r.filePath), 'aria-hidden': 'true' });
    t.style.left = (a.left + a.width / 2) + 'px';
    t.style.top = (a.top + a.height / 2) + 'px';
    document.body.appendChild(t);
    tr.classList.add('arriving');
    function at(x, y, sc) { return 'translate(calc(-50% + ' + x + 'px), calc(-50% + ' + y + 'px)) scale(' + sc + ')'; }
    var done = function () { t.remove(); tr.classList.remove('arriving'); tr.classList.add('arrived'); };
    var fly = t.animate([
      { transform: at(0, 0, 0.5), opacity: 0 },
      { transform: at(dx * 0.08, -14, 1), opacity: 1, offset: 0.18 },
      { transform: at(dx * 0.55, dy * 0.5 - 34, 1.05), opacity: 1, offset: 0.6 },
      { transform: at(dx, dy, 0.75), opacity: 0.15 }
    ], { duration: 850, easing: 'cubic-bezier(0.45, 0, 0.2, 1)' });
    fly.onfinish = done;
    fly.oncancel = done;
  }

  /** Four small marks next to the status of an active request: stages done, the current one pulsing. */
  function stageMarks(r) {
    var stage = PIPE_STAGE[r.status];
    if (!CANCELLABLE[r.status] || stage === undefined) return null;
    var marks = [0, 1, 2, 3].map(function (i) {
      var b = el('b', { className: i < stage ? 'done' : i === stage ? 'on' : null });
      return i === stage ? syncAnim(b, 1200) : b;
    });
    return el('span', { className: 'req-marks', 'aria-hidden': 'true' }, marks);
  }

  // ---------- archive password hint ----------
  function archivePassword() {
    var d = state.me && state.me.download;
    return d && typeof d.archivePassword === 'string' ? d.archivePassword : null;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = el('textarea', { className: 'copy-buffer', readonly: true });
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      ta.remove();
      if (ok) resolve(); else reject(new Error('copy failed'));
    });
  }

  /** "ZIP · password: infected" with a copy button (the console delivers the file inside a ZIP). */
  function archiveHint(compact) {
    var pw = archivePassword();
    if (pw === null) return null;
    var children = [el('i', { className: 'lu lu-lock me-1', 'aria-hidden': 'true' })];
    if (!pw) {
      children.push(compact ? 'ZIP' : 'ZIP · no password');
      return el('span', { className: 'archive-hint small text-muted', title: 'Downloads are the console\'s ZIP archive, no password' }, children);
    }
    var icon = el('i', { className: 'lu lu-copy', 'aria-hidden': 'true' });
    var btn = el('button', {
      type: 'button', className: 'btn btn-link btn-sm copy-btn', title: 'Copy archive password', 'aria-label': 'Copy archive password',
      onclick: function (ev) {
        ev.stopPropagation();
        copyText(pw).then(function () {
          icon.className = 'lu lu-check';
          btn.title = 'Copied';
          setTimeout(function () { icon.className = 'lu lu-copy'; btn.title = 'Copy archive password'; }, 1500);
        }, function () { btn.title = 'Copy failed: select the password manually'; });
      }
    }, [icon]);
    // In a table row only the password and its copy button (the title and the details panel spell it out).
    children.push(compact ? null : el('span', { className: 'archive-label', text: 'ZIP · password: ' }), el('code', { className: 'archive-pw', text: pw }), btn);
    return el('span', { className: 'archive-hint small text-muted' + (compact ? ' compact' : ''), title: 'Downloads are the console\'s ZIP archive, password: ' + pw }, children);
  }

  // ---------- storage policy ----------
  function retentionDays() {
    var d = state.me && state.me.download;
    return d && typeof d.retentionDays === 'number' && d.retentionDays > 0 ? d.retentionDays : null;
  }

  /** Muted label shown instead of Download once the content is gone. */
  function evictedText(r) {
    if (r.evictReason === 'quota') return 'Evicted (quota)';
    if (r.evictReason === 'retention') return retentionDays() ? 'Expired after ' + retentionDays() + ' days' : 'Expired (retention)';
    if (r.evictReason === 'manual') return 'Content deleted';
    return 'Content evicted';
  }

  function deleteContent(r) {
    if (!window.confirm('Delete the retrieved content of ' + r.filePath + '? It cannot be downloaded afterwards.')) return;
    api('requests/' + encodeURIComponent(r.id) + '/content', { method: 'DELETE' })
      .then(function () { refresh(); if (state.expandedId === r.id) loadDetails(r.id); })
      .catch(function (e) { if (sessionEnded(e)) return; showGlobalError('Delete failed: ' + e.message); refresh(); });
  }

  // ---------- download button: a progress fill timed by the browser's download start ----------
  // A plain click loads the download URL with a one-time token (?dl=) in a hidden same-origin
  // iframe; whatever the route answers (the file or a JSON error) sets the cookie bdh_dl_<slot> = <token>.<result>.
  // It appears when the browser has the response headers, which is when its download bubble pops:
  // the fill creeps toward ~85 % while waiting and completes with a check mark on "ok"; an error
  // fills red and is shown next to the button; no answer in 30 s fades the fill out without
  // claiming success. The file is never buffered in the page. Modified / middle clicks and "open in
  // new tab" use the link itself. Runs are kept per request id, so the 5 s re-render (and the copy
  // of the button in the details panel) continue the animation instead of restarting it.
  var DL_COOKIE = 'bdh_dl_'; // + slot 0..3 (fixed names); the value is "<token>.<result>"
  var DL_SLOTS = 4;
  var dlSlotBusy = [];
  var dlSlotNext = 0;
  var DL_POLL_MS = 100;
  var DL_TIMEOUT_MS = 30000;
  var DL_LATE_MS = 10 * 60000; // a late answer is still picked up (logged, list refreshed), then the frame goes
  var DL_FRAMES_KEPT = 20; // finished frames stay (removing one could cancel a running download); the oldest go beyond this
  var DL_CREEP_MS = 20000;
  var DL_DONE_MS = 1500;
  var DL_FAIL_MS = 1800;
  var DL_FADE_MS = 600;
  var DL_NOTE_MS = 60000;
  var dlRuns = {}; // request id -> { phase: wait | done | fail | fade, start | at, from }
  var dlEnd = {};
  var dlNotes = {}; // request id -> { text, until }
  var SVG_NS = 'http://www.w3.org/2000/svg';

  function svgEl(tag, attrs, children) {
    var n = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    (children || []).forEach(function (c) { n.appendChild(c); });
    return n;
  }

  /** Arrow over a tray; the check mark replaces the arrow once the download has started. */
  function downloadIcon() {
    return svgEl('svg', { 'class': 'dl-ico me-1', viewBox: '0 0 24 24', width: '16', height: '16', fill: 'none', stroke: 'currentColor',
      'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false' }, [
      svgEl('g', { 'class': 'dl-arrow' }, [svgEl('path', { d: 'M12 3v11' }), svgEl('path', { d: 'm7 9 5 5 5-5' })]),
      svgEl('path', { 'class': 'dl-tray', d: 'M3 15v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4' }),
      svgEl('path', { 'class': 'dl-check', d: 'm7.5 9.5 3 3 6-6.5', pathLength: '1' })
    ]);
  }

  function dlCopies(id) {
    return Array.prototype.filter.call(document.querySelectorAll('.dl-btn'), function (b) { return b.dlId === id; });
  }

  function dlStop(btn) {
    (btn.dlAnims || []).forEach(function (a) { a.cancel(); });
    btn.dlAnims = [];
    btn.classList.remove('dl-bad');
  }

  /** Draw `run` on one copy of the button, at the point of its timeline that now is at (Web Animations API: CSP-safe). */
  function dlPaint(btn, run) {
    dlStop(btn);
    if (!run || !btn.animate) return;
    var bar = btn.querySelector('.dl-bar'), arrow = btn.querySelector('.dl-arrow'), check = btn.querySelector('.dl-check');
    var now = Date.now();
    function play(node, frames, ms, since, easing) {
      var a = node.animate(frames, { duration: ms, fill: 'forwards', easing: easing || 'linear' });
      a.currentTime = Math.max(0, Math.min(now - since, ms));
      btn.dlAnims.push(a);
    }
    function sx(v) { return 'scaleX(' + v + ')'; }
    if (run.phase === 'wait') {
      play(bar, [
        { transform: sx(0), opacity: 1, easing: 'ease-out' },
        { transform: sx(0.45), opacity: 1, offset: 0.025, easing: 'ease-out' }, // 0.5 s
        { transform: sx(0.65), opacity: 1, offset: 0.1, easing: 'ease-out' }, // 2 s
        { transform: sx(0.78), opacity: 1, offset: 0.3, easing: 'ease-out' }, // 6 s
        { transform: sx(0.85), opacity: 1 } // 20 s
      ], DL_CREEP_MS, run.start);
    } else if (run.phase === 'done') {
      var ok = window.getComputedStyle(document.documentElement).getPropertyValue('--ok').trim() || '#17a862';
      play(bar, [
        { transform: sx(run.from), opacity: 1, easing: 'ease-out' },
        { transform: sx(1), opacity: 1, offset: 0.16 },
        { transform: sx(1), opacity: 1, offset: 0.84 },
        { transform: sx(1), opacity: 0 }
      ], DL_DONE_MS, run.at);
      play(btn, [{ borderColor: ok, offset: 0.12 }, { borderColor: ok, offset: 0.84 }], DL_DONE_MS, run.at);
      play(arrow, [
        { opacity: 1, transform: 'scale(1)', offset: 0.1 },
        { opacity: 0, transform: 'scale(0.4)', offset: 0.18 },
        { opacity: 0, transform: 'scale(0.4)', offset: 0.86 },
        { opacity: 1, transform: 'scale(1)' }
      ], DL_DONE_MS, run.at, 'ease');
      play(check, [
        { opacity: 0, strokeDashoffset: '1', offset: 0.16 },
        { opacity: 1, strokeDashoffset: '1', offset: 0.18 },
        { opacity: 1, strokeDashoffset: '0', offset: 0.36 },
        { opacity: 1, strokeDashoffset: '0', offset: 0.84 },
        { opacity: 0, strokeDashoffset: '0' }
      ], DL_DONE_MS, run.at, 'ease-out');
    } else if (run.phase === 'fail') {
      btn.classList.add('dl-bad');
      play(bar, [
        { transform: sx(run.from), opacity: 1, easing: 'ease-out' },
        { transform: sx(1), opacity: 1, offset: 0.12 },
        { transform: sx(1), opacity: 1, offset: 0.6 },
        { transform: sx(1), opacity: 0 }
      ], DL_FAIL_MS, run.at);
    } else if (run.phase === 'fade') {
      play(bar, [{ transform: sx(run.from), opacity: 1 }, { transform: sx(run.from), opacity: 0 }], DL_FADE_MS, run.at, 'ease-in');
    }
  }

  var DL_PHASE_MS = { done: DL_DONE_MS, fail: DL_FAIL_MS, fade: DL_FADE_MS };

  /** Set (or end, run = null) the animation of request `id` on every copy of its button. */
  function dlSet(id, run) {
    clearTimeout(dlEnd[id]);
    if (run) dlRuns[id] = run; else delete dlRuns[id];
    dlCopies(id).forEach(function (b) { dlPaint(b, run); });
    if (run && DL_PHASE_MS[run.phase]) {
      dlEnd[id] = setTimeout(function () { if (dlRuns[id] === run) dlSet(id, null); }, DL_PHASE_MS[run.phase]);
    }
  }

  /** Current width of the fill (0..1), so completing / fading starts where the creep is. */
  function dlScale(id) {
    var b = dlCopies(id).filter(function (x) { return x.isConnected; })[0];
    var bar = b && b.querySelector('.dl-bar');
    var m = bar ? /^matrix\(([-\d.e]+)/.exec(window.getComputedStyle(bar).transform) : null;
    return m ? Math.max(0, Math.min(1, parseFloat(m[1]))) : 0.85;
  }

  /** Inline error next to the button (survives the re-render for DL_NOTE_MS). */
  function dlNote(id) {
    var n = dlNotes[id];
    if (!n || n.until <= Date.now()) return null;
    var node = el('span', { className: 'dl-note small text-danger-muted', role: 'status', text: n.text, title: n.text });
    node.dlId = id;
    return node;
  }

  function dlShowNote(id, text) {
    clearTimeout(dlEnd['note:' + id]);
    dlClearNote(id);
    if (!text) return;
    dlNotes[id] = { text: text, until: Date.now() + DL_NOTE_MS };
    dlCopies(id).forEach(function (b) { var n = dlNote(id); if (n) b.insertAdjacentElement('afterend', n); });
    dlEnd['note:' + id] = setTimeout(function () { dlClearNote(id); }, DL_NOTE_MS);
  }

  function dlClearNote(id) {
    delete dlNotes[id];
    Array.prototype.forEach.call(document.querySelectorAll('.dl-note'), function (n) { if (n.dlId === id) n.remove(); });
  }

  function readCookie(name) {
    var parts = document.cookie ? document.cookie.split('; ') : [];
    for (var i = 0; i < parts.length; i++) if (parts[i].indexOf(name + '=') === 0) return parts[i].slice(name.length + 1);
    return null;
  }

  function clearCookie(name) {
    document.cookie = name + '=; Path=/dashboard; Max-Age=0; SameSite=Lax' + (window.location.protocol === 'https:' ? '; Secure' : '');
  }

  /** A signal slot no running download uses (all busy: the next one round-robin; the overwritten one then just times out). */
  function dlSlot() {
    for (var i = 0; i < DL_SLOTS; i++) if (!dlSlotBusy[i]) return i;
    dlSlotNext = (dlSlotNext + 1) % DL_SLOTS;
    return dlSlotNext;
  }

  function dlToken() {
    var a = new Uint8Array(12);
    window.crypto.getRandomValues(a);
    return Array.prototype.map.call(a, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
  }

  function reloadView() {
    if (state.view === 'quarantine' && window.EdrQuarantine) return window.EdrQuarantine.reload();
    if (state.view === 'activity' && window.EdrActivity) return window.EdrActivity.reload();
    if (state.view === 'rules' && window.EdrRules) return window.EdrRules.reload();
    if (state.view === 'actions' && window.EdrActions) return window.EdrActions.reload();
    if (state.view === 'tasks' && window.EdrTasks) return window.EdrTasks.reload();
    return state.view === 'status' ? loadStatus() : refresh();
  }

  /** Start the download now (hidden iframe, no buffering) and follow it through its signal cookie. */
  function download(r, href) {
    if (signedOut()) { window.EdrSession.show(); return; } // the proxy would only answer with its sign-in page
    var id = r.id, token = dlToken(), slot = dlSlot(), name = DL_COOKIE + slot, started = Date.now();
    dlSlotBusy[slot] = token;
    var frame = el('iframe', { className: 'dl-frame', title: 'Download', 'aria-hidden': 'true', tabindex: '-1' });
    frame.src = href + (href.indexOf('?') < 0 ? '?' : '&') + 'dl=' + token + '&dls=' + slot;
    document.body.appendChild(frame); // the request goes out here; nothing below holds it up
    dlShowNote(id, null);
    var run = { phase: 'wait', start: started };
    dlSet(id, run);
    var finished = false, timedOut = false;
    var poll = setInterval(check, DL_POLL_MS);
    frame.addEventListener('load', onLoad);

    function mine() { return dlRuns[id] === run; }
    function stop() {
      finished = true;
      clearInterval(poll);
      if (dlSlotBusy[slot] === token) dlSlotBusy[slot] = null;
    }

    /** The result part of this download's signal ("ok" / "<status>:<text>"), or null; the cookie is cleared once read. */
    function signal() {
      var v = readCookie(name);
      if (v === null || v.indexOf(token + '.') !== 0) return null; // nothing yet, or another download's
      clearCookie(name);
      return v.slice(token.length + 1);
    }

    function check() {
      if (finished) return;
      var v = signal();
      if (v !== null) { settle(v); return; }
      var waited = Date.now() - started;
      if (!timedOut && waited >= DL_TIMEOUT_MS) {
        timedOut = true;
        ifSignedOut(function () { /* the frame stays: an answer may still come */ });
        console.warn('[download] request ' + id + ': no answer within ' + (DL_TIMEOUT_MS / 1000) + ' s; the download may still start (see the browser\'s downloads)');
        if (mine()) dlSet(id, { phase: 'fade', at: Date.now(), from: dlScale(id) });
        clearInterval(poll);
        poll = setInterval(check, 1000);
      } else if (waited >= DL_LATE_MS) {
        console.warn('[download] request ' + id + ': stopped waiting after ' + (DL_LATE_MS / 60000) + ' min without an answer');
        stop();
        frame.remove();
      }
    }

    function settle(v) {
      stop();
      if (v === 'ok') {
        if (timedOut) console.info('[download] request ' + id + ': the download started late, after ' + Math.round((Date.now() - started) / 1000) + ' s');
        if (mine()) dlSet(id, { phase: 'done', at: Date.now(), from: dlScale(id) });
        var done = document.querySelectorAll('.dl-frame.dl-started');
        frame.classList.add('dl-started');
        for (var k = 0; k <= done.length - DL_FRAMES_KEPT; k++) done[k].remove();
        setTimeout(reloadView, 300); // download count / last download
        return;
      }
      var i = v.indexOf(':');
      var status = parseInt(i < 0 ? v : v.slice(0, i), 10) || 0;
      var text = '';
      try { text = decodeURIComponent(i < 0 ? '' : v.slice(i + 1)); } catch (err) { console.error('[download] bad signal value ' + v + ':', err); text = ''; }
      fail(status, text || 'HTTP ' + status);
    }

    function fail(status, text) {
      stop();
      console.error('[download] request ' + id + ' failed' + (status ? ' (HTTP ' + status + ')' : '') + ': ' + text);
      frame.remove();
      if (!mine() && dlRuns[id]) return; // an earlier click: a newer download of this request is running
      dlSet(id, { phase: 'fail', at: Date.now(), from: dlScale(id) });
      dlShowNote(id, 'Download failed: ' + text);
      // The request may have changed (content evicted or deleted): reload; if its button is gone, say it up top.
      reloadView().then(function () {
        if (!dlCopies(id).some(function (b) { return b.isConnected; })) showGlobalError('Download failed: ' + text);
      });
    }

    /** The session probe (session.js) says signed out: end this run quietly, the session dialog says why. */
    function ifSignedOut(otherwise) {
      if (!window.EdrSession) { otherwise(); return; }
      window.EdrSession.check().then(function (st) {
        if (finished) return;
        if (st !== 'signed-out') { otherwise(); return; }
        console.warn('[download] request ' + id + ': the sign-in session has ended, the download did not start');
        stop();
        frame.remove();
        if (mine()) dlSet(id, { phase: 'fade', at: Date.now(), from: dlScale(id) });
        window.EdrSession.show();
      });
    }

    // A response without the cookie (another page: the SSO login after the session expired, a proxy error).
    function onLoad() {
      setTimeout(function () {
        if (finished) return;
        var v = signal();
        if (v !== null) { settle(v); return; }
        var doc = frame.contentDocument; // null when the frame holds a page of another origin
        if (doc && doc.location && doc.location.href === 'about:blank') return;
        var body = doc && doc.body ? doc.body.textContent.replace(/\s+/g, ' ').trim().slice(0, 160) : '';
        ifSignedOut(function () {
          fail(0, doc ? (body || 'the server answered with a page instead of the file')
            : 'the answer came from another page (signed out? reload the dashboard)');
        });
      }, 150);
    }
  }

  /** The Download button of request `r` (or, with `href`, of any download that answers with the signal cookie). */
  function downloadBtn(r, href) {
    href = href || API + 'requests/' + encodeURIComponent(r.id) + '/download';
    var btn = el('a', { href: href, className: 'btn btn-sm btn-edr dl-btn' }, [el('span', { className: 'dl-bar', 'aria-hidden': 'true' }), downloadIcon(), 'Download']);
    btn.dlId = r.id;
    btn.addEventListener('click', function (e) {
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; // new tab / window / save link: the browser's own
      e.preventDefault();
      download(r, href);
    });
    if (dlRuns[r.id]) dlPaint(btn, dlRuns[r.id]);
    return btn;
  }

  // ---------- row wash: a green sweep across a request row that turns ready ----------
  // Once per request and list: when it turns ready while the page is open, or on the first render
  // when it turned ready less than 10 minutes ago. The overlay sits in the list's scroll container
  // (a <tr> cannot clip a pseudo-element in every browser), so the 5 s re-render does not cut it off.
  var WASH_FRESH_MS = 10 * 60000;
  var WASH_MS = 2600;
  var washSeen = {}; // list:id -> status at the last render
  var washDone = {}; // list:id -> played (or too old)

  function maybeWash(list, tr, r, readyAt) {
    var key = list + ':' + r.id, prev = washSeen[key];
    washSeen[key] = r.status;
    if (r.status !== 'ready' || washDone[key]) return;
    var t = Date.parse(readyAt || '');
    var turned = prev !== undefined && prev !== 'ready';
    if (!turned && !(isFinite(t) && Date.now() - t < WASH_FRESH_MS)) { washDone[key] = true; return; }
    if (rowWash(tr)) washDone[key] = true; // hidden list (other view): tried again on a later render
  }

  function rowWash(tr) {
    var box = tr.closest('.table-responsive');
    if (!box || !tr.getClientRects().length) return false;
    var a = tr.getBoundingClientRect(), b = box.getBoundingClientRect();
    if (!a.width || !a.height) return false;
    var w = el('div', { className: 'row-wash', 'aria-hidden': 'true' });
    w.style.left = (a.left - b.left - box.clientLeft + box.scrollLeft) + 'px';
    w.style.top = (a.top - b.top - box.clientTop + box.scrollTop) + 'px';
    w.style.width = a.width + 'px';
    w.style.height = a.height + 'px';
    box.appendChild(w);
    setTimeout(function () { w.remove(); }, WASH_MS + 100);
    return true;
  }

  // ---------- requests table ----------
  function actionButtons(r, inPanel) {
    var out = [];
    if (r.status === 'ready') {
      out.push(archiveHint(!inPanel));
      var dl = downloadBtn(r);
      if (r.contentExpiresAt) dl.title = 'Content expires ' + fmtDate(r.contentExpiresAt) + ' (' + relTime(r.contentExpiresAt) + ')';
      out.push(dl);
      out.push(dlNote(r.id));
      if (inPanel) out.push(iconBtn('btn-outline-danger', 'lu-trash-2', 'Delete content', function () { deleteContent(r); }));
    }
    if (r.status === 'evicted') {
      out.push(el('span', {
        className: 'evicted-label small text-muted', title: r.contentEvictedAt ? 'Evicted ' + fmtDate(r.contentEvictedAt) : ''
      }, [el('i', { className: 'lu lu-archive me-1', 'aria-hidden': 'true' }), evictedText(r)]));
    }
    if (CANCELLABLE[r.status]) {
      out.push(iconBtn('btn-outline-danger', 'lu-x', 'Cancel', function () { cancel(r); }));
    }
    return out;
  }

  /** Hostname as a link to its Hosts entry (/dashboard/hosts/<name>); the row click handler ignores links. */
  function hostLink(name) {
    if (!name) return el('span', { text: '' });
    return el('a', { className: 'host-link', href: BASE + 'hosts/' + encodeURIComponent(name), title: 'Open ' + name + ' in Hosts', text: name });
  }

  /** Under an active request's badge: the stage marks and "attempt 3 · next 14:05" once it has been tried. */
  function statusSub(r) {
    var marks = stageMarks(r);
    if (!marks) return null;
    var att = null;
    if (r.attempts > 0) {
      var next = r.nextAttemptAt && r.status !== 'retrieving' ? r.nextAttemptAt : null;
      att = el('span', {
        className: 'status-attempt', text: 'attempt ' + r.attempts + (next ? ' · next ' + fmtClock(next) : ''),
        title: next ? 'Next attempt ' + fmtDate(next) + ' (' + relTime(next) + ')' : null
      });
    }
    return el('div', { className: 'status-sub' }, [marks, att]);
  }

  function renderRequests(resp) {
    var body = $('requests-body');
    clear(body);
    var rows = resp.data || [];
    state.total = resp.meta ? resp.meta.total : rows.length;
    rows.forEach(function (r) {
      var tr = body.appendChild(el('tr', null, [
        el('td', { className: 'date', text: fmtListDate(r.createdAt), title: fmtDate(r.createdAt) }),
        truncCell('col-requester', r.requestedByName || r.requestedByUsername,
          r.requestedByName ? r.requestedByName + ' (' + r.requestedByUsername + ')' : r.requestedByUsername),
        el('td', null, [el('span', { className: 'host' }, [dot(r.deviceOnlineAtSubmit), hostLink(r.hostname)]),
          /* presence hook */ window.EdrPresence && r.status === 'waiting_for_host' ? window.EdrPresence.line(r.presence) : null]),
        el('td', { className: 'path', title: r.filePath }, [pathSplit(r.filePath)]),
        el('td', { className: 'status-cell', title: r.lastError || '' }, [pill(r.status, r), statusSub(r)]),
        el('td', { className: 'num col-wide', text: fmtSize(r.fileSize) }),
        el('td', { className: 'actions' }, [el('div', { className: 'row-actions' }, actionButtons(r, false))])
      ]));
      hookRow(tr, r);
      maybeWash('requests', tr, r, r.completedAt);
      if (state.pipeId === r.id) pipeShow(r);
      if (state.arrivingId === r.id) { state.arrivingId = null; handOff(tr, r); }
    });
    // Expanded request not on this page (deep link, filter, paging): its details stay in the dock below the cards.
    if (state.expandedId && !detailPanel().isConnected) placePanel(null);
    fitPaths(body);
    $('requests-empty').hidden = rows.length > 0;
    var pages = resp.meta ? resp.meta.total_pages : 1;
    setPages($('req-page'), $('req-prev'), $('req-next'), state.page, pages, state.total, 'request');
  }

  var renderBg = null; // the background refresh rendering the list (hookRow's detail reload is background too)

  function loadRequests(bg, seq) {
    var qs = ['page=' + state.page, 'per_page=' + state.perPage];
    qs.push(state.tab === 'all' ? 'all=1' : 'mine=1');
    var st = $('status-filter').value;
    if (st) qs.push('status=' + encodeURIComponent(st));
    var q = $('search').value.trim();
    if (q) qs.push('q=' + encodeURIComponent(q));
    return api('requests?' + qs.join('&')).then(function (resp) {
      if (seq && seq !== refreshSeq) return; // a newer load is on its way: an older answer never overwrites it
      renderBg = bg || null;
      try { renderRequests(resp); } finally { renderBg = null; }
    });
  }

  // ---------- audit ----------
  /** Readable names of the bulk tag editor's audit events (the other types are shown as they are). */
  var EVENT_TYPE_LABEL = {
    tags_operation_started: 'Tag operation started', tags_operation_state: 'Tag operation state', tags_operation_cancel: 'Tag operation cancel',
    tags_tag_edited: 'Tag edited', tags_tag_deleted: 'Tag deleted', tags_hostlist_validated: 'Host list validated',
    mcp_tool_call: 'MCP tool call', mcp_live_search: 'MCP Live Search run', mcp_write_action: 'MCP write action'
  };

  function loadAudit() {
    return api('audit?page=' + state.auditPage + '&per_page=50').then(function (resp) {
      var body = $('audit-body');
      clear(body);
      (resp.data || []).forEach(function (e) {
        var shown = shownDetail(e);
        var detail = shown ? JSON.stringify(shown) : '';
        var summary = eventSummary(e);
        body.appendChild(el('tr', null, [
          el('td', { text: fmtDate(e.at), title: e.at }),
          el('td', { text: e.actorUsername || '' }),
          el('td', { text: EVENT_TYPE_LABEL[e.type] || e.type, title: e.type }),
          el('td', { text: e.hostname || '' }),
          el('td', { className: 'path', title: e.filePath || '' }, [pathSplit(e.filePath)]),
          el('td', { text: e.requestedByUsername || '' }),
          el('td', { className: 'detail', text: summary || detail, title: detail })
        ]));
      });
      fitPaths(body);
      var pages = resp.meta.total_pages;
      setPages($('audit-page'), $('audit-prev'), $('audit-next'), state.auditPage, pages, resp.meta.total, 'event');
    });
  }

  // ---------- actions ----------
  function cancel(r) {
    if (!window.confirm('Cancel the request for ' + r.filePath + ' on ' + r.hostname + '?')) return;
    api('requests/' + encodeURIComponent(r.id) + '/cancel', { method: 'POST', body: {} })
      .then(function () { refresh(); if (state.expandedId === r.id) loadDetails(r.id); })
      .catch(function (e) { if (sessionEnded(e)) return; showGlobalError('Cancel failed: ' + e.message); refresh(); });
  }

  // ---------- drawer ----------
  /** Grow the path textarea to its content (CSS max-height caps it at ~6 rows). CSSOM, so CSP-safe. */
  function autoGrow(ta) {
    ta.style.height = 'auto';
    if (!ta.offsetParent) return; // not rendered yet: keep rows=2
    ta.style.height = (ta.scrollHeight + ta.offsetHeight - ta.clientHeight) + 'px';
  }

  /** Full path as a copyable monospace block (drawer). */
  function pathBlock(path) {
    var icon = el('i', { className: 'lu lu-copy', 'aria-hidden': 'true' });
    var btn = el('button', {
      type: 'button', className: 'btn btn-link btn-sm copy-btn', title: 'Copy path', 'aria-label': 'Copy path',
      onclick: function () {
        copyText(path).then(function () {
          icon.className = 'lu lu-check';
          btn.title = 'Copied';
          setTimeout(function () { icon.className = 'lu lu-copy'; btn.title = 'Copy path'; }, 1500);
        }, function () { btn.title = 'Copy failed: select the path and copy it manually'; });
      }
    }, [icon]);
    return el('div', { className: 'path-block' }, [el('code', { className: 'font-mono', text: path }), btn]);
  }

  function field(dl, label, value) {
    dl.appendChild(el('dt', { text: label }));
    dl.appendChild(el('dd', { text: value === null || value === undefined || value === '' ? '—' : String(value) }));
  }

  // ---------- inline request details (opens below the clicked row) ----------
  function rowSig(r) {
    return [r.status, r.attempts, r.updatedAt, r.downloadCount, r.nextAttemptAt, r.fileSize, r.lastError].join('|');
  }

  function detailPanel() {
    if (!state.panel) state.panel = el('div', { className: 'request-detail' });
    return state.panel;
  }

  // ---------- where the panel lives ----------
  // The panel never opens inside a table: it lives in the full-width dock below the form and table
  // cards of the requests view (rows on the Status page link to /dashboard/requests/<id> instead).
  function dockFor() { return $('detail-dock'); }

  function markSelected(anchor) {
    Array.prototype.forEach.call(document.querySelectorAll('.expanded'), function (n) { if (n !== anchor) n.classList.remove('expanded'); });
    if (anchor) anchor.classList.add('expanded');
  }

  /** Put the panel into the dock below the cards and mark `anchor` (the request's row) selected; no anchor: the row is not in the table. */
  function placePanel(anchor) {
    var panel = detailPanel();
    var cur = panel.parentNode;
    var dock = dockFor();
    if (dock && cur !== dock) dock.appendChild(panel);
    if (dock) dock.hidden = false;
    markSelected(anchor);
    return cur !== dock;
  }

  /** Slide the panel from height `fromH` to its natural height (open, swap, content change); `reveal` scrolls a new panel into view. */
  function settlePanel(fromH, reveal) {
    var panel = detailPanel();
    if (!panel.isConnected) return;
    if (panel.animate) {
      if (state.panelAnim) { state.panelAnim.cancel(); state.panelAnim = null; }
      var to = panel.offsetHeight;
      if (Math.abs(to - fromH) > 2) {
        // border-box: from zero, the vertical padding has to slide too or a padded strip pops in
        var cs = window.getComputedStyle(panel);
        var from = { height: fromH + 'px', opacity: fromH ? 1 : 0 };
        if (!fromH) { from.paddingTop = '0px'; from.paddingBottom = '0px'; }
        var a = panel.animate([
          from,
          { height: to + 'px', opacity: 1, paddingTop: cs.paddingTop, paddingBottom: cs.paddingBottom }
        ], { duration: 320, easing: 'cubic-bezier(0.3, 0.8, 0.3, 1)' });
        state.panelAnim = a;
        a.onfinish = function () { if (state.panelAnim === a) state.panelAnim = null; };
      }
    }
    if (reveal && state.panelFresh) { state.panelFresh = false; revealPanel(); }
  }

  /** Bring a freshly opened panel into view (smooth) when it sits below the fold. */
  function revealPanel() {
    var panel = detailPanel();
    var top = panel.getBoundingClientRect().top;
    var h = panel.scrollHeight;
    var vh = window.innerHeight || document.documentElement.clientHeight;
    var nav = 70; // keep the navbar from covering the head
    if (top >= nav && top + h <= vh) return;
    var delta = top + h > vh ? Math.min(top + h - vh + 16, top - nav) : top - nav;
    if (Math.abs(delta) > 4) window.scrollBy({ top: delta, behavior: 'smooth' });
  }

  function finishClose() {
    var panel = state.panel;
    var fin = state.panelClosing;
    state.panelClosing = null;
    if (fin) fin();
    else if (panel && panel.parentNode) {
      var dock = panel.parentNode;
      panel.remove();
      clear(panel);
      if (dock.hasAttribute && dock.hasAttribute('data-view')) dock.hidden = true;
    }
  }

  /** Close the panel (slides up). `keepHash`: the caller is navigating, leave the URL alone. */
  function closeDetails(keepHash) {
    state.expandedId = null;
    state.panelSig = null;
    state.panelFresh = false;
    markSelected(null);
    var panel = state.panel;
    if (panel && panel.parentNode) {
      var dock = panel.parentNode;
      var finish = function () {
        panel.remove();
        clear(panel);
        panel.classList.remove('is-swapping');
        if (dock.hasAttribute && dock.hasAttribute('data-view')) dock.hidden = true;
      };
      if (panel.animate && panel.offsetHeight > 0) {
        var h = panel.offsetHeight;
        if (state.panelAnim) state.panelAnim.cancel();
        var cs = window.getComputedStyle(panel);
        var a = panel.animate([
          { height: h + 'px', opacity: 1, paddingTop: cs.paddingTop, paddingBottom: cs.paddingBottom },
          { height: '0px', opacity: 0, paddingTop: '0px', paddingBottom: '0px' }
        ], { duration: 200, easing: 'ease-in' });
        state.panelAnim = a;
        state.panelClosing = finish;
        a.onfinish = function () {
          if (state.panelAnim !== a) return;
          state.panelAnim = null;
          state.panelClosing = null;
          finish();
        };
      } else {
        finish();
      }
    }
    if (keepHash !== true) { setSearchParam('events', null); setPath(viewPath()); }
  }

  /** Open request `id`'s details in the dock below the cards; `anchor` is its row (null: not in the table). */
  function openRequest(id, anchor, sig) {
    if (state.panelClosing) {
      if (state.panelAnim) { state.panelAnim.cancel(); state.panelAnim = null; }
      finishClose();
    }
    var panel = detailPanel();
    var shown = panel.isConnected;
    state.expandedId = id;
    state.panelSig = sig || null;
    state.panelFresh = true;
    var moved = placePanel(anchor);
    if (shown && !moved && panel.firstChild) {
      panel.classList.add('is-swapping'); // keep the old content (dimmed) until the new one lands: no jump
    } else {
      clear(panel);
      panel.classList.remove('is-swapping');
    }
    setPath(requestPath(id));
    loadDetails(id); // a fresh panel gets "Loading…" right away
    if (!panel.classList.contains('is-swapping')) settlePanel(0, false); // slide open; reveal once the content is in
  }

  /** Make a rendered row open its details on click; marks the open row again after a refresh. */
  function hookRow(node, r) {
    node.classList.add('expandable');
    node.addEventListener('click', function (e) {
      if (e.target.closest && e.target.closest('button, a, input, select, textarea')) return;
      if (window.getSelection && String(window.getSelection())) return; // selecting text is not a click
      if (state.expandedId === r.id && detailPanel().isConnected && !state.panelClosing) { closeDetails(); return; }
      openRequest(r.id, node, rowSig(r));
    });
    if (state.expandedId !== r.id || state.panelClosing) return;
    placePanel(node);
    var sig = rowSig(r);
    if (sig !== state.panelSig) { state.panelSig = sig; loadDetails(r.id, renderBg); } // only reload when the row changed
  }

  /** A real link to request `r`'s page (/dashboard/requests/<id>): a plain click routes in place (onLinkClick), modified/middle clicks open a tab. */
  function requestLink(r, content) {
    return el('a', { className: 'request-link', href: requestPath(r.id), title: 'Open this request' }, [].concat(content));
  }

  /**
   * A Status page row leads to the request's page (the requests view with its panel open), like its
   * request link: a plain click is a pushState navigation (Back returns to the Status page where it
   * was scrolled), Ctrl/Cmd/Shift or middle click opens it in a new tab. The hostname link inside goes to the host.
   */
  function linkRow(node, r) {
    node.classList.add('expandable');
    var go = function (e) {
      if (e.target.closest && e.target.closest('button, a, input, select, textarea')) return;
      var sel = window.getSelection ? window.getSelection() : null;
      if (sel && String(sel) && sel.containsNode(node, true)) return; // selecting text in the row is not a click
      var url = requestPath(r.id);
      if (e.button === 1 || e.metaKey || e.ctrlKey || e.shiftKey) {
        e.preventDefault();
        window.open(url, '_blank', 'noopener'); // noopener: returns null either way
        return;
      }
      if (e.button !== 0 || e.altKey) return;
      rememberScroll();
      navigate(url + window.location.search);
    };
    node.addEventListener('click', go);
    node.addEventListener('auxclick', function (e) { if (e.button === 1) go(e); });
  }

  var detailSeq = 0;

  /** bg: the background refresh that found the row changed (refresh.js): no answer keeps the panel as it is. */
  function loadDetails(id, bg) {
    var panel = detailPanel();
    var seq = ++detailSeq; // only the latest load may fill the panel (an older answer can land last)
    if (!panel.firstChild) panel.appendChild(el('div', { className: 'small text-muted', text: 'Loading…' }));
    var calls = function () { return Promise.all([api('requests/' + encodeURIComponent(id)), api('requests/' + encodeURIComponent(id) + '/events')]); };
    return (bg ? bg.calls(calls) : calls())
      .then(function (res) {
        if (state.expandedId !== id || seq !== detailSeq) return;
        fillPanel(res[0], res[1].data || []);
      })
      .catch(function (e) {
        if (sessionEnded(e)) return; // the panel keeps what it shows; reopened after the sign-in
        if (bg && bg.quiet(e)) { state.panelSig = null; return; } // shown as it was; the next refresh loads it again
        console.error('[request] could not load details of ' + id + ':', e);
        if (state.expandedId !== id || seq !== detailSeq) return;
        var fromH = panel.offsetHeight;
        clear(panel);
        panel.classList.remove('is-swapping');
        panel.appendChild(el('div', { className: 'small text-danger-muted', text: 'Could not load request: ' + e.message }));
        settlePanel(fromH, true);
      });
  }

  /** One readable line for an event's detail ("Queued → Retrieving · attempt 1", "mail sent (Ready)"). */
  function eventSummary(e) {
    var d = e.detail || {};
    var lbl = function (st) { return STATUS_LABEL[st] || String(st || '?'); };
    var parts = [];
    switch (e.type) {
      case 'created':
        if (d.deviceOnline === true) parts.push('host online at submit');
        else if (d.deviceOnline === false) parts.push('host offline at submit');
        break;
      case 'status_changed':
        if (d.from || d.to) parts.push(lbl(d.from) + ' → ' + lbl(d.to));
        if (d.attempts) parts.push('attempt ' + d.attempts);
        if (d.reason) parts.push(d.reason);
        if (d.evictReason) parts.push(d.evictReason);
        if (d.error) parts.push(d.error);
        break;
      case 'notified':
        parts.push('mail sent' + (d.status ? ' (' + lbl(d.status) + ')' : ''));
        if (d.attempt > 1) parts.push('attempt ' + d.attempt);
        break;
      case 'mail_failed':
        parts.push('mail not sent' + (d.attempts ? ' after ' + d.attempts + ' attempt' + (d.attempts === 1 ? '' : 's') : ''));
        if (d.error) parts.push(d.error);
        break;
      case 'cancelled':
        if (d.from) parts.push('was ' + lbl(d.from));
        break;
      case 'downloaded':
        if (typeof d.bytes === 'number') parts.push(fmtSize(d.bytes));
        if (d.passwordZip) parts.push('as password ZIP');
        break;
      case 'content_deleted':
        if (d.reason) parts.push(d.reason);
        if (typeof d.bytes === 'number') parts.push(fmtSize(d.bytes));
        break;
      case 'quarantine_retrieve':
        parts.push('quarantine retrieval requested');
        if (d.threat) parts.push(d.threat);
        if (d.archiveName) parts.push('archive ' + d.archiveName);
        break;
      case 'quarantine_download':
        parts.push('quarantine archive downloaded');
        if (typeof d.bytes === 'number') parts.push(fmtSize(d.bytes));
        if (d.sha256) parts.push('sha256 ' + d.sha256);
        if (d.wrapped) parts.push('wrapped in password ZIP');
        break;
      case 'tags_operation_started':
        parts.push((d.kind || 'operation') + ', ' + (d.hosts || 0) + ' host(s), +' + (d.add || 0) + ' / -' + (d.remove || 0) + ' tag(s)' + (d.addNew ? ', ' + d.addNew + ' new' : ''));
        if (d.revertOf) parts.push('reverts an earlier operation');
        break;
      case 'tags_operation_state':
        if (d.from || d.to) parts.push(String(d.from || '?') + ' → ' + String(d.to || '?'));
        if (d.counts) parts.push('ok ' + (d.counts.ok || 0) + ', skipped ' + (d.counts.skipped || 0) + ', mismatch ' + (d.counts.mismatch || 0) + ', failed ' + (d.counts.failed || 0));
        if (d.reason) parts.push(d.reason);
        break;
      case 'tags_operation_cancel':
        parts.push('cancel requested' + (d.state ? ' (was ' + d.state + ')' : ''));
        break;
      case 'tags_tag_edited':
        if (d.nameChanged && d.oldName && d.newName) parts.push('renamed ' + d.oldName + ' → ' + d.newName);
        else if (d.nameChanged) parts.push('renamed');
        if (d.descriptionChanged) parts.push('description changed');
        break;
      case 'tags_tag_deleted':
        parts.push('deleted' + (d.name ? ' ' + d.name : ''));
        break;
      case 'tags_hostlist_validated':
        parts.push((d.entries || 0) + ' entries: ' + (d.matched || 0) + ' matched, ' + (d.notFound || 0) + ' not found, ' + (d.ambiguous || 0) + ' ambiguous, '
          + (d.duplicates || 0) + ' duplicate, ' + (d.notEligible || 0) + ' not eligible, ' + (d.invalid || 0) + ' invalid');
        break;
      case 'mcp_tool_call':
        parts.push('tool ' + (d.tool || '?') + (d.via ? ' via ' + d.via : ''));
        parts.push(d.outcome === 'ok' ? 'ok' : d.outcome === 'refused' ? 'refused' + (d.code ? ' (' + d.code + ')' : '') : 'failed' + (d.code ? ' (' + d.code + ')' : ''));
        if (typeof d.ms === 'number') parts.push(d.ms + ' ms');
        break;
      case 'mcp_live_search':
        parts.push(d.phase === 'requested' ? 'Live Search requested' : d.phase === 'sent' ? 'Live Search sent to the endpoints' : 'Live Search failed' + (d.code ? ' (' + d.code + ')' : ''));
        if (Array.isArray(d.hosts)) parts.push('on ' + d.hosts.join(', '));
        if (d.sql) parts.push(String(d.sql).slice(0, 200));
        break;
      case 'mcp_write_action':
        parts.push((d.actionType || 'action') + ' ' + (d.phase || '?'));
        if (d.target && d.target.label) parts.push(String(d.target.label));
        if (d.proposer) parts.push('proposed by ' + d.proposer);
        if (d.approver) parts.push((d.phase === 'rejected' ? 'rejected by ' : 'approved by ') + d.approver);
        if (d.error) parts.push(String(d.error).slice(0, 200));
        break;
      case 'activity_session_log':
        parts.push(d.format === 'text' ? 'remote-shell session transcript viewed' : 'remote-shell session log downloaded');
        if (d.sessionUser) parts.push('session of ' + d.sessionUser);
        if (typeof d.bytes === 'number') parts.push(fmtSize(d.bytes));
        if (d.sha256) parts.push('sha256 ' + d.sha256);
        break;
      default:
        break;
    }
    if (d.via === 'mcp') parts.push('via MCP');
    return parts.join(' · ');
  }

  /** Consecutive detail-less events of one type and actor (someone opening the panel again and again) as one entry. */
  function timelineRuns(events) {
    var runs = [];
    events.forEach(function (e) {
      var last = runs.length ? runs[runs.length - 1] : null;
      var p = last && last[last.length - 1];
      if (p && !shownDetail(p) && !shownDetail(e) && p.type === e.type && p.actorUsername === e.actorUsername) last.push(e);
      else runs.push([e]);
    });
    return runs;
  }

  /** An event's detail as shown: the default entry point (via dashboard) is left out, so { via: 'dashboard' } alone is no detail. */
  function shownDetail(e) {
    var d = e.detail;
    if (!d || typeof d !== 'object' || d.via !== 'dashboard') return d || null;
    var out = {};
    Object.keys(d).forEach(function (k) { if (k !== 'via') out[k] = d[k]; });
    return Object.keys(out).length ? out : null;
  }

  function rawEventsShown() { return new URLSearchParams(window.location.search).get('events') === 'raw'; }

  /** Set (or with null remove) one query parameter in place (replaceState, like the panel path). */
  function setSearchParam(name, value) {
    var q = new URLSearchParams(window.location.search);
    if (value === null) { if (!q.has(name)) return; q.delete(name); } else q.set(name, value);
    var qs = q.toString();
    history.replaceState(null, '', window.location.pathname + (qs ? '?' + qs : '') + window.location.hash);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function fillPanel(r, events) {
    var panel = detailPanel();
    var fromH = panel.isConnected ? panel.offsetHeight : 0;
    clear(panel);
    panel.classList.remove('is-swapping');
    panel.appendChild(el('div', { className: 'detail-head' }, [
      pill(r.status, r),
      el('strong', null, [hostLink(r.hostname || r.hostQuery || '')]),
      r.filePath ? el('span', { className: 'detail-file font-mono', text: baseName(r.filePath), title: r.filePath }) : null,
      el('button', { type: 'button', className: 'btn-close ms-auto', 'aria-label': 'Close details', title: 'Close', onclick: function () { closeDetails(); } })
    ]));
    var actions = el('div', { className: 'detail-actions' });
    actionButtons(r, true).forEach(function (b) { if (b) actions.appendChild(b); });
    if (r.status === 'ready' && r.fileName) actions.appendChild(el('span', { className: 'small text-muted', text: r.fileName + (r.fileSize ? ' · ' + fmtSize(r.fileSize) : '') }));
    if (actions.firstChild) panel.appendChild(actions);

    var dl = el('dl', { className: 'edr-kv' });
    dl.appendChild(el('dt', { text: 'File path' }));
    dl.appendChild(el('dd', null, [r.filePath ? pathBlock(r.filePath) : '—']));
    field(dl, 'Reason', r.reason);
    field(dl, 'Requested by', (r.requestedByName ? r.requestedByName + ' ' : '') + '(' + r.requestedByUsername + ')' + (r.requestedByEmail ? ' ' + r.requestedByEmail : ''));
    field(dl, 'Created', fmtDate(r.createdAt));
    field(dl, 'Updated', fmtDate(r.updatedAt));
    field(dl, 'Attempts', r.attempts);
    // The queue keeps the last retry time after a request finished: only a request still waiting has a next attempt.
    if (r.nextAttemptAt && CANCELLABLE[r.status] && r.status !== 'retrieving') field(dl, 'Next attempt', fmtDate(r.nextAttemptAt) + ' (' + relTime(r.nextAttemptAt) + ')');
    if (r.lastError) field(dl, 'Last error', r.lastError);
    if (pathMissing(r)) field(dl, 'Path exists', 'no (checked on the endpoint before downloading)');
    if (r.fileSize) field(dl, 'Size', fmtSize(r.fileSize));
    if (r.status === 'ready' || r.fileName) field(dl, 'Download as', r.fileName || null);
    if (r.status === 'ready') field(dl, 'Content expires', r.contentExpiresAt ? fmtDate(r.contentExpiresAt) + ' (' + relTime(r.contentExpiresAt) + ')' : 'no age limit');
    if (r.status === 'evicted') field(dl, 'Evicted', (r.contentEvictedAt ? fmtDate(r.contentEvictedAt) + ' · ' : '') + evictedText(r));
    if (r.completedAt) field(dl, 'Completed', fmtDate(r.completedAt));
    if (r.downloadedAt) field(dl, 'Last download', fmtDate(r.downloadedAt) + ' by ' + r.downloadedByUsername);
    if (r.downloadCount) field(dl, 'Download count', r.downloadCount);

    var host = el('dl', { className: 'edr-kv' });
    field(host, 'Host', r.hostname);
    if (r.hostQuery && r.hostQuery !== r.hostname) field(host, 'Host query', r.hostQuery);
    field(host, 'Online at submit', r.deviceOnlineAtSubmit === null ? 'unknown' : r.deviceOnlineAtSubmit ? 'yes' : 'no');
    if (window.EdrPresence) window.EdrPresence.drawer(host, r.endpointId); // presence hook
    field(host, 'Endpoint ID', r.endpointId);
    field(host, 'Queue job', r.queueJobId);

    var raw = rawEventsShown();
    var ol = el('ol', { className: 'timeline' + (raw ? ' show-raw' : '') });
    var anyRaw = false;
    timelineRuns(events).forEach(function (run) {
      var e = run[run.length - 1];
      var shown = shownDetail(e);
      var detail = shown ? JSON.stringify(shown) : '';
      var summary = eventSummary(e);
      if (detail) anyRaw = true;
      var when = fmtDate(e.at) + ' · ' + relTime(e.at);
      if (run.length > 1) when += ' · ' + run.length + ' times since ' + fmtClock(run[0].at);
      ol.appendChild(el('li', { title: run.length > 1 ? run.map(function (x) { return fmtDate(x.at); }).join('\n') : null }, [
        el('div', null, [el('strong', { text: e.type.replace(/_/g, ' ') }), ' by ' + (e.actorUsername || 'unknown')]),
        summary ? el('div', { className: 'ev-summary', text: summary }) : null,
        el('div', { className: 'when', text: when }),
        detail ? el('div', { className: 'ev-detail', text: detail }) : null
      ]));
    });
    // Raw event JSON behind a toggle; its state is in the URL (?events=raw), like the open panel.
    var rawBtn = anyRaw ? el('button', {
      type: 'button', className: 'btn btn-link btn-sm ev-raw-toggle ms-auto', 'aria-pressed': raw ? 'true' : 'false',
      title: 'Show the raw event data', text: 'details',
      onclick: function () {
        var on = !ol.classList.contains('show-raw');
        ol.classList.toggle('show-raw', on);
        rawBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
        setSearchParam('events', on ? 'raw' : null);
      }
    }) : null;
    panel.appendChild(el('div', { className: 'detail-grid' }, [
      el('div', null, [dl]),
      el('div', null, [host]),
      el('div', null, [el('div', { className: 'timeline-head' }, [
        el('h3', { className: 'h6 mb-0' }, [el('i', { className: 'lu lu-history me-1', 'aria-hidden': 'true' }), 'Timeline']), rawBtn
      ]), ol])
    ]));
    settlePanel(fromH, true);
  }

  // ---------- URL follows the UI (History API paths under /dashboard/) ----------
  // /dashboard/requests/<id> (the link in notification mails; also set while a panel is open on the dashboard,
  // and where a click on a Status page row leads), /dashboard/hosts/<id or hostname> (the host side panel),
  // /dashboard/status, /dashboard/hosts, /dashboard/audit. The server answers these paths with index.html
  // (PAGE_ROUTE in src/dashboard/index.ts). Old #requests/<id> style links (mails already sent) are converted
  // on load (legacyHashPath); /dashboard/status/requests/<id> of earlier builds is the same request page.
  var REQ_ID = '([A-Za-z0-9_-]{1,64})';
  var REQ_RE = new RegExp('^requests/' + REQ_ID + '$');
  var STATUS_REQ_RE = new RegExp('^status/requests/' + REQ_ID + '$');
  var QUAR_RE = /^quarantine(?:\/([0-9a-fA-F]{24}))?$/; // the Quarantine tab (quarantine.js), an opened record
  // The console activity page (activity.js; navbar Console activity): events, an opened record, the sessions view, an opened session
  var ACT_RE = /^console-activity(?:\/sessions(?:\/([A-Za-z0-9_-]{8,128}))?|\/([A-Za-z0-9_-]{1,64}))?$/;
  // The Rules page (rules.js; navbar Rules): the list, an opened rule
  var RULES_RE = /^rules(?:\/([0-9a-fA-F]{24}))?$/;
  // MCP write actions awaiting approval (actions.js): the list, an opened action
  var ACTIONS_RE = /^actions(?:\/([0-9a-f-]{36}))?$/;
  // The console's tasks (tasks.js; navbar Console tasks): filters in the query string
  var TASKS_RE = /^tasks(?:\/([0-9a-fA-F]{24}))?$/;
  // Tags sub-views: the operations list and one operation (tags-ops.js), the pasted host list (tags-paste.js)
  var TAGS_SUB_RE = /^tags\/(?:operations(?:\/[0-9a-f-]{36})?|host-list)$/;
  var LEGACY_HASH_RE = new RegExp('^#(?:audit|status(?:/.*)?|hosts(?:/.+)?|requests/' + REQ_ID + ')$');

  /** Route of a pathname ('/dashboard/requests/<id>' → { view: 'requests', request: '<id>' }). */
  function parseRoute(pathname) {
    var p = pathname || '';
    if (p.indexOf(BASE) === 0) p = p.slice(BASE.length);
    else if (p === BASE.slice(0, -1)) p = '';
    p = p.replace(/\/$/, '');
    var m;
    if ((m = STATUS_REQ_RE.exec(p))) return { view: 'requests', request: m[1] }; // earlier builds: the request page
    if (/^status(\/|$)/.test(p)) return { view: 'status', request: null };
    if ((m = /^hosts(?:\/(.+))?$/.exec(p))) {
      var host = null;
      if (m[1]) { try { host = decodeURIComponent(m[1]); } catch (e) { console.error('[route] bad host in ' + pathname + ':', e); host = m[1]; } }
      return { view: 'hosts', host: host };
    }
    if (p === 'tags' || TAGS_SUB_RE.test(p)) return { view: 'tags' };
    if ((m = REQ_RE.exec(p))) return { view: 'requests', request: m[1] };
    if ((m = QUAR_RE.exec(p))) return { view: 'quarantine', item: m[1] ? m[1].toLowerCase() : null };
    if ((m = ACT_RE.exec(p))) return { view: 'activity' };
    if ((m = RULES_RE.exec(p))) return { view: 'rules', rule: m[1] ? m[1].toLowerCase() : null };
    if ((m = ACTIONS_RE.exec(p))) return { view: 'actions', action: m[1] || null };
    if ((m = TASKS_RE.exec(p))) return { view: 'tasks', task: m[1] ? m[1].toLowerCase() : null };
    return { view: 'requests', request: null, audit: p === 'audit' };
  }

  /** The canonical path of a route (inverse of parseRoute). */
  function routePath(route) {
    if (route.view === 'status') return BASE + 'status';
    if (route.view === 'hosts') return BASE + 'hosts' + (route.host ? '/' + encodeURIComponent(route.host) : '');
    if (route.view === 'quarantine') return BASE + 'quarantine' + (route.item ? '/' + route.item : '');
    if (route.view === 'tags') return window.location.pathname.indexOf(BASE + 'tags') === 0 ? window.location.pathname : BASE + 'tags';
    if (route.view === 'activity') return window.location.pathname;
    if (route.view === 'rules') return BASE + 'rules' + (route.rule ? '/' + route.rule : '');
    if (route.view === 'actions') return BASE + 'actions' + (route.action ? '/' + route.action : '');
    if (route.view === 'tasks') return BASE + 'tasks' + (route.task ? '/' + route.task : '');
    if (route.request) return BASE + 'requests/' + route.request;
    return route.audit ? BASE + 'audit' : BASE;
  }

  /** '#requests/<id>', '#status', '#hosts/<ref>', '#audit' (the hash URLs of earlier builds) → their path, else null. */
  function legacyHashPath(hash) {
    if (!hash || !LEGACY_HASH_RE.test(hash)) return null;
    return routePath(parseRoute(BASE + hash.slice(1)));
  }

  /** Is `pathname` one of the dashboard's own views (a link to it is handled without a reload)? */
  function isRoutePath(pathname) {
    if (pathname === BASE || pathname === BASE.slice(0, -1)) return true;
    if (pathname.indexOf(BASE) !== 0) return false;
    var p = pathname.slice(BASE.length).replace(/\/$/, '');
    return p === 'audit' || p === 'status' || p === 'hosts' || p === 'tags' || TAGS_SUB_RE.test(p) || REQ_RE.test(p) || STATUS_REQ_RE.test(p) || /^hosts\/[^/]+$/.test(p) || QUAR_RE.test(p) || ACT_RE.test(p) || RULES_RE.test(p) || ACTIONS_RE.test(p) || TASKS_RE.test(p);
  }

  function currentRoute() { return parseRoute(window.location.pathname); }

  /** /dashboard/status/requests/<id> (earlier builds opened a panel on the Status page) → /dashboard/requests/<id>. */
  function convertLegacyStatusPath() {
    var at = window.location.pathname;
    var p = at.indexOf(BASE) === 0 ? at.slice(BASE.length).replace(/\/$/, '') : '';
    var m = STATUS_REQ_RE.exec(p);
    if (!m) return false;
    history.replaceState(history.state, '', BASE + 'requests/' + m[1] + window.location.search + window.location.hash);
    window.dispatchEvent(new window.Event('edr:navchange'));
    return true;
  }

  /** The path of the current view without an open panel. */
  function viewPath() {
    if (state.view === 'status') return BASE + 'status';
    if (state.view === 'hosts') return BASE + 'hosts';
    if (state.view === 'quarantine') return BASE + 'quarantine';
    if (state.view === 'tags') return BASE + 'tags';
    if (state.view === 'activity') return BASE + 'console-activity';
    if (state.view === 'rules') return BASE + 'rules';
    if (state.view === 'actions') return BASE + 'actions';
    if (state.view === 'tasks') return BASE + 'tasks';
    return state.tab === 'audit' ? BASE + 'audit' : BASE;
  }

  function requestPath(id) {
    return BASE + 'requests/' + id;
  }

  /** replaceState: following the UI (a panel opened or closed) must not flood Back with every row opened. */
  function setPath(p) {
    if (window.location.pathname === p) return;
    history.replaceState(null, '', p + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  /** Keep the scroll position in the current history entry, so Back to it lands where the user was. */
  function rememberScroll() {
    try {
      // Merged: a view's own entry state (e.g. the list a rule was opened from, rules.js) stays
      var prev = history.state && typeof history.state === 'object' ? history.state : {};
      history.replaceState(Object.assign({}, prev, { scrollY: window.scrollY }), '', window.location.pathname + window.location.search + window.location.hash);
    } catch (e) { console.error('[route] could not remember the scroll position:', e); }
  }

  /** Back/Forward onto an entry with a remembered scroll position: restore it once the view has been laid out. */
  function restoreScroll(st) {
    if (!st || typeof st.scrollY !== 'number') return;
    var y = st.scrollY;
    var at = function () { window.scrollTo({ top: y, behavior: 'instant' }); }; // the page scrolls smooth by default
    at();
    window.requestAnimationFrame(at);
  }

  /** pushState: a view switch (navbar, hostname link, Status page row) is a step Back/Forward moves through. */
  function navigate(url) {
    if (window.location.pathname + window.location.search !== url) history.pushState(null, '', url);
    window.dispatchEvent(new window.Event('edr:navchange'));
    onRouteChange();
  }

  /** Plain left-clicks on links to a dashboard view switch in place; modified/middle clicks open natively. */
  function onLinkClick(e) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a || a.hasAttribute('download') || (a.target && a.target !== '_self')) return;
    var url;
    try { url = new URL(a.href, window.location.href); } catch (err) { console.error('[route] bad link ' + a.getAttribute('href') + ':', err); return; }
    if (url.origin !== window.location.origin || !isRoutePath(url.pathname)) return;
    if (url.hash && url.pathname === window.location.pathname) return; // in-page anchor
    e.preventDefault();
    if (!state.me) { window.location.assign(url.href); return; } // not loaded yet: a plain navigation
    rememberScroll();
    navigate(url.pathname + url.search);
  }

  /** A request path (loaded, pasted or navigated to) opens that request's details. */
  function openDeepLink() {
    var route = currentRoute();
    if (!route.request || !state.me) return false;
    if (state.expandedId === route.request && detailPanel().isConnected && !state.panelClosing) return false;
    openRequest(route.request, null, null);
    return true;
  }

  function fmtDuration(sec) {
    if (sec === null || sec === undefined || isNaN(sec)) return '';
    sec = Math.max(Math.round(sec), 0);
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
    return Math.floor(sec / 86400) + 'd ' + Math.floor((sec % 86400) / 3600) + 'h';
  }

  function truncate(text, n) {
    if (!text) return '';
    text = String(text);
    return text.length > n ? text.slice(0, n - 1) + '…' : text;
  }

  /** Keep a looping CSS animation in phase across the 3 s re-render (a fresh node would restart it). */
  function syncAnim(node, periodMs) {
    node.style.animationDelay = '-' + (Date.now() % periodMs) + 'ms';
    return node;
  }

  function badge(tone, text) {
    if (tone !== 'success') return el('span', { className: 'badge badge-muted-' + tone, text: text });
    return el('span', { className: 'badge badge-muted-success badge-live' }, [syncAnim(el('span', { className: 'live-dot', 'aria-hidden': 'true' }), 2000), text]);
  }

  // ---------- queue bar (above "In progress"): persistent nodes, so widths and counts animate ----------
  var QUEUE_LIVE = [['pending', 'Queued', 'q-pending'], ['waitingForHost', 'Waiting for host', 'q-waiting'], ['processing', 'Retrieving', 'q-processing']];
  var QUEUE_DONE = [['completed', 'Completed', 'q-completed'], ['failed', 'Failed', 'q-failed'], ['expired', 'Expired', 'q-failed'], ['cancelled', 'Cancelled', 'q-cancelled']];
  var queueNodes = null;

  function setCount(node, v) {
    var t = v === null || v === undefined ? '–' : String(v);
    if (node.textContent === t) return;
    var first = node.textContent === '';
    node.textContent = t;
    if (first) return;
    node.classList.remove('bump');
    void node.offsetWidth; // restart the bump animation
    node.classList.add('bump');
  }

  function buildQueueFlow() {
    var bar = $('queue-bar');
    var legend = $('queue-legend');
    var nodes = { seg: {}, count: {}, legend: {} };
    nodes.idle = bar.appendChild(el('div', { className: 'queue-idle' }, [el('i', { className: 'lu lu-check-circle me-1', 'aria-hidden': 'true' }), 'Queue clear']));
    QUEUE_LIVE.forEach(function (k) {
      nodes.count[k[0]] = el('strong');
      nodes.seg[k[0]] = bar.appendChild(el('div', { className: 'queue-seg ' + k[2], title: k[1] }, [nodes.count[k[0]], el('span', { text: k[1] })]));
    });
    QUEUE_LIVE.concat(QUEUE_DONE).forEach(function (k) {
      nodes.legend[k[0]] = el('strong');
      legend.appendChild(el('span', { className: 'queue-key ' + k[2] }, [el('i', { className: 'queue-swatch', 'aria-hidden': 'true' }), k[1] + ' ', nodes.legend[k[0]]]));
    });
    return nodes;
  }

  function renderQueueFlow(st) {
    var box = $('queue-flow');
    var q = st.queue;
    if (!box || !q) { if (box) box.hidden = true; return; }
    if (!queueNodes) queueNodes = buildQueueFlow();
    // The queue counts a job that waits for an offline host as pending: show those in their own segment.
    var waiting = q.waitingForHost || 0;
    var live = { pending: Math.max((q.pending || 0) - waiting, 0), waitingForHost: waiting, processing: q.processing || 0 };
    var total = live.pending + live.waitingForHost + live.processing;
    QUEUE_LIVE.forEach(function (k) {
      var n = live[k[0]];
      var seg = queueNodes.seg[k[0]];
      seg.style.flexGrow = String(n);
      seg.classList.toggle('empty', n === 0);
      setCount(queueNodes.count[k[0]], n);
      setCount(queueNodes.legend[k[0]], n);
    });
    QUEUE_DONE.forEach(function (k) { setCount(queueNodes.legend[k[0]], q[k[0]]); });
    $('queue-bar').classList.toggle('idle', total === 0);
    $('queue-bar').setAttribute('aria-label', total === 0 ? 'Queue clear' : QUEUE_LIVE.map(function (k) { return live[k[0]] + ' ' + k[1].toLowerCase(); }).join(', '));
    $('queue-flow-note').textContent = q.workerPaused ? 'Worker paused' : q.workerRunning === false ? 'Worker stopped' : total === 0 ? 'Nothing waiting' : total + ' active';
    box.hidden = false;
  }

  function statCard(icon, title, value, lines) {
    var body = el('div', { className: 'card-body' }, [
      el('div', { className: 'stat-title' }, [el('i', { className: 'lu ' + icon + ' me-1' }), title]),
      el('div', { className: 'stat-value' }, [value])
    ]);
    (lines || []).forEach(function (l) { if (l) body.appendChild(el('div', { className: 'stat-line' }, [l])); });
    return el('div', { className: 'col-xl col-md-6' }, [el('div', { className: 'card stat-card h-100' }, [body])]);
  }

  /** Bootstrap progress bar; width is set through CSSOM (allowed by the strict style-src). */
  function progressBar(percent, tone, animated, label) {
    var bar = el('div', {
      className: 'progress-bar ' + (tone === 'danger' ? 'bg-edr-danger' : tone === 'success' ? 'bg-edr-success' :
        tone === 'warning' ? 'bg-edr-warning' : tone === 'muted' ? 'bg-edr-muted' : 'bg-edr') +
        (animated ? ' progress-bar-striped progress-bar-animated' : '')
    });
    bar.style.width = Math.max(Math.min(percent, 100), 0) + '%';
    if (animated) syncAnim(bar, 1000); // the 3 s re-render builds a new bar: keep the stripes moving instead of restarting
    return el('div', {
      className: 'progress edr-progress', role: 'progressbar', 'aria-label': label || 'Progress',
      'aria-valuenow': String(percent), 'aria-valuemin': '0', 'aria-valuemax': '100'
    }, [bar]);
  }

  var SESSION_VIEW = {
    ok: ['success', 'Signed in'], pending2fa: ['warning', '2FA pending'], none: ['secondary', 'No session'],
    unconfigured: ['danger', 'Not configured (see above)']
  };

  /** The admin Firewall check card (network.js) sits below the cards; jump there without leaving /dashboard/status. */
  function scrollToFirewall(ev) {
    ev.preventDefault();
    var card = $('net-card');
    if (card && !card.hidden) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  /** Critical reasons (one line each) above the cards; warnings in a quieter box below them. */
  function renderHealth(h) {
    var box = $('status-health');
    if (!box) return;
    clear(box);
    var items = (h && h.items) || [];
    var crit = items.filter(function (i) { return i.level === 'critical'; });
    var warn = items.filter(function (i) { return i.level === 'warning'; });
    [[crit, 'alert-danger', 'lu-circle-alert', 'Needs attention'], [warn, 'alert-warning', 'lu-triangle-alert', 'Warnings']].forEach(function (g) {
      if (!g[0].length) return;
      box.appendChild(el('div', { className: 'alert ' + g[1] + ' status-health py-2 px-3 mb-2', role: g[1] === 'alert-danger' ? 'alert' : 'status' }, [
        el('div', { className: 'status-health-title' }, [el('i', { className: 'lu ' + g[2] + ' me-1' }), g[3]]),
        el('ul', { className: 'status-health-list mb-0' }, g[0].map(function (i) { return el('li', { text: i.reason, title: i.reason }); }))
      ]));
    });
    box.hidden = !items.length;
    var ok = $('status-ok');
    if (ok) ok.hidden = !h || items.length > 0; // un-hiding replays its entry animation
    if (window.EdrNavbar && window.EdrNavbar.setHealth && h) window.EdrNavbar.setHealth(h);
  }

  function renderStatusCards(st) {
    var wrap = $('status-cards');
    clear(wrap);
    var c = st.console || {};
    var sv = c.configured === false ? SESSION_VIEW.unconfigured : c.loginBlocked ? ['danger', 'Login blocked (see above)'] : (c.bootLogin && c.bootLogin.pending) ? ['warning', 'Logging in\u2026'] : (c.bootLogin && c.bootLogin.ok === false) ? ['danger', 'Boot login failed (see above)'] : (SESSION_VIEW[c.session] || SESSION_VIEW.none);
    wrap.appendChild(statCard('lu-shield', 'Console session', badge(c.error ? 'danger' : sv[0], c.error ? 'Unreachable' : sv[1]), [
      c.baseUrl ? el('span', { className: 'font-mono', text: c.baseUrl }) : null,
      c.lastAuthAt ? (c.bootLogin && c.bootLogin.via === 'resumed' ? 'Session resumed (logged in ' + relTime(c.lastAuthAt) + ')' : 'Last login ' + relTime(c.lastAuthAt)) : 'No login in this process',
      c.bootLogin && typeof c.bootLogin.deviceRemembered === 'boolean' ? 'Device remembered: ' + (c.bootLogin.deviceRemembered ? (c.bootLogin.deviceStored ? 'yes (stored)' : 'yes') : 'no') : null,
      c.error ? el('span', { className: 'text-danger-muted', text: truncate(c.error, 80), title: c.error }) : null,
      state.me && state.me.isAdmin ? el('a', { href: '#net-card', className: 'small', onclick: scrollToFirewall }, [el('i', { className: 'lu lu-radar me-1' }), 'Firewall check']) : null
    ]));

    var rs = st.remoteShell || null;
    var rsView = !rs || rs.checked === false ? ['secondary', 'Not checked yet'] : rs.ok ? ['success', 'Ready'] : [rs.enforced === false ? 'warning' : 'danger', 'Unavailable'];
    wrap.appendChild(statCard('lu-plug-zap', 'Remote shell', badge(rsView[0], rsView[1]), [
      rs && rs.host ? el('span', { className: 'font-mono', text: rs.host }) : null,
      rs && rs.ok ? 'Connect ' + rs.connectMs + ' ms' : (rs && rs.error ? el('span', { className: 'text-danger-muted', text: truncate(rs.error, 90), title: rs.error }) : null),
      rs && rs.ok === false && rs.enforced !== false ? 'New file requests are refused; workers paused' : null,
      rs && rs.checkedAt ? 'Checked ' + relTime(rs.checkedAt) : null
    ]));

    var q = st.queue || {};
    var worker = q.workerRunning === true ? badge('success', 'Running') : q.workerRunning === false ? badge('danger', 'Stopped') : badge('neutral', 'Unknown');
    wrap.appendChild(statCard('lu-cpu', 'Queue worker', worker, [
      q.lastCycleAt ? 'Last cycle ' + relTime(q.lastCycleAt) : null,
      q.nextCycleAt ? 'Next cycle ' + relTime(q.nextCycleAt) : null
    ]));

    var counts = el('div', { className: 'stat-counts' });
    [['pending', 'Pending', 'info'], ['processing', 'Processing', 'info'], ['waitingForHost', 'Waiting', 'warning'],
      ['completed', 'Completed', 'success'], ['failed', 'Failed', 'danger'], ['expired', 'Expired', 'danger'],
      ['cancelled', 'Cancelled', 'secondary']].forEach(function (k) {
      var v = q[k[0]];
      counts.appendChild(el('span', { className: 'badge badge-muted-' + k[2], title: k[1] }, [k[1] + ' ', el('strong', { text: v === null || v === undefined ? '–' : String(v) })]));
    });
    wrap.appendChild(statCard('lu-list-checks', 'Queue', counts, [
      q.storedInConsole ? q.storedInConsole + ' upload(s) stored in console' : null
    ]));

    if (st.storage) renderStorageCard(wrap, st.storage);
    if (st.inventory) renderInventoryCard(wrap, st.inventory);
    if (st.quarantine) renderQuarantineCard(wrap, st.quarantine);
    if (st.activity) renderActivityCard(wrap, st.activity);
    if (st.rules) renderRulesCard(wrap, st.rules);
    if (st.mail) renderMailCard(wrap, st.mail);

    var srv = st.server || {};
    wrap.appendChild(statCard('lu-server', 'Server', el('span', { text: 'Up ' + fmtDuration(srv.uptimeSec) }), [
      'Version ' + (srv.version || '?') + (srv.gitSha ? ' · git ' + srv.gitSha : ' · local build') + (srv.imageTag ? ' · ' + srv.imageTag : '') + ' · Node ' + (srv.nodeVersion || '?'),
      srv.startedAt ? 'Started ' + fmtDate(srv.startedAt) : null
    ]));
  }

  /** One line under "All systems go": what is actually green right now. */
  function renderOkDetail(st) {
    var n = $('status-ok-detail');
    if (!n) return;
    var parts = [];
    if (st.console && st.console.session === 'ok') parts.push('console signed in');
    if (st.remoteShell && st.remoteShell.ok) parts.push('remote shell ready');
    if (st.queue && st.queue.workerRunning === true) parts.push('queue worker running');
    var t = parts.join(' · ');
    if (n.textContent !== t) n.textContent = t;
  }

  // Mail notifications (relay and a last-send line; admins see the full settings in the Mail card below).
  function renderMailCard(wrap, m) {
    var v = m.enabled ? ['success', 'On'] : m.configured === false ? ['secondary', 'Not configured'] : ['secondary', 'Off'];
    var ls = m.lastSend;
    wrap.appendChild(statCard('lu-mail', 'Mail', badge(v[0], v[1]), [
      m.host ? el('span', { className: 'font-mono', text: m.host + ':' + m.port }) : null,
      m.from ? el('span', { text: 'From ' + m.from }) : null,
      ls ? (ls.ok ? 'Last send ' + relTime(ls.at) + ' ok' : el('span', { className: 'text-danger-muted', text: 'Last send ' + relTime(ls.at) + ' failed: ' + truncate(ls.error || '', 80), title: ls.error || '' })) : null
    ]));
  }

  function renderStorageCard(wrap, sg) {
    var pct = typeof sg.percent === 'number' ? sg.percent : 0;
    var tone = pct > 95 ? 'danger' : pct > 80 ? 'warning' : 'brand';
    var ev = sg.evictedCount || {};
    wrap.appendChild(statCard('lu-hard-drive', 'Storage', el('span', { text: fmtSize(sg.usedBytes) + ' / ' + fmtSize(sg.quotaBytes) }), [
      progressBar(Math.min(pct, 100), tone, false, 'Storage used'),
      pct + ' % · ' + sg.jobsWithContent + ' file(s) stored' + (sg.retentionDays ? ' · kept ' + sg.retentionDays + ' days' : ''),
      'Evicted: ' + (ev.quota || 0) + ' quota · ' + (ev.retention || 0) + ' retention · ' + (ev.manual || 0) + ' manual',
      sg.oldestContentAt ? 'Oldest ' + fmtDate(sg.oldestContentAt) : null
    ]));
  }

  /** Presence history file (PRESENCE_DB_PATH): not recorded (and why), moving, or its row counts. */
  function presenceHistoryLine(ph) {
    if (!ph) return null;
    var file = String(ph.dbPath || '').split('/').pop() || 'presence.db';
    if (!ph.available) {
      return el('span', { className: 'text-danger-muted', text: 'Presence history not recorded: ' + truncate(ph.error || 'database not available', 80), title: (ph.dbPath || '') + ': ' + (ph.error || '') });
    }
    if (ph.migration === 'pending') return el('span', { text: 'Presence history moving to ' + file + '…', title: ph.dbPath || '' });
    if (ph.migration === 'failed') {
      return el('span', { className: 'text-danger-muted', text: 'Presence history not recorded: move to ' + file + ' failed', title: ph.migrationError || '' });
    }
    var n = ph.counts || {};
    return el('span', { text: 'Presence history ' + file + ': ' + (n.buckets || 0) + ' buckets · ' + (n.transitions || 0) + ' transitions', title: ph.dbPath || '' });
  }

  /** Tag sync facts (counts only): catalogue size against the limit, hosts with tags, last catalogue read. */
  function tagsLine(tg) {
    if (!tg || tg.enabled === false) return null;
    var n = function (x) { return Number(x || 0).toLocaleString('en-US'); };
    var text = 'Tags ' + n(tg.catalogue) + (typeof tg.maxAllowed === 'number' ? ' of ' + n(tg.maxAllowed) : '') + ' · ' + n(tg.hostsTagged) + ' hosts tagged · '
      + (tg.lastRefreshAt ? 'read ' + relTime(tg.lastRefreshAt) : 'not read yet');
    if (tg.lastError) return el('span', { className: 'text-danger-muted', text: text + ' · ' + truncate(tg.lastError, 60), title: tg.lastError });
    return el('a', { href: BASE + 'tags', text: text, title: n(tg.assignments) + ' tag assignments' + (tg.unknownIds ? ', ' + n(tg.unknownIds) + ' tag id(s) not in the catalogue' : '') });
  }

  /** Hostname index: total / online / stale / last sync / details coverage / presence history. */
  function renderInventoryCard(wrap, inv) {
    var c = inv.counts || {};
    var sweep = (inv.lanes && inv.lanes.endpoints) || {};
    var state = !inv.enabled ? badge('neutral', 'Disabled') : inv.idle ? badge('neutral', 'Idle') : inv.stale ? badge('warning', 'Stale') : badge('success', 'Fresh');
    var via = inv.source === 'public-api' ? 'via Public API' : 'via console';
    wrap.appendChild(statCard('lu-monitor', 'Inventory', el('span', null, [String(c.total || 0) + ' hosts ', state]), [
      el('span', { text: via, title: inv.sourceProblem || inv.sourceDetail || via }),
      (c.online || 0) + ' online · ' + (c.offline || 0) + ' offline',
      inv.lastSyncAt ? 'Last sync ' + relTime(inv.lastSyncAt) : (sweep.running ? 'First sweep running…' : 'Never synced'),
      'Details ' + (c.detailsCoveragePct || 0) + ' %',
      presenceHistoryLine(inv.presenceHistory),
      tagsLine(inv.tags),
      sweep.lastError ? el('span', { className: 'text-danger-muted', text: truncate(sweep.lastError, 80), title: sweep.lastError }) : null
    ]));
  }

  /** Quarantine lane: the Quarantine tab's list read in the background (last read, next read, records, last error). */
  function renderQuarantineCard(wrap, q) {
    var running = q.running ? badge('info', 'Reading') : null;
    var state = !q.enabled ? badge('neutral', 'On demand') : !q.active ? badge('neutral', 'Not started')
      : q.consecutiveFailures > 0 ? badge('warning', 'Failing') : q.waitingForSession ? badge('warning', 'Waiting for a console session')
        : q.complete === false ? badge('info', 'Loading') : running || badge('success', 'Running');
    var n = function (x) { return Number(x || 0).toLocaleString('en-US'); };
    var hasTotal = typeof q.expected === 'number' && q.expected > 0;
    var head = q.records === null || q.records === undefined ? el('span', null, ['No list yet ', state])
      : el('span', null, [n(q.records) + (hasTotal && q.expected !== q.records ? ' / ' + (q.complete ? '' : '~') + n(q.expected) : '') + ' records ', state]);
    var pass = !q.enabled ? null
      : !q.complete ? (q.records ? 'First pass running: ' + n(q.records) + (hasTotal ? ' of ~' + n(q.expected) : '') + ' stored, the tab says the list is partial' : 'First pass not complete yet')
        : 'First pass complete' + (q.sweeping === 'full' ? ' · full re-read running' : q.lastFullPassAt && q.lastFullPassAt !== q.firstPassCompleteAt ? ' · last full re-read ' + relTime(q.lastFullPassAt) : '');
    wrap.appendChild(statCard('lu-shield-alert', 'Quarantine', head, [
      q.enabled ? 'Every ' + fmtDuration(q.intervalSec) + ', last 30 days' + (q.pagesPerRun ? ' · ' + q.pagesPerRun + ' pages per run' : '') : q.intervalSec === 0 ? 'Background read off (QUARANTINE_SYNC_INTERVAL_SEC=0)' : 'Background read off: the tab reads the console on demand',
      pass,
      q.waitingForSession ? 'Waiting for a console session (the lane never logs in itself)' : null,
      q.fetchedAt ? el('span', { text: 'Last read ' + relTime(q.fetchedAt), title: fmtDate(q.fetchedAt) + (q.lastMs !== null && q.lastMs !== undefined ? ' · took ' + Math.round(q.lastMs / 100) / 10 + ' s' : '') }) : (q.running ? 'First read running…' : 'Never read'),
      q.enabled && q.active && q.nextRunAt ? 'Next read ' + relTime(q.nextRunAt) : null,
      q.truncated ? 'Only the newest ' + n(q.records) + ' kept (safety bound QUARANTINE_MAX_RECORDS' + (q.maxRecords ? '=' + n(q.maxRecords) : '') + ' reached)' : null,
      q.lastError ? el('span', { className: 'text-danger-muted', text: (q.consecutiveFailures > 1 ? q.consecutiveFailures + ' failures: ' : '') + truncate(q.lastError, 80), title: q.lastError }) : null
    ]));
  }

  /** Rules lane: the custom detection rules (list part) and the incidents linked to them (link scan part). */
  function renderRulesCard(wrap, r) {
    var n = function (x) { return Number(x || 0).toLocaleString('en-US'); };
    var rl = r.rules || {};
    var lk = r.links || {};
    var partBadge = function (p) {
      return p.state === 'ok' ? badge('success', 'OK') : p.state === 'failing' ? badge('warning', 'Failing')
        : p.state === 'waiting_session' ? badge('warning', 'Waiting for a console session') : p.state === 'not_enabled' ? badge('warning', 'Incidents API not enabled')
        : p.state === 'not_configured' ? badge('warning', 'Not configured') : p.state === 'off' ? badge('neutral', 'Off') : badge('neutral', 'Not read yet');
    };
    var state = !r.enabled ? badge('neutral', 'Off') : !r.active ? badge('neutral', 'Not started') : r.running ? badge('info', 'Reading') : partBadge(rl);
    var head = rl.stored === null || rl.stored === undefined ? el('span', null, ['No list yet ', state]) : el('span', null, [n(rl.stored) + ' rules ', state]);
    wrap.appendChild(statCard('lu-scan-search', 'Custom rules', head, [
      r.enabled ? 'Every ' + fmtDuration(r.intervalSec) + ' from ' + (r.source === 'public-api' ? 'the Public API (getCustomRulesList)' : 'the console') : 'Background read off (RULES_SYNC_INTERVAL_SEC=0)',
      rl.message ? el('span', { className: rl.state === 'not_enabled' || rl.state === 'not_configured' ? 'text-warning-muted' : null, text: truncate(rl.message, 160), title: rl.message }) : null,
      rl.okAt ? el('span', { text: 'List read ' + relTime(rl.okAt), title: fmtDate(rl.okAt) }) : null,
      el('span', null, ['Incident links ', partBadge(lk), ' ', lk.state === 'off' ? (lk.message || '') : n(lk.scanned) + ' / ' + n(lk.incidents) + ' EDR incidents of ' + r.windowDays + ' days read, ' + n(lk.linkedIncidents) + ' linked' + (lk.complete === false ? ' (window partial: RULES_INCIDENT_MAX_PAGES)' : '') + (lk.ruleFilter ? ' · rule ID filter on' : '')]),
      lk.okAt ? el('span', { text: 'Links scanned ' + relTime(lk.okAt), title: fmtDate(lk.okAt) }) : null,
      r.enabled && r.active && r.nextRunAt ? 'Next read ' + relTime(r.nextRunAt) : null,
      rl.error ? el('span', { className: 'text-danger-muted', text: (rl.failures > 1 ? rl.failures + ' failures: ' : '') + truncate(rl.error, 80), title: rl.error }) : null,
      lk.error ? el('span', { className: 'text-danger-muted', text: 'Links: ' + (lk.failures > 1 ? lk.failures + ' failures: ' : '') + truncate(lk.error, 80), title: lk.error }) : null
    ]));
  }

  /** The full-history read of the activity lane in one line (state, how far back, records added). */
  function historyCardLine(a) {
    var h = a.history;
    if (!h) return null;
    if (h.state === 'off') return 'Full history: off';
    if (h.state === 'waiting') return 'Full history: starts after the backfill';
    var oldest = a.oldest ? a.oldest.slice(0, 10) : (h.reachedDay || '?');
    if (h.state === 'complete') return 'Full history: complete, from ' + oldest + (h.added ? ' (' + h.added + ' older records)' : '');
    return 'Full history: reading, back to ' + (h.reachedDay || '?') + ' (' + h.added + ' older records so far)';
  }

  /** Console activity lane: the console's user activity read in the background (records, last run, next run, session logs, last error). */
  function renderActivityCard(wrap, a) {
    var state = !a.enabled ? badge('neutral', 'Off') : a.waitingForSession ? badge('warning', 'Waiting for a console session')
      : !a.active ? badge('neutral', 'Not started') : a.consecutiveFailures > 0 ? badge('warning', 'Failing')
      : a.running ? badge('info', 'Reading') : a.backfilling ? badge('info', 'Backfilling') : badge('success', 'Running');
    var head = a.records === null || a.records === undefined ? el('span', null, ['No records yet ', state]) : el('span', null, [String(a.records) + ' records ', state]);
    var sl = a.sessionLogs;
    wrap.appendChild(statCard('lu-history', 'Console activity', head, [
      a.enabled ? 'Every ' + fmtDuration(a.intervalSec) + ' · kept ' + (a.retentionDays > 0 ? a.retentionDays + ' days' : 'forever') + (a.backfilling ? ' · backfilling ' + a.backfillDays + ' days' : '') : 'Off (ACTIVITY_SYNC_INTERVAL_SEC=0)',
      a.lastOkAt ? el('span', { text: 'Last run ' + relTime(a.lastOkAt), title: fmtDate(a.lastOkAt) + (a.lastMs !== null && a.lastMs !== undefined ? ' · took ' + Math.round(a.lastMs / 100) / 10 + ' s' : '') }) : (a.running ? 'First run running…' : 'Never ran'),
      a.enabled && a.active && a.nextRunAt ? 'Next run ' + relTime(a.nextRunAt) : null,
      historyCardLine(a),
      sl && sl.enabled ? 'Session logs: ' + sl.stored + ' stored · ' + sl.pending + ' pending · ' + sl.unavailable + ' not on the console' + (sl.failed ? ' · ' + sl.failed + ' failed' : '') : (sl ? 'Session log prefetch off' : null),
      a.lastError ? el('span', { className: 'text-danger-muted', text: (a.consecutiveFailures > 1 ? a.consecutiveFailures + ' failures: ' : '') + truncate(a.lastError, 80), title: a.lastError }) : null
    ]));
  }

  function renderActive(st) {
    var list = $('status-active');
    clear(list);
    var rows = st.active || [];
    $('status-active-count').textContent = String(rows.length);
    $('status-active-empty').hidden = rows.length > 0;
    $('status-scope').textContent = st.scope === 'all' ? 'All requesters' : 'Your requests';
    rows.forEach(function (r) {
      var bytes = r.progress ? fmtSize(r.progress.receivedBytes) + (r.progress.totalBytes ? ' / ' + fmtSize(r.progress.totalBytes) : '') : '';
      var attempts = r.attempts ? 'Attempt ' + r.attempts + (r.maxAttempts ? ' / ' + r.maxAttempts : '') +
        (r.nextAttemptAt && r.status !== 'retrieving' ? ' · next ' + relTime(r.nextAttemptAt) : '') : 'Not tried yet';
      var row = list.appendChild(el('div', { className: 'status-row' }, [
        el('div', { className: 'status-main' }, [
          el('div', { className: 'status-host' }, [dot(r.isHostOnline), el('strong', null, [hostLink(r.hostname)]), ' ', pill(r.status, r)]),
          el('div', { className: 'status-path', title: r.filePath }, [pathSplit(r.filePath)]),
          el('div', { className: 'status-meta' }, [
            el('span', { text: r.requester, title: r.requesterUsername || '' }), ' · requested ' + relTime(r.createdAt)
          ])
        ]),
        el('div', { className: 'status-progress' }, [
          progressBar(r.percent, r.tone, r.animated, r.stageLabel),
          el('div', { className: 'status-progress-label' }, [
            el('span', { text: r.stageLabel + (bytes ? ' · ' + bytes : '') }),
            el('span', { className: 'ms-auto', text: r.percent + '%' })
          ]),
          el('div', { className: 'status-meta', text: attempts }),
          r.lastError ? el('div', { className: 'status-error', text: truncate(r.lastError, 140), title: r.lastError }) : null
        ]),
        el('div', { className: 'status-actions' }, [requestLink(r, [el('i', { className: 'lu lu-chevron-right text-muted', 'aria-hidden': 'true' })])])
      ]));
      linkRow(row, r);
    });
    fitPaths(list);
  }

  function renderRecent(st) {
    var body = $('status-recent');
    clear(body);
    var rows = st.recent || [];
    $('status-recent-empty').hidden = rows.length > 0;
    rows.forEach(function (r) {
      var tr = body.appendChild(el('tr', null, [
        el('td', { className: 'date', title: fmtDate(r.finishedAt) }, [requestLink(r, fmtListDate(r.finishedAt))]),
        truncCell(null, r.requester, r.requester + (r.requesterUsername ? ' (' + r.requesterUsername + ')' : '')),
        el('td', null, [hostLink(r.hostname)]),
        el('td', { className: 'path', title: r.filePath }, [pathSplit(r.filePath)]),
        el('td', { title: r.lastError || r.reason || '' }, [pill(r.status, r), r.reason && !pathMissing(r) ? el('span', { className: 'status-reason', text: r.reason }) : null]),
        el('td', { className: 'num', text: fmtDuration(r.durationSec) }),
        el('td', { className: 'num', text: fmtSize(r.fileSize) })
      ]));
      linkRow(tr, r);
      maybeWash('recent', tr, r, r.completedAt || r.finishedAt);
    });
    fitPaths(body);
  }

  function showStatusError(msg) {
    var b = $('status-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function loadStatus(bg) {
    var seq = ++state.statusSeq;
    return api('status').then(function (st) {
      if (seq !== state.statusSeq || state.view !== 'status') return;
      $('status-error').hidden = true;
      pollers.status.ok();
      renderHealth(st.health);
      renderStatusCards(st);
      renderOkDetail(st);
      renderQueueFlow(st);
      renderActive(st);
      renderRecent(st);
      $('status-refresh').textContent = 'Updated ' + new Date().toLocaleTimeString();
    }).catch(function (e) {
      if (sessionEnded(e)) return;
      if (seq !== state.statusSeq) return; // a newer load answers
      if (pollers.status.quiet(e, bg)) return; // no answer during a background refresh: the cards stay, retried quietly
      showStatusError('Status refresh failed: ' + e.message);
    });
  }

  function isPaused() { return $('pause').checked; }

  function syncPause(src) {
    var v = src.checked;
    $('pause').checked = v;
    $('status-pause').checked = v;
  }

  // /dashboard/status[/...] and /dashboard/hosts[/...] are pages of their own; everything else is the requests view.
  function applyView() {
    var route = currentRoute();
    var v = route.view;
    var changed = v !== state.view;
    if (changed && state.expandedId) closeDetails(true); // open details belong to the view they were opened in; a deep link reopens them
    if (changed && state.view === 'hosts' && window.EdrInventory) window.EdrInventory.close(); // the host panel overlays every view
    state.view = v;
    $('main-view').hidden = v !== 'requests';
    $('status-page').hidden = v !== 'status';
    $('hosts-page').hidden = v !== 'hosts';
    if ($('tags-page')) $('tags-page').hidden = v !== 'tags';
    if ($('quarantine-page')) $('quarantine-page').hidden = v !== 'quarantine';
    if (changed && v !== 'quarantine' && window.EdrQuarantine) window.EdrQuarantine.hide();
    if ($('activity-page')) $('activity-page').hidden = v !== 'activity';
    if (changed && v !== 'activity' && window.EdrActivity) window.EdrActivity.hide();
    if ($('rules-page')) $('rules-page').hidden = v !== 'rules';
    if (changed && v !== 'rules' && window.EdrRules) window.EdrRules.hide();
    if ($('actions-page')) $('actions-page').hidden = v !== 'actions';
    if (changed && v !== 'actions' && window.EdrActions) window.EdrActions.hide();
    if ($('tasks-page')) $('tasks-page').hidden = v !== 'tasks';
    if (changed && v !== 'tasks' && window.EdrTasks) window.EdrTasks.hide();
    document.title = v === 'status' ? 'Status · BitDefender Helper tool' : v === 'hosts' ? 'Hosts · BitDefender Helper tool' : v === 'tags' ? 'Tags · BitDefender Helper tool'
      : v === 'quarantine' ? 'Quarantine · BitDefender Helper tool' : v === 'activity' ? 'Console activity · BitDefender Helper tool'
      : v === 'rules' ? 'Rules · BitDefender Helper tool' : v === 'actions' ? 'Assistant actions · BitDefender Helper tool' : v === 'tasks' ? 'Console tasks · BitDefender Helper tool' : 'BitDefender Helper tool';
    if (v === 'status') loadStatus();
    else if (v === 'quarantine') {
      if (window.EdrQuarantine) window.EdrQuarantine.route(route);
      else console.error('[route] Quarantine view requested but quarantine.js is not loaded');
    }
    else if (v === 'rules') {
      if (window.EdrRules) window.EdrRules.route();
      else console.error('[route] Rules view requested but rules.js is not loaded');
    }
    else if (v === 'actions') {
      if (window.EdrActions) window.EdrActions.route();
      else console.error('[route] Assistant actions view requested but actions.js is not loaded');
    }
    else if (v === 'tasks') {
      if (window.EdrTasks) window.EdrTasks.route();
      else console.error('[route] Console tasks view requested but tasks.js is not loaded');
    }
    else if (v === 'activity') {
      if (window.EdrActivity) window.EdrActivity.route();
      else console.error('[route] Console activity view requested but activity.js is not loaded');
    }
    else if (v === 'tags') {
      if (window.EdrTags) window.EdrTags.show();
      else console.error('[route] Tags view requested but tags.js is not loaded');
    }
    else if (v === 'hosts') {
      if (window.EdrInventory) {
        window.EdrInventory.show();
        if (route.host) window.EdrInventory.open(route.host);
        else window.EdrInventory.close();
      } else {
        console.error('[route] Hosts view requested but inventory.js is not loaded');
      }
    }
    else if (changed) refresh();
    return changed;
  }

  // ---------- tabs & refresh ----------
  function setTab(tab) {
    state.tab = tab;
    syncAuditPath(tab);
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
      t.classList.toggle('active', t.getAttribute('data-tab') === tab);
    });
    $('requests-view').hidden = tab === 'audit';
    $('requests-table').classList.toggle('scope-mine', tab !== 'all'); // Mine: every row is the viewer's, no Requester column
    $('audit-view').hidden = tab !== 'audit';
    state.page = 1;
    refresh();
  }

  // The navbar's admin "Audit" link is /dashboard/audit; keep the path and the
  // active tab in step so the link highlights and the URL is bookmarkable (replaceState: a tab is not a view).
  function syncAuditPath(tab) {
    var isAudit = currentRoute().audit === true;
    if (tab === 'audit' && !isAudit) setPath(BASE + 'audit');
    else if (tab !== 'audit' && isAudit) setPath(BASE);
  }

  /** The URL changed (popstate: Back/Forward, or navigate()): bring the UI in line with it. */
  function onRouteChange() {
    if (!state.me) return;
    convertLegacyStatusPath();
    var route = currentRoute();
    if (route.view !== 'requests' || state.view !== 'requests') applyView();
    if (route.view === 'requests') {
      var want = route.audit && state.me.isAdmin ? 'audit' : (state.tab === 'audit' ? 'mine' : state.tab);
      if (want !== state.tab) setTab(want);
    }
    if (!route.request && state.expandedId && route.view === state.view) closeDetails(true); // back on the plain view
    if (openDeepLink()) refresh();
  }

  var refreshSeq = 0;

  /** bg: the background refresh's token (refresh.js); absent for a user action, whose failure is shown. */
  function refresh(bg) {
    var seq = ++refreshSeq; // an older answer (a slow background refresh) never overwrites a newer one
    var p = state.tab === 'audit' ? loadAudit() : loadRequests(bg, seq);
    return p.then(function () {
      if (seq !== refreshSeq) return;
      showGlobalError('');
      if (pollers.requests) pollers.requests.ok();
      $('last-refresh').textContent = 'Updated ' + new Date().toLocaleTimeString();
    }).catch(function (e) {
      if (sessionEnded(e)) return;
      if (seq !== refreshSeq) return;
      if (pollers.requests && pollers.requests.quiet(e, bg)) return; // no answer in the background: the list stays, retried quietly
      showGlobalError(e.status === 401 || e.status === 403 ? 'Access denied: ' + e.message : 'Refresh failed: ' + e.message);
    });
  }

  /**
   * The background refreshes of this script (refresh.js: no request while hidden or signed out, a quiet
   * retry with backoff when there is no answer, the error only after a long outage, at once when shown again).
   */
  var pollers = { requests: null, remoteShell: null, status: { ok: function () {}, quiet: function () { return false; } } };
  function schedule() {
    var R = window.EdrRefresh;
    if (!R || pollers.requests) return;
    pollers.requests = R.poller({
      name: 'requests', intervalMs: REFRESH_MS, api: API + 'requests',
      enabled: function () { return state.view === 'requests' && !isPaused(); },
      run: function (bg) { return refresh(bg); },
      hint: function () { return $('last-refresh'); },
      showError: showGlobalError
    });
    pollers.status = R.poller({
      name: 'status', intervalMs: STATUS_REFRESH_MS, api: API + 'status',
      enabled: function () { return state.view === 'status' && !isPaused(); },
      run: function (bg) { return loadStatus(bg); },
      hint: function () { return $('status-refresh'); },
      showError: showStatusError
    });
    pollers.remoteShell = R.poller({
      name: 'remote shell notice', intervalMs: 60000,
      enabled: function () { return state.view === 'requests'; },
      run: function (bg) { return loadRemoteShell(bg); }
    });
  }

  function debounce(fn, ms) {
    var t = null;
    return function () { clearTimeout(t); t = setTimeout(fn, ms); };
  }

  /** Earlier builds routed by hash (/dashboard/#requests/<id>, still in mails already sent): move to the path. */
  function convertLegacyHash() {
    var p = legacyHashPath(window.location.hash);
    var at = window.location.pathname;
    if (!p || (at !== BASE && at !== BASE.slice(0, -1))) return false; // old links all point at /dashboard/#...
    history.replaceState(null, '', p + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
    return true;
  }

  function init() {
    convertLegacyHash();
    convertLegacyStatusPath();
    $('host-search').addEventListener('input', onHostInput);
    $('host-search').addEventListener('keydown', function (e) {
      if (e.key === 'Escape') $('host-results').hidden = true;
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault(); // Enter picks the exact match instead of submitting the form
        resolveTypedHost().then(function (ok) {
          if (!ok && !state.selectedHost) setFieldError('hostId', 'Select a host from the search results.');
        });
      }
    });
    $('host-search').addEventListener('blur', function () { resolveTypedHost(true); });
    // Back in the box with text in it: show the suggestions again (fresh lookup if they are stale).
    var hostRefocusQuiet = false; // Escape in the list returns the focus to the box without reopening it
    $('host-search').addEventListener('focus', function () {
      var q = $('host-search').value.trim();
      if (hostRefocusQuiet) { hostRefocusQuiet = false; return; }
      if (state.selectedHost || q.length < 2) return;
      if (lastHostResults.q === q) renderHostResults(lastHostResults.hosts, lastHostResults.hosts.length ? null : 'No matching hosts');
      else onHostInput();
    });
    // The focus left the box and the suggestions (Tab, Shift+Tab): close the list. A press on a
    // suggestion does not move the focus (mousedown below), so its click still lands.
    document.querySelector('.host-picker').addEventListener('focusout', function (e) {
      var picker = e.currentTarget;
      if (!e.relatedTarget || !picker.contains(e.relatedTarget)) $('host-results').hidden = true;
    });
    $('host-results').addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      $('host-results').hidden = true;
      if (!state.selectedHost) { hostRefocusQuiet = true; $('host-search').focus(); hostRefocusQuiet = false; }
    });
    // A press on a suggestion keeps the focus in the box: no blur match before the click picks it.
    $('host-results').addEventListener('mousedown', function (e) { e.preventDefault(); });
    document.addEventListener('click', function (e) {
      if (!e.target.closest || !e.target.closest('.host-picker')) $('host-results').hidden = true;
    });
    document.querySelector('.chip-clear').addEventListener('click', clearHost);
    Array.prototype.forEach.call(document.querySelectorAll('.hint'), function (b) {
      b.addEventListener('click', function () {
        var input = $('file-path');
        input.value = b.getAttribute('data-hint');
        autoGrow(input);
        input.focus();
        var i = input.value.indexOf('<user>');
        if (i >= 0) input.setSelectionRange(i, i + 6);
      });
    });
    $('request-form').addEventListener('submit', onSubmit);
    loadRemoteShell();
    var pathInput = $('file-path');
    pathInput.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.isComposing) return;
      e.preventDefault(); // Enter (and Shift+Enter) never insert a newline: submit instead
      if (!e.shiftKey && !$('submit').disabled) $('request-form').requestSubmit();
    });
    pathInput.addEventListener('input', function () {
      if (/[\r\n]/.test(pathInput.value)) {
        var at = pathInput.selectionStart;
        var before = pathInput.value.slice(0, at).replace(/[\r\n]+/g, '');
        pathInput.value = pathInput.value.replace(/[\r\n]+/g, '');
        pathInput.setSelectionRange(before.length, before.length);
      }
      autoGrow(pathInput);
    });
    autoGrow(pathInput);
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
      t.addEventListener('click', function () { setTab(t.getAttribute('data-tab')); });
    });
    $('status-filter').addEventListener('change', function () { state.page = 1; refresh(); });
    $('search').addEventListener('input', debounce(function () { state.page = 1; refresh(); }, 300));
    $('req-prev').addEventListener('click', function () { if (state.page > 1) { state.page--; refresh(); } });
    $('req-next').addEventListener('click', function () { state.page++; refresh(); });
    $('audit-prev').addEventListener('click', function () { if (state.auditPage > 1) { state.auditPage--; refresh(); } });
    $('audit-next').addEventListener('click', function () { state.auditPage++; refresh(); });
    window.addEventListener('resize', debounce(function () { fitPaths(document); }, 150));
    if (document.fonts && document.fonts.addEventListener) document.fonts.addEventListener('loadingdone', function () { fitPaths(document); }); // the mono web font changes the glyph width
    window.addEventListener('popstate', function (e) {
      window.dispatchEvent(new window.Event('edr:navchange'));
      onRouteChange();
      restoreScroll(e.state);
    });
    document.addEventListener('click', onLinkClick);
    // Signed in again (session.js): catch up at once instead of waiting for the next polling tick
    window.addEventListener('edr:session', function (e) {
      if (!e.detail || !e.detail.signedIn || !state.me) return;
      reloadView();
      if (state.expandedId) loadDetails(state.expandedId);
      if (state.view === 'requests') loadRemoteShell();
    });
    // An old-style hash link pasted into an open page (same document: no reload, only hashchange)
    window.addEventListener('hashchange', function () { if (convertLegacyHash()) onRouteChange(); });

    $('pause').addEventListener('change', function () { syncPause($('pause')); });
    $('status-pause').addEventListener('change', function () { syncPause($('status-pause')); });

    Promise.all([loadMe(), scriptsReady]).then(function () {
      var route = currentRoute();
      if (route.view !== 'requests') applyView();
      else if (route.audit && state.me.isAdmin) setTab('audit');
      else { syncAuditPath('mine'); refresh(); }
      openDeepLink();
      schedule();
    }).catch(function (e) {
      showGlobalError(e.status === 401 ? 'Not signed in. Open this page through the SSO proxy.' :
        e.status === 403 ? 'Access denied: ' + e.message : 'Could not load the dashboard: ' + e.message);
    });
  }

  // Shared with inventory.js (Hosts page): helpers and "Request file from this host".
  window.EdrDashboard = {
    el: el, clear: clear, dot: dot, fmtDate: fmtDate, relTime: relTime, field: field, inventoryApi: inventoryApi,
    hostFromIndex: hostFromIndex,
    // quarantine.js (Quarantine tab)
    api: api, navigate: navigate, fmtSize: fmtSize, pathSplit: pathSplit, fitPaths: fitPaths, pathBlock: pathBlock,
    hostLink: hostLink, badge: badge, truncate: truncate, downloadBtn: downloadBtn, dlNote: dlNote, copyText: copyText, setPages: setPages, showGlobalError: showGlobalError,
    /** Back to the request form with host `h` picked; `search` = the query to keep (Hosts drops its own list state). */
    requestFrom: function (h, search) {
      history.pushState(null, '', BASE + (typeof search === 'string' ? search : window.location.search));
      applyView();
      window.dispatchEvent(new window.Event('edr:navchange'));
      selectHost(h);
    }
  };

  // The deferred scripts after this one (inventory.js for /dashboard/hosts/<ref>) may not have run yet
  // when /dashboard/api/me answers: the first routing waits for them (DOMContentLoaded follows every
  // deferred script; 'load' covers a page where it has already fired).
  var scriptsReady = new Promise(function (resolve) {
    if (document.readyState === 'complete') { resolve(); return; }
    document.addEventListener('DOMContentLoaded', function () { resolve(); });
    window.addEventListener('load', function () { resolve(); });
  });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
