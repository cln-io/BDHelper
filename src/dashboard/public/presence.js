/* global document, fetch, window, console */
/*
 * Host presence tracker UI (window.EdrPresence), used by app.js:
 *  - line(presence)        one-liner "Usually online Mon–Fri 08:00–18:00 · next likely today 08:00 (82 %)"
 *                          or "no pattern yet (n samples)" for request rows and host picker results
 *  - drawer(dl, hostId)    request details drawer: fetches GET /api/inventory/hosts/{id}/presence and
 *                          appends the one-liner, a 7-day mini bar (uptimeByDow) and the last online time
 * Plain DOM, no chart library; heights are set through the CSSOM (allowed by the dashboard CSP).
 */
(function () {
  'use strict';

  var DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  var WEEK = [1, 2, 3, 4, 5, 6, 0];

  function el(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function icon(name) {
    var i = el('i', 'lu ' + name);
    i.setAttribute('aria-hidden', 'true');
    return i;
  }

  /** {dayKey, hm} of an instant in the bucket zone (the server's PRESENCE_TIMEZONE), or the browser zone. */
  function parts(d, tz) {
    var opts = { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short', hourCycle: 'h23' };
    if (tz) opts.timeZone = tz;
    var f;
    try { f = new Intl.DateTimeFormat('en-GB', opts); } catch { delete opts.timeZone; f = new Intl.DateTimeFormat('en-GB', opts); }
    var o = {};
    f.formatToParts(d).forEach(function (p) { o[p.type] = p.value; });
    return { dayKey: o.year + '-' + o.month + '-' + o.day, hm: o.hour + ':' + o.minute, weekday: o.weekday };
  }

  /** "now", "today 08:00", "tomorrow 08:00", "Wed 08:00" or a date for later. */
  function when(iso, tz, now) {
    var t = new Date(iso);
    if (isNaN(t.getTime())) return null;
    now = now || new Date();
    if (t.getTime() - now.getTime() < 5 * 60000) return 'now';
    var a = parts(t, tz);
    // Calendar days between the two local dates (DST-safe: compares the dates, not 24 h steps)
    var days = Math.round((Date.parse(a.dayKey + 'T00:00:00Z') - Date.parse(parts(now, tz).dayKey + 'T00:00:00Z')) / 86400000);
    if (days === 0) return 'today ' + a.hm;
    if (days === 1) return 'tomorrow ' + a.hm;
    if (days < 7) return a.weekday + ' ' + a.hm;
    return a.dayKey + ' ' + a.hm;
  }

  /** Date + time in the bucket zone (same zone as the label and the ETA). */
  function fmt(iso, tz) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    var p = parts(d, tz);
    return p.dayKey + ' ' + p.hm;
  }

  /** The one-liner text (null when there is no presence data at all). */
  function text(p, now) {
    if (!p) return null;
    var out = p.typicalLabel ? 'Usually online ' + p.typicalLabel : 'no pattern yet (' + (p.samples || 0) + ' sample' + (p.samples === 1 ? '' : 's') + ')';
    var n = p.nextLikelyOnline;
    if (n && n.at && n.basis !== 'none') {
      var w = when(n.at, p.timeZone, now);
      if (w) out += ' · next likely ' + w + ' (' + Math.round((n.confidence || 0) * 100) + ' %)';
    }
    return out;
  }

  var POOL = { workdays: 'working-day', weekend: 'weekend' };

  /** Where the label and the ETA come from, for the tooltip (empty when both rest on the host's own weekday-hour samples). */
  function basisNotes(p) {
    var out = [];
    if (p.typicalBasis === 'pooled' || p.typicalBasis === 'mixed') out.push('usual hours ' + (p.typicalBasis === 'mixed' ? 'partly ' : '') + 'from the working-day / weekend pattern (still learning each weekday)');
    var n = p.nextLikelyOnline;
    if (n && n.basis === 'pooled') out.push('next likely based on the ' + (POOL[n.pool] || 'day-class') + ' pattern');
    else if (n && n.basis === 'transition') out.push('next likely based on recent online times');
    return out;
  }

  function line(p) {
    var t = text(p);
    if (!t) return null;
    var n = el('div', 'presence-line');
    n.appendChild(icon('lu-clock'));
    n.appendChild(el('span', null, t));
    var tip = basisNotes(p);
    if (p.lastOnlineAt) tip.unshift('Last seen online ' + fmt(p.lastOnlineAt, p.timeZone));
    if (p.timeZone) tip.push('hours in ' + p.timeZone);
    if (tip.length) n.title = tip.join(' · ');
    return n;
  }

  /** 7 bars Mon..Sun, height = online ratio of that weekday. */
  function bars(stats) {
    var wrap = el('div', 'presence-bars');
    wrap.setAttribute('role', 'img');
    var label = [];
    WEEK.forEach(function (d) {
      var ratio = (stats.uptimeByDow && stats.uptimeByDow[d]) || 0;
      var samples = (stats.samplesByDow && stats.samplesByDow[d]) || 0;
      var col = el('div', 'presence-bar' + (samples ? '' : ' empty'));
      var fill = el('div', 'presence-bar-fill');
      fill.style.height = Math.max(samples ? Math.round(ratio * 100) : 0, samples ? 4 : 0) + '%';
      col.appendChild(fill);
      col.appendChild(el('span', 'presence-bar-day', DAYS[d].charAt(0)));
      var tip = DAYS[d] + ': ' + (samples ? Math.round(ratio * 100) + ' % online (' + samples + ' samples)' : 'no samples');
      col.title = tip;
      label.push(tip);
      wrap.appendChild(col);
    });
    wrap.setAttribute('aria-label', 'Online by weekday. ' + label.join('; '));
    return wrap;
  }

  function fetchStats(id) {
    return fetch('/api/inventory/hosts/' + encodeURIComponent(id) + '/presence', {
      headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store'
    }).then(function (resp) {
      if (resp.status === 404) return null;
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      return resp.json();
    }).catch(function (e) {
      console.warn('[presence] GET /api/inventory/hosts/' + id + '/presence failed: ' + (e && e.message));
      throw e;
    });
  }

  /** Append a "Host presence" row to the drawer's <dl>; filled asynchronously. */
  function drawer(dl, id) {
    if (!dl || !id) return;
    dl.appendChild(el('dt', null, 'Host presence'));
    var dd = el('dd', 'presence-drawer');
    dd.appendChild(el('span', 'text-muted', 'Loading…'));
    dl.appendChild(dd);
    fetchStats(id).then(function (s) {
      while (dd.firstChild) dd.removeChild(dd.firstChild);
      if (!s || !s.samples) {
        dd.appendChild(el('span', 'text-muted', s ? 'no pattern yet (0 samples)' : 'not in the hostname index'));
        return;
      }
      var l = line(s);
      if (l) dd.appendChild(l);
      dd.appendChild(bars(s));
      var meta = [];
      if (s.onlineRatio !== null && s.onlineRatio !== undefined) meta.push('online ' + Math.round(s.onlineRatio * 100) + ' % of ' + s.samples + ' samples');
      if (s.lastOnlineAt) meta.push('last online ' + fmt(s.lastOnlineAt, s.timeZone));
      if (s.lastOfflineAt) meta.push('last offline ' + fmt(s.lastOfflineAt, s.timeZone));
      if (s.firstSeenAt) meta.push('tracked since ' + fmt(s.firstSeenAt, s.timeZone));
      if (s.timeZone) meta.push('hours in ' + s.timeZone);
      if (meta.length) dd.appendChild(el('div', 'presence-meta', meta.join(' · ')));
    }).catch(function () {
      while (dd.firstChild) dd.removeChild(dd.firstChild);
      dd.appendChild(el('span', 'text-muted', 'presence unavailable'));
    });
  }

  window.EdrPresence = { line: line, text: text, when: when, bars: bars, drawer: drawer };
})();
