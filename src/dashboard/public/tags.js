/* global document, window, history, console, URLSearchParams */
/* Tags page (/dashboard/tags): the GravityZone tags of the local hostname index (GET /api/inventory/tags) with their
 * host counts. app.js owns routing and its helpers (window.EdrDashboard); all text goes in via textContent. Every
 * view setting (search, type, usage, sort) lives in the query string, so a reload or a shared link shows the same
 * table: typing / toggling replaces the history entry. A tag opens the Hosts list filtered by it (/dashboard/hosts?tag=<id>). */
(function () {
  'use strict';

  // ---------- URL state (pure functions; tests/dashboard/tags-page.test.ts evaluates this block) ----------
  var TAG_SORT_KEYS = ['name', 'type', 'description', 'hosts', 'online', 'modified'];
  /** First click on a header: the biggest counts / newest change first, text A→Z. */
  var TAG_FIRST_DIR = { hosts: 'desc', online: 'desc', modified: 'desc' };
  var TAG_TYPES = { custom: 0, automatic: 1 };
  var TAG_USE = ['used', 'unused'];
  var TAGS_PARAMS = ['q', 'type', 'use', 'sort', 'dir'];

  function emptyTagsView() { return { q: '', type: '', use: '', sort: '', dir: '' }; }

  function parseTagsQuery(search) {
    var p = new URLSearchParams(search || '');
    var v = emptyTagsView();
    v.q = String(p.get('q') || '').trim().slice(0, 256);
    var type = String(p.get('type') || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(TAG_TYPES, type)) v.type = type;
    var use = String(p.get('use') || '').toLowerCase();
    if (TAG_USE.indexOf(use) >= 0) v.use = use;
    var sort = String(p.get('sort') || '').toLowerCase();
    if (TAG_SORT_KEYS.indexOf(sort) >= 0) {
      v.sort = sort;
      v.dir = String(p.get('dir') || '').toLowerCase() === 'desc' ? 'desc' : 'asc';
    }
    return v;
  }

  /** View → '?q=fin&type=custom&sort=hosts&dir=desc' (defaults left out; foreign parameters kept after the view's own). */
  function tagsQueryString(v, base) {
    var p = new URLSearchParams(base || '');
    TAGS_PARAMS.forEach(function (k) { p.delete(k); });
    var out = new URLSearchParams();
    if (v.q) out.append('q', v.q);
    if (v.type) out.append('type', v.type);
    if (v.use) out.append('use', v.use);
    if (v.sort) { out.append('sort', v.sort); out.append('dir', v.dir === 'desc' ? 'desc' : 'asc'); }
    p.forEach(function (val, k) { out.append(k, val); });
    var s = out.toString();
    return s ? '?' + s : '';
  }

  /** The order on screen: the explicit sort, else most used first. */
  function effectiveTagSort(v) {
    return v.sort ? { key: v.sort, dir: v.dir === 'desc' ? 'desc' : 'asc' } : { key: 'hosts', dir: 'desc' };
  }

  function nextTagSort(v, key) {
    var cur = effectiveTagSort(v);
    if (cur.key === key) return { sort: key, dir: cur.dir === 'asc' ? 'desc' : 'asc' };
    return { sort: key, dir: TAG_FIRST_DIR[key] || 'asc' };
  }

  /** Tags of the answer that the view shows, in its order (ties by name, then id). */
  function visibleTags(list, v) {
    var q = (v.q || '').toLowerCase();
    var out = (list || []).filter(function (t) {
      if (q && String(t.name || '').toLowerCase().indexOf(q) < 0 && String(t.description || '').toLowerCase().indexOf(q) < 0) return false;
      if (v.type && t.type !== TAG_TYPES[v.type]) return false;
      if (v.use === 'used' && !(t.hosts > 0)) return false;
      if (v.use === 'unused' && t.hosts > 0) return false;
      return true;
    });
    var s = effectiveTagSort(v);
    var sign = s.dir === 'desc' ? -1 : 1;
    var val = function (t) {
      switch (s.key) {
        case 'type': return t.type === null || t.type === undefined ? null : t.type;
        case 'description': return t.description ? String(t.description).toLowerCase() : null;
        case 'hosts': return t.hosts || 0;
        case 'online': return t.online || 0;
        case 'modified': return t.lastModified || null;
        default: return String(t.name || '').toLowerCase();
      }
    };
    return out.sort(function (a, b) {
      var x = val(a), y = val(b);
      if (x === null && y !== null) return 1; // no value last, both directions
      if (y === null && x !== null) return -1;
      if (x !== null && y !== null && x !== y) return (x < y ? -1 : 1) * sign;
      var na = String(a.name || '').toLowerCase(), nb = String(b.name || '').toLowerCase();
      return na < nb ? -1 : na > nb ? 1 : (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    });
  }

  /** The Tags page's sub-view from the path: the tag list, the operations list, one operation, or the pasted host list. */
  function tagsRoute(pathname) {
    var m = /^\/dashboard\/tags\/operations(?:\/([0-9a-f-]{36}))?\/?$/.exec(pathname || '');
    if (m) return m[1] ? { page: 'op', id: m[1] } : { page: 'ops', id: null };
    if (/^\/dashboard\/tags\/host-list\/?$/.test(pathname || '')) return { page: 'paste', id: null };
    return { page: 'list', id: null };
  }

  /** The Hosts list of one tag (or of the hosts without tags). */
  function hostsLink(tagId) {
    return '/dashboard/hosts?' + (tagId ? 'tag=' + encodeURIComponent(tagId) : 'untagged=1');
  }
  // ---------- end URL state ----------

  /** write: the write status (GET /dashboard/api/tags/write-status) when the viewer may change tags, else null. */
  var state = { view: emptyTagsView(), data: null, seq: 0, built: false, write: null };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }

  /** Console wall time ("2026-03-02T09:15:00", no offset) as "2026-03-02 09:15". */
  function consoleTime(s) { return s ? String(s).replace('T', ' ').slice(0, 16) : ''; }

  function writeUrl() {
    var url = window.location.pathname + tagsQueryString(state.view, window.location.search);
    if (url === window.location.pathname + window.location.search) return;
    try { history.replaceState(history.state, '', url); } catch (e) { console.error('[tags] could not put the view in the URL:', e); return; }
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function apply(changes) {
    Object.keys(changes).forEach(function (k) { state.view[k] = changes[k]; });
    writeUrl();
    render();
  }

  function build() {
    if (state.built) return;
    state.built = true;
    var d = D();
    var el = d.el;
    var page = el('div', { id: 'tags-main' });
    $('tags-page').appendChild(page);
    $('tags-page').appendChild(el('div', { id: 'tags-ops', hidden: true }));
    $('tags-page').appendChild(el('div', { id: 'tags-paste', hidden: true }));
    var sortTh = function (key, label, cls) {
      return el('th', { className: cls || '', 'data-sort': key, 'data-label': label }, [
        el('button', { type: 'button', className: 'sort-btn', onclick: function () { var s = nextTagSort(state.view, key); apply({ sort: s.sort, dir: s.dir }); } },
          [el('span', { text: label }), el('i', { className: 'lu sort-ind lu-chevrons-up-down', 'aria-hidden': 'true' })])
      ]);
    };
    page.appendChild(el('div', { className: 'd-flex align-items-center mb-3' }, [
      el('h2', { className: 'h5 mb-0' }, [el('i', { className: 'lu lu-tags me-2', 'aria-hidden': 'true' }), 'Tags']),
      el('span', { id: 'tags-index', className: 'small text-muted ms-3' }),
      el('span', { id: 'tags-admin', className: 'tags-admin ms-auto', hidden: true })
    ]));
    page.appendChild(el('div', { id: 'tags-error', className: 'alert alert-danger py-2', role: 'alert', hidden: true }));
    page.appendChild(el('div', { id: 'tags-tiles', className: 'tags-tiles mb-3' }));
    page.appendChild(el('div', { className: 'card' }, [el('div', { className: 'card-body' }, [
      el('form', { id: 'tags-filters', className: 'tags-toolbar', role: 'search', 'aria-label': 'Filter tags', onsubmit: function (e) { e.preventDefault(); } }, [
        el('input', { id: 'tags-q', className: 'form-control form-control-sm tags-q', type: 'search', placeholder: 'Search tag name or description', spellcheck: 'false', 'aria-label': 'Search tags',
          oninput: function (e) { apply({ q: e.target.value.trim().slice(0, 256) }); } }),
        el('select', { id: 'tags-type', className: 'form-select form-select-sm w-auto', 'aria-label': 'Tag type', onchange: function (e) { apply({ type: e.target.value }); } }, [
          el('option', { value: '', text: 'All types' }), el('option', { value: 'custom', text: 'Custom' }), el('option', { value: 'automatic', text: 'Automatic' })
        ]),
        el('select', { id: 'tags-use', className: 'form-select form-select-sm w-auto', 'aria-label': 'Tag usage', onchange: function (e) { apply({ use: e.target.value }); } }, [
          el('option', { value: '', text: 'Used and unused' }), el('option', { value: 'used', text: 'On at least one host' }), el('option', { value: 'unused', text: 'On no host' })
        ]),
        el('span', { id: 'tags-count', className: 'tags-count' })
      ]),
      el('div', { className: 'table-responsive' }, [el('table', { id: 'tags-table', className: 'table table-hover table-sm edr-table tags-table mb-0' }, [
        el('thead', null, [el('tr', null, [
          sortTh('name', 'Name', 'col-name'), sortTh('type', 'Type', 'col-type'), sortTh('description', 'Description', 'col-desc'),
          sortTh('hosts', 'Hosts', 'col-hosts'), sortTh('online', 'Online now', 'col-online'), sortTh('modified', 'Last modified', 'col-mod'),
          el('th', { className: 'col-actions', hidden: true }, [el('span', { className: 'visually-hidden', text: 'Actions' })])
        ])]),
        el('tbody', { id: 'tags-body' })
      ])]),
      el('div', { id: 'tags-empty', className: 'edr-empty', hidden: true }),
      el('div', { id: 'tags-unknown', className: 'tags-unknown mt-4', hidden: true })
    ])]));
  }

  function writeControls() {
    $('tags-q').value = state.view.q;
    $('tags-type').value = state.view.type;
    $('tags-use').value = state.view.use;
  }

  function showError(msg) {
    var b = $('tags-error');
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  function load() {
    var seq = ++state.seq;
    return D().inventoryApi('tags').then(function (resp) {
      if (seq !== state.seq) return;
      showError('');
      state.data = resp || {};
      render();
    }).catch(function (e) {
      if (seq !== state.seq || sessionEnded(e)) return;
      console.error('[tags] could not load tags:', e);
      showError('Could not load tags: ' + e.message);
    });
  }

  /** A summary tile; `href` makes the whole tile a link (handled in place by app.js). */
  function tile(icon, label, value, sub, href, meter) {
    var el = D().el;
    var body = [
      el('div', { className: 'tags-tile-label' }, [el('i', { className: 'lu ' + icon + ' me-1', 'aria-hidden': 'true' }), label]),
      el('div', { className: 'tags-tile-value', text: value }),
      sub ? el('div', { className: 'tags-tile-sub', text: sub }) : null,
      meter || null
    ];
    return href ? el('a', { className: 'tags-tile tags-tile-link', href: href }, body) : el('div', { className: 'tags-tile' }, body);
  }

  function meter(fraction, label) {
    var el = D().el;
    var pct = Math.max(0, Math.min(1, fraction || 0)) * 100;
    var bar = el('span', { className: 'tags-meter-fill' + (pct >= 90 ? ' is-high' : '') });
    bar.setAttribute('data-pct', String(Math.round(pct)));
    var m = el('span', { className: 'tags-meter', role: 'img', 'aria-label': label }, [bar]);
    bar.style.setProperty('--pct', pct.toFixed(1) + '%');
    return m;
  }

  function renderTiles(data) {
    var d = D();
    var wrap = $('tags-tiles');
    d.clear(wrap);
    var s = data.summary || {};
    var max = data.limits && typeof data.limits.maxAllowed === 'number' ? data.limits.maxAllowed : null;
    var n = s.catalogue || 0;
    wrap.appendChild(tile('lu-tags', 'Tags in use', max !== null ? fmtN(n) + ' of ' + fmtN(max) : fmtN(n),
      (max !== null ? 'the company limit counts custom and automatic tags · ' : '') + fmtN((s.byType || {})[0] || 0) + ' custom, ' + fmtN((s.byType || {})[1] || 0) + ' automatic',
      null, max ? meter(n / max, fmtN(n) + ' of ' + fmtN(max) + ' allowed tags') : null));
    var total = s.hostsTotal || 0;
    wrap.appendChild(tile('lu-monitor', 'Hosts without tags', fmtN(s.hostsUntagged || 0),
      total ? Math.round(((s.hostsUntagged || 0) / total) * 100) + ' % of ' + fmtN(total) + ' hosts · open the list' : 'no hosts indexed yet', hostsLink(null)));
    wrap.appendChild(tile('lu-tag', 'Tags on no host', fmtN(s.tagsUnused || 0), (s.tagsUnused || 0) ? 'show them' : 'every tag is in use',
      (s.tagsUnused || 0) ? '/dashboard/tags' + tagsQueryString({ q: '', type: '', use: 'unused', sort: 'name', dir: 'asc' }) : null));
    if (s.unknownIds) wrap.appendChild(tile('lu-circle-help', 'Tag ids not in the catalogue', fmtN(s.unknownIds), 'on hosts; listed below the table'));
  }

  function renderSortHeaders() {
    var cur = effectiveTagSort(state.view);
    Array.prototype.forEach.call(document.querySelectorAll('#tags-table thead th[data-sort]'), function (th) {
      var key = th.getAttribute('data-sort');
      var active = cur.key === key;
      if (active) th.setAttribute('aria-sort', cur.dir === 'asc' ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
      th.classList.toggle('sorted', active);
      var icon = th.querySelector('.sort-ind');
      if (icon) icon.className = 'lu sort-ind ' + (active ? (cur.dir === 'asc' ? 'lu-arrow-up' : 'lu-arrow-down') : 'lu-chevrons-up-down');
      var btn = th.querySelector('.sort-btn');
      var label = th.getAttribute('data-label');
      if (btn) btn.title = active ? 'Sorted by ' + label + (cur.dir === 'asc' ? ', ascending' : ', descending') + ': click to reverse' : 'Sort by ' + label;
    });
  }

  function render() {
    if (!state.data) { renderSortHeaders(); return; }
    var d = D();
    var el = d.el;
    var data = state.data;
    renderTiles(data);
    renderSortHeaders();
    var all = data.data || [];
    var rows = visibleTags(all, state.view);
    var maxHosts = all.reduce(function (m, t) { return Math.max(m, t.hosts || 0); }, 0);
    var body = $('tags-body');
    d.clear(body);
    rows.forEach(function (t) {
      var href = hostsLink(t.id);
      var go = function () { d.navigate(href); };
      var tr = el('tr', {
        tabindex: '0', 'aria-label': t.name + ': ' + fmtN(t.hosts) + ' hosts, open them in Hosts',
        onclick: function (e) { if (e.target.closest && e.target.closest('a')) return; go(); },
        onkeydown: function (e) { if (e.target === tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); go(); } }
      }, [
        el('td', { className: 'col-name' }, [el('a', { href: href, className: 'tag-chip tag-link' + (t.type === 1 ? ' tag-auto' : ''), text: t.name, title: 'Hosts with ' + t.name })]),
        el('td', { className: 'col-type', text: t.typeLabel || '', title: t.type === 1 ? 'Assigned by the console\'s tag rules (name, IP, OS, endpoint type)' : t.type === 0 ? 'Assigned by hand on the console' : '' }),
        el('td', { className: 'col-desc' }, [el('span', { className: 'cell-trunc', text: t.description || '', title: t.description || '' })]),
        el('td', { className: 'col-hosts' }, [el('span', { className: 'tags-usage' }, [
          el('span', { className: 'tags-usage-n', text: fmtN(t.hosts) }),
          usageBar(maxHosts ? (t.hosts || 0) / maxHosts : 0, t)
        ])]),
        el('td', { className: 'col-online', text: t.hosts ? fmtN(t.online) : '—', title: t.hosts ? fmtN(t.offline) + ' offline, ' + fmtN(t.hosts - t.online - t.offline) + ' unknown (as of the last sweep)' : '' }),
        el('td', { className: 'col-mod date', text: consoleTime(t.lastModified), title: t.created ? 'Created ' + consoleTime(t.created) + ' (console time)' : '' }),
        state.write ? el('td', { className: 'col-actions' }, [rowActions(t)]) : null
      ]);
      body.appendChild(tr);
    });
    var empty = $('tags-empty');
    empty.hidden = rows.length > 0;
    empty.textContent = all.length === 0
      ? (data.index && data.index.tagsEnabled === false ? 'This index source carries no tags (the Public API lists none).' : 'No tags in the catalogue yet. It is read after the next sweep.')
      : 'No tags match these filters.';
    $('tags-table').classList.toggle('is-empty', rows.length === 0);
    $('tags-count').textContent = rows.length === all.length ? fmtN(all.length) + (all.length === 1 ? ' tag' : ' tags') : fmtN(rows.length) + ' of ' + fmtN(all.length) + ' tags';
    renderUnknown(data.unknown || []);
    var idx = data.index || {};
    $('tags-index').textContent = (idx.lastSyncAt ? 'Host tags as of the sweep ' + d.relTime(idx.lastSyncAt) : 'Index not synced yet')
      + (idx.tagsRefreshedAt ? ' · catalogue read ' + d.relTime(idx.tagsRefreshedAt) : '') + (idx.stale ? ' (stale)' : '');
  }

  /**
   * Admin actions of one tag (only when tag changes are on): automatic tags are read-only; a custom tag can be added
   * to / removed from hosts (picked on the Hosts page), edited, and deleted while no host carries it.
   */
  function rowActions(t) {
    var d = D();
    var el = d.el;
    var stop = function (fn) { return function (e) { e.stopPropagation(); e.preventDefault(); fn(); }; };
    if (t.type !== 0) return el('span', { className: 'small text-muted', text: 'read-only', title: 'Automatic tags are assigned by the console\'s tag rules: they are never changed here' });
    var addHref = '/dashboard/hosts?edit=add:' + encodeURIComponent(t.id);
    var rmHref = '/dashboard/hosts?tag=' + encodeURIComponent(t.id) + '&edit=remove:' + encodeURIComponent(t.id);
    var link = function (href, icon, label, title) {
      return el('a', { href: href, className: 'btn btn-sm btn-link tags-act', title: title, 'aria-label': label + ': ' + t.name,
        onclick: function (e) { e.stopPropagation(); } }, [el('i', { className: 'lu ' + icon, 'aria-hidden': 'true' }), el('span', { className: 'tags-act-l', text: label })]);
    };
    var btn = function (icon, label, title, fn) {
      return el('button', { type: 'button', className: 'btn btn-sm btn-link tags-act', title: title, 'aria-label': label + ': ' + t.name, onclick: stop(fn) },
        [el('i', { className: 'lu ' + icon, 'aria-hidden': 'true' })]);
    };
    var reload = function () { load(); };
    return el('span', { className: 'tags-actions' }, [
      link(addHref, 'lu-plus', 'Add to hosts…', 'Pick hosts on the Hosts page, then Edit tags adds this tag'),
      link('/dashboard/tags/host-list?edit=add:' + encodeURIComponent(t.id), 'lu-clipboard-list', 'Add to a pasted list…', 'Paste host names, FQDNs or IPs; after the check the editor adds this tag'),
      t.hosts > 0 ? link(rmHref, 'lu-minus', 'Remove from hosts…', 'Opens the hosts carrying this tag; pick them, then Edit tags removes it') : null,
      btn('lu-pencil', 'Edit', 'Rename or change the description', function () { window.EdrTagEditor.editTag(t, reload); }),
      t.hosts === 0 ? btn('lu-trash-2', 'Delete', 'Delete this tag on the console (no host carries it)', function () { window.EdrTagEditor.deleteTag(t, reload); }) : null
    ]);
  }

  /** Operations link and the running operation in the header (admins with tag changes on). */
  function renderAdmin() {
    var d = D();
    var el = d.el;
    var box = $('tags-admin');
    d.clear(box);
    var w = state.write;
    box.hidden = !w;
    Array.prototype.forEach.call(document.querySelectorAll('#tags-table .col-actions'), function (c) { c.hidden = !w; });
    if (!w) return;
    if (w.running) {
      box.appendChild(el('a', { href: '/dashboard/tags/operations/' + w.running.id, className: 'badge badge-muted-info tags-running', title: 'A tag operation is in progress' },
        [el('i', { className: 'lu lu-loader me-1', 'aria-hidden': 'true' }), 'Operation ' + w.running.state]));
    }
    box.appendChild(el('a', { href: '/dashboard/tags/host-list', className: 'btn btn-sm btn-outline-secondary', id: 'tags-paste-link', title: 'Paste host names, FQDNs or IPs, check them against the host index, then add or remove tags on them' },
      [el('i', { className: 'lu lu-clipboard-list me-1', 'aria-hidden': 'true' }), 'Paste a host list']));
    box.appendChild(el('a', { href: '/dashboard/tags/operations', className: 'btn btn-sm btn-outline-secondary' }, [el('i', { className: 'lu lu-history me-1', 'aria-hidden': 'true' }), 'Operations']));
  }

  function loadWrite() {
    if (!window.EdrTagEditor) return Promise.resolve(null);
    return window.EdrTagEditor.status(true).then(function (s) {
      state.write = window.EdrTagEditor.canWrite(s) ? s : null;
      renderAdmin();
      if (state.data) render();
      return s;
    });
  }

  /** Usage bar: share of the most used tag's host count; the online part darker. */
  function usageBar(fraction, t) {
    var el = D().el;
    var bar = el('span', { className: 'tags-bar', 'aria-hidden': 'true' }, [el('span', { className: 'tags-bar-total' }, [el('span', { className: 'tags-bar-online' })])]);
    var total = bar.firstChild;
    total.style.setProperty('--w', (Math.max(0, Math.min(1, fraction)) * 100).toFixed(1) + '%');
    total.firstChild.style.setProperty('--w', (t.hosts ? (t.online / t.hosts) * 100 : 0).toFixed(1) + '%');
    return bar;
  }

  function renderUnknown(list) {
    var d = D();
    var el = d.el;
    var box = $('tags-unknown');
    d.clear(box);
    box.hidden = list.length === 0;
    if (!list.length) return;
    box.appendChild(el('h3', { className: 'h6 mb-1' }, [el('i', { className: 'lu lu-circle-help me-1', 'aria-hidden': 'true' }), 'Tag ids on hosts that the catalogue does not list']));
    box.appendChild(el('p', { className: 'small text-muted mb-2', text: 'Deleted on the console since the last sweep, or the catalogue was not read yet. The name is the one a host row carried.' }));
    var tb = el('tbody');
    list.forEach(function (t) {
      tb.appendChild(el('tr', null, [
        el('td', null, [el('a', { href: hostsLink(t.id), className: 'tag-chip tag-unknown tag-link', text: t.name || 'Unknown tag' })]),
        el('td', { className: 'font-mono small text-muted', text: t.id }),
        el('td', { text: fmtN(t.hosts) + (t.hosts === 1 ? ' host' : ' hosts') })
      ]));
    });
    box.appendChild(el('table', { className: 'table table-sm edr-table mb-0 tags-unknown-table' }, [
      el('thead', null, [el('tr', null, [el('th', { text: 'Name seen on hosts' }), el('th', { text: 'Tag id' }), el('th', { text: 'Hosts' })])]), tb
    ]));
  }

  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && state.built && /^\/dashboard\/tags\/?$/.test(window.location.pathname)) load();
  });

  window.EdrTags = {
    /** The Tags view is shown (first visit, reload, Back/Forward, a link): the view follows the URL. */
    show: function () {
      if (!D()) return;
      build();
      var route = tagsRoute(window.location.pathname);
      $('tags-main').hidden = route.page !== 'list';
      $('tags-ops').hidden = route.page !== 'ops' && route.page !== 'op';
      $('tags-paste').hidden = route.page !== 'paste';
      if (route.page !== 'paste' && window.EdrTagPaste) window.EdrTagPaste.hide();
      if (route.page === 'paste') {
        if (window.EdrTagOps) window.EdrTagOps.hide();
        if (window.EdrTagPaste) window.EdrTagPaste.show();
        else console.error('[tags] tags-paste.js is not loaded');
        return;
      }
      if (route.page !== 'list') {
        if (window.EdrTagOps) window.EdrTagOps.show(route);
        else console.error('[tags] tags-ops.js is not loaded');
        return;
      }
      if (window.EdrTagOps) window.EdrTagOps.hide();
      state.view = parseTagsQuery(window.location.search);
      writeControls();
      writeUrl(); // drop invalid values from a hand-edited or old link
      render();
      load();
      loadWrite();
    },
    route: tagsRoute
  };
})();
