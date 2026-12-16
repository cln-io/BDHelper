/* global document, window, setTimeout, clearTimeout, history, console, URLSearchParams */
/* Hosts page (/dashboard/hosts, /dashboard/hosts/<ref>): lists, sorts and filters the local hostname index
 * (GET /api/inventory/hosts, /api/inventory/hosts/:ref). app.js owns routing and exposes its helpers as
 * window.EdrDashboard; all text goes in via textContent. Every view setting (search, filters, sort, page)
 * lives in the query string, so a reload or a shared link shows the same list: typing / toggling replaces
 * the history entry, a page change pushes one; the host side panel keeps the query (/dashboard/hosts/<ref>?...). */
(function () {
  'use strict';

  // ---------- URL state (pure functions; tests/dashboard/hosts-url-state.test.ts evaluates this block) ----------
  var SORT_KEYS = ['name', 'fqdn', 'ip', 'os', 'group', 'user', 'online', 'last_seen', 'agent', 'remote'];
  /** Direction of the first click on a header: newest sync / online hosts first, everything else A→Z. */
  var FIRST_DIR = { last_seen: 'desc', online: 'desc' };
  var ENUMS = { state: ['online', 'offline', 'unknown'], os: ['windows', 'linux', 'mac', 'other'], details: ['ok', 'failed', 'pending'], remote: ['yes', 'no'] };
  var TEXT_KEYS = ['q', 'name', 'fqdn', 'ip', 'group', 'user'];
  /** Query keys this view owns (in URL order); anything else in the query string is left alone. */
  var HOSTS_PARAMS = ['q', 'name', 'fqdn', 'ip', 'state', 'os', 'seen_within', 'not_seen_for', 'details', 'group', 'user', 'agent', 'remote', 'tag', 'untagged', 'waiting', 'sort', 'dir', 'page', 'edit', 'bulk'];
  /** ?edit=add:<tag id> / remove:<tag id>: came from the Tags page to add / remove that tag (preset in the editor). */
  var EDIT_RE = /^(add|remove):([A-Za-z0-9_-]{1,64})$/;
  var FILTER_KEYS = ['q', 'name', 'fqdn', 'ip', 'state', 'os', 'seen_within', 'not_seen_for', 'details', 'group', 'user', 'agent', 'remote', 'tag', 'untagged', 'waiting'];
  /** Tag ids as the API accepts them; at most MAX_TAGS in one filter (hosts with ALL of them). */
  var TAG_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
  var MAX_TAGS = 20;
  var LABELS = {
    state: { online: 'Online', offline: 'Offline', unknown: 'State unknown' },
    os: { windows: 'Windows', linux: 'Linux', mac: 'macOS', other: 'Other OS' },
    details: { ok: 'Details fetched', failed: 'Details failed', pending: 'Details not fetched yet' },
    remote: { yes: 'Remote access: yes', no: 'Remote access: no' }
  };

  function emptyView() {
    return { q: '', name: '', fqdn: '', ip: '', state: '', os: '', seen_within: '', not_seen_for: '', details: '', group: '', user: '', agent: '', remote: '', tag: [], untagged: false, waiting: false, sort: '', dir: '', page: 1, edit: '', bulk: false };
  }

  /** '24h' / '7d' (1 h to 3650 d, as the API accepts) → normalised text, else ''. */
  function normDuration(v) {
    var m = /^([0-9]{1,6})([hd])$/.exec(String(v || '').trim().toLowerCase());
    if (!m) return '';
    var hours = Number(m[1]) * (m[2] === 'd' ? 24 : 1);
    return hours >= 1 && hours <= 3650 * 24 ? Number(m[1]) + m[2] : '';
  }

  /** Query string → view state; unknown or invalid values are dropped (the API would answer 400). */
  function parseHostsQuery(search) {
    var p = new URLSearchParams(search || '');
    var v = emptyView();
    TEXT_KEYS.concat(['agent']).forEach(function (k) { v[k] = String(p.get(k) || '').trim().slice(0, 256); });
    Object.keys(ENUMS).forEach(function (k) {
      var s = String(p.get(k) || '').toLowerCase();
      if (ENUMS[k].indexOf(s) >= 0) v[k] = s;
    });
    v.seen_within = normDuration(p.get('seen_within'));
    v.not_seen_for = normDuration(p.get('not_seen_for'));
    var w = String(p.get('waiting') || '').toLowerCase();
    v.waiting = w === '1' || w === 'true';
    p.getAll('tag').forEach(function (t) {
      t = String(t || '').trim();
      if (TAG_ID_RE.test(t) && v.tag.indexOf(t) < 0 && v.tag.length < MAX_TAGS) v.tag.push(t);
    });
    var un = String(p.get('untagged') || '').toLowerCase();
    v.untagged = v.tag.length === 0 && (un === '1' || un === 'true'); // with a tag filter it would match nothing
    var sort = String(p.get('sort') || '').toLowerCase();
    if (SORT_KEYS.indexOf(sort) >= 0) {
      v.sort = sort;
      v.dir = String(p.get('dir') || '').toLowerCase() === 'desc' ? 'desc' : 'asc';
    }
    var page = parseInt(p.get('page'), 10);
    v.page = page >= 1 && page <= 100000 ? page : 1;
    var edit = String(p.get('edit') || '');
    if (EDIT_RE.test(edit)) v.edit = edit;
    // ?bulk=1: the bulk mode (checkbox column + selection bar); the Tags page's ?edit= preset needs it too
    var bulk = String(p.get('bulk') || '').toLowerCase();
    v.bulk = bulk === '1' || bulk === 'true' || !!v.edit;
    return v;
  }

  /** View state → '?state=offline&sort=ip&dir=desc&page=2' (defaults left out; '' when nothing is set). */
  function hostsQueryString(v, base) {
    var p = new URLSearchParams(base || '');
    HOSTS_PARAMS.forEach(function (k) { p.delete(k); });
    var own = [];
    FILTER_KEYS.forEach(function (k) {
      if (k === 'waiting') { if (v.waiting) own.push(['waiting', '1']); }
      else if (k === 'untagged') { if (v.untagged) own.push(['untagged', '1']); }
      else if (k === 'tag') (v.tag || []).forEach(function (t) { own.push(['tag', t]); });
      else if (v[k]) own.push([k, v[k]]);
    });
    if (v.sort) { own.push(['sort', v.sort]); own.push(['dir', v.dir === 'desc' ? 'desc' : 'asc']); }
    if (v.page > 1) own.push(['page', String(v.page)]);
    if (v.edit) own.push(['edit', v.edit]);
    if (v.bulk && !v.edit) own.push(['bulk', '1']);
    var out = new URLSearchParams();
    own.forEach(function (kv) { out.append(kv[0], kv[1]); });
    p.forEach(function (val, k) { out.append(k, val); }); // foreign parameters after the view's own
    var s = out.toString();
    return s ? '?' + s : '';
  }

  /** The API query of a view: the same names (waiting=true), plus paging and facets. */
  function hostsApiQuery(v, perPage) {
    var p = new URLSearchParams();
    p.set('page', String(v.page));
    p.set('per_page', String(perPage));
    p.set('facets', 'true');
    FILTER_KEYS.forEach(function (k) {
      if (k === 'waiting') { if (v.waiting) p.set('waiting', 'true'); }
      else if (k === 'untagged') { if (v.untagged) p.set('untagged', '1'); }
      else if (k === 'tag') (v.tag || []).forEach(function (t) { p.append('tag', t); });
      else if (v[k]) p.set(k, v[k]);
    });
    if (v.sort) { p.set('sort', v.sort); p.set('dir', v.dir === 'desc' ? 'desc' : 'asc'); }
    return p.toString();
  }

  /** The order on screen: the explicit sort, else (no search text) online first then by name; with text: relevance. */
  function effectiveSort(v) {
    if (v.sort) return { key: v.sort, dir: v.dir === 'desc' ? 'desc' : 'asc' };
    return v.q ? null : { key: 'online', dir: 'desc' };
  }

  /** A click on header `key`: the same column flips its direction, another starts at its first direction. */
  function nextSort(v, key) {
    var cur = effectiveSort(v);
    if (cur && cur.key === key) return { sort: key, dir: cur.dir === 'asc' ? 'desc' : 'asc' };
    return { sort: key, dir: FIRST_DIR[key] || 'asc' };
  }

  function hasFilters(v) {
    return FILTER_KEYS.some(function (k) { return k === 'tag' ? (v.tag || []).length > 0 : !!v[k]; });
  }

  /**
   * The view's filters as the tag editor's hosts.filter (GET /api/inventory/hosts names; tag as a list; untagged as
   * 'true'); null when a filter cannot be expressed there (waiting requests: the editor refuses it).
   */
  function hostsFilterObject(v) {
    if (v.waiting) return null;
    var out = {};
    ['q', 'name', 'fqdn', 'ip', 'state', 'os', 'seen_within', 'not_seen_for', 'details', 'group', 'user', 'agent', 'remote'].forEach(function (k) { if (v[k]) out[k] = v[k]; });
    if (v.tag && v.tag.length) out.tag = v.tag.slice();
    if (v.untagged) out.untagged = 'true';
    return out;
  }

  /** The filter part of a view (what a selection depends on): same filters = same set of matching hosts. */
  function filterSignature(v) {
    var p = new URLSearchParams(hostsApiQuery(v, 1));
    p.delete('page'); p.delete('per_page'); p.delete('facets'); p.delete('sort'); p.delete('dir');
    return p.toString();
  }

  function durationText(d) {
    var m = /^([0-9]+)([hd])$/.exec(d || '');
    if (!m) return d;
    return m[1] + (m[2] === 'h' ? ' h' : (m[1] === '1' ? ' day' : ' days'));
  }

  /** Active filters as chips: [{ key, label }] in the order of the controls (`tagNames`: tag id → name, optional). */
  function filterChips(v, tagNames) {
    var out = [];
    if (v.q) out.push({ key: 'q', label: 'Search: ' + v.q });
    if (v.name) out.push({ key: 'name', label: 'Name: ' + v.name });
    if (v.fqdn) out.push({ key: 'fqdn', label: 'FQDN: ' + v.fqdn });
    if (v.ip) out.push({ key: 'ip', label: 'IP: ' + v.ip });
    if (v.state) out.push({ key: 'state', label: LABELS.state[v.state] });
    if (v.os) out.push({ key: 'os', label: LABELS.os[v.os] });
    if (v.seen_within) out.push({ key: 'seen_within', label: 'Seen within ' + durationText(v.seen_within) });
    if (v.not_seen_for) out.push({ key: 'not_seen_for', label: 'Not seen for ' + durationText(v.not_seen_for) });
    if (v.details) out.push({ key: 'details', label: LABELS.details[v.details] });
    if (v.group) out.push({ key: 'group', label: 'Group: ' + v.group + '…' });
    if (v.user) out.push({ key: 'user', label: 'User: ' + v.user });
    if (v.agent) out.push({ key: 'agent', label: 'Agent: ' + v.agent });
    if (v.remote) out.push({ key: 'remote', label: LABELS.remote[v.remote] });
    (v.tag || []).forEach(function (t) { out.push({ key: 'tag:' + t, label: 'Tag: ' + ((tagNames && tagNames[t]) || t) }); });
    if (v.untagged) out.push({ key: 'untagged', label: 'Without tags' });
    if (v.waiting) out.push({ key: 'waiting', label: 'Waiting requests' });
    return out;
  }

  /** The query string without this view's parameters (leaving Hosts for the request form). */
  function withoutHostsParams(search) {
    var p = new URLSearchParams(search || '');
    HOSTS_PARAMS.forEach(function (k) { p.delete(k); });
    var s = p.toString();
    return s ? '?' + s : '';
  }
  // ---------- end URL state ----------

  /**
   * sel: the host multi-select (for the bulk tag editor). Kept out of the URL (it can be thousands of ids):
   * `ids` = hosts ticked one by one (protected entity id → name), or `all` = every host matching the filter
   * `all.sig` (count `all.count`) minus `excluded`. It survives paging and sorting; a filter change clears it.
   * tags: the catalogue (id → {name, type}) for the tag filter and chips; facetTags: the last answer's tag counts.
   */
  var state = {
    view: emptyView(), perPage: 50, seq: 0, openSeq: 0, wired: false, focusChip: null,
    sel: { ids: {}, all: null, excluded: {} }, pageRows: [], total: 0, notice: null,
    tags: {}, tagsLoaded: false, facetTags: [], untaggedCount: null, write: null
  };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }

  function setPager(btn, disabled) {
    btn.disabled = disabled;
    btn.parentNode.classList.toggle('disabled', disabled);
  }

  /** A call that failed because the SSO session ended (session.js): not shown as a failure. */
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }

  function showError(msg) {
    var b = $('hosts-error');
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  function yesNo(v) { return v === true ? 'yes' : v === false ? 'no' : '—'; }

  var HOSTS_PATH = '/dashboard/hosts';
  function onHostsPath() { return /^\/dashboard\/hosts(\/|$)/.test(window.location.pathname); }
  function onHostPath() { return /^\/dashboard\/hosts\/[^/]/.test(window.location.pathname); }

  /** Put the view state in the URL (replace: typing / toggling; push: a page change). */
  function writeUrl(push) {
    var url = window.location.pathname + hostsQueryString(state.view, window.location.search);
    if (url === window.location.pathname + window.location.search) return;
    try {
      if (push) history.pushState(null, '', url);
      else history.replaceState(history.state, '', url);
    } catch (e) {
      console.error('[hosts] could not put the view in the URL:', e);
      return;
    }
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  /** Change the view (filters reset the page to 1), write the URL, reload the list. */
  function apply(changes, push) {
    var v = state.view;
    var before = filterSignature(v);
    Object.keys(changes).forEach(function (k) { v[k] = changes[k]; });
    if (filterSignature(v) !== before && selectionCount() > 0) {
      clearSelection();
      state.notice = 'Selection cleared: the filter changed, so it no longer matches the hosts you picked.';
    }
    if (!Object.prototype.hasOwnProperty.call(changes, 'page')) v.page = 1;
    writeUrl(push);
    return load();
  }

  function load() {
    var d = D();
    var seq = ++state.seq;
    renderSortHeaders();
    renderChips(null);
    markActiveFilters();
    return d.inventoryApi('hosts?' + hostsApiQuery(state.view, state.perPage)).then(function (resp) {
      if (seq !== state.seq) return;
      showError('');
      var meta = resp.meta || {};
      var pages = Math.max(meta.pages || 1, 1);
      if ((resp.data || []).length === 0 && (meta.count || 0) > 0 && state.view.page > pages) {
        // A shared link or Back to a page past the end (the list shrank): show the last page.
        state.view.page = pages;
        writeUrl(false);
        load();
        return;
      }
      render(resp);
    }).catch(function (e) {
      if (seq !== state.seq) return;
      if (sessionEnded(e)) return; // the session dialog says why; the list reloads after the sign-in
      console.error('[hosts] could not load hosts:', e);
      showError('Could not load hosts: ' + e.message);
    });
  }

  function cell(cls, text, title) {
    var d = D();
    return d.el('td', { className: cls }, [d.el('span', { className: 'cell-trunc', text: text || '', title: title || text || '' })]);
  }

  function render(resp) {
    var d = D();
    var el = d.el;
    var body = $('hosts-body');
    d.clear(body);
    var rows = resp.data || [];
    state.pageRows = rows;
    state.total = (resp.meta && resp.meta.count) || 0;
    rows.forEach(function (h) {
      var stateText = h.isOnline === true ? 'online' : h.isOnline === false ? 'offline' : 'unknown';
      var box = el('input', {
        type: 'checkbox', className: 'form-check-input host-sel', 'aria-label': 'Select ' + h.name,
        onclick: function (e) { e.stopPropagation(); },
        onchange: function (e) { setSelected(h, e.target.checked); }
      });
      box.checked = isSelected(h.protectedEntityId);
      var tr = el('tr', {
        tabindex: '0',
        'aria-label': h.name + ', ' + stateText + ': open details',
        onclick: function () { openHost(h.protectedEntityId); },
        onkeydown: function (e) {
          if (e.target !== tr || (e.key !== 'Enter' && e.key !== ' ')) return;
          e.preventDefault();
          openHost(h.protectedEntityId);
        }
      }, [
        el('td', { className: 'col-sel', onclick: function (e) { if (e.target === e.currentTarget) { e.stopPropagation(); box.click(); } } }, [box]),
        el('td', { className: 'col-state' }, [el('span', { className: 'host' }, [d.dot(h.isOnline), el('span', { className: 'state-label', text: stateText })])]),
        el('td', { className: 'col-name' }, [el('span', { className: 'host' }, [el('strong', { className: 'cell-trunc', text: h.name, title: h.name }),
          h.matchedBy && h.matchedBy !== 'exact' ? el('span', { className: 'badge badge-muted-info match', text: h.matchedBy }) : null])]),
        cell('col-fqdn', h.fqdn),
        cell('col-ip font-mono', h.ip),
        cell('col-os', h.os),
        cell('col-group', h.groupPath),
        el('td', { className: 'col-seen date', text: h.lastSync ? d.relTime(h.lastSync) : '', title: h.lastSync ? d.fmtDate(h.lastSync) : '' }),
        cell('col-user', h.lastUser),
        el('td', { className: 'col-tags' }, [tagChips(h.tags, chipsInRow())]),
        cell('col-agent col-wide', h.agentVersion),
        el('td', { className: 'col-remote col-wide', text: yesNo(h.remoteAccessCapable) })
      ]);
      body.appendChild(tr);
    });
    var meta = resp.meta || {};
    var pages = Math.max(meta.pages || 1, 1);
    var count = meta.count || 0;
    var filtered = hasFilters(state.view);
    $('hosts-empty').hidden = rows.length > 0 || filtered;
    $('hosts-nomatch').hidden = rows.length > 0 || !filtered;
    $('hosts-table').classList.toggle('is-empty', rows.length === 0);
    $('hosts-pageinfo').textContent = pages > 1 ? 'Page ' + state.view.page + ' of ' + pages + ' · ' + fmtN(count) + ' hosts' : fmtN(count) + (count === 1 ? ' host' : ' hosts');
    setPager($('hosts-prev'), state.view.page <= 1);
    setPager($('hosts-next'), state.view.page >= pages);
    $('hosts-prev').closest('.pagination').hidden = pages <= 1; // no Prev / Next on a single page
    $('hosts-count').textContent = filtered ? fmtN(count) + (count === 1 ? ' host matches' : ' hosts match') : fmtN(count) + (count === 1 ? ' host' : ' hosts');
    renderFacets(resp.facets);
    renderChips(state.focusChip);
    state.focusChip = null;
    renderSelection();
    var idx = resp.index || {};
    $('hosts-index').textContent = (idx.lastSyncAt ? 'Index synced ' + d.relTime(idx.lastSyncAt) : 'Index not synced yet') + (idx.stale ? ' (stale)' : '');
  }

  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }

  // ---------- tags (names from GET /api/inventory/tags; counts from the list's facets) ----------
  var TAG_CHIPS_IN_ROW = 2;
  /** Two chips per row from 1400 px, one below (1280-1399 px: the table must still fit its card). */
  function chipsInRow() {
    return window.matchMedia && !window.matchMedia('(min-width: 1400px)').matches ? 1 : TAG_CHIPS_IN_ROW;
  }

  function tagNameMap() {
    var out = {};
    Object.keys(state.tags).forEach(function (id) { out[id] = state.tags[id].name; });
    return out;
  }

  function tagTypeOf(t) {
    if (t.type !== null && t.type !== undefined) return t.type;
    return state.tags[t.id] ? state.tags[t.id].type : null;
  }

  /** Tag chips (automatic tags outlined): the first `max` of them and "+N" with every name in its tooltip; max 0 = all. */
  function tagChips(tags, max) {
    var d = D();
    var list = Array.isArray(tags) ? tags : [];
    var wrap = d.el('span', { className: 'tag-chips' });
    if (list.length === 0) { wrap.appendChild(d.el('span', { className: 'text-muted', text: '—' })); return wrap; }
    var label = function (t) { return t.name || (state.tags[t.id] && state.tags[t.id].name) || 'Unknown tag'; };
    var all = list.map(label).join(', ');
    list.slice(0, max || list.length).forEach(function (t) {
      var type = tagTypeOf(t);
      var kind = type === 1 ? 'Automatic tag (assigned by a tag rule)' : type === 0 ? 'Custom tag' : 'Not in the tag catalogue (deleted on the console, or not read yet)';
      wrap.appendChild(d.el('span', {
        className: 'tag-chip' + (type === 1 ? ' tag-auto' : '') + (type === null ? ' tag-unknown' : ''),
        text: label(t), title: max ? all : kind + ': ' + label(t)
      }));
    });
    if (max && list.length > max) wrap.appendChild(d.el('span', { className: 'tag-more', text: '+' + (list.length - max), title: all }));
    if (max) wrap.setAttribute('title', all);
    return wrap;
  }

  /** The tag catalogue once per visit (names for the filter and the chips); a failure only costs the names. */
  function loadTagNames() {
    return D().inventoryApi('tags').then(function (resp) {
      var map = {};
      ((resp && resp.data) || []).forEach(function (t) { map[t.id] = { name: t.name, type: t.type }; });
      ((resp && resp.unknown) || []).forEach(function (t) { map[t.id] = { name: (t.name || 'Unknown tag') + ' (not in catalogue)', type: null }; });
      state.tags = map;
      state.tagsLoaded = true;
      renderTagOptions();
      renderChips(null);
    }).catch(function (e) {
      if (sessionEnded(e)) return;
      console.error('[hosts] could not load the tag names:', e);
    });
  }

  /**
   * Tag filter (above the Tags column): "Any", "Without tags (N)", then every tag with its count under the current
   * filters. Picking a tag ADDS it (hosts with ALL the picked tags, shown as chips); picking a picked one (✓) drops it.
   */
  function renderTagOptions() {
    var sel = $('hosts-tag');
    if (!sel) return;
    var d = D();
    var v = state.view;
    var counts = {};
    state.facetTags.forEach(function (x) { counts[x.id] = x.count; });
    d.clear(sel);
    var nameOf = function (id) { return (state.tags[id] && state.tags[id].name) || 'Unknown tag …' + id.slice(-6); };
    sel.appendChild(d.el('option', { value: '', text: v.tag.length ? (v.tag.length === 1 ? nameOf(v.tag[0]) : v.tag.length + ' tags (all)') : v.untagged ? 'Without tags' : 'Any' }));
    if (v.tag.length || v.untagged) sel.appendChild(d.el('option', { value: '__clear', text: 'Any (clear)' }));
    if (!v.tag.length) sel.appendChild(d.el('option', { value: '__untagged', text: 'Without tags' + (state.untaggedCount !== null ? ' (' + fmtN(state.untaggedCount) + ')' : '') }));
    var ids = Object.keys(state.tags);
    state.facetTags.forEach(function (x) { if (ids.indexOf(x.id) < 0) ids.push(x.id); });
    ids.sort(function (a, b) { return nameOf(a).localeCompare(nameOf(b), undefined, { sensitivity: 'base' }); });
    ids.forEach(function (id) {
      var picked = v.tag.indexOf(id) >= 0;
      var n = counts[id];
      sel.appendChild(d.el('option', { value: id, text: (picked ? '✓ ' : '') + nameOf(id) + (typeof n === 'number' ? ' (' + fmtN(n) + ')' : picked ? '' : ' (0)'), title: nameOf(id) }));
    });
    sel.value = '';
  }

  function onTagPick(value) {
    var v = state.view;
    if (!value) return;
    if (value === '__clear') { apply({ tag: [], untagged: false }, false); return; }
    if (value === '__untagged') { apply({ tag: [], untagged: true }, false); return; }
    var next = v.tag.indexOf(value) >= 0 ? v.tag.filter(function (t) { return t !== value; }) : v.tag.concat([value]).slice(0, MAX_TAGS);
    apply({ tag: next, untagged: false }, false);
  }

  // ---------- host selection (for the bulk tag editor; never in the URL) ----------
  function selectionCount() {
    var s = state.sel;
    if (s.all) return Math.max(0, s.all.count - Object.keys(s.excluded).length);
    return Object.keys(s.ids).length;
  }

  function isSelected(id) {
    var s = state.sel;
    return s.all ? !Object.prototype.hasOwnProperty.call(s.excluded, id) : Object.prototype.hasOwnProperty.call(s.ids, id);
  }

  function setSelected(h, on, quiet) {
    var s = state.sel;
    var id = h.protectedEntityId;
    if (s.all) { if (on) delete s.excluded[id]; else s.excluded[id] = true; }
    else if (on) s.ids[id] = h.name; else delete s.ids[id];
    state.notice = null;
    if (!quiet) renderSelection();
  }

  function clearSelection() { state.sel = { ids: {}, all: null, excluded: {} }; }

  /**
   * What the editor acts on: { mode: 'ids', ids } or { mode: 'filter', filter, excluded } (+ count). The editor's
   * hosts: {ids} or {filter} (a filter selection cannot leave hosts out: unticked ones are listed in `excluded`).
   */
  function selectionSpec() {
    var s = state.sel;
    if (s.all) return { mode: 'filter', query: s.all.sig, filter: s.all.filter, excluded: Object.keys(s.excluded), count: selectionCount() };
    return { mode: 'ids', ids: Object.keys(s.ids), count: selectionCount() };
  }

  /** "Edit tags…" on the selection bar: the editor with the selection (and the Tags page's preset, ?edit=…). */
  function editSelection() {
    var spec = selectionSpec();
    var hosts;
    if (spec.mode === 'ids') hosts = { ids: spec.ids };
    else if (spec.excluded.length) {
      showError('Hosts unticked from "all matching hosts" cannot be left out of a filter selection: tick hosts one by one, or narrow the filters instead.');
      return;
    } else if (!spec.filter) {
      showError('The Waiting requests filter cannot be used for tag changes: tick the hosts one by one instead.');
      return;
    } else hosts = { filter: spec.filter };
    var m = EDIT_RE.exec(state.view.edit || '');
    var preset = m ? (m[1] === 'add' ? { add: [m[2]], remove: [] } : { add: [], remove: [m[2]] }) : null;
    showError('');
    window.EdrTagEditor.open({ hosts: hosts, count: spec.count, label: fmtN(spec.count) + (spec.count === 1 ? ' host' : ' hosts'), preset: preset });
  }

  /** The tag write status once per visit: the editor's action shows for admins only, and only with changes on. */
  function loadWriteStatus() {
    if (!window.EdrTagEditor) return;
    window.EdrTagEditor.status(true).then(function (s) {
      state.write = window.EdrTagEditor.canWrite(s) ? s : null;
      renderBulk();
      renderSelection();
      renderIntent();
    });
  }

  /** Came from the Tags page (?edit=add:<id> / remove:<id>): say what to do here. */
  function renderIntent() {
    var d = D();
    var box = $('hosts-intent');
    if (!box) return;
    d.clear(box);
    var m = EDIT_RE.exec(state.view.edit || '');
    box.hidden = !m || !state.write;
    if (!m || !state.write) return;
    var name = (state.tags[m[2]] && state.tags[m[2]].name) || 'this tag';
    box.appendChild(d.el('i', { className: 'lu lu-tag me-1', 'aria-hidden': 'true' }));
    box.appendChild(d.el('span', { text: (m[1] === 'add' ? 'Pick the hosts to add ' : 'Pick the hosts to remove ') + name + (m[1] === 'add' ? ' to' : ' from') + ', then press Edit tags… above the table, or ' }));
    box.appendChild(d.el('a', { href: '/dashboard/tags/host-list?edit=' + encodeURIComponent(state.view.edit), id: 'hosts-intent-paste', text: 'paste a host list' }));
    box.appendChild(d.el('span', { text: '.' }));
    box.appendChild(d.el('button', { type: 'button', className: 'btn btn-link btn-sm p-0 ms-2', onclick: function () { apply({ edit: '', bulk: true }, false); renderIntent(); } }, ['Dismiss']));
  }

  /** Bulk mode on screen: only for admins with tag changes on (state.write) and while ?bulk=1 (or ?edit=) is set. */
  function bulkOn() { return !!state.write && !!state.view.bulk; }

  /**
   * The Bulk button next to the search (admins with tag changes on only) and the checkbox column: off by default, the
   * table then looks as it did before the tag editor. On = ?bulk=1 in the URL (restored on load).
   */
  function renderBulk() {
    var btn = $('hosts-bulk');
    var on = bulkOn();
    if (btn) {
      btn.hidden = !state.write;
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      btn.classList.toggle('active', on);
      btn.title = on ? 'Leave bulk mode (clears the selection)' : 'Select hosts to change their tags, or paste a host list';
    }
    var table = $('hosts-table');
    if (table) table.classList.toggle('is-bulk', on);
  }

  /** The Bulk button: on shows the checkboxes and the bar; off clears the selection (and a Tags page preset). */
  function toggleBulk() {
    if (!state.write) return;
    var on = !bulkOn();
    if (!on) { clearSelection(); state.notice = null; }
    state.view.bulk = on;
    if (!on) state.view.edit = '';
    writeUrl(false);
    renderBulk();
    renderSelection();
    renderIntent();
  }

  /** The bar above the table and the header checkbox (all / some / none of this page). */
  function renderSelection() {
    var d = D();
    var bar = $('hosts-selbar');
    var head = $('hosts-sel-page');
    var n = selectionCount();
    var onPage = state.pageRows.filter(function (h) { return isSelected(h.protectedEntityId); }).length;
    if (head) {
      head.checked = state.pageRows.length > 0 && onPage === state.pageRows.length;
      head.indeterminate = onPage > 0 && onPage < state.pageRows.length;
      head.disabled = state.pageRows.length === 0;
    }
    Array.prototype.forEach.call(document.querySelectorAll('#hosts-body input.host-sel'), function (b, i) {
      var h = state.pageRows[i];
      if (h) b.checked = isSelected(h.protectedEntityId);
    });
    if (!bar) return;
    d.clear(bar);
    // The bar is part of the bulk mode (admins with tag changes on): hidden otherwise
    bar.hidden = !bulkOn();
    if (!bulkOn()) return;
    if (state.notice) bar.appendChild(d.el('span', { className: 'hosts-selbar-notice', text: state.notice }));
    bar.appendChild(d.el('i', { className: 'lu lu-check-circle', 'aria-hidden': 'true' }));
    bar.appendChild(d.el('strong', { className: 'hosts-selbar-count', text: n ? fmtN(n) + (n === 1 ? ' host selected' : ' hosts selected') : 'Tick hosts in the table' }));
    var excluded = Object.keys(state.sel.excluded).length;
    if (state.sel.all) {
      bar.appendChild(d.el('span', { className: 'small text-muted', text: 'every host matching the current filters' + (excluded ? ', minus ' + fmtN(excluded) + ' unticked' : '') }));
    } else if (state.total > onPage && onPage === state.pageRows.length && onPage > 0) {
      bar.appendChild(d.el('button', {
        type: 'button', className: 'btn btn-link btn-sm p-0',
        onclick: function () { state.sel = { ids: {}, all: { sig: filterSignature(state.view), filter: hostsFilterObject(state.view), count: state.total }, excluded: {} }; renderSelection(); }
      }, ['Select all ' + fmtN(state.total) + ' matching hosts']));
    }
    if (n) {
      bar.appendChild(d.el('button', {
        type: 'button', className: 'btn btn-link btn-sm p-0', onclick: function () { clearSelection(); state.notice = null; renderSelection(); }
      }, ['Clear selection']));
    }
    // The bulk tag editor: admins only, and only while tag changes are on (TAGS_WRITE_ENABLED; bulkOn() checks it)
    var max = (state.write.limits && state.write.limits.maxHosts) || 2000;
    var tooMany = n > max;
    bar.appendChild(d.el('span', { className: 'hosts-selbar-actions', 'data-selection-actions': '' }, [
      tooMany ? d.el('span', { className: 'small text-danger', text: 'At most ' + fmtN(max) + ' hosts per operation' }) : null,
      d.el('a', { href: '/dashboard/tags/host-list' + (state.view.edit ? '?edit=' + encodeURIComponent(state.view.edit) : ''), className: 'btn btn-sm btn-outline-secondary', id: 'hosts-paste-link',
        title: 'Paste host names, FQDNs or IPs, check them against the host index, then add or remove tags on them' },
      [d.el('i', { className: 'lu lu-clipboard-list me-1', 'aria-hidden': 'true' }), 'Paste a host list']),
      d.el('button', { type: 'button', className: 'btn btn-sm btn-edr', id: 'hosts-edit-tags', disabled: tooMany || !n ? true : null, onclick: editSelection },
        [d.el('i', { className: 'lu lu-tag me-1', 'aria-hidden': 'true' }), 'Edit tags…'])
    ]));
  }

  function togglePage(on) {
    state.pageRows.forEach(function (h) { setSelected(h, on, true); });
    renderSelection();
  }

  /** Counts next to the state, OS and remote options (each under the other filters); the agent versions. */
  function renderFacets(f) {
    renderAgentOptions(f && f.agent);
    state.facetTags = (f && Array.isArray(f.tags)) ? f.tags : [];
    state.untaggedCount = f && typeof f.untagged === 'number' ? f.untagged : null;
    renderTagOptions();
    [['hosts-state', f && f.state], ['hosts-os', f && f.os], ['hosts-remote', f && f.remote]].forEach(function (pair) {
      Array.prototype.forEach.call($(pair[0]).options, function (o) {
        if (!o.value) return;
        var base = o.getAttribute('data-label') || o.textContent;
        o.setAttribute('data-label', base);
        var n = pair[1] ? pair[1][o.value] : undefined;
        o.textContent = typeof n === 'number' ? base + ' (' + fmtN(n) + ')' : base;
      });
    });
  }

  /** Agent select: "Any version", then the facet's versions newest first with counts; the chosen one stays listed. */
  function renderAgentOptions(list) {
    var sel = $('hosts-agent');
    var d = D();
    var want = state.view.agent;
    var versions = Array.isArray(list) ? list : [];
    d.clear(sel);
    sel.appendChild(d.el('option', { value: '', text: 'Any' }));
    var seen = false;
    versions.forEach(function (x) {
      if (!x || typeof x.version !== 'string') return;
      if (x.version === want) seen = true;
      sel.appendChild(d.el('option', { value: x.version, text: x.version + ' (' + fmtN(x.count) + ')', title: x.version }));
    });
    if (want && !seen) sel.appendChild(d.el('option', { value: want, text: want + ' (0)' }));
    sel.value = want;
  }

  function renderChips(focusIndex) {
    var d = D();
    var list = $('hosts-chip-list');
    d.clear(list);
    var chips = filterChips(state.view, tagNameMap());
    chips.forEach(function (c) {
      list.appendChild(d.el('span', { className: 'host-chip hosts-filter-chip' }, [
        d.el('span', { className: 'chip-label', text: c.label, title: c.label }),
        d.el('button', {
          type: 'button', className: 'btn-close', 'aria-label': 'Remove filter ' + c.label,
          onclick: function () { removeFilter(c.key, chips.indexOf(c)); }
        })
      ]));
    });
    $('hosts-clear').hidden = chips.length === 0;
    if (focusIndex !== null && focusIndex !== undefined) {
      var buttons = list.querySelectorAll('.btn-close');
      var target = buttons[Math.min(focusIndex, buttons.length - 1)] || $('hosts-q');
      target.focus();
    }
  }

  /** The value a filter key has when it is not set. */
  function emptyValue(k) { return k === 'tag' ? [] : k === 'waiting' || k === 'untagged' ? false : ''; }

  function removeFilter(key, index) {
    var ch = {};
    if (key.indexOf('tag:') === 0) {
      var id = key.slice(4);
      ch.tag = state.view.tag.filter(function (t) { return t !== id; });
    } else ch[key] = emptyValue(key);
    state.focusChip = index; // focus stays in the chip row (the next chip, else the search box)
    apply(ch, false);
    writeControls();
  }

  function clearFilters() {
    var ch = {};
    FILTER_KEYS.forEach(function (k) { ch[k] = emptyValue(k); });
    apply(ch, false);
    writeControls();
    $('hosts-q').focus();
  }

  /** Header buttons: active column with its arrow and aria-sort, the others a faint both-ways mark. */
  function renderSortHeaders() {
    var cur = effectiveSort(state.view);
    Array.prototype.forEach.call(document.querySelectorAll('#hosts-table thead th[data-sort]'), function (th) {
      var key = th.getAttribute('data-sort');
      var active = cur && cur.key === key;
      if (active) th.setAttribute('aria-sort', cur.dir === 'asc' ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
      th.classList.toggle('sorted', !!active);
      var icon = th.querySelector('.sort-ind');
      if (icon) icon.className = 'lu sort-ind ' + (active ? (cur.dir === 'asc' ? 'lu-arrow-up' : 'lu-arrow-down') : 'lu-chevrons-up-down');
      var btn = th.querySelector('.sort-btn');
      if (btn) {
        var label = th.getAttribute('data-label');
        btn.title = active ? 'Sorted by ' + label + (cur.dir === 'asc' ? ', ascending' : ', descending') + ': click to reverse' : 'Sort by ' + label;
      }
    });
  }

  /** A control whose filter is set gets .is-active (the column filters in the table head, the details select;
   *  the search box in the bar is marked by its chip). */
  function markActiveFilters() {
    var v = state.view;
    [['hosts-name', v.name], ['hosts-fqdn', v.fqdn], ['hosts-ip', v.ip], ['hosts-state', v.state], ['hosts-os', v.os], ['hosts-group', v.group], ['hosts-user', v.user],
      ['hosts-details', v.details], ['hosts-agent', v.agent], ['hosts-remote', v.remote], ['hosts-seen', v.seen_within || v.not_seen_for],
      ['hosts-tag', v.tag.length > 0 || v.untagged]].forEach(function (pair) {
      var c = $(pair[0]);
      if (c) c.classList.toggle('is-active', !!pair[1]);
    });
  }

  /** Seen select value for the view: a preset, 'custom' or ''. */
  function seenChoice(v) {
    var presets = ['24h', '7d', '30d'];
    if (v.seen_within && !v.not_seen_for && presets.indexOf(v.seen_within) >= 0) return 'within:' + v.seen_within;
    if (v.not_seen_for && !v.seen_within && presets.indexOf(v.not_seen_for) >= 0) return 'for:' + v.not_seen_for;
    return v.seen_within || v.not_seen_for ? 'custom' : '';
  }

  /** Controls follow the view (load, Back/Forward, a chip removed). */
  function writeControls() {
    var v = state.view;
    TEXT_KEYS.forEach(function (k) { $('hosts-' + k).value = v[k]; });
    $('hosts-state').value = v.state;
    $('hosts-os').value = v.os;
    $('hosts-details').value = v.details;
    $('hosts-group').value = v.group;
    $('hosts-user').value = v.user;
    $('hosts-remote').value = v.remote;
    var agent = $('hosts-agent');
    if (v.agent && !Array.prototype.some.call(agent.options, function (o) { return o.value === v.agent; })) {
      agent.appendChild(D().el('option', { value: v.agent, text: v.agent })); // before the facets arrive
    }
    agent.value = v.agent;
    $('hosts-waiting').checked = v.waiting;
    var seen = seenChoice(v);
    $('hosts-seen').value = seen;
    $('hosts-seen-custom').hidden = seen !== 'custom';
    if (seen === 'custom') {
      var d = v.seen_within || v.not_seen_for;
      var m = /^([0-9]+)([hd])$/.exec(d);
      $('hosts-seen-mode').value = v.seen_within ? 'within' : 'for';
      $('hosts-seen-n').value = m ? m[1] : '';
      $('hosts-seen-unit').value = m ? m[2] : 'd';
    }
  }

  /** The custom last-seen inputs → seen_within / not_seen_for (an incomplete or out-of-range amount = no filter). */
  function applyCustomSeen() {
    var n = $('hosts-seen-n');
    var raw = n.value.trim();
    var dur = raw ? normDuration(raw + $('hosts-seen-unit').value) : '';
    n.classList.toggle('is-invalid', !!raw && !dur);
    if (raw && !dur) console.warn('[hosts] custom last seen ignored: ' + raw + $('hosts-seen-unit').value + ' is outside 1 h to 3650 days');
    var within = $('hosts-seen-mode').value === 'within';
    apply({ seen_within: within ? dur : '', not_seen_for: within ? '' : dur }, false);
  }

  function debounce(fn, ms) {
    var t = null;
    return function () { clearTimeout(t); t = setTimeout(fn, ms); };
  }

  /** Keep the URL on /dashboard/hosts/<ref> while the side panel is open (replaceState: Back is not flooded). */
  function setHostPath(ref) {
    var p = ref ? HOSTS_PATH + '/' + encodeURIComponent(ref) : HOSTS_PATH;
    if (window.location.pathname === p) return;
    history.replaceState(null, '', p + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  /** Open host `id` (protected entity id, endpoint id, hostname or FQDN) in the side panel. */
  function openHost(id) {
    var d = D();
    var el = d.el;
    var seq = ++state.openSeq;
    d.inventoryApi('hosts/' + encodeURIComponent(id)).then(function (h) {
      if (seq !== state.openSeq || !onHostsPath()) return; // superseded or the user left Hosts
      setHostPath(id);
      $('host-drawer-title').textContent = h.name;
      var dl = $('host-drawer-fields');
      d.clear(dl);
      dl.appendChild(el('dt', { text: 'Online' }));
      dl.appendChild(el('dd', null, [d.dot(h.isOnline), ' ' + (h.isOnline === true ? 'online' : h.isOnline === false ? 'offline' : 'unknown')]));
      d.field(dl, 'FQDN', h.fqdn);
      d.field(dl, 'IP', h.ip);
      d.field(dl, 'OS', h.os);
      d.field(dl, 'Last seen (agent sync)', h.lastSync ? d.fmtDate(h.lastSync) + ' (' + d.relTime(h.lastSync) + ')' : null);
      // Host presence tracker: usual hours, next likely online, weekday bars (presence.js)
      if (window.EdrPresence) window.EdrPresence.drawer(dl, h.protectedEntityId || id);
      dl.appendChild(el('dt', { text: 'Tags' }));
      dl.appendChild(el('dd', null, [tagChips(h.tags, 0)]));
      d.field(dl, 'Users', (h.users || []).join(', '));
      d.field(dl, 'Group', h.groupPath);
      d.field(dl, 'Agent version', h.agentVersion);
      d.field(dl, 'Remote access', yesNo(h.remoteAccessCapable));
      d.field(dl, 'Managed', yesNo(h.isManaged));
      d.field(dl, 'Endpoint ID', h.endpointId);
      d.field(dl, 'Protected entity ID', h.protectedEntityId);
      d.field(dl, 'First indexed', d.fmtDate(h.firstSeen));
      d.field(dl, 'Last listed', d.fmtDate(h.lastSeen));
      d.field(dl, 'Details fetched', h.detailsFetchedAt ? d.fmtDate(h.detailsFetchedAt) + (h.detailsError ? ' (failed: ' + h.detailsError + ')' : '') : 'not yet');
      $('host-drawer-details').textContent = h.details ? JSON.stringify(h.details, null, 2) : '—';
      $('host-drawer-raw').textContent = h.raw ? JSON.stringify(h.raw, null, 2) : '—';
      var actions = $('host-drawer-actions');
      d.clear(actions);
      if (h.endpointId) {
        actions.appendChild(el('button', {
          type: 'button', className: 'btn btn-sm btn-edr',
          onclick: function () {
            if (window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance($('host-drawer')).hide();
            d.requestFrom(d.hostFromIndex(h), withoutHostsParams(window.location.search));
          }
        }, [el('i', { className: 'lu lu-download me-1' }), 'Request file from this host']));
      }
      if (h.name) {
        // The console activity page's sessions view, filtered by this endpoint (endpoint = contains, case-insensitive)
        var sessionsHref = '/dashboard/console-activity/sessions?endpoint=' + encodeURIComponent(h.name);
        actions.appendChild(el('a', {
          className: 'btn btn-sm btn-outline-secondary', href: sessionsHref,
          title: 'Remote-shell sessions the console logged for this host (console activity)',
          onclick: function (e) {
            if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
            e.preventDefault();
            if (window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance($('host-drawer')).hide();
            d.navigate(sessionsHref);
          }
        }, [el('i', { className: 'lu lu-terminal me-1' }), 'Remote shell sessions on this host']));
      }
      // The host's page in the GravityZone console (built by the server; only an absolute http(s) link is shown)
      if (typeof h.consoleUrl === 'string' && /^https?:\/\//i.test(h.consoleUrl)) {
        actions.appendChild(el('a', {
          className: 'btn btn-sm btn-outline-secondary', href: h.consoleUrl, target: '_blank', rel: 'noopener noreferrer',
          title: 'Open this host in the GravityZone console'
        }, [el('i', { className: 'lu lu-external-link me-1', 'aria-hidden': 'true' }), 'Open in GravityZone']));
      }
      if (window.bootstrap) window.bootstrap.Offcanvas.getOrCreateInstance($('host-drawer')).show();
      else console.error('[hosts] bootstrap is not loaded: cannot open the host panel');
    }).catch(function (e) {
      if (sessionEnded(e)) return;
      console.error('[hosts] could not load host "' + id + '":', e);
      if (seq !== state.openSeq) return;
      showError('Could not load host "' + id + '": ' + e.message + (e.status === 409 || e.status === 404 ? ' (listed the search for it below)' : ''));
      if (onHostPath()) setHostPath(null);
      // A host opened before (URL edited to another host) must not stay on screen under /dashboard/hosts
      var drawer = $('host-drawer');
      if (window.bootstrap && drawer && drawer.classList.contains('show')) window.bootstrap.Offcanvas.getOrCreateInstance(drawer).hide();
      if (e.status === 409 || e.status === 404) {
        // Several hosts share the name, or it is not indexed under it: show the search instead.
        $('hosts-q').value = id;
        apply({ q: id }, false);
      }
    });
  }

  /** Header cells become sort buttons (keyboard: Tab to a header, Enter / Space sorts). */
  function wireHeaders() {
    var d = D();
    Array.prototype.forEach.call(document.querySelectorAll('#hosts-table thead th[data-sort]'), function (th) {
      var key = th.getAttribute('data-sort');
      var label = th.textContent.trim();
      th.setAttribute('data-label', label);
      d.clear(th);
      th.appendChild(d.el('button', {
        type: 'button', className: 'sort-btn',
        onclick: function () { var s = nextSort(state.view, key); apply({ sort: s.sort, dir: s.dir }, false); }
      }, [d.el('span', { text: label }), d.el('i', { className: 'lu sort-ind lu-chevrons-up-down', 'aria-hidden': 'true' })]));
    });
  }

  function wire() {
    if (state.wired) return;
    state.wired = true;
    wireHeaders();
    $('hosts-filters').addEventListener('submit', function (e) { e.preventDefault(); }); // Enter in a box: nothing to submit
    TEXT_KEYS.forEach(function (k) {
      var input = $('hosts-' + k);
      var run = debounce(function () {
        var val = input.value.trim().slice(0, 256);
        if (val !== state.view[k]) { var ch = {}; ch[k] = val; apply(ch, false); }
      }, 250);
      input.addEventListener('input', run);
    });
    ['state', 'os', 'details', 'agent', 'remote'].forEach(function (k) {
      $('hosts-' + k).addEventListener('change', function (e) { var ch = {}; ch[k] = e.target.value; apply(ch, false); });
    });
    $('hosts-waiting').addEventListener('change', function (e) { apply({ waiting: e.target.checked }, false); });
    $('hosts-tag').addEventListener('change', function (e) { var val = e.target.value; e.target.value = ''; onTagPick(val); });
    $('hosts-sel-page').addEventListener('change', function (e) { togglePage(e.target.checked); });
    $('hosts-bulk').addEventListener('click', toggleBulk);
    $('hosts-seen').addEventListener('change', function (e) {
      var v = e.target.value;
      $('hosts-seen-custom').hidden = v !== 'custom';
      if (v === 'custom') {
        if (!$('hosts-seen-n').value) $('hosts-seen-n').value = '14';
        $('hosts-seen-n').focus();
        applyCustomSeen();
        return;
      }
      var m = /^(within|for):(.+)$/.exec(v);
      apply({ seen_within: m && m[1] === 'within' ? m[2] : '', not_seen_for: m && m[1] === 'for' ? m[2] : '' }, false);
    });
    $('hosts-seen-n').addEventListener('input', debounce(applyCustomSeen, 300));
    $('hosts-seen-mode').addEventListener('change', applyCustomSeen);
    $('hosts-seen-unit').addEventListener('change', applyCustomSeen);
    $('hosts-clear').addEventListener('click', clearFilters);
    $('hosts-nomatch-clear').addEventListener('click', clearFilters);
    $('hosts-prev').addEventListener('click', function () { if (state.view.page > 1) apply({ page: state.view.page - 1 }, true); });
    $('hosts-next').addEventListener('click', function () { apply({ page: state.view.page + 1 }, true); });
    // Closing the side panel puts the URL back on /dashboard/hosts (only while it still names a host:
    // "Request file from this host" has already moved to the dashboard).
    $('host-drawer').addEventListener('hidden.bs.offcanvas', function () {
      state.openSeq++;
      if (onHostPath()) setHostPath(null);
    });
  }

  // Signed in again (session.js): reload the list on screen
  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && state.wired && onHostsPath()) load();
  });

  window.EdrInventory = {
    /** The Hosts view is shown (first visit, reload, Back/Forward, a link): the view follows the URL. */
    show: function () {
      if (!D()) return;
      wire();
      var before = filterSignature(state.view);
      state.view = parseHostsQuery(window.location.search);
      // Back / Forward or a link to other filters (or out of bulk mode): a kept selection would not match the list
      if (selectionCount() > 0 && (!state.view.bulk || filterSignature(state.view) !== before)) { clearSelection(); state.notice = null; }
      writeControls();
      renderBulk();
      loadTagNames().then(renderIntent);
      loadWriteStatus();
      writeUrl(false); // drop invalid values from a hand-edited or old link
      load();
      var a = document.activeElement;
      if (!a || a === document.body) $('hosts-q').focus();
    },
    /** The URL no longer names a host (or the view changed): hide the side panel. */
    close: function () {
      state.openSeq++; // a host still loading must not open the panel afterwards
      var drawer = $('host-drawer');
      if (window.bootstrap && drawer && drawer.classList.contains('show')) window.bootstrap.Offcanvas.getOrCreateInstance(drawer).hide();
    },
    /** The current host selection for the bulk tag editor ({ mode: 'ids', ids } or { mode: 'filter', query, excluded }, + count). */
    selection: function () { return selectionSpec(); },
    /** /dashboard/hosts/<ref>: open that host (app.js calls this after show()). */
    open: function (ref) {
      if (!D()) return;
      wire();
      openHost(ref);
    }
  };
})();
