/* global document, window, console, sessionStorage, setTimeout, clearTimeout */
/* Bulk tag editor (admins, TAGS_WRITE_ENABLED): pick tags to add (existing custom tags, or new names) and to remove
 * (custom tags only; automatic ones are shown greyed and read-only) → a mandatory preview computed by the server on
 * the local index (POST /dashboard/api/tags/operations/preview: totals, skipped hosts with reasons, per-host before →
 * after, the policy side-effect warning) → the host count typed as confirmation → POST /dashboard/api/tags/operations,
 * then the operation's own page (/dashboard/tags/operations/<id>: progress, cancel, result, revert; tags.js).
 * Also the tag edit (name, description) and delete dialogs of the Tags page. One Bootstrap modal, built here; all
 * text via textContent. What the admin typed is kept in this tab's sessionStorage until the operation starts, so a
 * sign-in that ends mid-dialog (session.js) or a reload does not lose it. */
(function () {
  'use strict';

  // ---------- validation (pure; tests/dashboard/tags-editor.test.ts evaluates this block) ----------
  var NEW_TAGS_MAX = 20;
  // eslint-disable-next-line no-control-regex
  var CONTROL_RE = /[\u0000-\u001f\u007f]/;

  /**
   * Why a new tag name cannot be used, or '' when it can: 1..nameMax characters after trim, no control characters,
   * not the name of an existing tag or of another new one (case-insensitive), within the company's tag limit.
   */
  function newNameProblem(name, ctx) {
    var n = String(name || '').trim();
    var max = (ctx && ctx.nameMax) || 40;
    if (!n) return 'Enter a name';
    if (n.length > max) return 'At most ' + max + ' characters (' + n.length + ')';
    if (CONTROL_RE.test(n)) return 'No control characters';
    var lc = n.toLowerCase();
    if ((ctx.existing || []).some(function (x) { return String(x).toLowerCase() === lc; })) return 'A tag with this name exists already: pick it instead';
    if ((ctx.pending || []).some(function (x) { return String(x).toLowerCase() === lc; })) return 'Already in the list';
    if ((ctx.pending || []).length >= NEW_TAGS_MAX) return 'At most ' + NEW_TAGS_MAX + ' new tags at once';
    if (typeof ctx.maxTags === 'number' && typeof ctx.usedTags === 'number' && ctx.usedTags + (ctx.pending || []).length + 1 > ctx.maxTags) {
      return 'The tag limit (' + ctx.maxTags + ', custom and automatic together) would be exceeded';
    }
    return '';
  }

  /** The preview request body for a host selection and the picked tags. */
  function previewBody(hosts, pick) {
    return {
      hosts: hosts,
      add: (pick.add || []).slice(),
      addNew: (pick.newTags || []).map(function (t) { return t.description ? { name: t.name, description: t.description } : { name: t.name }; }),
      remove: (pick.remove || []).slice()
    };
  }

  /** Toggle tag `id` in one list and drop it from the other (a tag is added or removed, never both). */
  function togglePick(pick, list, id) {
    var other = list === 'add' ? 'remove' : 'add';
    var cur = pick[list].indexOf(id) >= 0;
    pick[list] = cur ? pick[list].filter(function (x) { return x !== id; }) : pick[list].concat([id]);
    if (!cur) pick[other] = pick[other].filter(function (x) { return x !== id; });
    return pick;
  }

  /** The confirmation input matches the host count exactly (digits only, grouping separators ignored). */
  function confirmMatches(typed, count) {
    var t = String(typed || '').replace(/[\s,.'’]/g, '');
    return /^[0-9]+$/.test(t) && Number(t) === Number(count) && Number(count) > 0;
  }

  var SKIP_LABELS = {
    unmanaged: 'not managed (no agent)', appliance: 'security appliance', not_in_index: 'not in the host index',
    wrong_type: 'not an endpoint (group or other entity)', other_company: 'another company',
    already_in_target_state: 'already as wanted', not_found_on_console: 'not found on the console'
  };
  function skipLabel(reason) { return SKIP_LABELS[reason] || String(reason || 'skipped'); }
  // ---------- end validation ----------

  var DRAFT_KEY = 'edr-tag-editor-draft';
  var POLICY_TEXT = 'Console policy assignment rules can match on tags: this change can change which policy these hosts get.';
  var CANARY_TEXT = 'The first host is written alone and read back from the console before any other host is touched; if the result differs from what is expected, the operation stops there.';

  var st = { status: null, statusAt: 0, catalogue: null, modal: null, ctx: null, pick: null, preview: null, page: 1, showSkipped: false, busy: false, signedOut: false };

  function D() { return window.EdrDashboard; }
  function $(id) { return document.getElementById(id); }
  function fmtN(n) { return Number(n || 0).toLocaleString('en-US'); }
  function sessionEnded(e) { return !!(window.EdrSession && (window.EdrSession.isSessionError(e) || window.EdrSession.expired())); }
  function tagsApi(path, opts) { return D().api('tags/' + path, opts); }

  /** The server's own text for an error answer ({error, code}), else the transport message. */
  function errText(e) {
    var d = e && e.data;
    if (d && typeof d.error === 'string' && d.error !== 'Forbidden') return d.error;
    if (d && typeof d.message === 'string') return d.message;
    return (e && e.message) || 'failed';
  }
  function errCode(e) { return (e && e.data && e.data.code) || null; }

  /** GET /dashboard/api/tags/write-status (cached 20 s; `force` re-reads). null when it cannot be read. */
  function status(force) {
    if (!force && st.status && Date.now() - st.statusAt < 20000) return Promise.resolve(st.status);
    return tagsApi('write-status').then(function (s) {
      st.status = s; st.statusAt = Date.now();
      return s;
    }).catch(function (e) {
      if (!sessionEnded(e)) console.error('[tags] could not read the tag write status:', e);
      return null;
    });
  }
  function canWrite(s) { return !!(s && s.enabled && s.isAdmin); }

  function loadCatalogue() {
    return D().inventoryApi('tags').then(function (r) { st.catalogue = r; return r; });
  }

  // ---------- draft (sessionStorage: survives a reload or a sign-in popup) ----------
  function saveDraft() {
    if (!st.ctx || !st.pick) return;
    try { sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ key: st.ctx.key, pick: st.pick, newName: ($('te-new-name') || {}).value || '', newDesc: ($('te-new-desc') || {}).value || '' })); } catch (e) { /* private mode: nothing kept */ }
  }
  function readDraft(key) {
    try {
      var d = JSON.parse(sessionStorage.getItem(DRAFT_KEY) || 'null');
      return d && d.key === key ? d : null;
    } catch (e) { return null; }
  }
  function clearDraft() { try { sessionStorage.removeItem(DRAFT_KEY); } catch (e) { /* ignore */ } }

  // ---------- modal shell ----------
  function modal() {
    if (st.modal) return st.modal;
    var el = D().el;
    var m = el('div', { id: 'tag-editor', className: 'modal fade tag-editor', tabindex: '-1', 'aria-labelledby': 'te-title', 'aria-hidden': 'true' }, [
      el('div', { className: 'modal-dialog modal-xl modal-dialog-scrollable' }, [el('div', { className: 'modal-content' }, [
        el('div', { className: 'modal-header' }, [
          el('h2', { id: 'te-title', className: 'modal-title h5' }, [el('i', { className: 'lu lu-tags me-2', 'aria-hidden': 'true' }), el('span', { id: 'te-title-text', text: 'Edit tags' })]),
          el('button', { type: 'button', className: 'btn-close', 'data-bs-dismiss': 'modal', 'aria-label': 'Close' })
        ]),
        el('div', { className: 'modal-body' }, [
          el('div', { id: 'te-session', className: 'alert alert-warning py-2 small', role: 'status', hidden: true,
            text: 'Your sign-in ended. Sign in again in the window that opened; everything you entered here stays, then press the button again.' }),
          el('div', { id: 'te-error', className: 'alert alert-danger py-2 small', role: 'alert', hidden: true }),
          el('div', { id: 'te-body' })
        ]),
        el('div', { id: 'te-footer', className: 'modal-footer' })
      ])])
    ]);
    document.body.appendChild(m);
    m.addEventListener('hidden.bs.modal', function () { st.busy = false; });
    st.modal = m;
    return m;
  }
  function show() {
    var m = modal();
    if (window.bootstrap) window.bootstrap.Modal.getOrCreateInstance(m).show();
    else console.error('[tags] bootstrap is not loaded: cannot open the tag editor');
  }
  function hide() { if (st.modal && window.bootstrap) window.bootstrap.Modal.getOrCreateInstance(st.modal).hide(); }

  function setError(msg) {
    var b = $('te-error');
    if (!b) return;
    b.hidden = !msg;
    b.textContent = msg || '';
  }

  /** A failed call: the session dialog explains a sign-out (the editor keeps its content); anything else is shown. */
  function failed(what, e) {
    st.busy = false;
    if (sessionEnded(e)) { st.signedOut = true; $('te-session').hidden = false; return; }
    console.error('[tags] ' + what + ' failed:', e);
    setError(what + ': ' + errText(e));
  }

  window.addEventListener('edr:session', function (e) {
    if (e.detail && e.detail.signedIn && st.signedOut) { st.signedOut = false; if ($('te-session')) $('te-session').hidden = true; }
  });

  function footer(buttons) {
    var f = $('te-footer');
    D().clear(f);
    buttons.forEach(function (b) { if (b) f.appendChild(b); });
  }
  function button(cls, label, onclick, opts) {
    var el = D().el;
    return el('button', Object.assign({ type: 'button', className: 'btn btn-sm ' + cls, onclick: onclick }, opts || {}), [label]);
  }

  // ---------- chips ----------
  function tagChip(t, extra) {
    var el = D().el;
    var cls = 'tag-chip' + (t.type === 1 ? ' tag-auto' : '') + (t.new ? ' tag-new' : '') + (extra ? ' ' + extra : '');
    return el('span', { className: cls, text: (t.name || 'Unknown tag') + (t.new ? ' (new)' : ''), title: t.type === 1 ? 'Automatic tag (assigned by the console\'s tag rules): never changed here' : (t.name || '') });
  }
  function chipList(tags, mark) {
    var el = D().el;
    var wrap = el('span', { className: 'tag-chips tag-chips-wrap' });
    if (!tags || !tags.length) { wrap.appendChild(el('span', { className: 'text-muted', text: '—' })); return wrap; }
    tags.forEach(function (t) { wrap.appendChild(tagChip(t, mark ? mark(t) : '')); });
    return wrap;
  }

  // ---------- step 1: pick tags ----------
  /**
   * Open the editor. opts: { hosts: {ids:[...]} | {filter:{...}}, count, label, source (how the ids were chosen),
   * preset: { add: [ids], remove: [ids] } }.
   * Refuses (with the reason) when writes are off or the viewer is not an admin.
   */
  function open(opts) {
    return status(true).then(function (s) {
      if (!canWrite(s)) {
        D().showGlobalError(s && !s.enabled ? 'Tag changes are switched off on this server.' : 'Only dashboard admins can change tags.');
        return;
      }
      var key = JSON.stringify({ h: opts.hosts, p: opts.preset || null });
      st.ctx = { hosts: opts.hosts, count: opts.count, label: opts.label || (fmtN(opts.count) + ' hosts'), source: opts.source || null, key: key };
      var draft = readDraft(key);
      st.pick = draft ? draft.pick : { add: ((opts.preset && opts.preset.add) || []).slice(), remove: ((opts.preset && opts.preset.remove) || []).slice(), newTags: [] };
      st.preview = null;
      modal();
      $('te-title-text').textContent = 'Edit tags on ' + st.ctx.label;
      setError('');
      $('te-session').hidden = true;
      D().clear($('te-body'));
      $('te-body').appendChild(D().el('p', { className: 'text-muted small', text: 'Loading the tag list…' }));
      footer([]);
      show();
      return loadCatalogue().then(function () {
        renderPick(draft);
      }).catch(function (e) { failed('Loading the tag list', e); });
    });
  }

  function customTags() { return ((st.catalogue && st.catalogue.data) || []).filter(function (t) { return t.type === 0; }); }
  function autoTags() { return ((st.catalogue && st.catalogue.data) || []).filter(function (t) { return t.type !== 0; }); }

  function renderPick(draft) {
    var d = D();
    var el = d.el;
    var body = $('te-body');
    d.clear(body);
    var s = st.status || {};
    var lim = s.limits || {};
    var running = s.running;
    if (running) {
      body.appendChild(el('div', { className: 'alert alert-info py-2 small' }, [
        'Another tag operation is ' + running.state + ': a new one can start once it has finished. ',
        el('a', { href: '/dashboard/tags/operations/' + running.id, text: 'Open it' })
      ]));
    }
    if (s.consoleSession === false) body.appendChild(el('div', { className: 'alert alert-warning py-2 small', text: 'There is no console session right now: an operation waits until the next login of the service.' }));
    body.appendChild(el('p', { className: 'small mb-3' }, [
      el('strong', { text: st.ctx.label }), ' · ',
      st.ctx.hosts.filter ? 'every host matching the Hosts filters (resolved when you press Preview)' : st.ctx.source || 'hosts you ticked',
      ' · at most ' + fmtN(lim.maxHosts || 2000) + ' hosts per operation'
    ]));
    var grid = el('div', { className: 'te-grid' });
    body.appendChild(grid);
    // Add
    var addCol = el('section', { className: 'te-col', 'aria-labelledby': 'te-add-h' }, [
      el('h3', { id: 'te-add-h', className: 'h6' }, [el('i', { className: 'lu lu-plus me-1', 'aria-hidden': 'true' }), 'Add tags']),
      el('input', { id: 'te-add-q', className: 'form-control form-control-sm mb-2', type: 'search', placeholder: 'Find a custom tag', 'aria-label': 'Find a custom tag to add', oninput: function () { renderToggles('add'); } }),
      el('div', { id: 'te-add-list', className: 'te-toggles', role: 'group', 'aria-label': 'Custom tags to add' }),
      el('div', { className: 'te-new mt-3' }, [
        el('label', { className: 'form-label small mb-1', for: 'te-new-name', text: 'New tag (created by the first write)' }),
        el('div', { className: 'te-new-row' }, [
          el('input', { id: 'te-new-name', className: 'form-control form-control-sm', type: 'text', maxlength: String((lim.nameMax || 40) + 20), placeholder: 'Name', spellcheck: 'false', 'aria-describedby': 'te-new-problem',
            oninput: function () { checkNew(); saveDraft(); }, onkeydown: function (e) { if (e.key === 'Enter') { e.preventDefault(); addNew(); } } }),
          el('input', { id: 'te-new-desc', className: 'form-control form-control-sm', type: 'text', maxlength: String(lim.descriptionMax || 100), placeholder: 'Description (optional)', oninput: saveDraft,
            onkeydown: function (e) { if (e.key === 'Enter') { e.preventDefault(); addNew(); } } }),
          button('btn-outline-secondary', 'Add', addNew, { id: 'te-new-add' })
        ]),
        el('div', { id: 'te-new-problem', className: 'form-text', 'aria-live': 'polite' }),
        el('div', { id: 'te-new-list', className: 'tag-chips tag-chips-wrap mt-1' })
      ]),
      el('p', { id: 'te-capacity', className: 'small text-muted mt-2 mb-0' })
    ]);
    // Remove
    var rmCol = el('section', { className: 'te-col', 'aria-labelledby': 'te-rm-h' }, [
      el('h3', { id: 'te-rm-h', className: 'h6' }, [el('i', { className: 'lu lu-minus me-1', 'aria-hidden': 'true' }), 'Remove tags']),
      el('input', { id: 'te-rm-q', className: 'form-control form-control-sm mb-2', type: 'search', placeholder: 'Find a custom tag', 'aria-label': 'Find a custom tag to remove', oninput: function () { renderToggles('remove'); } }),
      el('div', { id: 'te-rm-list', className: 'te-toggles', role: 'group', 'aria-label': 'Custom tags to remove' }),
      el('p', { className: 'small text-muted mt-3 mb-1', text: 'Automatic tags (assigned by the console\'s tag rules) are never changed here:' }),
      chipList(autoTags().map(function (t) { return { id: t.id, name: t.name, type: 1 }; }), function () { return 'is-readonly'; })
    ]);
    grid.appendChild(addCol);
    grid.appendChild(rmCol);
    if (draft) {
      $('te-new-name').value = draft.newName || '';
      $('te-new-desc').value = draft.newDesc || '';
    }
    renderToggles('add');
    renderToggles('remove');
    renderNew();
    checkNew();
    renderPickFooter();
  }

  function renderToggles(list) {
    var d = D();
    var el = d.el;
    var box = $(list === 'add' ? 'te-add-list' : 'te-rm-list');
    var q = String(($(list === 'add' ? 'te-add-q' : 'te-rm-q') || {}).value || '').trim().toLowerCase();
    d.clear(box);
    var tags = customTags().filter(function (t) { return !q || t.name.toLowerCase().indexOf(q) >= 0 || st.pick[list].indexOf(t.id) >= 0; });
    if (list === 'remove') tags = tags.filter(function (t) { return t.hosts > 0 || st.pick.remove.indexOf(t.id) >= 0; });
    if (!tags.length) box.appendChild(el('span', { className: 'small text-muted', text: q ? 'No custom tag matches.' : list === 'remove' ? 'No custom tag is on any host.' : 'No custom tags yet: create one below.' }));
    tags.forEach(function (t) {
      var on = st.pick[list].indexOf(t.id) >= 0;
      box.appendChild(el('button', {
        type: 'button', className: 'te-toggle' + (on ? ' is-on te-' + list : ''), 'aria-pressed': on ? 'true' : 'false',
        title: t.description || t.name,
        onclick: function () { togglePick(st.pick, list, t.id); saveDraft(); renderToggles('add'); renderToggles('remove'); renderPickFooter(); }
      }, [el('i', { className: 'lu ' + (on ? 'lu-check' : list === 'add' ? 'lu-plus' : 'lu-minus') + ' me-1', 'aria-hidden': 'true' }), el('span', { text: t.name }),
        el('span', { className: 'te-count', text: fmtN(t.hosts) })]));
    });
  }

  function nameCtx() {
    var lim = (st.status && st.status.limits) || {};
    return {
      nameMax: lim.nameMax || 40, maxTags: lim.maxTags, usedTags: lim.usedTags,
      existing: ((st.catalogue && st.catalogue.data) || []).map(function (t) { return t.name; }),
      pending: st.pick.newTags.map(function (t) { return t.name; })
    };
  }

  function checkNew() {
    var input = $('te-new-name');
    var v = input.value;
    var p = v.trim() ? newNameProblem(v, nameCtx()) : '';
    input.classList.toggle('is-invalid', !!p);
    $('te-new-problem').textContent = p || (v.trim() ? (v.trim().length + ' / ' + nameCtx().nameMax + ' characters') : '');
    $('te-new-problem').classList.toggle('text-danger', !!p);
    $('te-new-add').disabled = !v.trim() || !!p;
    var lim = (st.status && st.status.limits) || {};
    if (typeof lim.maxTags === 'number') {
      var after = (lim.usedTags || 0) + st.pick.newTags.length;
      $('te-capacity').textContent = 'Tags: ' + fmtN(after) + ' of ' + fmtN(lim.maxTags) + ' allowed after this (custom and automatic count together).';
    }
  }

  function addNew() {
    var name = $('te-new-name').value.trim();
    if (!name || newNameProblem(name, nameCtx())) { checkNew(); return; }
    var desc = $('te-new-desc').value.trim().slice(0, ((st.status && st.status.limits) || {}).descriptionMax || 100);
    st.pick.newTags.push({ name: name, description: desc || null });
    $('te-new-name').value = '';
    $('te-new-desc').value = '';
    saveDraft();
    renderNew();
    checkNew();
    renderPickFooter();
    $('te-new-name').focus();
  }

  function renderNew() {
    var d = D();
    var el = d.el;
    var box = $('te-new-list');
    d.clear(box);
    st.pick.newTags.forEach(function (t, i) {
      box.appendChild(el('span', { className: 'tag-chip tag-new te-removable', title: t.description || t.name }, [
        el('span', { text: t.name + ' (new)' }),
        el('button', { type: 'button', className: 'btn-close btn-close-sm', 'aria-label': 'Drop the new tag ' + t.name,
          onclick: function () { st.pick.newTags.splice(i, 1); saveDraft(); renderNew(); checkNew(); renderPickFooter(); } })
      ]));
    });
  }

  function pickSummary() {
    var n = st.pick.add.length + st.pick.newTags.length;
    var r = st.pick.remove.length;
    if (!n && !r) return 'Pick at least one tag to add or remove.';
    return (n ? 'Add ' + n + ' tag' + (n === 1 ? '' : 's') : '') + (n && r ? ', ' : '') + (r ? 'remove ' + r + ' tag' + (r === 1 ? '' : 's') : '') + '.';
  }

  function renderPickFooter() {
    var el = D().el;
    var nothing = !st.pick.add.length && !st.pick.newTags.length && !st.pick.remove.length;
    footer([
      el('span', { className: 'small text-muted me-auto', text: pickSummary() }),
      button('btn-outline-secondary', 'Close', hide),
      button('btn-edr', 'Preview', runPreview, { id: 'te-preview-btn', disabled: nothing || (st.status && st.status.running) ? true : null })
    ]);
  }

  // ---------- step 2: preview + confirmation ----------
  function runPreview() {
    if (st.busy) return;
    var typed = $('te-new-name') && $('te-new-name').value.trim();
    if (typed && !newNameProblem(typed, nameCtx())) addNew(); // a typed but not yet added name counts
    st.busy = true;
    setError('');
    var btn = $('te-preview-btn');
    if (btn) { btn.disabled = true; btn.textContent = 'Computing…'; }
    tagsApi('operations/preview', { method: 'POST', body: previewBody(st.ctx.hosts, st.pick) }).then(function (p) {
      st.busy = false;
      showPreview(p);
    }).catch(function (e) {
      failed('Preview', e);
      renderPickFooter();
    });
  }

  /** Show a preview answer (also the revert preview of an operation: openPreview). */
  function showPreview(p) {
    st.preview = p;
    st.page = 1;
    st.showSkipped = false;
    var d = D();
    var el = d.el;
    var body = $('te-body');
    d.clear(body);
    var t = p.totals || {};
    var revert = p.kind === 'revert';
    body.appendChild(el('div', { className: 'te-totals' }, [
      stat(fmtN(t.selected), 'selected'), stat(fmtN(t.targets), 'to work on'), stat(fmtN(t.willChange), 'will change', 'is-change'),
      stat(fmtN(t.unchanged), 'already as wanted'), stat(fmtN(t.skipped), 'skipped', t.skipped ? 'is-skip' : '')
    ]));
    if ((t.perTag || []).length) {
      var ul = el('ul', { className: 'te-pertag' });
      t.perTag.forEach(function (x) {
        ul.appendChild(el('li', null, x.action === 'add'
          ? [el('span', { className: 'te-act te-add', text: 'add' }), tagChip(x.tag), ' · ' + fmtN(x.willGain) + ' will gain it, ' + fmtN(x.alreadyHas) + ' have it already']
          : [el('span', { className: 'te-act te-remove', text: 'remove' }), tagChip(x.tag), ' · ' + fmtN(x.willLose) + ' will lose it, ' + fmtN(x.doesNotHave) + ' do not have it']));
      });
      body.appendChild(ul);
    }
    if (p.newTags && p.newTags.length) {
      body.appendChild(el('p', { className: 'small' }, ['New tags, created by the first write: ', chipList(p.newTags.map(function (n) { return { name: n.name, type: 0, new: true }; }))]));
    }
    var cap = p.capacity || {};
    if (typeof cap.maxTags === 'number') body.appendChild(el('p', { className: 'small text-muted', text: 'Tag limit: ' + fmtN(cap.usedTags + (cap.newTags || 0)) + ' of ' + fmtN(cap.maxTags) + ' used afterwards (' + fmtN(cap.remainingAfter) + ' left).' }));
    var sk = p.skipped || {};
    if (sk.total) {
      var reasons = Object.keys(sk.byReason || {}).filter(function (k) { return sk.byReason[k] > 0; })
        .map(function (k) { return fmtN(sk.byReason[k]) + ' ' + skipLabel(k); });
      body.appendChild(el('p', { className: 'small' }, [el('strong', { text: fmtN(sk.total) + ' skipped: ' }), reasons.join(', ') + '. Nothing is written to them.']));
    }
    body.appendChild(el('div', { className: 'alert alert-warning py-2 small te-policy', role: 'note' }, [el('i', { className: 'lu lu-triangle-alert me-1', 'aria-hidden': 'true' }), POLICY_TEXT]));
    body.appendChild(el('div', { className: 'alert alert-info py-2 small', role: 'note' }, [el('i', { className: 'lu lu-shield-check me-1', 'aria-hidden': 'true' }),
      CANARY_TEXT + ' Every host is read again from the console right before its batch is written, so the final counts can differ from this preview (it uses the index'
      + (p.index && p.index.lastSyncAt ? ' as of ' + d.relTime(p.index.lastSyncAt) : '') + (p.index && p.index.stale ? ', which is stale' : '') + ').']));
    body.appendChild(el('div', { className: 'te-hosts-head' }, [
      el('h3', { className: 'h6 mb-0', text: 'Per host: before → after' }),
      el('label', { className: 'form-check form-check-inline small mb-0 ms-auto' }, [
        el('input', { id: 'te-show-skipped', className: 'form-check-input', type: 'checkbox', onchange: function (e) { st.showSkipped = e.target.checked; st.page = 1; loadHosts(); } }),
        el('span', { className: 'form-check-label', text: 'Include skipped hosts' })
      ])
    ]));
    body.appendChild(el('div', { id: 'te-hosts', className: 'table-responsive' }));
    body.appendChild(el('div', { id: 'te-hosts-pager', className: 'te-pager' }));
    renderHostRows((p.sample || []).slice(0, 25), { page: 1, total_pages: Math.max(1, Math.ceil((t.targets || 0) / 25)), total: t.targets || 0 });
    loadHosts();
    body.appendChild(el('div', { className: 'te-confirm' }, [
      el('label', { className: 'form-label small mb-1', for: 'te-confirm-n' }, ['Type ', el('strong', { text: String(p.confirmCount) }), ' (the number of hosts this operation works on) to confirm:']),
      el('input', { id: 'te-confirm-n', className: 'form-control form-control-sm te-confirm-input', type: 'text', inputmode: 'numeric', autocomplete: 'off', 'aria-describedby': 'te-expires',
        oninput: function (e) { $('te-start').disabled = !confirmMatches(e.target.value, p.confirmCount); },
        onkeydown: function (e) { if (e.key === 'Enter' && confirmMatches(e.target.value, p.confirmCount)) { e.preventDefault(); start(); } } }),
      el('div', { id: 'te-expires', className: 'form-text', text: 'This preview is valid until ' + (p.expiresAt ? new Date(p.expiresAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : 'it expires') + '.' })
    ]));
    footer([
      revert ? null : button('btn-outline-secondary', 'Back', function () { st.preview = null; renderPick(readDraft(st.ctx.key)); }),
      el('span', { className: 'me-auto' }),
      button('btn-outline-secondary', 'Close', hide),
      button('btn-edr', revert ? 'Start revert' : 'Start', start, { id: 'te-start', disabled: true })
    ]);
    if (!p.confirmCount) {
      $('te-confirm-n').disabled = true;
      setError('No host needs this change: nothing to start.');
    }
  }

  function stat(value, label, cls) {
    var el = D().el;
    return el('div', { className: 'te-stat ' + (cls || '') }, [el('span', { className: 'te-stat-v', text: value }), el('span', { className: 'te-stat-l', text: label })]);
  }

  function loadHosts() {
    var p = st.preview;
    if (!p) return;
    var token = p.previewToken;
    tagsApi('operations/preview/' + encodeURIComponent(token) + '/hosts?page=' + st.page + '&per_page=25&skipped=' + (st.showSkipped ? 'true' : 'false')).then(function (r) {
      if (!st.preview || st.preview.previewToken !== token) return;
      renderHostRows(r.data || [], r.meta || {});
    }).catch(function (e) {
      if (errCode(e) === 'preview_expired') { expired(); return; }
      failed('Loading the hosts of the preview', e);
    });
  }

  function renderHostRows(rows, meta) {
    var d = D();
    var el = d.el;
    var box = $('te-hosts');
    if (!box) return;
    d.clear(box);
    var tb = el('tbody');
    rows.forEach(function (h) {
      var addIds = (h.adds || []).map(function (x) { return x.id || x.name; });
      var rmIds = (h.removes || []).map(function (x) { return x.id || x.name; });
      tb.appendChild(el('tr', { className: h.skipped ? 'is-skipped' : h.change === false ? 'is-same' : '' }, [
        el('td', { className: 'te-host' }, [el('span', { className: 'cell-trunc', text: h.name || h.protectedEntityId, title: h.protectedEntityId })]),
        el('td', null, [chipList(h.before, function (t) { return rmIds.indexOf(t.id) >= 0 ? 'tag-removed' : ''; })]),
        el('td', null, h.skipped ? [el('span', { className: 'small text-muted', text: 'skipped: ' + skipLabel(h.skipped) })]
          : [chipList(h.after, function (t) { return addIds.indexOf(t.id || t.name) >= 0 ? 'tag-added' : ''; })])
      ]));
    });
    if (!rows.length) tb.appendChild(el('tr', null, [el('td', { colspan: '3', className: 'text-muted small', text: 'No hosts on this page.' })]));
    box.appendChild(el('table', { className: 'table table-sm edr-table te-hosts-table mb-0' }, [
      el('thead', null, [el('tr', null, [el('th', { text: 'Host' }), el('th', { text: 'Before' }), el('th', { text: 'After' })])]), tb
    ]));
    var pager = $('te-hosts-pager');
    d.clear(pager);
    var pages = Math.max(1, meta.total_pages || 1);
    if (pages > 1) {
      pager.appendChild(button('btn-outline-secondary', 'Prev', function () { st.page--; loadHosts(); }, { disabled: st.page <= 1 ? true : null }));
      pager.appendChild(el('span', { className: 'small text-muted', text: 'Page ' + st.page + ' of ' + pages + ' · ' + fmtN(meta.total) + ' hosts' }));
      pager.appendChild(button('btn-outline-secondary', 'Next', function () { st.page++; loadHosts(); }, { disabled: st.page >= pages ? true : null }));
    }
  }

  function expired() {
    setError('The preview expired (it is valid for 10 minutes): compute it again.');
    footer([
      st.ctx && st.ctx.hosts ? button('btn-outline-secondary', 'Back', function () { st.preview = null; renderPick(readDraft(st.ctx.key)); }) : null,
      D().el('span', { className: 'me-auto' }),
      button('btn-outline-secondary', 'Close', hide),
      st.ctx && st.ctx.hosts ? button('btn-edr', 'Preview again', function () { setError(''); runPreview(); }) : null
    ]);
  }

  function start() {
    var p = st.preview;
    var input = $('te-confirm-n');
    if (!p || st.busy || !input || !confirmMatches(input.value, p.confirmCount)) return;
    st.busy = true;
    setError('');
    $('te-start').disabled = true;
    tagsApi('operations', { method: 'POST', body: { previewToken: p.previewToken, confirmCount: p.confirmCount } }).then(function (r) {
      st.busy = false;
      clearDraft();
      st.status = null;
      hide();
      var id = r && r.operation && r.operation.id;
      if (id) D().navigate('/dashboard/tags/operations/' + encodeURIComponent(id));
    }).catch(function (e) {
      if (errCode(e) === 'preview_expired') { st.busy = false; expired(); return; }
      failed('Start', e);
      if ($('te-start')) $('te-start').disabled = false;
    });
  }

  /** Revert: the server computes the inverse preview of operation `opId`; confirmation and start as above. */
  function openRevert(opId) {
    return status(true).then(function (s) {
      if (!canWrite(s)) return;
      st.ctx = { hosts: null, count: 0, label: 'the hosts of this operation', key: 'revert:' + opId };
      st.pick = { add: [], remove: [], newTags: [] };
      modal();
      $('te-title-text').textContent = 'Revert this operation';
      setError('');
      $('te-session').hidden = true;
      D().clear($('te-body'));
      $('te-body').appendChild(D().el('p', { className: 'text-muted small', text: 'Computing what reverting would change…' }));
      footer([button('btn-outline-secondary', 'Close', hide)]);
      show();
      return tagsApi('operations/' + encodeURIComponent(opId) + '/revert/preview', { method: 'POST', body: {} }).then(showPreview)
        .catch(function (e) { failed('Revert preview', e); });
    });
  }

  // ---------- tag edit / delete (Tags page) ----------
  function editTag(tag, done) {
    Promise.all([status(true), loadCatalogue().catch(function (e) { console.error('[tags] could not load the tag list (names are checked by the server only):', e); return null; })]).then(function (r) {
      var s = r[0];
      if (!canWrite(s)) return;
      var d = D();
      var el = d.el;
      var lim = s.limits || {};
      st.ctx = null;
      modal();
      $('te-title-text').textContent = 'Edit tag';
      setError('');
      $('te-session').hidden = true;
      var body = $('te-body');
      d.clear(body);
      var others = ((st.catalogue && st.catalogue.data) || []).filter(function (t) { return t.id !== tag.id; }).map(function (t) { return t.name; });
      var check = function () {
        var v = $('te-edit-name').value;
        var p = v.trim() === tag.name ? '' : newNameProblem(v, { nameMax: lim.nameMax || 40, existing: others, pending: [] });
        $('te-edit-name').classList.toggle('is-invalid', !!p);
        $('te-edit-problem').textContent = p;
        $('te-save').disabled = !!p || ($('te-edit-name').value.trim() === tag.name && $('te-edit-desc').value.trim() === (tag.description || ''));
      };
      body.appendChild(el('div', { className: 'mb-3' }, [
        el('label', { className: 'form-label', for: 'te-edit-name', text: 'Name' }),
        el('input', { id: 'te-edit-name', className: 'form-control', type: 'text', maxlength: String((lim.nameMax || 40) + 20), value: tag.name, oninput: check }),
        el('div', { id: 'te-edit-problem', className: 'form-text text-danger', 'aria-live': 'polite' })
      ]));
      body.appendChild(el('div', { className: 'mb-2' }, [
        el('label', { className: 'form-label', for: 'te-edit-desc', text: 'Description' }),
        el('input', { id: 'te-edit-desc', className: 'form-control', type: 'text', maxlength: String(lim.descriptionMax || 100), value: tag.description || '', oninput: check })
      ]));
      body.appendChild(el('p', { className: 'small text-muted', text: 'Hosts keep the tag: the console keys tags by id, so a rename changes only the name shown everywhere.' }));
      footer([
        el('span', { className: 'me-auto' }),
        button('btn-outline-secondary', 'Cancel', hide),
        button('btn-edr', 'Save', function () {
          var bodyReq = {};
          var n = $('te-edit-name').value.trim();
          var de = $('te-edit-desc').value.trim();
          if (n !== tag.name) bodyReq.name = n;
          if (de !== (tag.description || '')) bodyReq.description = de;
          $('te-save').disabled = true;
          tagsApi(encodeURIComponent(tag.id), { method: 'PATCH', body: bodyReq }).then(function () {
            hide();
            if (done) done();
          }).catch(function (e) { failed('Saving the tag', e); $('te-save').disabled = false; });
        }, { id: 'te-save', disabled: true })
      ]);
      show();
    });
  }

  function deleteTag(tag, done) {
    status(true).then(function (s) {
      if (!canWrite(s)) return;
      var d = D();
      var el = d.el;
      modal();
      st.ctx = null;
      $('te-title-text').textContent = 'Delete tag';
      setError('');
      $('te-session').hidden = true;
      var body = $('te-body');
      d.clear(body);
      body.appendChild(el('p', null, ['Delete the custom tag ', tagChip({ name: tag.name, type: 0 }), ' on the console?']));
      body.appendChild(el('div', { className: 'alert alert-warning py-2 small' }, [el('i', { className: 'lu lu-triangle-alert me-1', 'aria-hidden': 'true' }),
        'This cannot be undone. Console policy assignment rules (and detection or exclusion rules) may refer to this tag; check them first. The server checks on the console that no host carries it and refuses otherwise.']));
      footer([
        el('span', { className: 'me-auto' }),
        button('btn-outline-secondary', 'Cancel', hide),
        button('btn-danger', 'Delete tag', function () {
          $('te-del').disabled = true;
          tagsApi(encodeURIComponent(tag.id), { method: 'DELETE' }).then(function () {
            hide();
            if (done) done();
          }).catch(function (e) { failed('Deleting the tag', e); $('te-del').disabled = false; });
        }, { id: 'te-del' })
      ]);
      show();
    });
  }

  window.EdrTagEditor = {
    status: status, canWrite: canWrite, open: open, openRevert: openRevert, editTag: editTag, deleteTag: deleteTag,
    skipLabel: skipLabel, tagChip: tagChip, chipList: chipList, errText: errText, errCode: errCode
  };
})();
