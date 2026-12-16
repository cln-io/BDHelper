/* global document, fetch, window, console, navigator, history, URL, Blob */
/* MCP briefing card on the Status page (every dashboard user): GET /dashboard/api/mcp/skills (SKILLS.md for chat
 * clients, src/mcp/skills-doc.ts). "Show briefing" displays the document, "Copy" copies it, "Download" offers the
 * formats the server lists (formats[]; fetched as a file so a failure is shown here instead of a JSON page).
 * The open document follows the URL: /dashboard/status/mcp (replaceState), restored on load and on Back/Forward.
 * Failures are shown on the card and logged (console.error; client-errors.js reports the failed API call to the
 * service log). Text is inserted via textContent only (CSP: no inline scripts or handlers). */
(function () {
  'use strict';

  var API = '/dashboard/api/mcp/skills';
  var PATH = '/dashboard/status/mcp';
  var state = { doc: null, loading: null, open: false };

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function onRoute() { return /^\/dashboard\/status\/mcp\/?$/.test(window.location.pathname); }
  function onStatus() { return /^\/dashboard\/status\/?$/.test(window.location.pathname); }

  function showError(msg) {
    var b = $('mcp-error');
    b.textContent = msg || '';
    b.hidden = !msg;
  }

  function errorOf(resp) {
    return resp.json().catch(function () { return null; }).then(function (data) {
      return new Error((data && (data.error || data.message)) || ('HTTP ' + resp.status));
    });
  }

  /** The document (once per page view; Show / Copy / a deep link share the one request). */
  function load() {
    if (state.doc) return Promise.resolve(state.doc);
    if (state.loading) return state.loading;
    $('mcp-status').textContent = 'loading…';
    state.loading = fetch(API, { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' })
      .then(function (resp) {
        if (!resp.ok) return errorOf(resp).then(function (e) { throw e; });
        return resp.json();
      })
      .then(function (doc) {
        state.doc = doc;
        render(doc);
        $('mcp-status').textContent = '';
        showError('');
        return doc;
      }, function (err) {
        $('mcp-status').textContent = '';
        console.error('[mcp-skills] the MCP briefing could not be loaded: ' + err.message);
        showError('The MCP briefing could not be loaded: ' + err.message);
        throw err;
      })
      .then(function (doc) { state.loading = null; return doc; }, function (err) { state.loading = null; throw err; });
    return state.loading;
  }

  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  function render(doc) {
    var pill = $('mcp-pill');
    pill.hidden = false;
    pill.className = 'badge ' + (doc.referenceAvailable ? 'badge-muted-info' : 'badge-muted-warning');
    pill.textContent = doc.referenceAvailable
      ? plural(doc.tools, 'tool', 'tools') + ' · ' + plural(doc.resources, 'resource', 'resources') + ' · ' + plural(doc.prompts, 'prompt', 'prompts')
      : 'reference unavailable';
    $('mcp-meta').textContent = doc.mcpUrl + ' · ' + plural(doc.lines, 'line', 'lines') + ' · ' + Math.round(doc.bytes / 1024) + ' KB';
    $('mcp-meta').title = 'Generated ' + new Date(doc.generatedAt).toLocaleString();
    var notes = [];
    if (doc.mcpEnabled === false) notes.push('The MCP endpoint is off on this server (MCP_ENABLED is not true): the briefing describes the tools it would serve.');
    if (doc.mcpUrlSource === 'request') notes.push('MCP_RESOURCE_URL is not set: the URLs in the briefing are this page\'s address.');
    if (!doc.referenceAvailable) notes.push('The tool reference could not be generated; the rest of the briefing is complete.');
    var n = $('mcp-notes');
    n.textContent = notes.join(' ');
    n.hidden = !notes.length;
    $('mcp-doc').textContent = doc.markdown;
    $('mcp-text').value = doc.markdown;
    renderFormats(doc.formats || []);
  }

  function renderFormats(formats) {
    var ul = $('mcp-formats');
    clear(ul);
    formats.forEach(function (f) {
      var li = el('li');
      var b = el('button', 'dropdown-item');
      b.type = 'button';
      b.setAttribute('data-format', f.key);
      b.appendChild(el('span', 'fw-semibold', f.label));
      b.appendChild(el('span', 'mcp-format-desc', f.target + ': ' + f.description));
      b.addEventListener('click', function () { download(f); });
      li.appendChild(b);
      ul.appendChild(li);
    });
  }

  /** Follow the UI in the URL (replaceState: showing the text is not a Back step). */
  function writeUrl(open) {
    var p = open ? PATH : '/dashboard/status';
    if (window.location.pathname === p) return;
    if (open ? !onStatus() : !onRoute()) return; // only between the Status page and its MCP view
    history.replaceState(null, '', p + window.location.search);
    window.dispatchEvent(new window.Event('edr:navchange'));
  }

  function setOpen(open, fromUrl) {
    state.open = open;
    var btn = $('mcp-show');
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.lastChild.textContent = open ? 'Hide briefing' : 'Show briefing';
    $('mcp-doc').hidden = !open || !state.doc;
    $('mcp-empty').hidden = open && !!state.doc;
    if (!fromUrl) writeUrl(open);
  }

  function toggle() {
    if (state.open) { setOpen(false); return; }
    load().then(function () { setOpen(true); }, function () { /* shown on the card */ });
  }

  /** Clipboard API, else the selected text area (execCommand, else the user presses Ctrl+C). */
  function copy() {
    var status = $('mcp-status');
    load().then(function (doc) {
      var fallback = function (why) {
        var ta = $('mcp-text');
        ta.hidden = false;
        ta.focus();
        ta.select();
        var ok = false;
        try { ok = document.execCommand && document.execCommand('copy'); } catch (e) { ok = false; }
        if (!ok) console.warn('[mcp-skills] copying the briefing to the clipboard was refused' + (why ? ': ' + why : '') + '; the text is selected for a manual copy');
        status.textContent = ok ? 'Copied.' : 'Text selected: press Ctrl+C (⌘C) to copy.';
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(doc.markdown).then(function () { status.textContent = 'Copied to the clipboard.'; },
          function (e) { fallback(e && e.message); });
      } else fallback('no clipboard API');
    }, function () { /* shown on the card */ });
  }

  /** Fetch the file and save it (a failed download shows its reason here rather than navigating to a JSON error). */
  function download(f) {
    var status = $('mcp-status');
    status.textContent = 'preparing ' + f.filename + '…';
    showError('');
    fetch(API + '/download?format=' + encodeURIComponent(f.key), { credentials: 'same-origin', cache: 'no-store' })
      .then(function (resp) {
        if (!resp.ok) return errorOf(resp).then(function (e) { throw e; });
        // A sign-in page after an ended session also answers 200: only an attachment is saved
        if (!/^attachment/i.test(resp.headers.get('Content-Disposition') || '')) {
          throw new Error('unexpected answer (' + (resp.headers.get('Content-Type') || 'no content type') + '); the sign-in session may have ended: reload the page');
        }
        return resp.blob();
      })
      .then(function (blob) {
        var url = URL.createObjectURL(blob);
        var a = el('a');
        a.href = url;
        a.download = f.filename;
        a.hidden = true;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
        status.textContent = 'Downloaded ' + f.filename + '.';
      }, function (err) {
        status.textContent = '';
        console.error('[mcp-skills] download of the ' + f.key + ' format failed: ' + err.message);
        showError('Download failed (' + f.label + '): ' + err.message);
      });
  }

  /**
   * Bring the card into view and keep it there while the Status cards above it are still being laid out (a deep
   * link loads them in parallel): re-scroll a few times unless the user has scrolled in between.
   */
  function bringIntoView() {
    var card = $('mcp-card');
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

  /** The URL decides whether the text is open: /dashboard/status/mcp opens it (load, Back/Forward, a pasted link). */
  function onNav() {
    if ($('mcp-card').hidden) return;
    if (onRoute()) {
      $('mcp-card').scrollIntoView({ block: 'start' });
      if (!state.open) load().then(function () { if (onRoute() && !state.open) { setOpen(true, true); bringIntoView(); } }, function () { /* shown */ });
    } else if (state.open) setOpen(false, true); // any other path (the Status page, a sibling card, another view)
  }

  function init() {
    var card = $('mcp-card');
    if (!card || !window.EdrNavbar) return;
    window.EdrNavbar.loadMe().then(function (me) {
      if (!me) return;
      card.hidden = false;
      $('mcp-show').addEventListener('click', toggle);
      $('mcp-copy').addEventListener('click', copy);
      // The menu is filled from the server's list: load it when the menu is first opened
      $('mcp-download').addEventListener('click', function () { load().catch(function () { /* shown on the card */ }); });
      window.addEventListener('popstate', onNav);
      window.addEventListener('edr:navchange', onNav);
      if (onRoute()) window.setTimeout(onNav, 0);
    }, function () { /* not signed in: the card stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
