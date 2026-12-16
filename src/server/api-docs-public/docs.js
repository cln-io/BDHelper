/* global window, document, console, getComputedStyle, MutationObserver, Scalar, SwaggerUIBundle, Redoc */
/*
 * Boots the API docs viewer of /api-docs/<viewer>. The page names the viewer and the spec URL in
 * data attributes on #api-docs (no inline script, so script-src stays 'self'); the viewer bundle is
 * loaded by the page before this file. Every hosted feature of the viewers is switched off: request
 * proxies, share / registry / dashboard links, assistants, MCP, telemetry, the online spec validator,
 * remote fonts and spec URLs taken from the query string. Requests made by "Try it out" / "Test Request"
 * go straight to this service (the spec's server is the requesting host).
 * The dashboard navbar keeps html.dark in sync with its theme toggle; each viewer follows it.
 */
(function () {
  'use strict';

  var root = document.getElementById('api-docs');
  if (!root) { console.error('[api-docs] #api-docs mount point missing'); return; }
  var viewer = root.getAttribute('data-viewer');
  var specUrl = root.getAttribute('data-docs-spec') || '/api-docs.json';
  var html = document.documentElement;

  function isDark() { return html.classList.contains('dark'); }
  function onThemeChange(fn) {
    new MutationObserver(fn).observe(html, { attributes: true, attributeFilter: ['class'] });
  }
  function token(name, fallback) {
    var v = getComputedStyle(html).getPropertyValue(name);
    return v && v.trim() ? v.trim() : fallback;
  }
  function fail(what, err) {
    console.error('[api-docs] ' + what + ':', err);
    var p = document.createElement('div');
    p.className = 'alert alert-danger m-3';
    p.setAttribute('role', 'alert');
    p.textContent = 'The ' + viewer + ' viewer could not start (' + what + '). The raw spec is at ' + specUrl + '.';
    root.appendChild(p);
  }

  function startScalar() {
    if (typeof Scalar === 'undefined' || !Scalar.createApiReference) return fail('Scalar bundle not loaded', new Error('Scalar missing'));
    var origin = window.location.origin;
    Scalar.createApiReference(root, {
      url: specUrl,
      // Look and feel
      forceDarkModeState: isDark() ? 'dark' : 'light',
      hideDarkModeToggle: true,
      withDefaultFonts: false,
      // The "Test Request" panel stays (same-origin requests); the separate API client app does not
      hideClientButton: true,
      // Hosted features off: no request proxy, no developer toolbar (share / registry upload),
      // no assistant chat, no MCP, no telemetry; any service URL left points back at this origin
      proxyUrl: '',
      showDeveloperTools: 'never',
      agent: { disabled: true },
      mcp: { disabled: true },
      telemetry: false,
      externalUrls: { dashboardUrl: origin, registryUrl: origin, proxyUrl: origin, apiBaseUrl: origin },
      persistAuth: false,
    });
    var sync = function () {
      document.body.classList.toggle('dark-mode', isDark());
      document.body.classList.toggle('light-mode', !isDark());
    };
    sync();
    onThemeChange(sync);
  }

  function startSwagger() {
    if (typeof SwaggerUIBundle === 'undefined') return fail('Swagger UI bundle not loaded', new Error('SwaggerUIBundle missing'));
    // swagger-ui.css themes on html.dark-mode: mirror the dashboard's html.dark onto it
    var sync = function () {
      if (html.classList.contains('dark-mode') !== isDark()) html.classList.toggle('dark-mode', isDark());
    };
    sync();
    onThemeChange(sync);
    SwaggerUIBundle({
      url: specUrl,
      domNode: root,
      presets: [SwaggerUIBundle.presets.apis],
      layout: 'BaseLayout',
      deepLinking: false,
      docExpansion: 'list',
      filter: true,
      showRequestHeaders: true,
      defaultModelsExpandDepth: 1,
      defaultModelExpandDepth: 1,
      displayRequestDuration: true,
      showCommonExtensions: true,
      // No spec URL / config from the query string, no badge from the online validator
      queryConfigEnabled: false,
      validatorUrl: null,
      persistAuthorization: false,
    });
  }

  function redocTheme() {
    var primary = token('--edr-primary', '#009ee0');
    var theme = {
      colors: { primary: { main: primary } },
      typography: { fontFamily: 'inherit', headings: { fontFamily: 'inherit' }, code: { fontFamily: token('--mono', 'monospace') } },
    };
    if (isDark()) {
      var bg = token('--bg', '#1e1e1e');
      var card = token('--bg-card', '#252526');
      var text = token('--text', '#e0e0e0');
      var muted = token('--text-muted', '#a0a0a0');
      var border = token('--border', '#3c3c3c');
      theme.colors.text = { primary: text, secondary: muted };
      theme.colors.border = { dark: border, light: border };
      theme.sidebar = { backgroundColor: card, textColor: text };
      theme.rightPanel = { backgroundColor: card, textColor: text };
      theme.schema = { nestedBackground: bg, typeNameColor: muted, typeTitleColor: muted };
      theme.codeBlock = { backgroundColor: bg };
    }
    return theme;
  }

  function startRedoc() {
    if (typeof Redoc === 'undefined') return fail('Redoc bundle not loaded', new Error('Redoc missing'));
    var render = function () {
      while (root.firstChild) root.removeChild(root.firstChild);
      html.classList.toggle('edr-docs-redoc-dark', isDark());
      Redoc.init(specUrl, { theme: redocTheme(), scrollYOffset: 0, hideHostname: false, expandResponses: '200,201' }, root, function (err) {
        if (err) fail('Redoc could not render the spec', err);
      });
    };
    render();
    // Redoc takes its theme only at init: render again when the navbar toggles dark mode
    var dark = isDark();
    onThemeChange(function () { if (isDark() !== dark) { dark = isDark(); render(); } });
  }

  var starters = { scalar: startScalar, swagger: startSwagger, redoc: startRedoc };
  if (!Object.prototype.hasOwnProperty.call(starters, viewer)) {
    fail('unknown viewer', new Error(String(viewer)));
    return;
  }
  try {
    starters[viewer]();
  } catch (e) {
    fail('startup error', e);
  }
})();
