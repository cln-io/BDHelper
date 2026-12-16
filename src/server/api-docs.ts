/**
 * API documentation pages: the same generated spec (/api-docs.json) in three viewers, one per URL,
 * each with a "Viewer" switcher under the dashboard navbar:
 *
 *   /api-docs          -> 302 /api-docs/scalar (the default viewer)
 *   /api-docs/scalar   Scalar API reference (@scalar/api-reference standalone bundle)
 *   /api-docs/swagger  Swagger UI (swagger-ui-dist)
 *   /api-docs/redoc    Redoc (redoc standalone bundle)
 *
 * Every asset is served by this service (no CDN): the viewer bundles under /api-docs/assets/, copied to
 * dist/api-docs/assets by `npm run build` (api-docs-build.ts) and read from node_modules / src when running
 * from a checkout; the navbar and its styles come from /dashboard. The pages carry no inline script: the
 * viewer and the spec URL are data attributes read by /api-docs/assets/docs.js, which also switches off the
 * hosted features of the viewers (proxies, sharing, assistants, telemetry, validators, remote fonts).
 *
 * Each page gets its own Content-Security-Policy with only what that viewer needs (docsCsp). The pages sit
 * behind the same reverse-proxy login as the rest of the service; no auth is added or removed here.
 */
import fs from 'fs';
import path from 'path';
import express from 'express';
import { BRAND_NAME } from '../brand.js';

export const DOCS_VIEWERS = ['scalar', 'swagger', 'redoc'] as const;
export type DocsViewer = typeof DOCS_VIEWERS[number];
export const DEFAULT_DOCS_VIEWER: DocsViewer = 'scalar';
export const DOCS_SPEC_URL = '/api-docs.json';
export const DOCS_ASSET_PREFIX = '/api-docs/assets/';
/** Where `npm run build` copies the assets (relative to the working directory, like dist/openapi.json). */
export const DOCS_ASSET_DIST_DIR = 'dist/api-docs/assets';

interface DocsAsset {
  /** Source in a checkout, relative to the working directory. */
  from: string;
  type: string;
  /**
   * Literal text replacements applied when the file is copied at build time and when it is served from a
   * checkout (idempotent: an already patched copy no longer contains `find`).
   */
  replace?: Array<{ find: string; with: string; why: string }>;
  /**
   * Third-party bundle whose `sourceMappingURL` comment points at a map we do not ship: the comment is removed
   * (at build time and when served from a checkout), so DevTools does not request the map (a 404 per load).
   */
  stripSourceMap?: boolean;
}

/** A line that is only a source-map comment pointing at a file (data: URIs carry the map inline and stay). */
const SOURCE_MAP_COMMENT = /^[ \t]*(?:\/\/[#@][ \t]*sourceMappingURL=(?!data:)\S+|\/\*[#@][ \t]*sourceMappingURL=(?!data:)[^*]*?\*\/)[ \t]*(?:\r?\n|$)/gm;

/** The text without its line-level `sourceMappingURL` comments that name a map file. */
export function stripSourceMapComments(text: string): string {
  return text.replace(SOURCE_MAP_COMMENT, '');
}

/** True when the served bytes differ from the source file (replacements or a stripped map comment). */
export function docsAssetPatched(name: string): boolean {
  const a = Object.prototype.hasOwnProperty.call(DOCS_ASSETS, name) ? DOCS_ASSETS[name] : undefined;
  return !!(a && (a.replace?.length || a.stripSourceMap));
}

/** Every file the docs pages load from /api-docs/assets/, with its source. Nothing else is served there. */
export const DOCS_ASSETS: Record<string, DocsAsset> = {
  'docs.js': { from: 'src/server/api-docs-public/docs.js', type: 'application/javascript; charset=utf-8' },
  'docs.css': { from: 'src/server/api-docs-public/docs.css', type: 'text/css; charset=utf-8' },
  'scalar-standalone.js': { from: 'node_modules/@scalar/api-reference/dist/browser/standalone.js', type: 'application/javascript; charset=utf-8', stripSourceMap: true },
  'swagger-ui-bundle.js': { from: 'node_modules/swagger-ui-dist/swagger-ui-bundle.js', type: 'application/javascript; charset=utf-8' },
  'swagger-ui.css': { from: 'node_modules/swagger-ui-dist/swagger-ui.css', type: 'text/css; charset=utf-8', stripSourceMap: true },
  'redoc.standalone.js': {
    from: 'node_modules/redoc/bundles/redoc.standalone.js', type: 'application/javascript; charset=utf-8', stripSourceMap: true,
    // The sidebar footer always loads its logo from Redocly's CDN (no option turns it off). "data:," does not
    // decode as an image, so the component's onError drops the <img>: no request, no CSP report.
    replace: [{ find: 'src:"https://cdn.redoc.ly/redoc/logo-mini.svg"', with: 'src:"data:,"', why: 'Redocly CDN logo' }],
  },
};

/** The asset's text with its replacements applied, and the replacements whose text was not found. */
export function patchDocsAsset(name: string, text: string): { text: string; missing: string[] } {
  const missing: string[] = [];
  for (const r of DOCS_ASSETS[name]?.replace ?? []) {
    if (text.includes(r.find)) text = text.split(r.find).join(r.with);
    else if (!text.includes(r.with)) missing.push(r.why);
  }
  if (DOCS_ASSETS[name]?.stripSourceMap) text = stripSourceMapComments(text);
  return { text, missing };
}

/**
 * Licence files of the vendored bundles, copied to dist/api-docs/assets/licenses at build time (not served).
 * @scalar/api-reference (MIT) ships its LICENSE and the notices of the third-party code it bundles; its
 * package.json is kept too, for the version.
 */
export const DOCS_LICENSES: Record<string, string> = {
  'package.scalar-api-reference.json': 'node_modules/@scalar/api-reference/package.json',
  'LICENSE.scalar-api-reference': 'node_modules/@scalar/api-reference/LICENSE',
  'THIRD_PARTY_NOTICES.scalar-api-reference': 'node_modules/@scalar/api-reference/THIRD_PARTY_NOTICES',
  'LICENSE.swagger-ui-dist': 'node_modules/swagger-ui-dist/LICENSE',
  'NOTICE.swagger-ui-dist': 'node_modules/swagger-ui-dist/NOTICE',
  'swagger-ui-bundle.js.LICENSE.txt': 'node_modules/swagger-ui-dist/swagger-ui-bundle.js.LICENSE.txt',
  'LICENSE.redoc': 'node_modules/redoc/LICENSE',
  'redoc.standalone.js.LICENSE.txt': 'node_modules/redoc/bundles/redoc.standalone.js.LICENSE.txt',
};

const VIEWER_META: Record<DocsViewer, { label: string; icon: string; styles: string[]; scripts: string[] }> = {
  scalar: { label: 'Scalar', icon: 'lu-book-open', styles: [], scripts: ['scalar-standalone.js'] },
  swagger: { label: 'Swagger', icon: 'lu-braces', styles: ['swagger-ui.css'], scripts: ['swagger-ui-bundle.js'] },
  redoc: { label: 'Redoc', icon: 'lu-book', styles: [], scripts: ['redoc.standalone.js'] },
};

/**
 * Per-viewer CSP. Shared base: everything same-origin, no inline or eval script, no frames, no plugins.
 * Scalar and Redoc inject their component styles as <style> elements at runtime (Vue / styled-components,
 * no nonce hook in the standalone bundles), so those two pages, and only those, allow inline styles.
 * Redoc runs its search index in a Worker created from a blob: URL, so only its page allows blob: workers.
 * Scalar's request panel previews an HTML response body in an iframe loaded from a blob: URL (a blob document
 * inherits this page's policy), so only its page allows blob: frames.
 */
export function docsCsp(viewer: DocsViewer): string {
  const inlineStyles = viewer === 'scalar' || viewer === 'redoc';
  return [
    "default-src 'none'",
    "script-src 'self'",
    inlineStyles ? "style-src 'self' 'unsafe-inline'" : "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    viewer === 'redoc' ? 'worker-src blob:' : "worker-src 'none'",
    viewer === 'scalar' ? 'frame-src blob:' : "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

const escapeHtml = (s: string): string =>
  s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));

/** The page for one viewer: navbar, viewer switcher, a mount point; no inline script or style. */
export function docsPageHtml(viewer: DocsViewer): string {
  const meta = VIEWER_META[viewer];
  const switcher = DOCS_VIEWERS.map(v => {
    const m = VIEWER_META[v];
    const on = v === viewer;
    return `        <li><a class="edr-docs-subnav-link${on ? ' active' : ''}" href="/api-docs/${v}"${on ? ' aria-current="page"' : ''}>` +
      `<i class="lu ${m.icon} me-1"></i>${escapeHtml(m.label)}</a></li>`;
  }).join('\n');
  const css = ['/dashboard/vendor/bootstrap.css', '/dashboard/vendor/lucide-icons.css', '/dashboard/vendor/fonts/fonts.css',
    '/dashboard/style.css', '/dashboard/theme.css', ...meta.styles.map(f => DOCS_ASSET_PREFIX + f), DOCS_ASSET_PREFIX + 'docs.css'];
  const js = ['/dashboard/vendor/bootstrap.bundle.js', ...meta.scripts.map(f => DOCS_ASSET_PREFIX + f), DOCS_ASSET_PREFIX + 'docs.js'];
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>${BRAND_NAME} API (${escapeHtml(meta.label)})</title>
  <link rel="icon" href="/dashboard/favicon-32.png" type="image/png" sizes="32x32">
  <link rel="icon" href="/dashboard/favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="/dashboard/apple-touch-icon.png">
${css.map(h => `  <link rel="stylesheet" href="${h}">`).join('\n')}
  <script src="/dashboard/components/edr-navbar.js"></script>
${js.map(s => `  <script src="${s}" defer></script>`).join('\n')}
</head>
<body class="edr-docs edr-docs-${viewer}">
  <edr-navbar></edr-navbar>
  <nav class="edr-docs-subnav" aria-label="API docs viewers">
    <div class="container-fluid">
      <span class="edr-docs-subnav-label">Viewer</span>
      <ul class="edr-docs-subnav-nav">
${switcher}
      </ul>
      <a class="edr-docs-subnav-raw" href="${DOCS_SPEC_URL}"><i class="lu lu-file-code me-1"></i>Raw spec (JSON)</a>
    </div>
  </nav>
  <main id="api-docs" class="edr-docs-pane" data-viewer="${viewer}" data-docs-spec="${DOCS_SPEC_URL}"></main>
</body>
</html>
`;
}

/** True when the sources are next to the process (tsx, jest, local runs); false in the Docker image. */
const sourcesPresent = (cwd: string): boolean => fs.existsSync(path.join(cwd, 'src/server/app.ts'));

/** The file behind /api-docs/assets/<name>: the checkout's source when present, else the built copy. */
export function resolveDocsAsset(name: string, cwd: string = process.cwd()): string | null {
  const asset = Object.prototype.hasOwnProperty.call(DOCS_ASSETS, name) ? DOCS_ASSETS[name] : undefined;
  if (!asset) return null;
  const built = path.resolve(cwd, DOCS_ASSET_DIST_DIR, name);
  const source = path.resolve(cwd, asset.from);
  const order = sourcesPresent(cwd) ? [source, built] : [built, source];
  return order.find(f => fs.existsSync(f)) ?? null;
}

const isViewer = (v: string): v is DocsViewer => (DOCS_VIEWERS as readonly string[]).includes(v);

function setDocsHeaders(res: express.Response, csp?: string): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (csp) {
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Frame-Options', 'DENY');
  }
}

const patchedCache = new Map<string, { mtimeMs: number; body: Buffer }>();

/** A patched asset's bytes, read once per file version. */
function patchedAsset(name: string, file: string): Buffer {
  const { mtimeMs } = fs.statSync(file);
  const hit = patchedCache.get(file);
  if (hit && hit.mtimeMs === mtimeMs) return hit.body;
  const { text, missing } = patchDocsAsset(name, fs.readFileSync(file, 'utf8'));
  if (missing.length) console.warn(`[api-docs] ${name}: patch target not found (${missing.join(', ')}); the bundle changed upstream`);
  const body = Buffer.from(text, 'utf8');
  patchedCache.set(file, { mtimeMs, body });
  return body;
}

/** Registers /api-docs, /api-docs/{viewer} and /api-docs/assets/{file}. /api-docs.json stays in app.ts. */
export function registerApiDocs(app: express.Application): void {
  const missing = Object.keys(DOCS_ASSETS).filter(n => !resolveDocsAsset(n));
  if (missing.length) {
    console.error(`[api-docs] viewer assets not found (run npm ci / npm run build): ${missing.join(', ')}; those pages will not render`);
  }

  app.get('/api-docs', (_req, res) => {
    res.redirect(302, `/api-docs/${DEFAULT_DOCS_VIEWER}`);
  });

  app.get('/api-docs/assets/:file', (req, res) => {
    const name = req.params.file;
    const file = resolveDocsAsset(name);
    if (!file) {
      console.warn(`[api-docs] asset not found: ${name.slice(0, 80)}`);
      setDocsHeaders(res);
      return res.status(404).json({ error: 'Not found', timestamp: new Date().toISOString() });
    }
    setDocsHeaders(res);
    res.type(DOCS_ASSETS[name].type);
    if (docsAssetPatched(name)) {
      let body: Buffer;
      try {
        body = patchedAsset(name, file);
      } catch (e) {
        console.error(`[api-docs] cannot read ${name}: ${e instanceof Error ? e.message : String(e)}`);
        return res.status(500).json({ error: 'Asset unavailable', timestamp: new Date().toISOString() });
      }
      res.setHeader('Cache-Control', 'no-cache');
      return res.send(body);
    }
    // root + base name: Express 5 sendFile 404s (dotfiles: ignore) an absolute path through any dot-directory
    res.sendFile(path.basename(file), { root: path.dirname(file), headers: { 'Cache-Control': 'no-cache' }, cacheControl: false }, err => {
      if (err && !res.headersSent) {
        console.error(`[api-docs] cannot send ${name}: ${err.message}`);
        res.status(500).json({ error: 'Asset unavailable', timestamp: new Date().toISOString() });
      } else if (err) {
        console.error(`[api-docs] sending ${name} failed: ${err.message}`);
      }
    });
  });

  // Unknown viewer names go to the default viewer (as /api-docs does)
  app.get('/api-docs/:viewer', (req, res) => {
    const viewer = req.params.viewer.toLowerCase();
    if (!isViewer(viewer)) return res.redirect(302, `/api-docs/${DEFAULT_DOCS_VIEWER}`);
    setDocsHeaders(res, docsCsp(viewer));
    res.setHeader('Cache-Control', 'no-cache');
    res.type('html').send(docsPageHtml(viewer));
  });
}
