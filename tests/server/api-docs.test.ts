/**
 * The API docs pages: three viewers over the same /api-docs.json, every asset same-origin, a tight CSP per
 * page, no inline script, hosted features of the viewers switched off.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import vm from 'vm';
import { copyDocsAssets } from '../../src/server/api-docs-build.js';
import request from 'supertest';
import { EDRAPIServer } from '../../src/server/api-server.js';
import { DOCS_ASSETS, DOCS_ASSET_DIST_DIR, DOCS_LICENSES, DOCS_VIEWERS, docsCsp, patchDocsAsset, resolveDocsAsset } from '../../src/server/api-docs.js';

jest.unmock('swagger-jsdoc');
jest.unmock('../../src/server/swagger-config.js');
jest.mock('../../src/client/edr-client.js');

const BASE = [
  "default-src 'none'", "script-src 'self'", "img-src 'self' data:", "font-src 'self'", "connect-src 'self'",
  "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
];
const EXPECTED_CSP: Record<string, string> = {
  scalar: "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-src blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  swagger: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  redoc: "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src blob:; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};
const BUNDLE: Record<string, string> = {
  scalar: '/api-docs/assets/scalar-standalone.js',
  swagger: '/api-docs/assets/swagger-ui-bundle.js',
  redoc: '/api-docs/assets/redoc.standalone.js',
};

/** Every src= / href= in a page */
const refs = (html: string): string[] => [...html.matchAll(/\s(?:src|href)="([^"]*)"/g)].map(m => m[1]);

describe('API docs pages', () => {
  let server: EDRAPIServer;
  let app: any;
  beforeAll(() => {
    process.env.BITDEFENDER_MFA_SEED = 'JBSWY3DPEHPK3PXP';
    process.env.NODE_ENV = 'test';
    server = new EDRAPIServer();
    app = (server as any).app;
  });
  afterAll(async () => {
    await server.stop();
  });

  it('/api-docs (the navbar link) and unknown viewers go to Scalar', async () => {
    for (const p of ['/api-docs', '/api-docs/', '/api-docs/nope', '/api-docs/__proto__']) {
      const res = await request(app).get(p);
      expect(res.status).toBe(302);
      expect(res.headers.location).toBe('/api-docs/scalar');
    }
  });

  it.each(DOCS_VIEWERS)('/api-docs/%s: HTML with its viewer, the switcher and its own CSP', async viewer => {
    const res = await request(app).get(`/api-docs/${viewer}`);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/^text\/html/);
    expect(res.headers['content-security-policy']).toBe(EXPECTED_CSP[viewer]);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    const html: string = res.text;
    expect(html).toContain(`data-viewer="${viewer}"`);
    expect(html).toContain('data-docs-spec="/api-docs.json"');
    expect(html).toContain(`<script src="${BUNDLE[viewer]}" defer></script>`);
    expect(html).toContain('<script src="/api-docs/assets/docs.js" defer></script>');
    expect(html).toContain('<edr-navbar></edr-navbar>');
    // The switcher: all three viewers, the current one marked
    for (const v of DOCS_VIEWERS) expect(html).toContain(`href="/api-docs/${v}"`);
    expect(html).toMatch(new RegExp(`class="edr-docs-subnav-link active" href="/api-docs/${viewer}" aria-current="page"`));
    // No other viewer's bundle, no inline script or style, nothing from another host, no setup page
    for (const [v, b] of Object.entries(BUNDLE)) if (v !== viewer) expect(html).not.toContain(b);
    expect(html).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/);
    expect(html).not.toMatch(/<style|\sstyle="/);
    expect(html).not.toMatch(/https?:\/\//);
    expect(html).not.toMatch(/\/setup/i);
    for (const r of refs(html)) expect(r).toMatch(/^(\/(?!\/)|data:,$)/);
  });

  it.each(DOCS_VIEWERS)('/api-docs/%s: every referenced asset answers 200 with its type', async viewer => {
    const html: string = (await request(app).get(`/api-docs/${viewer}`)).text;
    const local = refs(html).filter(r => r.startsWith('/') && r !== '/api-docs/' + viewer);
    expect(local.length).toBeGreaterThan(8);
    for (const url of local) {
      const res = await request(app).get(url).buffer(true).parse((r, cb) => { r.on('data', () => undefined); r.on('end', () => cb(null, null)); });
      if (res.status !== 200) throw new Error(`${url} answered ${res.status}`);
      const type = url.endsWith('.css') ? /^text\/css/ : url.endsWith('.js') ? /javascript/ : url.endsWith('.json') ? /json/ : /./;
      expect(res.headers['content-type']).toMatch(type);
    }
  });

  it('the boot script reads the page attributes and switches off every hosted feature', () => {
    const js = fs.readFileSync(resolveDocsAsset('docs.js') as string, 'utf8');
    expect(js).not.toMatch(/https?:\/\//);
    expect(js).not.toMatch(/\/setup/i);
    // Scalar
    expect(js).toContain("proxyUrl: ''");
    expect(js).toContain("showDeveloperTools: 'never'");
    expect(js).toContain('agent: { disabled: true }');
    expect(js).toContain('mcp: { disabled: true }');
    expect(js).toContain('telemetry: false');
    expect(js).toContain('withDefaultFonts: false');
    expect(js).toContain('hideClientButton: true');
    expect(js).toMatch(/externalUrls: \{ dashboardUrl: origin, registryUrl: origin, proxyUrl: origin, apiBaseUrl: origin \}/);
    // Swagger UI
    expect(js).toContain('validatorUrl: null');
    expect(js).toContain('queryConfigEnabled: false');
    // Redoc
    expect(js).toContain('Redoc.init(specUrl');
    const css = fs.readFileSync(resolveDocsAsset('docs.css') as string, 'utf8');
    expect(css).toMatch(/\.generate-sdk-button[\s\S]*display: none !important/);
    expect(css).not.toMatch(/https?:\/\/|@import|url\(/);
  });

  it('the vendored bundles still expose what docs.js calls, as classic scripts, and still use the classes docs.css hides', () => {
    const read = (name: string) => fs.readFileSync(resolveDocsAsset(name) as string, 'utf8');
    const scalar = read('scalar-standalone.js');
    const swagger = read('swagger-ui-bundle.js');
    const redoc = read('redoc.standalone.js');
    // Loaded with <script defer>, not type="module": a bundle that turned into an ES module (import / export
    // at top level, as Redoc 3's standalone did) would not parse as a classic script. Compiled, not run.
    for (const text of [scalar, swagger, redoc]) expect(() => new vm.Script(text)).not.toThrow();
    expect(scalar).toMatch(/window\.Scalar=\{createApiReference:/);
    expect(swagger).toMatch(/\.SwaggerUIBundle=/);
    expect(swagger).toContain('presets');
    expect(redoc).toMatch(/\be\.Redoc=/);
    expect(redoc).toContain('init:function');
    // A class renamed upstream would silently bring a hidden control back
    const css = read('docs.css');
    const hidden = [...css.matchAll(/\.edr-docs-scalar \.([a-z][a-z0-9-]*)/g)].map(m => m[1]).filter(c => c !== 'scalar-app');
    expect(hidden).toEqual(expect.arrayContaining(['generate-sdk-button', 'agent-button-container', 'operation-open-in']));
    for (const c of hidden) expect(scalar).toContain(c);
  });

  it('serves Redoc without its CDN logo; unknown asset names answer 404', async () => {
    const res = await request(app).get('/api-docs/assets/redoc.standalone.js');
    expect(res.status).toBe(200);
    expect(res.text).not.toContain('cdn.redoc.ly');
    expect(res.text).toContain('src:"data:,"');
    for (const name of ['nope.js', '__proto__', 'constructor', '..%2Fapp.ts', 'docs.js.map']) {
      const r = await request(app).get('/api-docs/assets/' + name);
      expect(r.status).toBe(404);
      expect(r.body.error).toBe('Not found');
    }
  });

  it('a patch whose target vanished is reported, an applied one is not', () => {
    expect(patchDocsAsset('redoc.standalone.js', 'x src:"https://cdn.redoc.ly/redoc/logo-mini.svg" y')).toEqual({ text: 'x src:"data:," y', missing: [] });
    expect(patchDocsAsset('redoc.standalone.js', 'x src:"data:," y').missing).toEqual([]);
    expect(patchDocsAsset('redoc.standalone.js', 'rewritten upstream').missing).toEqual(['Redocly CDN logo']);
  });

  it('every asset resolves; the policies never allow inline or eval script, remote hosts or plugins', () => {
    for (const name of Object.keys(DOCS_ASSETS)) expect(resolveDocsAsset(name)).not.toBeNull();
    for (const v of DOCS_VIEWERS) {
      const csp = docsCsp(v);
      for (const d of BASE) expect(csp.split('; ')).toContain(d);
      expect(csp).not.toMatch(/unsafe-eval|https?:|\*/);
      expect(csp.split('; ').find(d => d.startsWith('script-src'))).toBe("script-src 'self'");
    }
  });

  it('the build copy is what an image without src/ and dev packages serves (patched)', () => {
    const image = fs.mkdtempSync(path.join(os.tmpdir(), 'bdhelper-docs-'));
    try {
      const { files } = copyDocsAssets(process.cwd(), path.join(image, DOCS_ASSET_DIST_DIR));
      expect(files).toBeGreaterThanOrEqual(Object.keys(DOCS_ASSETS).length);
      for (const name of Object.keys(DOCS_ASSETS)) {
        expect(resolveDocsAsset(name, image)).toBe(path.join(image, DOCS_ASSET_DIST_DIR, name));
      }
      const redoc = fs.readFileSync(path.join(image, DOCS_ASSET_DIST_DIR, 'redoc.standalone.js'), 'utf8');
      expect(redoc).not.toContain('cdn.redoc.ly');
      for (const name of Object.keys(DOCS_LICENSES)) expect(fs.existsSync(path.join(image, DOCS_ASSET_DIST_DIR, 'licenses', name))).toBe(true);
    } finally {
      fs.rmSync(image, { recursive: true, force: true });
    }
  });

  it('/api-docs.json is still the spec every viewer loads', async () => {
    const res = await request(app).get('/api-docs.json').set('Host', 'bdhelper.example');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/json/);
    expect(res.body.openapi).toMatch(/^3\./);
    expect(res.body.servers).toEqual([expect.objectContaining({ url: 'http://bdhelper.example' })]);
    expect(JSON.stringify(res.body)).not.toMatch(/\/setup\//);
  });
});
