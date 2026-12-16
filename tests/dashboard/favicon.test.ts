/**
 * The service's icon: the files under /dashboard/ and /favicon.ico answer with their types and the usual
 * headers, every HTML page the service serves links them, and the navbar draws the same mark.
 */
import fs from 'fs';
import path from 'path';
import express from 'express';
import request from 'supertest';
import { registerDashboard, CSP } from '../../src/dashboard/index.js';
import { DOCS_VIEWERS, docsCsp, docsPageHtml } from '../../src/server/api-docs.js';
import type { FileQueuePort } from '../../src/dashboard/queue-port.js';

const PUBLIC = path.resolve(__dirname, '../../src/dashboard/public');
const port: FileQueuePort = { submit: async () => ({ jobId: 'j' }), get: async () => null, cancel: async () => false, content: async () => null };

const ICON_LINKS = [
  '<link rel="icon" href="/dashboard/favicon-32.png" type="image/png" sizes="32x32">',
  '<link rel="icon" href="/dashboard/favicon.svg" type="image/svg+xml">',
  '<link rel="apple-touch-icon" href="/dashboard/apple-touch-icon.png">',
];
const MARK_PATHS = ['<rect x="2" y="2" width="28" height="28" rx="5" fill="#d9272e"/>', 'M9.5 9.5 16.5 16l-7 6.5', 'M18.5 22.5h5'];

const binary = (r: request.Request): request.Request =>
  r.buffer(true).parse((res, cb) => { const parts: Buffer[] = []; res.on('data', (c: Buffer) => parts.push(c)); res.on('end', () => cb(null, Buffer.concat(parts))); });

/** Every .html file under a directory (vendor excluded). */
function htmlFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return e.name === 'vendor' ? [] : htmlFiles(p);
    return e.name.endsWith('.html') ? [p] : [];
  });
}

describe('favicon', () => {
  let app: express.Express;
  beforeAll(async () => {
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    app = express();
    const handle = registerDashboard(app, { port: 0, queuePort: port, deviceLookup: async () => [], dbPath: ':memory:', startSync: false });
    await handle.ready;
  });

  it.each([
    ['/dashboard/favicon.svg', /^image\/svg\+xml/],
    ['/dashboard/favicon-32.png', /^image\/png$/],
    ['/dashboard/apple-touch-icon.png', /^image\/png$/],
    ['/dashboard/favicon.ico', /^image\/(x-icon|vnd\.microsoft\.icon)$/],
    ['/favicon.ico', /^image\/x-icon$/],
  ] as const)('%s answers 200 with its type, nosniff and a short cache', async (url, type) => {
    const res = await binary(request(app).get(url));
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(type);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['content-security-policy']).toBe(CSP);
    expect(res.headers['cache-control']).toBe('no-cache');
    expect((res.body as Buffer).length).toBeGreaterThan(100);
  });

  it('/favicon.ico is the ICO of /dashboard/ (16 and 32 px)', async () => {
    const body = (await binary(request(app).get('/favicon.ico'))).body as Buffer;
    expect(body.equals(fs.readFileSync(path.join(PUBLIC, 'favicon.ico')))).toBe(true);
    expect(body.readUInt16LE(0)).toBe(0);
    expect(body.readUInt16LE(2)).toBe(1); // icon
    expect(body.readUInt16LE(4)).toBe(2);
    expect([body[6], body[22]]).toEqual([16, 32]);
  });

  it('the PNGs have the sizes their links declare', () => {
    for (const [file, size] of [['favicon-32.png', 32], ['apple-touch-icon.png', 180]] as const) {
      const png = fs.readFileSync(path.join(PUBLIC, file));
      expect(png.subarray(1, 4).toString('ascii')).toBe('PNG');
      expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([size, size]);
    }
  });

  it('the SVG is the mark with the service name as its title; the navbar draws the same mark, hidden from screen readers', () => {
    const svg = fs.readFileSync(path.join(PUBLIC, 'favicon.svg'), 'utf8');
    const navbar = fs.readFileSync(path.join(PUBLIC, 'components/edr-navbar.js'), 'utf8');
    expect(svg).toContain('<title>BitDefender Helper tool</title>');
    for (const p of MARK_PATHS) {
      expect(svg).toContain(p);
      expect(navbar).toContain(p);
    }
    expect(navbar).toMatch(/<svg class="edr-brand-mark"[^>]*aria-hidden="true"/);
    expect(navbar).not.toContain('lu-shield me-2');
  });

  it('every HTML file in the dashboard and setup bundles links the icons', () => {
    const files = [...htmlFiles(PUBLIC), ...htmlFiles(path.resolve(__dirname, '../../src/setup/public'))];
    expect(files.length).toBeGreaterThanOrEqual(3);
    for (const f of files) {
      const html = fs.readFileSync(f, 'utf8');
      for (const l of ICON_LINKS) expect({ f, has: html.includes(l) }).toEqual({ f, has: true });
      expect(html).not.toContain('href="data:,"');
    }
  });

  it('served pages link the icons: dashboard, signed-in page and every API docs viewer (whose CSP allows same-origin images)', async () => {
    const pages = [(await request(app).get('/dashboard/')).text, (await request(app).get('/dashboard/signed-in.html')).text,
      ...DOCS_VIEWERS.map(v => docsPageHtml(v))];
    for (const html of pages) for (const l of ICON_LINKS) expect(html).toContain(l);
    for (const v of DOCS_VIEWERS) expect(docsCsp(v)).toContain("img-src 'self'");
    expect(CSP).toContain("img-src 'self'");
  });
});
