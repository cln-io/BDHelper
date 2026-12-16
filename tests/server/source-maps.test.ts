/**
 * No served asset names a source map we do not ship: DevTools requests every `sourceMappingURL` it sees, and a
 * missing map is a 404 per file per page load (an [http] line, an error log record, a red line in the browser
 * console). The maps are not shipped (size): vendored files carry no such comment, and the API docs build step
 * strips it from the copied third-party bundles.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { copyDocsAssets } from '../../src/server/api-docs-build.js';
import { DOCS_ASSETS, patchDocsAsset, stripSourceMapComments } from '../../src/server/api-docs.js';

/** Directories served as static files (express.static in src/dashboard/index.ts and src/setup/index.ts, docs page assets). */
const SERVED_DIRS = ['src/dashboard/public', 'src/setup/public', 'src/server/api-docs-public'];
const MAP_REF = /^[ \t]*(?:\/\/|\/\*)[#@][ \t]*sourceMappingURL=(\S+?)(?:[ \t]*\*\/)?[ \t]*$/gm;

function assetFiles(dir: string): string[] {
  const out: string[] = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...assetFiles(p));
    else if (/\.(m?js|css)$/i.test(e.name)) out.push(p);
  }
  return out;
}

/** The map targets a file names that are not present next to it (data: URIs carry the map inline: fine). */
function missingMaps(text: string, dir: string, present: (target: string) => boolean = t => fs.existsSync(path.resolve(dir, t))): string[] {
  const missing: string[] = [];
  for (const m of text.matchAll(MAP_REF)) {
    const target = m[1].replace(/\*\/$/, '');
    if (target.startsWith('data:')) continue;
    if (!present(target)) missing.push(target);
  }
  return missing;
}

describe('source map references of served assets', () => {
  it('dashboard, setup and docs page directories: every sourceMappingURL target is present', () => {
    const bad: string[] = [];
    const files = SERVED_DIRS.flatMap(d => assetFiles(path.join(process.cwd(), d)));
    expect(files.length).toBeGreaterThan(3);
    for (const f of files) {
      for (const t of missingMaps(fs.readFileSync(f, 'utf8'), path.dirname(f))) bad.push(`${path.relative(process.cwd(), f)} -> ${t}`);
    }
    expect(bad).toEqual([]);
  });

  it('API docs assets as served (patched from the checkout): no map reference (no .map is served there)', () => {
    const bad: string[] = [];
    for (const [name, asset] of Object.entries(DOCS_ASSETS)) {
      const src = path.join(process.cwd(), asset.from);
      if (!fs.existsSync(src)) continue; // a checkout without node_modules: the build test covers it
      const { text } = patchDocsAsset(name, fs.readFileSync(src, 'utf8'));
      // /api-docs/assets/ serves only the DOCS_ASSETS names
      for (const t of missingMaps(text, '', t => Object.prototype.hasOwnProperty.call(DOCS_ASSETS, t))) bad.push(`${name} -> ${t}`);
    }
    expect(bad).toEqual([]);
  });

  it('the build step copies the docs bundles without their map comments', () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'bdh-maps-'));
    try {
      copyDocsAssets(process.cwd(), out);
      const bad: string[] = [];
      for (const name of Object.keys(DOCS_ASSETS)) {
        for (const t of missingMaps(fs.readFileSync(path.join(out, name), 'utf8'), out)) bad.push(`${name} -> ${t}`);
      }
      expect(bad).toEqual([]);
    } finally {
      fs.rmSync(out, { recursive: true, force: true });
    }
  });

  it('stripSourceMapComments removes only line-level comments that name a map file', () => {
    expect(stripSourceMapComments('a();\n//# sourceMappingURL=x.js.map')).toBe('a();\n');
    expect(stripSourceMapComments('a{}\n/*# sourceMappingURL=x.css.map */\n')).toBe('a{}\n');
    expect(stripSourceMapComments('a{}\n/*# sourceMappingURL=x.css.map*/')).toBe('a{}\n');
    // inline maps and the text inside a bundle's strings stay
    expect(stripSourceMapComments('a();\n//# sourceMappingURL=data:application/json;base64,e30=\n')).toBe('a();\n//# sourceMappingURL=data:application/json;base64,e30=\n');
    expect(stripSourceMapComments('var s="\\n//# sourceMappingURL="+u;\n')).toBe('var s="\\n//# sourceMappingURL="+u;\n');
  });
});
