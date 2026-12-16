/**
 * Icon guard: every `lu-*` glyph used by the dashboard / setup / navbar front-end must
 *  - have a rule in vendor/lucide-icons.css (the ONE icon sheet every page loads; a glyph defined
 *    only in a page stylesheet renders as a filled square elsewhere, as lu-monitor did on /setup/),
 *  - and be used together with the `lu` base class (size, currentColor fill, mask settings).
 */
import fs from 'fs';
import path from 'path';

const ROOTS = ['src/dashboard/public', 'src/setup/public'];
const VENDOR = 'src/dashboard/public/vendor/lucide-icons.css';

function files(dir: string, ext: RegExp): string[] {
  const out: string[] = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== 'vendor') out.push(...files(p, ext)); } else if (ext.test(e.name)) out.push(p);
  }
  return out;
}

const sources = ROOTS.flatMap(r => files(r, /\.(html|js)$/));
const defined = new Set([...fs.readFileSync(VENDOR, 'utf8').matchAll(/\.(lu-[a-z0-9-]+)\s*[,{]/g)].map(m => m[1]));

describe('lucide icons', () => {
  it('scans the front-end', () => {
    expect(sources.length).toBeGreaterThan(4);
    expect(defined.size).toBeGreaterThan(100);
  });

  it('every lu-* glyph used has a rule in vendor/lucide-icons.css', () => {
    const missing: string[] = [];
    for (const f of sources) {
      const text = fs.readFileSync(f, 'utf8');
      for (const m of text.matchAll(/(?<![\w-])(lu-[a-z0-9]+(?:-[a-z0-9]+)*)(?![\w-])/g)) {
        if (!defined.has(m[1])) missing.push(`${f}: ${m[1]}`);
      }
    }
    expect([...new Set(missing)]).toEqual([]);
  });

  it('HTML class attributes with a glyph also carry the lu base class', () => {
    const bad: string[] = [];
    for (const f of sources) {
      for (const m of fs.readFileSync(f, 'utf8').matchAll(/class="([^"$]*\blu-[^"]*)"/g)) {
        if (!m[1].split(/\s+/).includes('lu')) bad.push(`${f}: class="${m[1]}"`);
      }
    }
    expect(bad).toEqual([]);
  });

  it('JS never sets a glyph class without the lu base class', () => {
    const bad: string[] = [];
    for (const f of sources.filter(s => s.endsWith('.js'))) {
      const text = fs.readFileSync(f, 'utf8');
      const patterns = [
        /className\s*[:=]\s*['"`]\s*lu-[a-z]/g, // className: 'lu-x'
        /\bel\(\s*'[a-z]+'\s*,\s*'lu-[a-z]/g, // el('i', 'lu-x')
        /class(?:Name)?\s*=\s*\\?["']lu-[a-z]/g, // class="lu-x" in templates
        /classList\.add\(\s*['"]lu-[a-z]/g,
      ];
      for (const re of patterns) for (const m of text.matchAll(re)) bad.push(`${f}: ${m[0]}`);
    }
    expect(bad).toEqual([]);
  });
});
