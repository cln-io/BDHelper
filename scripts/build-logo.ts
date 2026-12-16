/**
 * ONE-OFF GENERATOR for the project's logo files. Not part of the service or the build.
 *
 *   npx tsx scripts/build-logo.ts
 *
 * Writes into docs/logo/ (the files are committed):
 *   bdhelper-mark.svg            the mark alone ("prompt square", same drawing as src/dashboard/public/favicon.svg)
 *   bdhelper-logo-light.svg      mark + wordmark "BitDefender Helper tool", dark text, for light backgrounds
 *   bdhelper-logo-dark.svg       the same with light text, for dark backgrounds
 *   social-preview.svg / .png    1280x640 repository social preview (GitHub: Settings > Social preview)
 *   bdhelper-mark-{64,128,256,512}.png, bdhelper-logo-{light,dark}.png (96 px high) and @2x variants
 *
 * The wordmark is set in Montserrat (the dashboard's UI font, SIL OFL, vendored under
 * src/dashboard/public/vendor/fonts) and converted to outlines here, so the SVGs need no font and look the same
 * everywhere: the TrueType glyf outlines are read straight from the .ttf (cmap format 4, hmtx, loca, glyf incl.
 * composite glyphs) and kerned with the font's GPOS pair adjustments. PNGs are rendered from the SVGs with
 * rsvg-convert (librsvg); without it the script writes the SVGs only and says so.
 *
 * Only the project's own mark is used. This is an unofficial tool: nothing here imitates Bitdefender's logo,
 * emblem, typeface or brand colours.
 */
import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'docs/logo');
const FONTS = path.join(ROOT, 'src/dashboard/public/vendor/fonts');

export const BRAND_NAME = 'BitDefender Helper tool';
const MARK_RED = '#d9272e';

// ---------------------------------------------------------------- minimal TrueType reader

interface Font {
  unitsPerEm: number;
  ascender: number;
  glyphId(ch: string): number;
  advance(gid: number): number;
  kern(left: number, right: number): number;
  /** SVG path data of a glyph, font units, y up (flipped by the caller). */
  outline(gid: number): Array<Array<{ x: number; y: number; on: boolean }>>;
}

function loadFont(file: string): Font {
  const b = fs.readFileSync(file);
  const tables = new Map<string, number>();
  const n = b.readUInt16BE(4);
  for (let i = 0; i < n; i++) tables.set(b.toString('ascii', 12 + 16 * i, 16 + 16 * i), b.readUInt32BE(12 + 16 * i + 8));
  const t = (tag: string): number => {
    const o = tables.get(tag);
    if (o === undefined) throw new Error(`${file}: no ${tag} table`);
    return o;
  };
  const head = t('head');
  const unitsPerEm = b.readUInt16BE(head + 18);
  const longLoca = b.readInt16BE(head + 50) === 1;
  const hhea = t('hhea');
  const ascender = b.readInt16BE(hhea + 4);
  const numHMetrics = b.readUInt16BE(hhea + 34);
  const hmtx = t('hmtx');
  const loca = t('loca');
  const glyf = t('glyf');

  // cmap: format 4 subtable of the Unicode BMP encoding
  const cmap = t('cmap');
  let fmt4 = -1;
  for (let i = 0; i < b.readUInt16BE(cmap + 2); i++) {
    const rec = cmap + 4 + 8 * i;
    const off = cmap + b.readUInt32BE(rec + 4);
    if (b.readUInt16BE(off) === 4 && (b.readUInt16BE(rec) === 3 || b.readUInt16BE(rec) === 0)) { fmt4 = off; break; }
  }
  if (fmt4 < 0) throw new Error(`${file}: no cmap format 4`);
  const segX2 = b.readUInt16BE(fmt4 + 6);
  const ends = fmt4 + 14, starts = ends + segX2 + 2, deltas = starts + segX2, ranges = deltas + segX2;
  const glyphId = (ch: string): number => {
    const c = ch.codePointAt(0)!;
    for (let s = 0; s < segX2; s += 2) {
      if (b.readUInt16BE(ends + s) < c) continue;
      const start = b.readUInt16BE(starts + s);
      if (start > c) return 0;
      const delta = b.readUInt16BE(deltas + s), ro = b.readUInt16BE(ranges + s);
      if (!ro) return (c + delta) & 0xffff;
      const g = b.readUInt16BE(ranges + s + ro + 2 * (c - start));
      return g ? (g + delta) & 0xffff : 0;
    }
    return 0;
  };
  const advance = (gid: number): number => b.readUInt16BE(hmtx + 4 * Math.min(gid, numHMetrics - 1));
  const glyphOffset = (gid: number): [number, number] => longLoca
    ? [b.readUInt32BE(loca + 4 * gid), b.readUInt32BE(loca + 4 * gid + 4)]
    : [b.readUInt16BE(loca + 2 * gid) * 2, b.readUInt16BE(loca + 2 * gid + 2) * 2];

  const outline = (gid: number): Array<Array<{ x: number; y: number; on: boolean }>> => {
    const [from, to] = glyphOffset(gid);
    if (to <= from) return [];
    const g = glyf + from;
    const nContours = b.readInt16BE(g);
    if (nContours < 0) {
      // Composite: components with x/y offsets (args as words or bytes; scales are not used by these glyphs)
      const out: Array<Array<{ x: number; y: number; on: boolean }>> = [];
      let p = g + 10;
      for (;;) {
        const flags = b.readUInt16BE(p), comp = b.readUInt16BE(p + 2);
        p += 4;
        let dx: number, dy: number;
        if (flags & 1) { dx = b.readInt16BE(p); dy = b.readInt16BE(p + 2); p += 4; } else { dx = b.readInt8(p); dy = b.readInt8(p + 1); p += 2; }
        if (!(flags & 2)) throw new Error(`glyph ${gid}: point-matched component`);
        let a = 1, d = 1;
        if (flags & 8) { a = d = b.readInt16BE(p) / 16384; p += 2; }
        else if (flags & 0x40) { a = b.readInt16BE(p) / 16384; d = b.readInt16BE(p + 2) / 16384; p += 4; }
        else if (flags & 0x80) { a = b.readInt16BE(p) / 16384; d = b.readInt16BE(p + 6) / 16384; p += 8; }
        for (const c of outline(comp)) out.push(c.map(pt => ({ x: pt.x * a + dx, y: pt.y * d + dy, on: pt.on })));
        if (!(flags & 0x20)) break;
      }
      return out;
    }
    const endPts: number[] = [];
    for (let i = 0; i < nContours; i++) endPts.push(b.readUInt16BE(g + 10 + 2 * i));
    const nPts = endPts.length ? endPts[endPts.length - 1] + 1 : 0;
    let p = g + 10 + 2 * nContours;
    p += 2 + b.readUInt16BE(p); // instructions
    const flags: number[] = [];
    while (flags.length < nPts) {
      const f = b[p++];
      flags.push(f);
      if (f & 8) { let r = b[p++]; while (r--) flags.push(f); }
    }
    const xs: number[] = [], ys: number[] = [];
    let v = 0;
    for (const f of flags) {
      if (f & 2) { const d = b[p++]; v += f & 16 ? d : -d; } else if (!(f & 16)) { v += b.readInt16BE(p); p += 2; }
      xs.push(v);
    }
    v = 0;
    for (const f of flags) {
      if (f & 4) { const d = b[p++]; v += f & 32 ? d : -d; } else if (!(f & 32)) { v += b.readInt16BE(p); p += 2; }
      ys.push(v);
    }
    const contours: Array<Array<{ x: number; y: number; on: boolean }>> = [];
    let s = 0;
    for (const e of endPts) {
      const c = [];
      for (let i = s; i <= e; i++) c.push({ x: xs[i], y: ys[i], on: (flags[i] & 1) === 1 });
      contours.push(c);
      s = e + 1;
    }
    return contours;
  };

  // GPOS pair adjustment (lookup type 2, also wrapped in type 9 extensions), x advance of the first glyph only
  const kernCache = new Map<string, number>();
  const pairSubtables: number[] = [];
  if (tables.has('GPOS')) {
    const gpos = t('GPOS');
    const lookupList = gpos + b.readUInt16BE(gpos + 8);
    for (let i = 0; i < b.readUInt16BE(lookupList); i++) {
      const lk = lookupList + b.readUInt16BE(lookupList + 2 + 2 * i);
      const type = b.readUInt16BE(lk);
      for (let j = 0; j < b.readUInt16BE(lk + 4); j++) {
        let st = lk + b.readUInt16BE(lk + 6 + 2 * j);
        let stType = type;
        if (type === 9) { stType = b.readUInt16BE(st + 2); st += b.readUInt32BE(st + 4); }
        if (stType === 2) pairSubtables.push(st);
      }
    }
  }
  const coverageIndex = (cov: number, gid: number): number => {
    const f = b.readUInt16BE(cov), cnt = b.readUInt16BE(cov + 2);
    if (f === 1) { for (let i = 0; i < cnt; i++) if (b.readUInt16BE(cov + 4 + 2 * i) === gid) return i; return -1; }
    for (let i = 0; i < cnt; i++) {
      const r = cov + 4 + 6 * i, s = b.readUInt16BE(r), e = b.readUInt16BE(r + 2);
      if (gid >= s && gid <= e) return b.readUInt16BE(r + 4) + gid - s;
    }
    return -1;
  };
  const classOf = (cd: number, gid: number): number => {
    const f = b.readUInt16BE(cd);
    if (f === 1) { const s = b.readUInt16BE(cd + 2), cnt = b.readUInt16BE(cd + 4); return gid >= s && gid < s + cnt ? b.readUInt16BE(cd + 6 + 2 * (gid - s)) : 0; }
    for (let i = 0; i < b.readUInt16BE(cd + 2); i++) {
      const r = cd + 4 + 6 * i;
      if (gid >= b.readUInt16BE(r) && gid <= b.readUInt16BE(r + 2)) return b.readUInt16BE(r + 4);
    }
    return 0;
  };
  const valueSize = (vf: number): number => { let n = 0; for (let k = 0; k < 8; k++) if (vf & (1 << k)) n++; return 2 * n; };
  /** XAdvance from a value record (format bit 0x4), skipping placement fields before it. */
  const xAdvance = (p: number, vf: number): number => {
    if (!(vf & 4)) return 0;
    return b.readInt16BE(p + 2 * ((vf & 1) + ((vf >> 1) & 1)));
  };
  const kern = (l: number, r: number): number => {
    const key = `${l},${r}`;
    if (kernCache.has(key)) return kernCache.get(key)!;
    let k = 0;
    for (const st of pairSubtables) {
      const fmt = b.readUInt16BE(st), ci = coverageIndex(st + b.readUInt16BE(st + 2), l);
      if (ci < 0) continue;
      const vf1 = b.readUInt16BE(st + 4), vf2 = b.readUInt16BE(st + 6);
      const recSize = valueSize(vf1) + valueSize(vf2);
      if (fmt === 1) {
        const set = st + b.readUInt16BE(st + 10 + 2 * ci);
        let found = false;
        for (let i = 0; i < b.readUInt16BE(set); i++) {
          const rec = set + 2 + i * (2 + recSize);
          if (b.readUInt16BE(rec) === r) { k = xAdvance(rec + 2, vf1); found = true; break; }
        }
        if (found) break;
      } else if (fmt === 2) {
        const c1 = classOf(st + b.readUInt16BE(st + 8), l), c2 = classOf(st + b.readUInt16BE(st + 10), r);
        const n2 = b.readUInt16BE(st + 14);
        k = xAdvance(st + 16 + (c1 * n2 + c2) * recSize, vf1);
        break;
      }
    }
    kernCache.set(key, k);
    return k;
  };

  return { unitsPerEm, ascender, glyphId, advance, kern, outline };
}

/** Quadratic TrueType contours to SVG path data, scaled and flipped (y down), placed at (ox, oy baseline). */
function contoursToPath(contours: ReturnType<Font['outline']>, scale: number, ox: number, oy: number): string {
  const f = (v: number): string => (Math.round(v * 100) / 100).toString();
  const X = (x: number): string => f(ox + x * scale), Y = (y: number): string => f(oy - y * scale);
  let d = '';
  for (const c of contours) {
    if (!c.length) continue;
    // Start on an on-curve point (or the midpoint of two off-curve points)
    let startIdx = c.findIndex(p => p.on);
    let start: { x: number; y: number };
    if (startIdx < 0) { start = { x: (c[0].x + c[1].x) / 2, y: (c[0].y + c[1].y) / 2 }; startIdx = 0; } else start = c[startIdx];
    d += `M${X(start.x)} ${Y(start.y)}`;
    let ctrl: { x: number; y: number } | null = null;
    for (let k = 1; k <= c.length; k++) {
      const p = c[(startIdx + k) % c.length];
      const isStart = k === c.length;
      if (p.on) {
        d += ctrl ? `Q${X(ctrl.x)} ${Y(ctrl.y)} ${X(p.x)} ${Y(p.y)}` : `L${X(p.x)} ${Y(p.y)}`;
        ctrl = null;
      } else if (ctrl) {
        const mid = { x: (ctrl.x + p.x) / 2, y: (ctrl.y + p.y) / 2 };
        d += `Q${X(ctrl.x)} ${Y(ctrl.y)} ${X(mid.x)} ${Y(mid.y)}`;
        ctrl = p;
      } else ctrl = p;
      if (isStart && !p.on && ctrl) d += `Q${X(ctrl.x)} ${Y(ctrl.y)} ${X(start.x)} ${Y(start.y)}`;
    }
    d += 'Z';
  }
  return d;
}

/** Lays out one run of text: path data and its advance width in px. */
function textPath(font: Font, text: string, sizePx: number, x: number, baseline: number): { d: string; width: number } {
  const scale = sizePx / font.unitsPerEm;
  let pen = 0, d = '', prev = -1;
  for (const ch of text) {
    const gid = font.glyphId(ch);
    if (prev >= 0) pen += font.kern(prev, gid);
    d += contoursToPath(font.outline(gid), scale, x + pen * scale, baseline);
    pen += font.advance(gid);
    prev = gid;
  }
  return { d, width: pen * scale };
}

// ---------------------------------------------------------------- drawings

const MARK_INNER = (x: number, y: number, size: number): string => {
  const s = size / 32;
  return `<g transform="translate(${x} ${y}) scale(${s})">
    <rect x="2" y="2" width="28" height="28" rx="5" fill="${MARK_RED}"/>
    <path d="M9.5 9.5 16.5 16l-7 6.5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M18.5 22.5h5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round"/>
  </g>`;
};

const MARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="512" height="512">
  <title>${BRAND_NAME}</title>
  <rect x="2" y="2" width="28" height="28" rx="5" fill="${MARK_RED}"/>
  <path d="M9.5 9.5 16.5 16l-7 6.5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M18.5 22.5h5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round"/>
</svg>
`;

const bold = loadFont(path.join(FONTS, 'Montserrat-Bold.ttf'));
const medium = loadFont(path.join(FONTS, 'Montserrat-Medium.ttf'));

/** The two-part wordmark: "BitDefender Helper" bold, "tool" medium in a quieter tone. */
function wordmark(x: number, baseline: number, size: number): { name: string; tool: string; width: number } {
  const name = textPath(bold, 'BitDefender Helper', size, x, baseline);
  const space = (bold.advance(bold.glyphId(' ')) / bold.unitsPerEm) * size;
  const tool = textPath(medium, 'tool', size, x + name.width + space, baseline);
  return { name: name.d, tool: tool.d, width: name.width + space + tool.width };
}

/** Horizontal lockup, 96 units high: mark 64 high, wordmark cap height centred on it. */
function lockup(nameFill: string, toolFill: string): string {
  const H = 96, markSize = 64, pad = 16, gap = 18, size = 36;
  // Montserrat cap height is 0.7 em: centre the caps on the mark
  const capH = 0.7 * size;
  const baseline = H / 2 + capH / 2;
  const wm = wordmark(pad + markSize + gap, baseline, size);
  const W = Math.ceil(pad + markSize + gap + wm.width + pad);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${BRAND_NAME}">
  <title>${BRAND_NAME}</title>
  ${MARK_INNER(pad, (H - markSize) / 2, markSize)}
  <path fill="${nameFill}" d="${wm.name}"/>
  <path fill="${toolFill}" d="${wm.tool}"/>
</svg>
`;
}

function socialPreview(): string {
  const W = 1280, H = 640;
  const markSize = 176;
  const size = 72;
  const wm = wordmark(0, 0, size);
  const tagSize = 30;
  const tag = textPath(medium, 'REST API and file request dashboard for GravityZone', tagSize, 0, 0);
  const foot = textPath(medium, 'Unofficial tool. Not affiliated with Bitdefender.', 22, 0, 0);
  const markY = 120;
  const nameBase = markY + markSize + 64 + 0.7 * size;
  const tagBase = nameBase + 70;
  const footBase = H - 56;
  const cx = (w: number): number => (W - w) / 2;
  const shifted = (d: string, dx: number, dy: number): string => `<g transform="translate(${Math.round(dx * 100) / 100} ${dy})">${d}</g>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${BRAND_NAME}">
  <title>${BRAND_NAME}</title>
  <rect width="${W}" height="${H}" fill="#1f2328"/>
  <rect y="${H - 8}" width="${W}" height="8" fill="${MARK_RED}"/>
  ${MARK_INNER((W - markSize) / 2, markY, markSize)}
  ${shifted(`<path fill="#f2f4f7" d="${wm.name}"/><path fill="#9aa3ad" d="${wm.tool}"/>`, cx(wm.width), nameBase)}
  ${shifted(`<path fill="#c9d1d9" d="${tag.d}"/>`, cx(tag.width), tagBase)}
  ${shifted(`<path fill="#7d8590" d="${foot.d}"/>`, cx(foot.width), footBase)}
</svg>
`;
}

// ---------------------------------------------------------------- output

fs.mkdirSync(OUT, { recursive: true });
function write(name: string, data: string): void {
  fs.writeFileSync(path.join(OUT, name), data);
  console.log(`wrote docs/logo/${name} (${Buffer.byteLength(data)} bytes)`);
}

write('bdhelper-mark.svg', MARK_SVG);
write('bdhelper-logo-light.svg', lockup('#3a3f44', '#6b7178'));
write('bdhelper-logo-dark.svg', lockup('#f2f4f7', '#9aa3ad'));
write('social-preview.svg', socialPreview());

function rsvg(svg: string, png: string, args: string[]): boolean {
  try {
    execFileSync('rsvg-convert', [...args, '-o', path.join(OUT, png), path.join(OUT, svg)]);
    console.log(`wrote docs/logo/${png}`);
    return true;
  } catch (e) {
    console.error(`rsvg-convert failed for ${png}: ${(e as Error).message}`);
    return false;
  }
}
let ok = true;
for (const s of [64, 128, 256, 512]) ok = rsvg('bdhelper-mark.svg', `bdhelper-mark-${s}.png`, ['-w', String(s), '-h', String(s)]) && ok;
for (const v of ['light', 'dark']) {
  ok = rsvg(`bdhelper-logo-${v}.svg`, `bdhelper-logo-${v}.png`, ['-h', '96']) && ok;
  ok = rsvg(`bdhelper-logo-${v}.svg`, `bdhelper-logo-${v}@2x.png`, ['-h', '192']) && ok;
}
ok = rsvg('social-preview.svg', 'social-preview.png', ['-w', '1280', '-h', '640']) && ok;
if (!ok) console.error('Some PNGs were not written (rsvg-convert missing or failed); the SVGs are complete.');
