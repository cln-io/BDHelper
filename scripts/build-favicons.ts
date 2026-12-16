/**
 * ONE-OFF GENERATOR for the service's icon files. Not part of the service or the build.
 *
 *   npx tsx scripts/build-favicons.ts
 *
 * Writes into src/dashboard/public/ (the files are committed):
 *   favicon.svg           the mark ("prompt square": red rounded square, white shell prompt `>_`)
 *   favicon-32.png        32x32, transparent corners
 *   apple-touch-icon.png  180x180, opaque white background, a little padding around the square
 *   favicon.ico           16x16 + 32x32, 32-bit BMP entries (readable by every ICO consumer)
 *
 * No image library: the mark is one rounded rectangle and two round-capped, round-joined strokes, so each
 * pixel's coverage is computed exactly (point in rounded rectangle, distance to the stroke segments) at
 * 16x16 samples per pixel, and the PNG / ICO containers are written by hand (node:zlib for deflate).
 * The geometry below is the single source: change it here and run the script again.
 */
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';

const OUT = path.resolve(process.cwd(), 'src/dashboard/public');
const RED: Rgb = [0xd9, 0x27, 0x2e];
const WHITE: Rgb = [0xff, 0xff, 0xff];
type Rgb = [number, number, number];
type Pt = [number, number];

// Geometry in the 32x32 viewBox (identical to favicon.svg)
const SQUARE = { x: 2, y: 2, w: 28, h: 28, r: 5 };
const STROKE_W = 3.4;
/** Each stroke as its polyline; round caps and joins = union of capsules around the segments. */
const STROKES: Pt[][] = [
  [[9.5, 9.5], [16.5, 16], [9.5, 22.5]],
  [[18.5, 22.5], [23.5, 22.5]],
];

const SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <title>BitDefender Helper tool</title>
  <rect x="2" y="2" width="28" height="28" rx="5" fill="#d9272e"/>
  <path d="M9.5 9.5 16.5 16l-7 6.5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M18.5 22.5h5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round"/>
</svg>
`;

function inSquare(x: number, y: number): boolean {
  const { x: sx, y: sy, w, h, r } = SQUARE;
  if (x < sx || x > sx + w || y < sy || y > sy + h) return false;
  const cx = Math.min(Math.max(x, sx + r), sx + w - r);
  const cy = Math.min(Math.max(y, sy + r), sy + h - r);
  return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
}

function distToSegment(px: number, py: number, [ax, ay]: Pt, [bx, by]: Pt): number {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function inStroke(x: number, y: number): boolean {
  for (const line of STROKES) {
    for (let i = 0; i + 1 < line.length; i++) if (distToSegment(x, y, line[i], line[i + 1]) <= STROKE_W / 2) return true;
  }
  return false;
}

/**
 * RGBA pixels (straight alpha) of the mark at size x size. `view` is the viewBox range drawn across the
 * image (wider than 0..32 adds padding); `bg` fills the background (null = transparent).
 */
function render(size: number, view: { min: number; max: number } = { min: 0, max: 32 }, bg: Rgb | null = null): Buffer {
  const SS = 16;
  const scale = (view.max - view.min) / size;
  const px = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let red = 0, white = 0;
      for (let sy = 0; sy < SS; sy++) {
        for (let sx = 0; sx < SS; sx++) {
          const vx = view.min + (x + (sx + 0.5) / SS) * scale;
          const vy = view.min + (y + (sy + 0.5) / SS) * scale;
          if (!inSquare(vx, vy)) continue;
          if (inStroke(vx, vy)) white++; else red++;
        }
      }
      const n = SS * SS;
      const cover = (red + white) / n;
      const i = (y * size + x) * 4;
      // Colour of the covered part, then composited over the background (or kept as alpha)
      const fg = [0, 1, 2].map(c => (red + white) ? (RED[c] * red + WHITE[c] * white) / (red + white) : 0);
      if (bg) {
        for (let c = 0; c < 3; c++) px[i + c] = Math.round(fg[c] * cover + bg[c] * (1 - cover));
        px[i + 3] = 255;
      } else {
        for (let c = 0; c < 3; c++) px[i + c] = Math.round(fg[c]);
        px[i + 3] = Math.round(cover * 255);
      }
    }
  }
  return px;
}

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

function png(size: number, rgba: Buffer): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; // 8-bit RGBA
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4); // filter 0
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

/** ICO entry as a 32-bit BGRA DIB (bottom-up, height doubled for the AND mask, mask from alpha). */
function icoBmp(size: number, rgba: Buffer): Buffer {
  const header = Buffer.alloc(40);
  header.writeUInt32LE(40, 0); header.writeInt32LE(size, 4); header.writeInt32LE(size * 2, 8);
  header.writeUInt16LE(1, 12); header.writeUInt16LE(32, 14);
  const maskRow = Math.ceil(size / 32) * 4;
  header.writeUInt32LE(size * size * 4 + maskRow * size, 20);
  const xor = Buffer.alloc(size * size * 4);
  const and = Buffer.alloc(maskRow * size);
  for (let y = 0; y < size; y++) {
    const row = size - 1 - y;
    for (let x = 0; x < size; x++) {
      const s = (y * size + x) * 4, d = (row * size + x) * 4;
      xor[d] = rgba[s + 2]; xor[d + 1] = rgba[s + 1]; xor[d + 2] = rgba[s]; xor[d + 3] = rgba[s + 3];
      if (rgba[s + 3] === 0) and[row * maskRow + (x >> 3)] |= 0x80 >> (x & 7);
    }
  }
  return Buffer.concat([header, xor, and]);
}

function ico(images: Array<{ size: number; data: Buffer }>): Buffer {
  const dir = Buffer.alloc(6 + 16 * images.length);
  dir.writeUInt16LE(1, 2); dir.writeUInt16LE(images.length, 4);
  let offset = dir.length;
  images.forEach(({ size, data }, i) => {
    const e = 6 + 16 * i;
    dir[e] = size; dir[e + 1] = size; // 256 would be 0
    dir.writeUInt16LE(1, e + 4); dir.writeUInt16LE(32, e + 6);
    dir.writeUInt32LE(data.length, e + 8); dir.writeUInt32LE(offset, e + 12);
    offset += data.length;
  });
  return Buffer.concat([dir, ...images.map(i => i.data)]);
}

function write(name: string, data: Buffer | string): void {
  fs.writeFileSync(path.join(OUT, name), data);
  console.log(`wrote ${path.join('src/dashboard/public', name)} (${Buffer.byteLength(data)} bytes)`);
}

write('favicon.svg', SVG);
write('favicon-32.png', png(32, render(32)));
// iOS shows transparency as black and rounds the corners itself: opaque, square widened by 1 unit per side
write('apple-touch-icon.png', png(180, render(180, { min: -1, max: 33 }, WHITE)));
write('favicon.ico', ico([16, 32].map(size => ({ size, data: icoBmp(size, render(size)) }))));
