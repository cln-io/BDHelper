/**
 * Plain aligned output of the operator CLI (docs/cli.md): tables, facts, findings; colour only on a TTY (never with
 * NO_COLOR, never with --json). Modelled on the VMRay MCP diagnose CLI.
 */
import { randomInt } from 'node:crypto';

export type Severity = 'ok' | 'info' | 'warn' | 'error';

/** One check result: what was found, what it means, what to do. Never carries a secret value. */
export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail?: string;
  fix?: string;
}

const ORDER: Record<Severity, number> = { ok: 0, info: 1, warn: 2, error: 3 };

/** The most severe of a list (ok for none). */
export function worst(list: readonly Finding[]): Severity {
  return list.reduce<Severity>((w, f) => (ORDER[f.severity] > ORDER[w] ? f.severity : w), 'ok');
}

export interface Out {
  color: boolean;
  lines: string[];
  /** Secret redaction, applied to every value BEFORE it is padded or cut (a cut secret would no longer match). */
  redact: (s: string) => string;
}

export function newOut(color: boolean, redact: (s: string) => string = s => s): Out {
  return { color, lines: [], redact };
}

/** A value as one line of text, redacted (before any cut). */
export function safe(o: Out, v: unknown): string {
  return o.redact(plain(v));
}

const CODES = { red: 31, green: 32, yellow: 33, blue: 34, gray: 90, bold: 1 } as const;

/**
 * Colour never travels as an ESC through the CLI's own text: paint() writes a sentinel (U+E000, a per-process random
 * nonce of private-use code points, one code point naming the SGR code). terminalSafe() first turns every control
 * character into `?` (so an ESC in database or console text never reaches the terminal) and only then turns the exact
 * sentinels into the SGR codes; a planted marker without the nonce stays text.
 */
const SGR = [0, ...Object.values(CODES)] as const;
const MARK = '';
const NONCE = Array.from({ length: 8 }, () => String.fromCharCode(0xE100 + randomInt(256))).join('');
const sentinel = (code: number): string => `${MARK}${NONCE}${String.fromCharCode(0xE010 + SGR.indexOf(code as (typeof SGR)[number]))}`;
const SENTINEL_RE = new RegExp(`${MARK}${NONCE}([-${String.fromCharCode(0xE010 + SGR.length - 1)}])`, 'g');

export function paint(o: Out, c: keyof typeof CODES, s: string): string {
  return o.color ? `${sentinel(CODES[c])}${s}${sentinel(0)}` : s;
}

const SEV_COLOR: Record<Severity, keyof typeof CODES> = { ok: 'green', info: 'blue', warn: 'yellow', error: 'red' };
const SEV_LABEL: Record<Severity, string> = { ok: 'OK', info: 'INFO', warn: 'WARN', error: 'ERROR' };

export function sev(o: Out, s: Severity): string {
  return paint(o, SEV_COLOR[s], SEV_LABEL[s].padEnd(5));
}

export function line(o: Out, s = ''): void {
  o.lines.push(s);
}

/** Any value as one line of text, control characters replaced. */
export function plain(v: unknown): string {
  if (v === null || v === undefined) return '';
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  // eslint-disable-next-line no-control-regex -- replacing control characters is the point
  return s.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
}

/** Screen width of the listings: a screenshot of a remote console holds it. */
export const WIDTH = 120;

export function clip(s: string, max = WIDTH): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function table(o: Out, header: string[], rows: unknown[][], opts: { max?: number } = {}): void {
  const cells = rows.map(r => r.map(c => safe(o, c)));
  const widths = header.map((h, i) => Math.min(60, Math.max(h.length, ...cells.map(r => (r[i] ?? '').length))));
  const row = (r: string[]): string => r.map((c, i) => (i === r.length - 1 ? c : (c.length > widths[i] ? `${c.slice(0, widths[i] - 1)}…` : c.padEnd(widths[i])))).join('  ').trimEnd();
  const fmt = (r: string[]): string => clip(row(r), opts.max ?? WIDTH);
  line(o, paint(o, 'bold', fmt(header)));
  for (const r of cells) line(o, fmt(r));
  if (!rows.length) line(o, paint(o, 'gray', '(none)'));
}

export function findings(o: Out, list: readonly Finding[], opts: { hideOk?: boolean } = {}): void {
  for (const f of list) {
    if (opts.hideOk && f.severity === 'ok') continue;
    line(o, `${sev(o, f.severity)} ${safe(o, f.title)} ${paint(o, 'gray', `[${f.id}]`)}`);
    if (f.detail) line(o, `      ${safe(o, f.detail)}`);
    if (f.fix && f.severity !== 'ok') line(o, `      ${paint(o, 'bold', 'fix:')} ${safe(o, f.fix)}`);
  }
}

/** `label` padded to a fixed column, then the value. */
export function fact(o: Out, label: string, value: unknown): void {
  line(o, clip(`${label.padEnd(14)} ${safe(o, value)}`));
}

export function heading(o: Out, title: string): void {
  line(o, paint(o, 'bold', `== ${title}`));
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '-';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024; let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}

/** An ISO time shortened to seconds (`2026-12-15T10:04:05Z`); anything else as is. */
export function isoShort(iso: unknown): string {
  if (typeof iso !== 'string' || !iso) return '-';
  const t = Date.parse(iso);
  return Number.isFinite(t) ? `${new Date(t).toISOString().slice(0, 19)}Z` : plain(iso);
}

/**
 * The last line of defence on every byte the CLI writes (runCli wraps both streams with it): C0 controls except tab
 * and newline, DEL and C1 become `?`, then paint()'s sentinels become SGR codes (colour on) or vanish (colour off).
 */
// eslint-disable-next-line no-control-regex -- neutralising control characters is the point
const TERMINAL_UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
export function terminalSafe(text: string, allowColor: boolean): string {
  return text.replace(TERMINAL_UNSAFE, '?')
    .replace(SENTINEL_RE, (_m, c: string) => (allowColor ? `\u001b[${SGR[c.charCodeAt(0) - 0xE010]}m` : ''))
    .replaceAll(MARK, '?');
}
