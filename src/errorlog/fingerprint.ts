/**
 * Error grouping key: two occurrences of the SAME failure share a fingerprint, so weeks of a
 * recurring error are one row with a count instead of thousands.
 *
 * normalizeMessage collapses the volatile parts of a message (same spirit as the log digest of
 * the sister project: conservative, documented, an over-eager rule that merges two different
 * failures is worse than two rows):
 *   - `<redacted:len=N>` markers            -> `<redacted>`
 *   - `<path N chars, sha256:...>` / `<id len=N fp=...>` markers -> `<path>` / `<id>`
 *   - URLs (scheme://...)                   -> `<url>`
 *   - email addresses                       -> `<email>`
 *   - ISO-8601 timestamps                   -> `<ts>`
 *   - UUIDs                                 -> `<uuid>`
 *   - IPv4 addresses (optional :port)       -> `<ip>`
 *   - Windows paths (C:\..., \\server\...)  -> `<path>`
 *   - POSIX paths with 2+ segments          -> `<path>`
 *   - dotted host names (a.b.tld)           -> `<host>`
 *   - hex runs of 8+ characters             -> `<hash>`
 *   - numbers (with an optional unit)       -> `<n>`
 * Whitespace is collapsed and the result capped at PATTERN_MAX characters.
 *
 * The fingerprint is sha256 over source, kind (job error class, lane, ...), route, status and the
 * normalised message, first 24 hex characters.
 */
import crypto from 'crypto';

export const PATTERN_MAX = 300;
/** Characters of a message looked at for the pattern (a 1 MB message must not cost a 1 MB regex scan). */
const SCAN_MAX = 2000;

export function normalizeMessage(msg: string | null | undefined): string {
  let s = String(msg ?? '').slice(0, SCAN_MAX);
  s = s.replace(/<redacted:len=\d+>/g, '<redacted>');
  s = s.replace(/<path \d+ chars, sha256:[0-9a-f]+>/g, '<path>');
  s = s.replace(/<id len=\d+ fp=[0-9a-f]+>/g, '<id>');
  s = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)]+/gi, '<url>');
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>');
  s = s.replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?/g, '<ts>');
  s = s.replace(/\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g, '<uuid>');
  s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '<ip>');
  s = s.replace(/(?:\b[A-Za-z]:\\|\\\\)[^\s"'<>|]*/g, '<path>');
  s = s.replace(/(?<![\w<>/.:-])(?:\/[\w.@~+-]+){2,}\/?/g, '<path>');
  s = s.replace(/\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})\b(?!\()/g, (m) => {
    // file names (report.pdf, app.js) and code (err.message) stay: a host has 2+ dots or a known TLD
    const parts = m.split('.');
    return parts.length >= 3 || /^(?:com|net|org|eu|io|local|lan|internal|corp|be|de|fr|nl|uk|invalid|example)$/i.test(parts[parts.length - 1]) ? '<host>' : m;
  });
  s = s.replace(/\b[0-9a-fA-F]{8,}\b/g, '<hash>');
  s = s.replace(/\b\d+(?:\.\d+)?(?:\s?(?:ms|s|min|h|d|kb|mb|gb|b|%))?\b/gi, '<n>');
  s = s.replace(/\s+/g, ' ').trim();
  return s.length > PATTERN_MAX ? `${s.slice(0, PATTERN_MAX)}...` : s;
}

/**
 * Browser reports (untrusted text from any signed-in user) group harder: on top of normalizeMessage,
 * query strings are dropped, quoted strings become `<str>` and every remaining word that carries a digit becomes `<n>`, so
 * trivially varied messages collapse into one group.
 */
export function normalizeClientMessage(msg: string | null | undefined): string {
  let s = normalizeMessage(String(msg ?? '').replace(/\?[^\s"'`]*/g, ''));
  s = s.replace(/'[^']{0,200}'|"[^"]{0,200}"|`[^`]{0,200}`/g, '<str>');
  s = s.replace(/[^\s<>]*\d[^\s<>]*/g, '<n>');
  return s.replace(/(?:<n>\s*){2,}/g, '<n> ').replace(/\s+/g, ' ').trim();
}

/**
 * A request path for grouping when Express gives no route pattern: every segment that carries a
 * digit, is long (> 24 chars) or is percent-encoded becomes `:id`.
 */
export function normalizePath(p: string): string {
  const path = (p || '').split('?')[0];
  return path.split('/').map(seg => (/\d|%|^.{25,}$/.test(seg) ? ':id' : seg)).join('/').slice(0, 200) || '/';
}

export interface FingerprintParts {
  source: string;
  kind?: string | null;
  route?: string | null;
  status?: number | null;
  pattern: string;
}

export function fingerprintOf(p: FingerprintParts): string {
  const key = [p.source, p.kind ?? '', p.route ?? '', p.status ?? '', p.pattern].join('\u0001');
  return crypto.createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 24);
}
