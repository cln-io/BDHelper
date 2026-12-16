/**
 * Log user-supplied commands and paths without writing them out in full: length plus a
 * sha256 prefix at info (enough to correlate), the full text only at LOG_LEVEL=trace, redacted.
 */
import crypto from 'crypto';
import { environmentSecrets, Redactor } from '../diagnostics/redact.js';
import { processSecrets } from '../diagnose/log-ring.js';

/** Error text for a console line: every secret this process holds in its environment (password, seed, API key, ...) removed. */
export function redactForLog(text: unknown): string {
  const s = text instanceof Error ? text.message : String(text ?? '');
  try {
    return new Redactor(processSecrets()).redactString(s);
  } catch {
    return s;
  }
}

export function fingerprint(text: unknown): string {
  const s = typeof text === 'string' ? text : String(text ?? '');
  return `${s.length} chars, sha256:${crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 12)}`;
}

export function isTrace(): boolean {
  return process.env.LOG_LEVEL === 'trace';
}

/** `label (N chars, sha256:…)` always; the redacted full text as well when LOG_LEVEL=trace. */
export function logSensitive(label: string, text: unknown): void {
  console.log(`${label} (${fingerprint(text)})`);
  if (isTrace()) {
    const redactor = new Redactor(environmentSecrets());
    console.log(`${label} [trace]:`, redactor.redact(typeof text === 'string' ? text : String(text ?? '')));
  }
}

/** Request URLs for logs: the remote path of /api/devices/:id/download/<path> is fingerprinted, not logged. */
export function logSafeUrl(url: string): string {
  return url.replace(/(\/api\/devices\/[^/?#]+\/download\/)([^?#]+)/, (_m, prefix: string, p: string) => `${prefix}<path ${fingerprint(p)}>`);
}

/** logSafeUrl for download URLs anywhere inside a text (an error message, a console line). */
export function logSafeText(text: string): string {
  return text.replace(/(\/api\/devices\/[^/?#\s]+\/download\/)(?!<path )([^?#\s"']+)/g, (_m, prefix: string, p: string) => `${prefix}<path ${fingerprint(p)}>`);
}
