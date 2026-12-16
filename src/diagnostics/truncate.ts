/**
 * Size-bounded copies of response bodies so a whole diagnose report stays pasteable.
 */

export const STAGE_BODY_LIMIT = 4 * 1024;
export const RPC_BODY_LIMIT = 64 * 1024;

function byteLen(v: unknown): number {
  try {
    return Buffer.byteLength(typeof v === 'string' ? v : JSON.stringify(v) ?? '', 'utf8');
  } catch {
    return 0;
  }
}

/** Keep the first `keep` items of every array and cut long strings; preserves JSON shape. */
function prune(value: unknown, keepItems: number, maxString: number, depth: number): unknown {
  if (typeof value === 'string') {
    return value.length > maxString ? `${value.slice(0, maxString)}…(+${value.length - maxString} chars)` : value;
  }
  if (value === null || typeof value !== 'object') return value;
  if (depth > 12) return '<depth-limit>';
  if (Array.isArray(value)) {
    const head = value.slice(0, keepItems).map((v) => prune(v, keepItems, maxString, depth + 1));
    if (value.length > keepItems) head.push(`…(+${value.length - keepItems} more items, total ${value.length})`);
    return head;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = prune(v, keepItems, maxString, depth + 1);
  return out;
}

/**
 * Return `value` unchanged if it fits in `limit` bytes of JSON; otherwise progressively prune
 * arrays/strings; as a last resort return a string preview. Always JSON-safe.
 */
export function truncateBody(value: unknown, limit: number = STAGE_BODY_LIMIT): unknown {
  const size = byteLen(value);
  if (size <= limit) return value;
  for (const [items, str] of [
    [3, 500],
    [2, 200],
    [1, 120],
  ] as const) {
    const p = prune(value, items, str, 0);
    if (byteLen(p) <= limit) return { __truncated: true, originalBytes: size, pruned: p };
  }
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return { __truncated: true, originalBytes: size, preview: text.slice(0, Math.max(0, limit - 200)) };
}
