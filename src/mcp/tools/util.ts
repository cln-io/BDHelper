/** Shared helpers of the MCP tools: compact JSON for the model, list envelopes, presence text. */
import type { CompactPresence } from '../../inventory/presence.js';

/**
 * A bounded copy of an unknown console object: strings cut at `maxString`, arrays at `maxItems` (with a marker),
 * nesting below `depth` replaced by a short type note, null / empty values dropped. Keeps tool results small.
 */
export function compact(value: unknown, depth = 3, maxItems = 10, maxString = 300): unknown {
  if (value === null || value === undefined) return undefined;
  if (typeof value === 'string') return value.length > maxString ? `${value.slice(0, maxString - 1)}…` : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) {
    if (depth <= 0) return `[${value.length} item(s)]`;
    const items = value.slice(0, maxItems).map(v => compact(v, depth - 1, maxItems, maxString)).filter(v => v !== undefined);
    if (value.length > maxItems) items.push(`… ${value.length - maxItems} more`);
    return items;
  }
  if (typeof value === 'object') {
    if (depth <= 0) return '{…}';
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const c = compact(v, depth - 1, maxItems, maxString);
      if (c === undefined || (Array.isArray(c) && c.length === 0) || (typeof c === 'object' && c !== null && !Array.isArray(c) && Object.keys(c).length === 0)) continue;
      out[k] = c;
    }
    return out;
  }
  return undefined;
}

/** The item's own link fields (consoleUrl, dashboardUrl, ...) back in whole after compact(): a cut URL opens the wrong page. */
function keepLinks(orig: unknown, compacted: unknown): unknown {
  if (!orig || typeof orig !== 'object' || Array.isArray(orig) || !compacted || typeof compacted !== 'object' || Array.isArray(compacted)) return compacted;
  for (const [k, v] of Object.entries(orig as Record<string, unknown>)) {
    if (/Url$/.test(k) && typeof v === 'string') (compacted as Record<string, unknown>)[k] = v;
  }
  return compacted;
}

/** Default size limit of one tool answer (JSON bytes): the model is told how to fetch the rest. */
export const RESULT_BUDGET_BYTES = 25_000;

const bytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');

interface PagedSection { offset: number; returned: number; total: number; truncated: boolean; next_offset: number | null; items: unknown[] }

const isPaged = (v: unknown): v is PagedSection => !!v && typeof v === 'object' && Array.isArray((v as PagedSection).items) && typeof (v as PagedSection).offset === 'number';

/**
 * Keeps `out` under RESULT_BUDGET_BYTES by halving the item lists of its paged sections (largest first), then by
 * shortening long strings; each cut section keeps a correct next_offset, and `budget` tells how to read the rest.
 */
export function fitBudget(out: Record<string, unknown>, keys: string[], more: (key: string) => string, budget = RESULT_BUDGET_BYTES): Record<string, unknown> {
  let size = bytesOf(out);
  if (size <= budget) return out;
  const cut: string[] = [];
  // Room for the budget block itself
  const target = budget - 1024;
  const sections = () => keys.filter(k => isPaged(out[k])).map(k => [k, out[k] as PagedSection] as const);
  while (size > target) {
    const candidates = sections().filter(([, s]) => s.items.length > 1).sort((a, b) => bytesOf(b[1].items) - bytesOf(a[1].items));
    if (!candidates.length) break;
    const [k, s] = candidates[0];
    s.items = s.items.slice(0, Math.max(1, Math.floor(s.items.length / 2)));
    s.returned = s.items.length;
    const end = s.offset + s.returned;
    s.truncated = s.total > end;
    s.next_offset = s.truncated ? end : null;
    if (!cut.includes(k)) cut.push(k);
    size = bytesOf(out);
  }
  // Still too large with one item per section: shorter strings, the sections' extras too, then no items at all
  for (const maxString of [300, 100]) {
    if (size <= target) break;
    for (const [, s] of sections()) {
      s.items = s.items.map(i => keepLinks(i, compact(i, 4, 10, maxString)));
      const ex = (s as PagedSection & { extra?: unknown }).extra;
      if (ex !== undefined) (s as PagedSection & { extra?: unknown }).extra = compact(ex, 3, 10, maxString);
    }
    size = bytesOf(out);
  }
  if (size > target) {
    for (const [k, s] of sections()) {
      s.items = [];
      s.returned = 0;
      s.truncated = s.total > s.offset;
      s.next_offset = s.truncated ? s.offset : null;
      if (!cut.includes(k)) cut.push(k);
    }
  }
  out.budget = {
    limitBytes: budget, bytes: 0, reduced: true, cutSections: cut,
    howToGetMore: cut.length ? cut.map(more) : ['ask for one section at a time'],
  };
  // The size of the answer as sent (with this block)
  // The size of the answer as sent (with this block; the number's own digits settle within a few rounds)
  const b = out.budget as Record<string, unknown>;
  for (let i = 0; i < 4; i++) {
    const n = bytesOf(out);
    if (b.bytes === n) break;
    b.bytes = n;
  }
  return out;
}

/** The list envelope every list-returning tool uses. */
export function listResult<T>(items: T[], total: number, limit: number, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { total, limit, returned: items.length, truncated: total > items.length, ...extra, items };
}

/** The presence pattern in the shape the dashboard shows it (state, usual hours, next likely online). */
export function presenceView(p: CompactPresence | undefined | null): Record<string, unknown> | null {
  if (!p) return null;
  const n = p.nextLikelyOnline;
  const parts: string[] = [];
  if (p.typicalLabel) parts.push(`usually online ${p.typicalLabel}`);
  if (n?.at) parts.push(`next likely online ${n.at} (confidence ${Math.round((n.confidence ?? 0) * 100)} %)`);
  if (!parts.length) parts.push(p.samples ? 'no regular pattern yet' : 'no presence samples yet');
  return {
    state: p.currentState,
    lastOnlineAt: p.lastOnlineAt,
    usualHours: p.typicalLabel,
    nextLikelyOnline: n?.at ?? null,
    confidence: typeof n?.confidence === 'number' ? Math.round(n.confidence * 100) / 100 : null,
    onlineRatio: typeof p.onlineRatio === 'number' ? Math.round(p.onlineRatio * 100) / 100 : null,
    samples: p.samples,
    timeZone: p.timeZone,
    summary: parts.join('; '),
  };
}
