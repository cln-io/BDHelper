/**
 * list_tags and the tag resolver of list_hosts { tag }: the local tag catalogue (gz_tags, refreshed by the
 * inventory's tags lane) and the host tags of the index (endpoint_tags, written by the endpoint sweep). Read only:
 * the same views as the dashboard's Tags page (src/inventory/tag-views.ts); never a console call, never a write.
 */
import { z } from 'zod';
import type { InventoryStore, LaneState } from '../../inventory/store.js';
import { tagTypeLabel } from '../../inventory/store.js';
import { tagListData } from '../../inventory/tag-views.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { listResult } from './util.js';

/** Tag ids as the dashboard's host filter accepts them (?tag=<id>). */
const TAG_ID = /^[A-Za-z0-9_-]{1,64}$/;

export interface ResolvedTag {
  id: string;
  /** null = an id hosts carry that the catalogue lacks. */
  name: string | null;
  type: string | null;
  dashboardUrl: string | null;
}

/** The hosts page filtered by one tag (the dashboard restores ?tag=<id> on load). */
export function tagDashboardUrl(ctx: ToolContext, id: string): string | null {
  return TAG_ID.test(id) ? ctx.dashboardUrl(`/dashboard/hosts?tag=${encodeURIComponent(id)}`) : null;
}

/** When the catalogue (names, types) and the host tags were last read; nulls when unknown. */
export async function tagFreshness(store: Pick<InventoryStore, 'getState'>): Promise<Record<string, unknown>> {
  const [tags, endpoints] = await Promise.all([
    store.getState('tags').catch(() => null as LaneState | null),
    store.getState('endpoints').catch(() => null as LaneState | null),
  ]);
  return {
    catalogueRefreshedAt: tags?.lastOkAt ?? null,
    ...(tags?.lastError ? { catalogueLastError: tags.lastError.slice(0, 200) } : {}),
    hostTagsAsOf: endpoints?.lastOkAt ?? null,
  };
}

/**
 * A tag reference from the model (exact name, case-insensitive, or the tag id) → one tag. Several catalogue tags
 * with that name = ambiguous_tag with the candidates; none = tag_not_found with names containing the text.
 * An id hosts carry that the catalogue lacks still resolves (name null).
 */
export async function resolveTagRef(ctx: ToolContext, store: Pick<InventoryStore, 'tagCatalogue' | 'tagUsage'>, raw: string): Promise<ResolvedTag> {
  const ref = raw.trim();
  if (!ref) throw new ToolError('invalid_argument', 'tag is empty', false);
  const lc = ref.toLowerCase();
  const catalogue = await store.tagCatalogue();
  const view = (t: { id: string; name: string | null; type: number | null }, known = true): ResolvedTag => ({
    id: t.id, name: t.name, type: known ? tagTypeLabel(t.type) : null, dashboardUrl: tagDashboardUrl(ctx, t.id),
  });
  const byId = catalogue.find(t => t.id === ref);
  if (byId) return view(byId);
  // An id hosts carry that the catalogue lacks: before names (a tag could be named like another tag's id)
  if (ref.length <= 64 && !/\s/.test(ref) && (await store.tagUsage(ref)).hosts > 0) return view({ id: ref, name: null, type: null }, false);
  const exact = catalogue.filter(t => t.name.toLowerCase() === lc);
  if (exact.length === 1) return view(exact[0]);
  if (exact.length > 1) {
    throw new ToolError('ambiguous_tag', `${exact.length} tags are named "${ref}"`, false, {
      candidates: exact.slice(0, 10).map(t => ({ id: t.id, name: t.name, type: tagTypeLabel(t.type) })),
      hint: 'call again with tag set to the id of one candidate',
    });
  }
  const suggestions = catalogue.filter(t => t.name.toLowerCase().includes(lc)).slice(0, 5).map(t => ({ id: t.id, name: t.name, type: tagTypeLabel(t.type) }));
  throw new ToolError('tag_not_found', catalogue.length
    ? `no tag "${ref}" in the tag catalogue`
    : `no tag "${ref}": the tag catalogue is empty (not read yet, or this inventory source carries no tags)`, false, {
    suggestions,
    hint: suggestions.length ? 'call again with one of the suggested names' : 'list_tags { query: "<part of the name>" } lists the tag names',
  });
}

export const listTags = defineTool({
  name: 'list_tags',
  title: 'List tags',
  description: 'List endpoint tags (Custom / Automatic) from the local tag catalogue with host counts (total, online, offline), most used first. '
    + 'Args: query (part of the name), type, page. Then list_hosts { tag } for the hosts.',
  input: z.object({
    query: z.string().max(200).optional().describe('Part of the tag name, case-insensitive; empty = all tags.'),
    type: z.enum(['custom', 'automatic']).optional().describe('Only Custom (set by people) or Automatic (rule-based) tags.'),
    page: z.number().int().min(1).max(1000).optional().describe('Page, from 1.'),
    limit: z.number().int().optional().describe('Rows, 1-100 (default 25).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 100, default: 25 },
  handler: async (ctx, args) => {
    const inv = ctx.deps.inventory;
    if (!inv) throw new ToolError('unavailable', 'the host inventory is not available on this server', false);
    const limit = args.limit as number;
    const page = args.page ?? 1;
    const type = args.type === 'custom' ? 0 : args.type === 'automatic' ? 1 : null;
    const d = await tagListData(inv.store, (args.query ?? '').trim().toLowerCase(), type);
    const sorted = [...d.data].sort((a, b) => b.hosts - a.hosts || a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.id.localeCompare(b.id));
    const start = (page - 1) * limit;
    const items = sorted.slice(start, start + limit).map(t => ({
      name: t.name,
      id: t.id,
      type: t.typeLabel,
      hosts: t.hosts,
      online: t.online,
      offline: t.offline,
      ...(t.description ? { description: t.description.length > 200 ? `${t.description.slice(0, 199)}…` : t.description } : {}),
      dashboardUrl: tagDashboardUrl(ctx, t.id),
    }));
    const total = sorted.length;
    const more = total > start + items.length;
    const s = d.summary;
    return listResult(items, total, limit, {
      page,
      truncated: more,
      ...(more ? { next: page < 1000 ? `list_tags with the same arguments and page ${page + 1}` : 'narrow the query (page 1000 is the last)' } : {}),
      summary: {
        catalogueTags: s.catalogue, hostsTotal: s.hostsTotal, hostsTagged: s.hostsTagged, hostsUntagged: s.hostsUntagged,
        unknownTagIds: s.unknownIds,
      },
      ...(s.catalogue === 0 ? { note: 'the tag catalogue is empty: not read yet (it needs the console session), or this inventory source carries no tags' } : {}),
      ...await tagFreshness(inv.store),
    });
  },
});
