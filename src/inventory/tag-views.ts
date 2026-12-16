/**
 * Read views of the tag catalogue, shared by GET /api/inventory/tags[/:id] and the tags service
 * (src/services/tags.ts). Parameter checks stay with the callers (each answers its own error type).
 */
import { tagTypeLabel, type CatalogueTag, type InventoryStore, type LaneState, type TagUsage } from './store.js';

export type TagListStore = Pick<InventoryStore, 'tagOverview' | 'getState'>;
export type TagDetailStore = Pick<InventoryStore, 'getTag' | 'tagUsage' | 'tagCooccurrence' | 'tagCatalogue'>;

/** Catalogue tags matching q (name, case-insensitive) and type, with the unknown ids, the summary and the limits. */
export async function tagListData(store: TagListStore, q: string, type: number | null) {
  const [overview, endpoints, tagsLane] = await Promise.all([store.tagOverview(), store.getState('endpoints'), store.getState('tags')]);
  const data = overview.tags.filter(t => (!q || t.name.toLowerCase().includes(q)) && (type === null || t.type === type));
  const max = tagsLane.stats?.maxAllowed;
  return {
    data,
    unknown: overview.unknown,
    summary: overview.summary,
    limits: { maxAllowed: typeof max === 'number' ? max : null },
    endpoints: endpoints as LaneState,
    tagsLane: tagsLane as LaneState,
  };
}

export interface TagDetail extends TagUsage {
  id: string;
  known: boolean;
  name: string | null;
  type: number | null;
  typeLabel: string | null;
  description: string | null;
  created: CatalogueTag['created'] | null;
  lastModified: CatalogueTag['lastModified'] | null;
  cooccurring: Array<{ id: string; hosts: number; name: string | null }>;
}

/** One tag with its usage and the tags most often on the same hosts; null when neither catalogued nor used. */
export async function tagDetailData(store: TagDetailStore, id: string): Promise<TagDetail | null> {
  const [tag, usage, co] = await Promise.all([store.getTag(id), store.tagUsage(id), store.tagCooccurrence(id, 20)]);
  if (!tag && usage.hosts === 0) return null;
  const names = new Map((await store.tagCatalogue()).map(t => [t.id, t.name]));
  return {
    id, known: !!tag, name: tag?.name ?? null, type: tag?.type ?? null, typeLabel: tag ? tagTypeLabel(tag.type) : null,
    description: tag?.description ?? null, created: tag?.created ?? null, lastModified: tag?.lastModified ?? null,
    ...usage,
    cooccurring: co.map(c => ({ ...c, name: names.get(c.id) ?? null })),
  };
}
