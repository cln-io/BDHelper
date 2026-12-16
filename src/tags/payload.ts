/**
 * The ONE builder of the console's tag write payloads (ProtectedEntitiesEPS.assignTags / unassignTags, CEPS/model).
 * Shapes as captured (tags_add_download / tags_manager_unassign_tag captures):
 *   assignTags   {records:[{_id, companyId, name, type}], tags:[{id, _id, name, type:0, company:{id,name}, companyId}],
 *                 newTags:[{_id:"", name, type:0, company:"", companyId}], fetcherId:null, fetcherParameters:{}}
 *   unassignTags {records, tags, fetcherId:null, fetcherParameters:{}}
 * Guards (thrown BEFORE anything is sent, TagPayloadGuardError):
 *  - every tag is a CUSTOM tag: `type` must be exactly the number 0 (an automatic tag, type 1, or a tag of unknown
 *    type can never reach a write);
 *  - every record is a managed endpoint: type 260 / 262 / 910, isManaged not false, not a security appliance
 *    (isSva / isNsva), never a group, folder or unmanaged host;
 *  - one company: every record and every tag carries the same company id;
 *  - 1..100 records, no duplicate ids, ids are id-shaped, new tag names 1..40 characters, newTags only on assign.
 */

/** Endpoint record types a tag may be written to (console AssignTagsActionValidator, hosts only). */
export const TAG_TARGET_TYPES: readonly number[] = [260, 262, 910];
/** Custom tag type (console Constants.GZ_TAGS.GZ_TAG_TYPE_CUSTOM); the only type ever written. */
export const CUSTOM_TAG_TYPE = 0;
export const TAG_NAME_MAX = 40;
export const TAG_DESCRIPTION_MAX = 100;
/** Most records one write call carries (also the TAGS_BATCH_SIZE ceiling). */
export const MAX_RECORDS_PER_CALL = 100;

const ID = /^[A-Za-z0-9_-]{1,64}$/;

export class TagPayloadGuardError extends Error {
  /** API error code for the routes (automatic_tag_readonly / unknown_tag; otherwise invalid_request). */
  readonly code: string;
  constructor(message: string, code: string = 'invalid_request') {
    super(`tag write refused before sending: ${message}`);
    this.name = 'TagPayloadGuardError';
    this.code = code;
  }
}

/**
 * GzTags.updateRecords / removeRecords may only touch a CUSTOM tag: `fresh` is the tag as a console read
 * (GzTags.getTagById) answered it right now. Absent → unknown_tag; any type but the number 0 (automatic, unknown,
 * missing) → automatic_tag_readonly. Throws TagPayloadGuardError before anything is sent.
 */
export function assertCustomTag(fresh: { _id?: unknown; type?: unknown } | null | undefined, tagId: string): void {
  if (!fresh || fresh._id !== tagId) throw new TagPayloadGuardError('the console has no tag with this id', 'unknown_tag');
  if (fresh.type !== CUSTOM_TAG_TYPE) throw new TagPayloadGuardError(`tag type ${JSON.stringify(fresh.type ?? null)} is not custom (only custom tags are edited or deleted)`, 'automatic_tag_readonly');
}

/** A host as the fresh console read answered it (only what the payload and the guard need). */
export interface TagTargetRecord {
  _id: string;
  name: string;
  type: number;
  companyId: string;
  isManaged?: boolean | null;
  isSva?: boolean | null;
  isNsva?: boolean | null;
}

/** An existing tag as the fresh catalogue read answered it. */
export interface TagWriteRef {
  _id: string;
  name: string;
  type: number;
  company: { id: string; name: string };
}

export interface AssignTagsPayload {
  records: Array<{ _id: string; companyId: string; name: string; type: number }>;
  tags: Array<{ id: string; _id: string; name: string; type: 0; company: { id: string; name: string }; companyId: string }>;
  newTags: Array<{ _id: ''; name: string; type: 0; company: ''; companyId: string }>;
  fetcherId: null;
  fetcherParameters: Record<string, never>;
}

export type UnassignTagsPayload = Omit<AssignTagsPayload, 'newTags'>;

/**
 * Why a record can never be a tag target (null = it can). `strict` (fresh console rows, every write): only an explicit
 * isManaged true passes; non-strict (the preview on the local index, where the flag may be missing) only refuses false.
 */
export function recordGuardReason(r: Partial<TagTargetRecord> | null | undefined, strict: boolean = false): 'wrong_type' | 'unmanaged' | 'appliance' | null {
  if (!r || typeof r.type !== 'number' || !TAG_TARGET_TYPES.includes(r.type)) return 'wrong_type';
  if (strict ? r.isManaged !== true : r.isManaged === false) return 'unmanaged';
  if (r.isSva === true || r.isNsva === true) return 'appliance';
  return null;
}

/** A new tag name as the console's tag form validates it (trimmed, 1..40). Returns the trimmed name or throws. */
export function checkTagName(name: unknown): string {
  if (typeof name !== 'string') throw new TagPayloadGuardError('a tag name must be text');
  const n = name.trim();
  if (n.length < 1 || n.length > TAG_NAME_MAX) throw new TagPayloadGuardError(`a tag name must be 1 to ${TAG_NAME_MAX} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(n)) throw new TagPayloadGuardError('a tag name cannot contain control characters');
  return n;
}

/** `strictManaged`: the records are fresh console rows (isManaged must be true); a built payload's records carry no flags. */
function guardCommon(records: TagTargetRecord[], tags: TagWriteRef[], strictManaged: boolean = true): string {
  if (!Array.isArray(records) || records.length === 0) throw new TagPayloadGuardError('no records');
  if (records.length > MAX_RECORDS_PER_CALL) throw new TagPayloadGuardError(`more than ${MAX_RECORDS_PER_CALL} records in one call`);
  const company = records[0]?.companyId;
  if (typeof company !== 'string' || !ID.test(company)) throw new TagPayloadGuardError('a record without a company id');
  const seen = new Set<string>();
  for (const r of records) {
    if (!r || typeof r._id !== 'string' || !ID.test(r._id)) throw new TagPayloadGuardError('a record without a valid id');
    if (seen.has(r._id)) throw new TagPayloadGuardError('a record listed twice');
    seen.add(r._id);
    const why = recordGuardReason(r, strictManaged);
    if (why) throw new TagPayloadGuardError(`record type ${String(r.type)} / ${why} is not a managed endpoint`);
    if (r.companyId !== company) throw new TagPayloadGuardError('records of more than one company');
  }
  const tagSeen = new Set<string>();
  for (const t of tags) {
    if (!t || typeof t._id !== 'string' || !ID.test(t._id)) throw new TagPayloadGuardError('a tag without a valid id');
    // Strict: only the number 0. 1 (automatic), null, undefined, "0" all refuse.
    if (t.type !== CUSTOM_TAG_TYPE) throw new TagPayloadGuardError(`tag type ${JSON.stringify(t.type)} is not custom (only custom tags are written)`);
    if (!t.company || t.company.id !== company) throw new TagPayloadGuardError('a tag of another company');
    if (tagSeen.has(t._id)) throw new TagPayloadGuardError('a tag listed twice');
    tagSeen.add(t._id);
  }
  return company;
}

function recordsOf(records: TagTargetRecord[]): AssignTagsPayload['records'] {
  return records.map(r => ({ _id: r._id, companyId: r.companyId, name: String(r.name ?? ''), type: r.type }));
}

function tagsOf(tags: TagWriteRef[], company: string): AssignTagsPayload['tags'] {
  return tags.map(t => ({ id: t._id, _id: t._id, name: String(t.name ?? ''), type: 0 as const, company: { id: t.company.id, name: String(t.company.name ?? '') }, companyId: company }));
}

/** assignTags payload (adds `tags` and creates + adds `newTagNames`). Throws TagPayloadGuardError. */
export function buildAssignPayload(records: TagTargetRecord[], tags: TagWriteRef[], newTagNames: string[] = []): AssignTagsPayload {
  const company = guardCommon(records, tags);
  const names = newTagNames.map(checkTagName);
  const lc = new Set<string>();
  for (const n of names) {
    if (lc.has(n.toLowerCase())) throw new TagPayloadGuardError('a new tag name listed twice');
    lc.add(n.toLowerCase());
  }
  if (tags.length === 0 && names.length === 0) throw new TagPayloadGuardError('no tags');
  return {
    records: recordsOf(records),
    tags: tagsOf(tags, company),
    newTags: names.map(name => ({ _id: '' as const, name, type: 0 as const, company: '' as const, companyId: company })),
    fetcherId: null,
    fetcherParameters: {},
  };
}

/** unassignTags payload. Throws TagPayloadGuardError. */
export function buildUnassignPayload(records: TagTargetRecord[], tags: TagWriteRef[]): UnassignTagsPayload {
  const company = guardCommon(records, tags);
  if (tags.length === 0) throw new TagPayloadGuardError('no tags');
  return { records: recordsOf(records), tags: tagsOf(tags, company), fetcherId: null, fetcherParameters: {} };
}

/**
 * Last line of defence at the client: re-checks a payload object right before it is sent (a payload not built here,
 * or changed after building, is refused the same way).
 */
export function assertWritablePayload(p: { records?: unknown; tags?: unknown; newTags?: unknown }, method: 'assignTags' | 'unassignTags'): void {
  if (!p || !Array.isArray(p.records) || !Array.isArray(p.tags)) throw new TagPayloadGuardError('malformed payload');
  const company = guardCommon(p.records as TagTargetRecord[], (p.tags as Array<Record<string, unknown>>).map(t => ({
    _id: t._id as string, name: t.name as string, type: t.type as number, company: t.company as { id: string; name: string },
  })), false);
  for (const t of p.tags as Array<Record<string, unknown>>) {
    if (t.id !== t._id || t.companyId !== company) throw new TagPayloadGuardError('a tag entry with inconsistent ids');
  }
  if (method === 'unassignTags' && p.newTags !== undefined) throw new TagPayloadGuardError('unassignTags carries no newTags');
  if (method === 'assignTags') {
    if (!Array.isArray(p.newTags)) throw new TagPayloadGuardError('assignTags needs a newTags list');
    for (const n of p.newTags as Array<Record<string, unknown>>) {
      checkTagName(n.name);
      if (n.type !== CUSTOM_TAG_TYPE || n._id !== '' || n.companyId !== company) throw new TagPayloadGuardError('a malformed new tag');
    }
  }
}
