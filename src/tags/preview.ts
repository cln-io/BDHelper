/**
 * Bulk tag editor preview: stateless maths on the local index (endpoint_tags + gz_tags + the stored list records),
 * no console call. The selected host set is resolved here (explicit ids, or the Hosts list filter resolved now) and
 * frozen into a preview row of tags.db; the answer carries a short-lived signed token that binds the requesting
 * user, the host set hash, the add / remove sets and the counts. The job engine re-reads every host on the console
 * before writing, so the preview is an estimate of what the console will do, not the source of the write.
 */
import crypto from 'crypto';
import type { CatalogueTag, LaneState, OsFamily, SearchFilter, DetailsState, HostState } from '../inventory/store.js';
import type { TagsConfig } from './config.js';
import { checkTagName, CUSTOM_TAG_TYPE, recordGuardReason, TAG_DESCRIPTION_MAX, TagPayloadGuardError } from './payload.js';
import { hostSetHash, type NewHostInput, type OperationHostRow, type OperationKind, type OperationParameters, type OperationRow } from './store.js';
import { isPlaceholder, PLACEHOLDER_PREFIX } from './engine.js';

export class PreviewError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly extra: Record<string, unknown> = {}) {
    super(message);
    this.name = 'PreviewError';
  }
}

/** The local index calls of the preview (InventoryStore). */
export interface PreviewIndex {
  tagTargets: (ids: string[]) => Promise<Map<string, { protectedEntityId: string; name: string; type: number | null; companyId: string | null; isManaged: boolean | null; isSva: boolean; isNsva: boolean; tagIds: string[] }>>;
  searchIds: (f: SearchFilter, limit: number) => Promise<string[]>;
  tagCatalogue: () => Promise<CatalogueTag[]>;
  getState: (lane: 'endpoints' | 'tags') => Promise<LaneState>;
}

export interface TagRef { id: string | null; name: string | null; type: number | null; new?: true }

export interface HostPreviewRow {
  protectedEntityId: string;
  name: string | null;
  before: TagRef[];
  after: TagRef[];
  adds: TagRef[];
  removes: TagRef[];
  change: boolean;
}

export const SKIP_REASONS = ['unmanaged', 'appliance', 'not_in_index', 'wrong_type', 'other_company'] as const;
export type SkipReason = typeof SKIP_REASONS[number];

export interface PreviewResult {
  kind: OperationKind;
  confirmCount: number;
  totals: {
    selected: number; targets: number; willChange: number; unchanged: number; skipped: number;
    perTag: Array<{ tag: TagRef; action: 'add' | 'remove'; willGain?: number; alreadyHas?: number; willLose?: number; doesNotHave?: number }>;
  };
  skipped: { total: number; byReason: Record<SkipReason, number>; sample: Array<{ protectedEntityId: string; name: string | null; reason: SkipReason }> };
  newTags: Array<{ name: string; description: string | null }>;
  capacity: { maxTags: number; usedTags: number; newTags: number; remainingAfter: number };
  policyNotice: true;
  sample: HostPreviewRow[];
  index: { lastSyncAt: string | null; stale: boolean | null };
}

export const SAMPLE_SIZE = 50;
const ID = /^[A-Za-z0-9_-]{1,64}$/;
/** Fallback tag limit when the tags lane has not read the console's yet (the value every capture showed). */
export const DEFAULT_MAX_TAGS = 100;

// ------------------------------------------------------------------ request parsing

function idList(v: unknown, name: string, max: number): string[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new PreviewError(400, 'invalid_request', `${name} must be a list of ids`);
  const out: string[] = [];
  for (const x of v) {
    if (typeof x !== 'string' || !ID.test(x.trim())) throw new PreviewError(400, 'invalid_request', `${name} must hold ids (letters, digits, _ or -, at most 64 characters)`);
    if (!out.includes(x.trim())) out.push(x.trim());
  }
  if (out.length > max) throw new PreviewError(400, 'invalid_request', `${name} takes at most ${max} ids`);
  return out;
}

const FILTER_KEYS = ['q', 'online', 'os', 'state', 'seen_within', 'not_seen_for', 'details', 'group', 'user', 'remote', 'agent', 'name', 'fqdn', 'ip', 'tag', 'untagged'] as const;

function text(v: unknown, name: string): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string') throw new PreviewError(400, 'invalid_request', `filter.${name} must be text`);
  const s = v.trim();
  if (s.length > 256) throw new PreviewError(400, 'invalid_request', `filter.${name} must be at most 256 characters`);
  return s || null;
}

function oneOf<T extends string>(v: unknown, name: string, allowed: readonly T[]): T | null {
  const s = text(v, name);
  if (s === null) return null;
  const l = s.toLowerCase();
  if (!(allowed as readonly string[]).includes(l)) throw new PreviewError(400, 'invalid_request', `filter.${name} must be one of ${allowed.join(', ')}`);
  return l as T;
}

function duration(v: unknown, name: string): number | null {
  const s = text(v, name);
  if (s === null) return null;
  const m = /^([0-9]{1,6})([hd])$/i.exec(s);
  const ms = m ? Number(m[1]) * (m[2].toLowerCase() === 'h' ? 3_600_000 : 86_400_000) : NaN;
  if (!m || ms < 3_600_000 || ms > 3650 * 86_400_000) throw new PreviewError(400, 'invalid_request', `filter.${name} must be a duration like 24h or 7d`);
  return ms;
}

/** The Hosts list filter object (GET /api/inventory/hosts parameter names) → the index's SearchFilter. */
export function parseHostFilter(raw: unknown, now: number = Date.now()): { filter: SearchFilter; echo: Record<string, unknown> } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new PreviewError(400, 'invalid_request', 'hosts.filter must be an object');
  const f = raw as Record<string, unknown>;
  for (const k of Object.keys(f)) {
    if (!(FILTER_KEYS as readonly string[]).includes(k)) throw new PreviewError(400, 'invalid_request', `filter.${k} is not a Hosts list filter (allowed: ${FILTER_KEYS.join(', ')})`);
  }
  const online = oneOf(f.online === true ? 'true' : f.online === false ? 'false' : f.online, 'online', ['true', 'false'] as const);
  const remote = oneOf(f.remote, 'remote', ['yes', 'no'] as const);
  const tagsIn = f.tag === undefined || f.tag === null || f.tag === '' ? [] : Array.isArray(f.tag) ? f.tag : [f.tag];
  const tags = idList(tagsIn, 'filter.tag', 20);
  const untagged = f.untagged === true || oneOf(typeof f.untagged === 'boolean' ? String(f.untagged) : f.untagged, 'untagged', ['true', 'false', '1', '0'] as const) === 'true'
    || f.untagged === '1';
  if (untagged && tags.length > 0) throw new PreviewError(400, 'invalid_request', 'filter.untagged cannot be combined with filter.tag');
  const filter: SearchFilter = {
    q: text(f.q, 'q'),
    online: online === null ? null : online === 'true',
    os: oneOf(f.os, 'os', ['windows', 'linux', 'mac', 'other'] as const) as OsFamily | null,
    state: oneOf(f.state, 'state', ['online', 'offline', 'unknown'] as const) as HostState | null,
    seenWithinMs: duration(f.seen_within, 'seen_within'),
    notSeenForMs: duration(f.not_seen_for, 'not_seen_for'),
    details: oneOf(f.details, 'details', ['ok', 'failed', 'pending'] as const) as DetailsState | null,
    group: text(f.group, 'group'), user: text(f.user, 'user'), remote: remote === null ? null : remote === 'yes',
    agent: text(f.agent, 'agent'), name: text(f.name, 'name'), fqdn: text(f.fqdn, 'fqdn'), ip: text(f.ip, 'ip'),
    tags, untagged, now, limit: 0, offset: 0,
  };
  const echo: Record<string, unknown> = {};
  for (const k of FILTER_KEYS) if (f[k] !== undefined && f[k] !== null && f[k] !== '') echo[k] = f[k];
  return { filter, echo };
}

export interface PreviewInput {
  selection: { type: 'ids'; ids: string[] } | { type: 'filter'; filter: SearchFilter; echo: Record<string, unknown> };
  add: string[];
  remove: string[];
  addNew: Array<{ name: string; description: string | null }>;
}

/** Validate a POST /operations/preview body (shape only; tag existence and types are checked against the catalogue). */
export function parsePreviewBody(body: unknown, cfg: TagsConfig): PreviewInput {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new PreviewError(400, 'invalid_request', 'The body must be a JSON object');
  const b = body as Record<string, unknown>;
  const hosts = b.hosts as Record<string, unknown> | undefined;
  if (!hosts || typeof hosts !== 'object' || Array.isArray(hosts)) throw new PreviewError(400, 'invalid_request', 'hosts must be {ids:[...]} or {filter:{...}}');
  let selection: PreviewInput['selection'];
  if (hosts.ids !== undefined && hosts.filter !== undefined) throw new PreviewError(400, 'invalid_request', 'hosts takes ids OR filter, not both');
  if (hosts.ids !== undefined) {
    if (!Array.isArray(hosts.ids)) throw new PreviewError(400, 'invalid_request', 'hosts.ids must be a list');
    if (hosts.ids.length > cfg.maxHosts) throw new PreviewError(422, 'too_many_hosts', `At most ${cfg.maxHosts} hosts per operation (TAGS_MAX_HOSTS_PER_OPERATION)`, { max: cfg.maxHosts, selected: hosts.ids.length });
    const ids = idList(hosts.ids, 'hosts.ids', cfg.maxHosts);
    if (ids.length === 0) throw new PreviewError(422, 'nothing_selected', 'No host selected');
    selection = { type: 'ids', ids };
  } else if (hosts.filter !== undefined) {
    const { filter, echo } = parseHostFilter(hosts.filter);
    selection = { type: 'filter', filter, echo };
  } else {
    throw new PreviewError(400, 'invalid_request', 'hosts must be {ids:[...]} or {filter:{...}}');
  }
  const add = idList(b.add, 'add', 100);
  const remove = idList(b.remove, 'remove', 100);
  const both = add.filter(id => remove.includes(id));
  if (both.length) throw new PreviewError(400, 'invalid_request', 'A tag cannot be added and removed in one operation');
  const addNew: PreviewInput['addNew'] = [];
  if (b.addNew !== undefined && b.addNew !== null) {
    if (!Array.isArray(b.addNew) || b.addNew.length > 20) throw new PreviewError(400, 'invalid_request', 'addNew must be a list of at most 20 {name, description?}');
    for (const n of b.addNew) {
      if (!n || typeof n !== 'object') throw new PreviewError(400, 'invalid_request', 'addNew entries must be {name, description?}');
      let name: string;
      try {
        name = checkTagName((n as Record<string, unknown>).name);
      } catch (e) {
        throw new PreviewError(400, 'invalid_request', e instanceof TagPayloadGuardError ? e.message.replace(/^tag write refused before sending: /, '') : 'invalid tag name');
      }
      const d = (n as Record<string, unknown>).description;
      if (d !== undefined && d !== null && typeof d !== 'string') throw new PreviewError(400, 'invalid_request', 'description must be text');
      const description = typeof d === 'string' && d.trim() ? d.trim() : null;
      if (description && description.length > TAG_DESCRIPTION_MAX) throw new PreviewError(400, 'invalid_request', `A description has at most ${TAG_DESCRIPTION_MAX} characters`);
      if (addNew.some(x => x.name.toLowerCase() === name.toLowerCase())) throw new PreviewError(409, 'tag_name_taken', `The new tag name "${name}" is given twice`);
      addNew.push({ name, description });
    }
  }
  if (add.length + remove.length + addNew.length === 0) throw new PreviewError(400, 'invalid_request', 'Nothing to do: give add, addNew or remove');
  return { selection, add, remove, addNew };
}

// ------------------------------------------------------------------ maths

export interface PreviewComputation {
  result: PreviewResult;
  hosts: NewHostInput[];
  parameters: OperationParameters;
}

type Catalogue = Map<string, CatalogueTag>;

function refOf(cat: Catalogue, id: string): TagRef {
  if (isPlaceholder(id)) return { id: null, name: id.slice(PLACEHOLDER_PREFIX.length), type: CUSTOM_TAG_TYPE, new: true };
  const t = cat.get(id);
  return { id, name: t?.name ?? null, type: t?.type ?? null };
}

async function capacityOf(index: PreviewIndex, catalogue: CatalogueTag[], newTags: number): Promise<PreviewResult['capacity']> {
  const st = await index.getState('tags');
  const max = typeof st.stats?.maxAllowed === 'number' ? st.stats.maxAllowed : DEFAULT_MAX_TAGS;
  return { maxTags: max, usedTags: catalogue.length, newTags, remainingAfter: max - catalogue.length - newTags };
}

/** The local tag ids of every selected host + per-host intents → preview rows and the frozen host list. */
export async function computePreview(opts: {
  index: PreviewIndex; cfg: TagsConfig; kind: OperationKind; hostIds: string[];
  intent: (peId: string) => { adds: string[]; removes: string[] };
  newTags: Array<{ name: string; description: string | null }>;
  parameters: OperationParameters; catalogue: CatalogueTag[];
}): Promise<PreviewComputation> {
  const { index, hostIds } = opts;
  const cat: Catalogue = new Map(opts.catalogue.map(t => [t.id, t]));
  const targets = await index.tagTargets(hostIds);
  // One company per operation: the most common company among the eligible hosts (others are skipped)
  const companies = new Map<string, number>();
  for (const t of targets.values()) if (!recordGuardReason({ type: t.type ?? NaN, isManaged: t.isManaged, isSva: t.isSva, isNsva: t.isNsva }) && t.companyId) companies.set(t.companyId, (companies.get(t.companyId) ?? 0) + 1);
  const company = [...companies.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? null;
  const byReason: Record<SkipReason, number> = { unmanaged: 0, appliance: 0, not_in_index: 0, wrong_type: 0, other_company: 0 };
  const skippedSample: PreviewResult['skipped']['sample'] = [];
  const hosts: NewHostInput[] = [];
  const sample: HostPreviewRow[] = [];
  const perTag = new Map<string, { action: 'add' | 'remove'; hit: number; miss: number }>();
  let willChange = 0;
  let targetsN = 0;
  for (const id of hostIds) {
    const t = targets.get(id);
    const { adds, removes } = opts.intent(id);
    let reason: SkipReason | null = null;
    if (!t) reason = 'not_in_index';
    else {
      reason = recordGuardReason({ type: t.type ?? NaN, isManaged: t.isManaged, isSva: t.isSva, isNsva: t.isNsva });
      // A host whose stored record names no company is left to the engine's fresh read (which checks it)
      if (!reason && t.companyId !== null && company !== null && t.companyId !== company) reason = 'other_company';
    }
    if (reason) {
      byReason[reason]++;
      if (skippedSample.length < SAMPLE_SIZE) skippedSample.push({ protectedEntityId: id, name: t?.name ?? null, reason });
      hosts.push({ protectedEntityId: id, name: t?.name ?? null, adds, removes, previewBefore: t?.tagIds ?? null, skipped: reason });
      continue;
    }
    targetsN++;
    const before = t!.tagIds;
    const have = new Set(before);
    const realAdds = adds.filter(a => !have.has(a));
    const realRemoves = removes.filter(r => have.has(r));
    for (const a of adds) {
      const k = `add:${a}`;
      const e = perTag.get(k) ?? { action: 'add' as const, hit: 0, miss: 0 };
      if (have.has(a)) e.miss++; else e.hit++;
      perTag.set(k, e);
    }
    for (const r of removes) {
      const k = `remove:${r}`;
      const e = perTag.get(k) ?? { action: 'remove' as const, hit: 0, miss: 0 };
      if (have.has(r)) e.hit++; else e.miss++;
      perTag.set(k, e);
    }
    const change = realAdds.length + realRemoves.length > 0;
    if (change) willChange++;
    hosts.push({ protectedEntityId: id, name: t!.name, adds, removes, previewBefore: before, skipped: null });
    if (sample.length < SAMPLE_SIZE) sample.push(previewRow(cat, id, t!.name, before, adds, removes));
  }
  const skippedTotal = hostIds.length - targetsN;
  const [endpoints] = await Promise.all([index.getState('endpoints')]);
  const result: PreviewResult = {
    kind: opts.kind,
    confirmCount: targetsN,
    totals: {
      selected: hostIds.length, targets: targetsN, willChange, unchanged: targetsN - willChange, skipped: skippedTotal,
      perTag: [...perTag.entries()].map(([k, e]) => {
        const id = k.slice(k.indexOf(':') + 1);
        return e.action === 'add'
          ? { tag: refOf(cat, id), action: 'add' as const, willGain: e.hit, alreadyHas: e.miss }
          : { tag: refOf(cat, id), action: 'remove' as const, willLose: e.hit, doesNotHave: e.miss };
      }),
    },
    skipped: { total: skippedTotal, byReason, sample: skippedSample },
    newTags: opts.newTags.map(n => ({ name: n.name, description: n.description })),
    capacity: await capacityOf(index, opts.catalogue, opts.newTags.length),
    policyNotice: true,
    sample,
    index: { lastSyncAt: endpoints.lastOkAt, stale: null },
  };
  return { result, hosts, parameters: opts.parameters };
}

/** One host's before → after (catalogue names; automatic tags shown, untouched). */
export function previewRow(cat: Catalogue, id: string, name: string | null, before: string[], adds: string[], removes: string[]): HostPreviewRow {
  const have = new Set(before);
  const realAdds = adds.filter(a => !have.has(a));
  const realRemoves = removes.filter(r => have.has(r));
  const after = [...before.filter(b => !realRemoves.includes(b)), ...realAdds];
  return {
    protectedEntityId: id, name, before: before.map(x => refOf(cat, x)), after: after.map(x => refOf(cat, x)),
    adds: realAdds.map(x => refOf(cat, x)), removes: realRemoves.map(x => refOf(cat, x)), change: realAdds.length + realRemoves.length > 0,
  };
}

/** The preview of a new operation (add / addNew / remove on a selection). */
export async function previewFromInput(index: PreviewIndex, cfg: TagsConfig, input: PreviewInput): Promise<PreviewComputation> {
  const catalogue = await index.tagCatalogue();
  const cat: Catalogue = new Map(catalogue.map(t => [t.id, t]));
  for (const id of [...input.add, ...input.remove]) {
    const t = cat.get(id);
    if (!t) throw new PreviewError(422, 'unknown_tag', 'A tag id is not in the tag catalogue (refresh the tags first)', { tagId: id });
    if (t.type !== CUSTOM_TAG_TYPE) throw new PreviewError(422, 'automatic_tag_readonly', `"${t.name}" is not a custom tag: automatic tags are assigned by the console's rules and are never written here`, { tagId: id });
  }
  const names = new Set(catalogue.map(t => t.name.toLowerCase()));
  for (const n of input.addNew) {
    if (names.has(n.name.toLowerCase())) throw new PreviewError(409, 'tag_name_taken', `A tag named "${n.name}" already exists (names are compared without case)`, { name: n.name });
  }
  const cap = await capacityOf(index, catalogue, input.addNew.length);
  if (input.addNew.length > 0 && cap.remainingAfter < 0) {
    throw new PreviewError(422, 'tag_limit_reached', `The company allows ${cap.maxTags} tags (custom and automatic); ${cap.usedTags} exist, ${input.addNew.length} new would exceed it`, { capacity: cap });
  }
  let hostIds: string[];
  if (input.selection.type === 'ids') hostIds = input.selection.ids;
  else {
    hostIds = await index.searchIds(input.selection.filter, cfg.maxHosts + 1);
    if (hostIds.length > cfg.maxHosts) throw new PreviewError(422, 'too_many_hosts', `The filter matches more than ${cfg.maxHosts} hosts (TAGS_MAX_HOSTS_PER_OPERATION): narrow it`, { max: cfg.maxHosts, selected: hostIds.length });
    if (hostIds.length === 0) throw new PreviewError(422, 'nothing_selected', 'The filter matches no host');
  }
  const adds = [...input.add, ...input.addNew.map(n => PLACEHOLDER_PREFIX + n.name)];
  const kind: OperationKind = adds.length > 0 && input.remove.length > 0 ? 'mixed' : adds.length > 0 ? 'add' : 'remove';
  const tagNames: Record<string, string> = {};
  for (const id of [...input.add, ...input.remove]) tagNames[id] = cat.get(id)!.name;
  const parameters: OperationParameters = {
    add: input.add, remove: input.remove, addNew: input.addNew.map(n => ({ ...n, id: null })),
    selection: input.selection.type === 'ids' ? { type: 'ids', count: hostIds.length } : { type: 'filter', filter: input.selection.echo, count: hostIds.length },
    tagNames,
  };
  const comp = await computePreview({ index, cfg, kind, hostIds, intent: () => ({ adds, removes: input.remove }), newTags: input.addNew, parameters, catalogue });
  if (comp.result.totals.targets === 0) throw new PreviewError(422, 'nothing_selected', 'None of the selected hosts can carry tags (unmanaged, appliance, not in the index or another type)', { skipped: comp.result.skipped });
  return comp;
}

/**
 * The revert of an operation: per host that it wrote, the inverse of what it changed (ids it added that the host
 * did not have before → remove; ids it removed → add back), as custom tags that still exist. The engine compares
 * with the CURRENT console state before writing (a host already back in its old state is skipped).
 */
export async function previewRevert(index: PreviewIndex, cfg: TagsConfig, source: OperationRow, rows: OperationHostRow[]): Promise<PreviewComputation> {
  if (!['done', 'stopped', 'cancelled', 'failed'].includes(source.state)) throw new PreviewError(409, 'not_revertible', 'Only a finished operation can be reverted');
  const catalogue = await index.tagCatalogue();
  const cat: Catalogue = new Map(catalogue.map(t => [t.id, t]));
  const custom = (id: string) => !isPlaceholder(id) && cat.get(id)?.type === CUSTOM_TAG_TYPE;
  const intents = new Map<string, { adds: string[]; removes: string[] }>();
  for (const r of rows) {
    if (!r.writtenAt || !r.beforeIds) continue;
    const before = new Set(r.beforeIds);
    const expected = (r.expectedIds ?? []).filter(id => !isPlaceholder(id));
    const added = expected.filter(id => !before.has(id) && custom(id));
    const removed = r.beforeIds.filter(id => !expected.includes(id) && custom(id));
    if (added.length + removed.length === 0) continue;
    intents.set(r.protectedEntityId, { adds: removed, removes: added });
  }
  if (intents.size === 0) throw new PreviewError(409, 'not_revertible', 'This operation changed no host that can be reverted (or its tags no longer exist)');
  const hostIds = [...intents.keys()];
  if (hostIds.length > cfg.maxHosts) throw new PreviewError(422, 'too_many_hosts', `More than ${cfg.maxHosts} hosts`, { max: cfg.maxHosts, selected: hostIds.length });
  const allAdd = new Set<string>();
  const allRemove = new Set<string>();
  for (const i of intents.values()) { i.adds.forEach(a => allAdd.add(a)); i.removes.forEach(r => allRemove.add(r)); }
  const tagNames: Record<string, string> = {};
  for (const id of [...allAdd, ...allRemove]) tagNames[id] = cat.get(id)?.name ?? id;
  const parameters: OperationParameters = {
    add: [...allAdd], remove: [...allRemove], addNew: [], selection: { type: 'revert', count: hostIds.length }, tagNames,
  };
  return computePreview({ index, cfg, kind: 'revert', hostIds, intent: id => intents.get(id)!, newTags: [], parameters, catalogue });
}

// ------------------------------------------------------------------ token

export interface PreviewTokenClaims {
  /** preview (operation) id */
  p: string;
  /** requesting user */
  u: string;
  /** host set hash (sha256 of the sorted target ids) */
  h: string;
  a: string[];
  r: string[];
  n: string[];
  /** confirm count */
  c: number;
  /** expiry, epoch ms */
  e: number;
}

const b64u = (b: Buffer): string => b.toString('base64url');

export function signPreviewToken(secret: Buffer, claims: PreviewTokenClaims): string {
  const body = b64u(Buffer.from(JSON.stringify(claims)));
  const mac = b64u(crypto.createHmac('sha256', secret).update(body).digest());
  return `${body}.${mac}`;
}

/** Verify signature and shape (NOT expiry / user / the stored preview: the caller checks those with their own codes). */
export function readPreviewToken(secret: Buffer, token: unknown): PreviewTokenClaims {
  if (typeof token !== 'string' || token.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) throw new PreviewError(400, 'invalid_preview', 'The preview token is malformed');
  const [body, mac] = token.split('.');
  const want = crypto.createHmac('sha256', secret).update(body).digest();
  const got = Buffer.from(mac, 'base64url');
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) throw new PreviewError(400, 'invalid_preview', 'The preview token is not valid (changed or from another server)');
  let c: PreviewTokenClaims;
  try {
    c = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    throw new PreviewError(400, 'invalid_preview', 'The preview token is malformed');
  }
  if (!c || typeof c.p !== 'string' || typeof c.u !== 'string' || typeof c.h !== 'string' || typeof c.c !== 'number' || typeof c.e !== 'number') {
    throw new PreviewError(400, 'invalid_preview', 'The preview token is malformed');
  }
  return c;
}

/** The claims of a stored preview (what the token must match). */
export function claimsFor(op: OperationRow, targets: string[], confirmCount: number, expiresMs: number): PreviewTokenClaims {
  return {
    p: op.id, u: op.requestedBy, h: hostSetHash(targets), a: [...op.parameters.add], r: [...op.parameters.remove],
    n: op.parameters.addNew.map(n => n.name), c: confirmCount, e: expiresMs,
  };
}
