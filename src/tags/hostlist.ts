/**
 * Bulk tag editor: "Paste a host list". The admin pastes host names (one per line, or separated by commas,
 * semicolons or tabs, as copied from a spreadsheet or a CSV) and this module resolves every entry against the local
 * host index (inventory.db) only: it never contacts the console. The answer is shown per entry (matched, not found,
 * ambiguous, duplicate, not eligible, invalid); the resolved protected entity ids then go into the normal editor
 * (POST /operations/preview with hosts.ids), which checks everything again. Nothing here writes.
 *
 * Matching (exact, case-insensitive, no fuzzy matching):
 *   - an IPv4 / IPv6 address: the host's IP as the console lists it (one per host)
 *   - a name: the host name or its FQDN; when nothing matches exactly,
 *       an FQDN (has a dot) matches a host stored by its short name (the part before the first dot) whose FQDN is
 *       unknown or has no domain, and a short name matches a host whose name or FQDN is that name plus a domain
 *   - several hosts for one entry: ambiguous (the admin picks, or leaves the entry out)
 *   - MAC addresses are not in the index: reported as invalid with that reason
 * Eligibility uses the engine's own guard (recordGuardReason: unmanaged, appliance, wrong_type); the company check
 * (other_company) depends on the whole set and is left to the preview.
 */
import type { HostRefRow } from '../inventory/store.js';
import { recordGuardReason } from './payload.js';
import type { PreviewIndex } from './preview.js';
import { PreviewError } from './preview.js';

/** Characters of one entry (a DNS name has at most 253). */
export const HOSTLIST_ENTRY_MAX = 255;
/** Characters of one pasted line. */
export const HOSTLIST_LINE_MAX = 4096;
/** Characters of the whole paste (the JSON body limit of the router is 256 kB). */
export const HOSTLIST_TEXT_MAX = 200_000;
/** Ambiguous candidates listed per entry. */
export const HOSTLIST_CANDIDATES_MAX = 25;

/** Entries of one validation: twice the operation cap, at least 5,000 (duplicates and misses are common). */
export function hostListEntryMax(maxHosts: number): number {
  return Math.max(5000, 2 * maxHosts);
}

export interface HostListEntry {
  /** 1-based line number in the paste. */
  line: number;
  /** The entry as typed, quotes and spaces trimmed. */
  input: string;
}

export interface ParsedHostList {
  entries: HostListEntry[];
  /** Lines that held nothing (blank) or a # comment. */
  ignoredLines: number;
  lines: number;
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;
const QUOTES: Array<[string, string]> = [['"', '"'], ["'", "'"], ['“', '”'], ['‘', '’'], ['„', '“'], ['`', '`']];

/** Trim, then strip one or more pairs of surrounding quotes ("x", 'x', “x”, `x`). */
export function stripQuotes(s: string): string {
  let t = s.trim();
  for (let again = true; again && t.length >= 2;) {
    again = false;
    for (const [a, b] of QUOTES) {
      if (t.startsWith(a) && t.endsWith(b)) { t = t.slice(a.length, t.length - b.length).trim(); again = true; break; }
    }
  }
  return t;
}

/**
 * The pasted lines → entries. One host per line, also split on commas, semicolons and tabs; each part trimmed and
 * unquoted; blank parts, blank lines and lines starting with # are left out.
 */
export function parseHostList(lines: string[]): ParsedHostList {
  const entries: HostListEntry[] = [];
  let ignored = 0;
  lines.forEach((raw, i) => {
    const line = String(raw ?? '').replace(/^﻿/, '');
    const t = line.trim();
    if (!t || t.startsWith('#')) { ignored++; return; }
    let n = 0;
    for (const part of t.split(/[,;\t]/)) {
      const v = stripQuotes(part);
      if (!v || v.startsWith('#')) continue;
      entries.push({ line: i + 1, input: v });
      n++;
    }
    if (n === 0) ignored++;
  });
  return { entries, ignoredLines: ignored, lines: lines.length };
}

/** Validate a POST /host-list/validate body: {lines: string[]} (or {text}), within the limits. */
export function parseValidateBody(body: unknown, maxHosts: number): ParsedHostList {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new PreviewError(400, 'invalid_request', 'The body must be a JSON object');
  const b = body as Record<string, unknown>;
  let lines: string[];
  if (Array.isArray(b.lines)) {
    if (!b.lines.every(l => typeof l === 'string')) throw new PreviewError(400, 'invalid_request', 'lines must be a list of text lines');
    lines = b.lines as string[];
  } else if (typeof b.text === 'string') {
    lines = b.text.split(/\r\n|\r|\n/);
  } else {
    throw new PreviewError(400, 'invalid_request', 'Give lines (a list of text lines) or text');
  }
  const chars = lines.reduce((n, l) => n + l.length + 1, 0);
  if (chars > HOSTLIST_TEXT_MAX) throw new PreviewError(413, 'host_list_too_large', `The list is too long: at most ${HOSTLIST_TEXT_MAX.toLocaleString('en-US')} characters`, { maxChars: HOSTLIST_TEXT_MAX });
  if (lines.some(l => l.length > HOSTLIST_LINE_MAX)) throw new PreviewError(400, 'invalid_request', `A line has more than ${HOSTLIST_LINE_MAX} characters`);
  const parsed = parseHostList(lines);
  const max = hostListEntryMax(maxHosts);
  if (parsed.entries.length > max) {
    throw new PreviewError(413, 'host_list_too_large', `The list has ${parsed.entries.length.toLocaleString('en-US')} entries: at most ${max.toLocaleString('en-US')} per validation`, { maxEntries: max, entries: parsed.entries.length });
  }
  if (parsed.entries.length === 0) throw new PreviewError(422, 'nothing_selected', 'The list holds no host (blank lines and # comments are left out)');
  return parsed;
}

// ------------------------------------------------------------------ classification

export type EntryKind = 'name' | 'ip' | 'mac' | 'invalid';

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const MAC = /^(?:[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})$/i;
const IPV6 = /^[0-9a-f:.]+$/i;

/** The lookup key of an entry (lower case; an FQDN's final root dot dropped) and what it looks like. */
export function classifyEntry(input: string): { kind: EntryKind; key: string; reason?: string } {
  if (input.length > HOSTLIST_ENTRY_MAX) return { kind: 'invalid', key: '', reason: 'too_long' };
  if (CONTROL.test(input)) return { kind: 'invalid', key: '', reason: 'control_characters' };
  const lc = input.toLowerCase();
  if (MAC.test(lc)) return { kind: 'mac', key: lc, reason: 'mac_address' };
  if (IPV4.test(lc)) return { kind: 'ip', key: lc };
  if (lc.includes(':') && (lc.match(/:/g) ?? []).length >= 2 && IPV6.test(lc)) return { kind: 'ip', key: lc };
  const key = lc.replace(/\.$/, '');
  if (!key || key.startsWith('.')) return { kind: 'invalid', key: '', reason: 'not_a_name' };
  return { kind: 'name', key };
}

// ------------------------------------------------------------------ resolution

export interface HostListIndex extends Pick<PreviewIndex, 'tagTargets' | 'getState'> {
  hostListLookup(keys: { exact: string[]; short: string[]; prefix: string[]; ip: string[] }, perKey?: number): Promise<{
    exact: Map<string, HostRefRow[]>; short: Map<string, HostRefRow[]>; prefix: Map<string, HostRefRow[]>; ip: Map<string, HostRefRow[]>;
  }>;
}

export type MatchVia = 'name' | 'fqdn' | 'ip' | 'short_name' | 'domain_name';
export type EntryStatus = 'matched' | 'not_found' | 'ambiguous' | 'duplicate' | 'not_eligible' | 'invalid';
export const ENTRY_STATUSES: readonly EntryStatus[] = ['matched', 'not_found', 'ambiguous', 'duplicate', 'not_eligible', 'invalid'];

export interface HostRef extends HostRefRow {
  /** null = the engine would work on it (as far as the index says); else the preview's skip reason. */
  skipReason: 'unmanaged' | 'appliance' | 'wrong_type' | null;
  /** Line of an earlier entry that already resolved to this host (ambiguous candidates only). */
  listedOnLine?: number | null;
}

export interface EntryResult {
  line: number;
  input: string;
  status: EntryStatus;
  via: MatchVia | null;
  host: HostRef | null;
  candidates: HostRef[] | null;
  /** An ambiguous entry matches more hosts than `candidates` lists (HOSTLIST_CANDIDATES_MAX). */
  moreCandidates: boolean;
  duplicateOf: number | null;
  reason: string | null;
}

export interface HostListValidation {
  summary: {
    lines: number; ignoredLines: number; entries: number;
    matched: number; notFound: number; ambiguous: number; duplicates: number; notEligible: number; invalid: number;
    /** Distinct hosts ready for the editor (matched entries). */
    hosts: number;
  };
  /** Protected entity ids of the matched entries, in list order (the editor's hosts.ids). */
  hostIds: string[];
  limits: { maxHosts: number; maxEntries: number; maxChars: number };
  /** More matched hosts than one operation may hold. */
  tooMany: boolean;
  results: EntryResult[];
  index: { lastSyncAt: string | null; stale: boolean | null };
}

/** Resolve parsed entries against the index (see the file comment for the rules). */
export async function validateHostList(index: HostListIndex, parsed: ParsedHostList, maxHosts: number): Promise<HostListValidation> {
  const classified = parsed.entries.map(e => ({ e, c: classifyEntry(e.input) }));
  const names = classified.filter(x => x.c.kind === 'name').map(x => x.c.key);
  const ips = classified.filter(x => x.c.kind === 'ip').map(x => x.c.key);
  const shortOf = (k: string) => k.slice(0, k.indexOf('.'));
  const first = await index.hostListLookup({ exact: names, short: [], prefix: [], ip: ips }, HOSTLIST_CANDIDATES_MAX + 1);
  // Second pass only for names nothing matched exactly: FQDN → short name, short name → name with a domain
  const misses = [...new Set(names.filter(k => !first.exact.has(k)))];
  const second = misses.length
    ? await index.hostListLookup({ exact: [], short: misses.filter(k => k.includes('.')).map(shortOf).filter(Boolean), prefix: misses.filter(k => !k.includes('.')), ip: [] }, HOSTLIST_CANDIDATES_MAX + 1)
    : { short: new Map<string, HostRefRow[]>(), prefix: new Map<string, HostRefRow[]>() };

  const found = (kind: EntryKind, key: string): { rows: HostRefRow[]; via: (r: HostRefRow) => MatchVia } => {
    if (kind === 'ip') return { rows: first.ip.get(key) ?? [], via: () => 'ip' };
    const exact = first.exact.get(key);
    if (exact?.length) return { rows: exact, via: r => (r.name.toLowerCase() === key ? 'name' : 'fqdn') };
    if (key.includes('.')) return { rows: second.short.get(shortOf(key)) ?? [], via: () => 'short_name' };
    return { rows: second.prefix.get(key) ?? [], via: () => 'domain_name' };
  };

  // Eligibility of every host any entry found (the engine's guard on the stored record)
  const allIds = new Set<string>();
  const lookups = classified.map(x => (x.c.kind === 'name' || x.c.kind === 'ip' ? found(x.c.kind, x.c.key) : null));
  for (const l of lookups) l?.rows.forEach(r => allIds.add(r.protectedEntityId));
  const targets = allIds.size ? await index.tagTargets([...allIds]) : new Map();
  const ref = (r: HostRefRow): HostRef => {
    const t = targets.get(r.protectedEntityId);
    const skipReason = t ? recordGuardReason({ type: t.type ?? NaN, isManaged: t.isManaged, isSva: t.isSva, isNsva: t.isNsva }) : 'wrong_type';
    return { ...r, skipReason };
  };

  const seenKey = new Map<string, number>();
  const seenHost = new Map<string, number>();
  const results: EntryResult[] = [];
  const hostIds: string[] = [];
  classified.forEach(({ e, c }, i) => {
    const base: EntryResult = { line: e.line, input: e.input, status: 'not_found', via: null, host: null, candidates: null, moreCandidates: false, duplicateOf: null, reason: null };
    if (c.kind === 'invalid' || c.kind === 'mac') { results.push({ ...base, status: 'invalid', reason: c.reason ?? 'invalid' }); return; }
    const dupKey = `${c.kind}:${c.key}`;
    const earlier = seenKey.get(dupKey);
    if (earlier !== undefined) { results.push({ ...base, status: 'duplicate', duplicateOf: earlier }); return; }
    seenKey.set(dupKey, e.line);
    const { rows, via } = lookups[i]!;
    if (rows.length === 0) { results.push({ ...base, status: 'not_found', reason: c.kind === 'ip' ? 'ip_not_found' : null }); return; }
    if (rows.length > 1) {
      results.push({
        ...base, status: 'ambiguous', via: via(rows[0]), moreCandidates: rows.length > HOSTLIST_CANDIDATES_MAX,
        candidates: rows.slice(0, HOSTLIST_CANDIDATES_MAX).map(r => ({ ...ref(r), listedOnLine: seenHost.get(r.protectedEntityId) ?? null })),
      });
      return;
    }
    const h = ref(rows[0]);
    const prev = seenHost.get(h.protectedEntityId);
    if (prev !== undefined) { results.push({ ...base, status: 'duplicate', via: via(rows[0]), host: h, duplicateOf: prev }); return; }
    seenHost.set(h.protectedEntityId, e.line);
    if (h.skipReason) { results.push({ ...base, status: 'not_eligible', via: via(rows[0]), host: h, reason: h.skipReason }); return; }
    hostIds.push(h.protectedEntityId);
    results.push({ ...base, status: 'matched', via: via(rows[0]), host: h });
  });
  // An ambiguous candidate that a later line matched on its own is "listed" too
  for (const r of results) {
    if (r.status !== 'ambiguous' || !r.candidates) continue;
    for (const cnd of r.candidates) if (cnd.listedOnLine === null) cnd.listedOnLine = seenHost.get(cnd.protectedEntityId) ?? null;
  }
  const count = (s: EntryStatus) => results.filter(r => r.status === s).length;
  const endpoints = await index.getState('endpoints');
  return {
    summary: {
      lines: parsed.lines, ignoredLines: parsed.ignoredLines, entries: results.length,
      matched: count('matched'), notFound: count('not_found'), ambiguous: count('ambiguous'), duplicates: count('duplicate'),
      notEligible: count('not_eligible'), invalid: count('invalid'), hosts: hostIds.length,
    },
    hostIds,
    limits: { maxHosts, maxEntries: hostListEntryMax(maxHosts), maxChars: HOSTLIST_TEXT_MAX },
    tooMany: hostIds.length > maxHosts,
    results,
    index: { lastSyncAt: endpoints.lastOkAt, stale: null },
  };
}
