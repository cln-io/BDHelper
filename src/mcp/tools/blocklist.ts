/**
 * check_blocklist: "is this hash / path / IP already on the console's Blocklist?" (Incidents > Blocklist), read-only.
 *
 * Console evidence:
 *  - Live capture of the console's Blocklist page (2026-12-10, on the wire): route #!/blocklist; on load the page sends
 *    BlockedFiles.readRecords {page: 1, limit: 20} and nothing else (no sort, dir or filter); the answer is
 *    result {data: [...], total}. A hash rule row as captured: {_id, type: 1, company {id, name}, created
 *    "YYYY-MM-DDTHH:MM:SS" (no UTC offset), owner {id, userName}, source {type: 1 (shown "Incident"), description: the
 *    incident number "#NNNN"}, specifics {algorithm: 1 (64-hex hash = SHA-256), hash, file {name}}} (no platforms:
 *    the OS column shows N/A). A manual rule showed its free-text note in source.description. Only hash rules existed,
 *    so path and connection rows are still unseen; the grid's saved header-filter names (the console's own UI state)
 *    give their field paths: specifics.path, .platforms, .ruleName, .commandLine, .localAddress / .remoteAddress
 *    {.ipMask, .portRange}, .directlyConnected {.enable, .remoteMac}, .protocol, .direction, .ipVersion (all as read
 *    below). How a filter is sent and whether a limit above 20 is honoured were not captured.
 *  - The console's API description (CCORE/describe/model/api, captured in the login HARs) lists
 *    BlockedFiles.readRecords with the named params page (int), limit (int), sort, dir, filter (array), next to
 *    isHashBlocked {companyId, hash} and the write methods (addHashRecords, addApplicationPathRecords,
 *    addConnectionRecords, removeRecords; never called here).
 *  - The Blocklist page's script (app/edrBlockList.js) reads that method through a direct proxy (CORE data provider =
 *    CCORE/model, reader root `data`, simpleSortMode: sort / dir as plain strings) into records {_id, type, created,
 *    source {type, description}, owner {userName}, company {name}, specifics}; `specifics` by rule type (constants.js
 *    BlockList.Types HASH 1, PATH 2, CONNECTION 3): hash + algorithm (HashTypes SHA256 1, MD5 2) + file.name; path;
 *    connection ruleName, commandLine, protocol, customProtocol, direction, ipVersion, localAddress / remoteAddress
 *    {any, ipMask, portRange}, directlyConnected {enable, remoteMac}; platforms (Windows 1, Linux 2, Mac 3) on all.
 *    Source types: INCIDENT 1, IMPORT 2, MANUAL 3, MDR 4. `created` is a sortable column.
 *  - So this tool sends exactly what the page sends, {page, limit: 20}, and pages on up to BLOCKLIST_SCAN_PAGES pages
 *    (a larger limit is unverified: a console that capped it would make the pages skip rules). The grid's filters are
 *    not used (wire format unknown): the rules are matched locally. They come in the console's default order (no sort
 *    is sent): the answers sort them here by `created`, newest first.
 *  - Rule text (the note in source.description, file names, paths, user names) is free text or attacker-influenced:
 *    every text shown goes through clip() (hidden characters stripped, as for incident notes).
 */
import net from 'net';
import { z } from 'zod';
import { consoleOrigin } from '../../services/console-links.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import type { HuntingPort } from '../deps.js';
import { safe } from '../log.js';
import { clip, consoleCall } from './incidents.js';
import { huntingOf } from './events.js';
import { detectKind, refang } from './indicators.js';
import { fitBudget, listResult } from './util.js';

/** Rules per page: the limit the console's own Blocklist page sends (captured on the wire; larger limits unverified). */
export const BLOCKLIST_PAGE_SIZE = 20;
/** Console pages read at most per call: the first 500 rules in the console's order. */
export const BLOCKLIST_SCAN_PAGES = 25;
const PAGE_SIZE = BLOCKLIST_PAGE_SIZE;
const SCAN_CAP = BLOCKLIST_SCAN_PAGES * PAGE_SIZE;
/** Matches returned at most (the rest are counted). */
const MAX_MATCHES = 50;

const RULE_TYPE: Record<number, string> = { 1: 'hash', 2: 'path', 3: 'connection' };
const HASH_ALGO: Record<number, string> = { 1: 'sha256', 2: 'md5' };
const SOURCE_TYPE: Record<number, string> = { 1: 'incident', 2: 'import', 3: 'manual', 4: 'mdr' };
const PLATFORM: Record<number, string> = { 1: 'windows', 2: 'linux', 3: 'macos' };

export const BLOCKLIST_KINDS = ['md5', 'sha256', 'sha1', 'ip', 'path', 'file'] as const;
type BlockKind = typeof BLOCKLIST_KINDS[number];

const EVIDENCE = 'BlockedFiles.readRecords {page, limit: 20} as the console\'s Blocklist page sends it (captured live, with hash-rule rows); path and connection rule rows are read from the page script and the grid\'s filter names, not yet seen on the wire';
/** `created` as the console gives it. */
const TIMES_NOTE = 'created is the console\'s time as given, without a UTC offset (the console does not state the zone; do not read it as UTC)';

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : {});
/** Console text for the answer: hidden characters stripped and cut to `max` code points (clip), null when empty. */
const str = (v: unknown, max = 500): string | null => {
  if (v === null || v === undefined || v === '') return null;
  const t = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : null;
  if (t === null) return null;
  const c = clip(t, max);
  return c === '' ? null : c;
};
/** An enum-like value (protocol, direction...): numbers and booleans as they are, text clipped, anything else null. */
const scalar = (v: unknown): unknown => (typeof v === 'number' || typeof v === 'boolean' ? v : str(v, 50));

/** Newest first by `created` (the console's offset-less "YYYY-MM-DDTHH:MM:SS": one format, compared as text); undated last, ties keep the console's order. */
export function sortNewestFirst<T>(items: T[], created: (x: T) => unknown = x => (x as Rec).created): T[] {
  const key = (x: T): string => { const c = created(x); return typeof c === 'string' ? c : ''; };
  return items.map((x, i) => ({ x, i, k: key(x) }))
    .sort((a, b) => (a.k === b.k ? a.i - b.i : a.k < b.k ? 1 : -1))
    .map(e => e.x);
}
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : null);

function address(v: unknown): Rec | null {
  const a = obj(v);
  if (!Object.keys(a).length) return null;
  return { any: a.any === true, ipMask: str(a.ipMask, 100), portRange: str(a.portRange, 100) };
}

/** One rule as the answer shows it (the fields of its type only). */
export function blocklistRow(r: Rec): Rec {
  const s = obj(r.specifics);
  const t = num(r.type);
  const type = t !== null ? RULE_TYPE[t] ?? `type_${t}` : 'unknown';
  const row: Rec = { id: str(r._id, 40), type };
  if (type === 'hash') {
    const a = num(s.algorithm);
    row.hash = str(s.hash, 128);
    row.algorithm = a !== null ? HASH_ALGO[a] ?? `algorithm_${a}` : null;
    row.fileName = str(obj(s.file).name, 260);
  } else if (type === 'path') {
    row.path = str(s.path, 1000);
  } else if (type === 'connection') {
    const dc = obj(s.directlyConnected);
    row.connection = {
      ruleName: str(s.ruleName, 200), commandLine: str(s.commandLine, 1000),
      protocol: scalar(s.protocol), customProtocol: scalar(s.customProtocol), direction: scalar(s.direction), ipVersion: scalar(s.ipVersion),
      local: address(s.localAddress), remote: address(s.remoteAddress),
      ...(Object.keys(dc).length ? { directlyConnected: dc.enable === true, remoteMac: str(dc.remoteMac, 40) } : {}),
    };
  }
  if (Array.isArray(s.platforms)) row.platforms = (s.platforms as unknown[]).map(p => { const n = num(p); return n !== null ? PLATFORM[n] ?? `platform_${n}` : str(p, 40) ?? 'unknown'; });
  const src = obj(r.source);
  const st = num(src.type);
  row.source = st !== null ? SOURCE_TYPE[st] ?? `source_${st}` : null;
  row.note = str(src.description, 500);
  row.createdBy = str(obj(r.owner).userName, 200);
  row.created = str(r.created, 60);
  const company = str(obj(r.company).name, 200);
  if (company) row.company = company;
  return row;
}

/**
 * A path for comparison. Windows-style (default): one separator kind, no doubled separators, no trailing one (a drive
 * root keeps its own), lower case. `posix`: only doubled / trailing slashes go; case and backslashes stay.
 */
export function normPath(p: string, posix = false, caseSensitive = posix): string {
  if (posix) {
    // Spaces and backslashes are part of POSIX file names: nothing is trimmed or converted
    const q = p.replace(/\/{2,}/g, '/').replace(/(.)\/+$/, '$1');
    return caseSensitive ? q : q.toLowerCase();
  }
  const w = p.trim().replace(/\//g, '\\').replace(/\\{2,}/g, (_m: string, i: number) => (i === 0 ? '\\\\' : '\\'));
  return (/^[A-Za-z]:\\$/.test(w) ? w : w.replace(/\\+$/, '')).toLowerCase();
}

/** The last segment of a normalised path. */
function lastSegment(p: string, posix: boolean): string {
  const parts = p.split(posix ? '/' : /[\\/]/).filter(Boolean);
  return parts[parts.length - 1] ?? p;
}

/**
 * How a rule's paths compare: POSIX separators when Windows is not among its platforms (a backslash is then part of a
 * name), case-sensitive when Linux is its only platform (macOS file systems are case-insensitive by default).
 */
function pathStyle(s: Rec): { posix: boolean; caseSensitive: boolean } {
  const p = Array.isArray(s.platforms) ? (s.platforms as unknown[]).map(num) : [];
  return { posix: p.length > 0 && !p.includes(1), caseSensitive: p.length > 0 && p.every(x => x === 2) };
}

/** A rule path with environment variables or a home prefix (%TEMP%\x.exe, ~/x, $HOME/x): it may stand for the indicator's folder. */
const variablePath = (p: string): boolean => /%[^%\\/]+%|^~|\$[A-Za-z_{]/.test(p);

/** An ipMask of a connection rule (a.b.c.d, a.b.c.d/nn, a.b.c.d/255.255.255.0, IPv6 /nn) → a matcher, or null. */
export function ipMaskMatcher(mask: string): ((ip: string) => boolean) | null {
  const parts = mask.trim().split('/');
  if (parts.length > 2) return null;
  const [addr, bits] = parts;
  const fam = net.isIP(addr);
  if (!fam) return null;
  const type = fam === 6 ? 'ipv6' : 'ipv4';
  const bl = new net.BlockList();
  if (bits === undefined) {
    bl.addAddress(addr, type);
  } else {
    let prefix: number | null = /^\d{1,3}$/.test(bits) ? Number(bits) : null;
    if (prefix === null && fam === 4 && net.isIPv4(bits)) {
      const b = bits.split('.').map(o => Number(o).toString(2).padStart(8, '0')).join('');
      if (/^1*0*$/.test(b)) prefix = b.includes('0') ? b.indexOf('0') : 32;
    }
    if (prefix === null || prefix > (fam === 4 ? 32 : 128)) return null;
    bl.addSubnet(addr, prefix, type);
  }
  // Same address family only (Node would match ::ffff:192.0.2.1 against an IPv4 rule)
  return (ip: string) => net.isIP(ip) === fam && bl.check(ip, type);
}

interface Match { match: 'exact' | 'file_name' | 'in_range'; field?: string; limitedTo?: string[]; rule: Rec }

/** What a connection rule needs besides the address (ports, the other address, application, protocol, direction). */
function connectionLimits(s: Rec, side: 'remoteAddress' | 'localAddress'): string[] {
  const out: string[] = [];
  const [own, otherName] = side === 'remoteAddress' ? ['remote', 'local'] : ['local', 'remote'];
  const a = obj(s[side]);
  const o = obj(s[side === 'remoteAddress' ? 'localAddress' : 'remoteAddress']);
  const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
  if (text(a.portRange)) out.push(`${own} port ${str(a.portRange, 100)}`);
  if (o.any !== true && text(o.ipMask)) out.push(`${otherName} address ${str(o.ipMask, 100)}`);
  if (text(o.portRange)) out.push(`${otherName} port ${str(o.portRange, 100)}`);
  if (text(s.commandLine)) out.push('application (commandLine)');
  if (s.direction !== undefined && s.direction !== null) out.push(`direction ${String(scalar(s.direction))}`);
  if (s.protocol !== undefined && s.protocol !== null) out.push(`protocol ${String(scalar(s.protocol))}`);
  return out;
}

/**
 * A file_name hit that leaves the verdict open: a bare file name, a hash rule's file name (the file may have that hash:
 * check its hash), or a rule path with variables (%TEMP%\x.exe).
 */
function fileNameHitIsOpen(kind: BlockKind, r: Rec): boolean {
  if (kind === 'file' || num(r.type) === 1) return true;
  const p = obj(r.specifics).path;
  return num(r.type) === 2 && typeof p === 'string' && variablePath(p);
}

/** How one rule matches the indicator, or null. Raw record in, so nothing is lost to the row's clipping. */
export function matchRule(kind: BlockKind, value: string, r: Rec): Omit<Match, 'rule'> | null {
  const s = obj(r.specifics);
  const t = num(r.type);
  if ((kind === 'md5' || kind === 'sha256') && t === 1) {
    return typeof s.hash === 'string' && s.hash.trim().toLowerCase() === value ? { match: 'exact', field: 'hash' } : null;
  }
  if ((kind === 'path' || kind === 'file') && t === 2 && typeof s.path === 'string' && s.path.trim()) {
    const { posix, caseSensitive } = pathStyle(s);
    const rule = normPath(s.path, posix, caseSensitive);
    const v = normPath(value, posix, caseSensitive);
    if (kind === 'path' && rule === v) return { match: 'exact', field: 'path' };
    if (lastSegment(rule, posix) === lastSegment(v, posix)) return { match: 'file_name', field: 'path' };
    return null;
  }
  if ((kind === 'path' || kind === 'file') && t === 1) {
    // A hash rule carries the file name it was made from
    const fn = obj(s.file).name;
    return typeof fn === 'string' && fn.trim() && fn.trim().toLowerCase() === lastSegment(normPath(value), false) ? { match: 'file_name', field: 'file.name' } : null;
  }
  if (kind === 'ip' && t === 3) {
    for (const side of ['remoteAddress', 'localAddress'] as const) {
      const a = obj(s[side]);
      // "any" blocks by application / port, not by this address (a leftover ipMask beside it does not count)
      if (a.any === true) continue;
      const mask = a.ipMask;
      if (typeof mask !== 'string' || !mask.trim()) continue;
      const m = ipMaskMatcher(mask);
      if (m ? m(value) : mask.trim().toLowerCase() === value.toLowerCase()) {
        const limits = connectionLimits(s, side);
        return { match: m && mask.includes('/') ? 'in_range' : 'exact', field: `${side}.ipMask`, ...(limits.length ? { limitedTo: limits } : {}) };
      }
    }
  }
  return null;
}

/** The blocklist kind of an indicator (given or detected); other kinds cannot be on the blocklist. */
function blockKind(given: BlockKind | undefined, value: string): { kind: BlockKind; source: 'given' | 'detected' } {
  if (given) {
    const bad = (what: string) => { throw new ToolError('invalid_argument', `kind ${given} needs ${what}; omit kind to detect it`, false); };
    if (given === 'ip' && !net.isIP(value)) bad('an IPv4 or IPv6 address');
    if (given === 'md5' && !/^[a-f0-9]{32}$/i.test(value)) bad('32 hex characters');
    if (given === 'sha1' && !/^[a-f0-9]{40}$/i.test(value)) bad('40 hex characters');
    if (given === 'sha256' && !/^[a-f0-9]{64}$/i.test(value)) bad('64 hex characters');
    return { kind: given, source: 'given' };
  }
  const k = detectKind(value);
  if (k === 'md5' || k === 'sha1' || k === 'sha256' || k === 'ip' || k === 'path' || k === 'file') return { kind: k, source: 'detected' };
  if (k === 'process') return { kind: 'file', source: 'detected' };
  throw new ToolError('invalid_argument', `the Blocklist holds file hashes (MD5 / SHA-256), application paths and connections (IP); "${k}" values are not on it. Pass kind (file, path, ip, md5, sha256) if the guess is wrong, or use find_incidents_by_indicator`, false);
}

export interface Scan {
  rules: Rec[];
  consoleTotal: number | null;
  /** True only when the whole list was read and every row was a usable rule. */
  complete: boolean;
  pages: number;
  /** Why the scan is not complete (besides the page cap), when known. */
  problems: string[];
}

/** A row that can be judged: an object with an _id, a numeric type and the specifics that type is matched on. */
function usableRule(x: unknown): x is Rec {
  if (!x || typeof x !== 'object' || Array.isArray(x) || typeof (x as Rec)._id !== 'string') return false;
  const t = num((x as Rec).type);
  const s = obj((x as Rec).specifics);
  if (t === null) return false;
  // A hash that is not plain MD5 / SHA-256 hex (e.g. with a hidden character the answer would strip) could hide a match
  if (t === 1) return typeof s.hash === 'string' && /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/i.test(s.hash.trim());
  if (t === 2) return typeof s.path === 'string' && s.path.trim() !== '';
  if (t === 3) return Object.keys(obj(s.remoteAddress)).length > 0 || Object.keys(obj(s.localAddress)).length > 0;
  // A rule type this tool does not know cannot hold a hash, path or address it matches
  return true;
}

/**
 * Reads the rules in the console's order (no sort is sent, as on the console's page), PAGE_SIZE at a time, until the list ends or `maxPages` were read. Complete only when a
 * short page ends the list, the console's total (when given) agrees with the rows read, no row was unusable and no
 * _id came twice (pages shifting under the scan); otherwise `problems` says why and a negative answer stays unknown.
 */
export async function readRules(port: HuntingPort, maxPages: number): Promise<Scan> {
  const rules: Rec[] = [];
  const seen = new Set<string>();
  const problems: string[] = [];
  let consoleTotal: number | null = null;
  let ended = false;
  let pages = 0;
  for (let page = 1; page <= maxPages; page++) {
    const response = await consoleCall('reading the Blocklist failed', () => port.call('BlockedFiles', 'readRecords', { page, limit: PAGE_SIZE }));
    const r = response as { type?: unknown; message?: unknown; result?: unknown } | null | undefined;
    const result = r?.result as { data?: unknown; total?: unknown } | null | undefined;
    if (r?.type === 'exception' || !result || typeof result !== 'object' || !Array.isArray(result.data)) {
      // The registry logs this error (console_error: error level) and records it; the message carries the reason
      const why = r?.type === 'exception' ? `the console answered an exception: ${safe(str(r.message, 200) ?? 'no message', 200)}` : 'the console answered without a rule list';
      throw new ToolError('console_error', `reading the Blocklist failed (BlockedFiles.readRecords page ${page}): ${why}`, true);
    }
    pages = page;
    const raw = result.data as unknown[];
    const total = num(result.total);
    // A total that moves between pages means rules were added or removed: the pages may have skipped one
    if (total !== null && consoleTotal !== null && total !== consoleTotal) problems.push(`the console's rule count changed from ${consoleTotal} to ${total} while the list was read`);
    if (total !== null) consoleTotal = total;
    let bad = 0;
    let dup = 0;
    for (const x of raw) {
      if (!usableRule(x)) { bad++; continue; }
      const id = x._id as string;
      if (seen.has(id)) { dup++; continue; }
      seen.add(id);
      rules.push(x);
    }
    if (bad) problems.push(`${bad} row(s) of page ${page} were not readable rules`);
    if (dup) problems.push(`${dup} rule(s) came twice (the list changed while it was read)`);
    if (raw.length < PAGE_SIZE) { ended = true; break; }
    if (consoleTotal !== null && rules.length + bad >= consoleTotal) { ended = true; break; }
  }
  if (ended && consoleTotal !== null && rules.length !== consoleTotal && !problems.length) {
    problems.push(`the console counts ${consoleTotal} rules but gave ${rules.length}`);
  }
  return { rules, consoleTotal, complete: ended && problems.length === 0, pages, problems };
}

/** The console's Blocklist page (route #!/blocklist, confirmed on the live console). */
function blocklistConsoleUrl(ctx: ToolContext): string | null {
  const origin = consoleOrigin(ctx.deps.config.consoleLinks.baseUrl);
  return origin ? `${origin}/#!/blocklist` : null;
}

export const checkBlocklist = defineTool({
  name: 'check_blocklist',
  title: 'Check the Blocklist',
  description: 'Is this hash / path / IP already blocked? Reads the console\'s Blocklist (hash, path and connection rules), read-only; without indicator lists the rules. '
    + 'For incidents that involve an indicator use find_incidents_by_indicator instead.',
  input: z.object({
    indicator: z.string().max(2000).optional().describe('MD5 / SHA-256, file name, path or IP to check (defanged forms accepted). Omit to list the rules.'),
    kind: z.enum(BLOCKLIST_KINDS).optional().describe('Override the detected kind: md5, sha256, sha1, ip, path, file.'),
    type: z.enum(['hash', 'path', 'connection']).optional().describe('List mode: only rules of this type.'),
    offset: z.number().int().min(0).max(10_000).optional().describe('List mode: rows to skip (the `next_offset` of the previous answer).'),
    limit: z.number().int().optional().describe('List mode: rows, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const consoleUrl = blocklistConsoleUrl(ctx);
    const links = consoleUrl ? { consoleUrl, consoleUrlNote: 'the console\'s Incidents > Blocklist page' } : { consoleUrl: null };

    if (args.indicator === undefined) {
      const limit = args.limit as number;
      const offset = args.offset ?? 0;
      const { port } = huntingOf(ctx);
      const scan = await readRules(port, BLOCKLIST_SCAN_PAGES);
      const rows = sortNewestFirst(scan.rules).map(blocklistRow).filter(r => !args.type || r.type === args.type);
      const items = rows.slice(offset, offset + limit);
      const end = offset + items.length;
      const more = rows.length > end;
      const out = listResult(items, rows.length, limit, {
        offset,
        truncated: more || !scan.complete,
        next_offset: more ? end : null,
        ...(more ? { next: `check_blocklist with the same arguments and offset ${end}` } : {}),
        filters: { type: args.type ?? null },
        scan: { rulesRead: scan.rules.length, consoleTotal: scan.consoleTotal, complete: scan.complete, cap: SCAN_CAP },
        ...(!scan.complete ? { partialNote: scan.problems.length ? `the list could not be read completely (${scan.problems.join('; ')}): open the console page` : `only the first ${scan.rules.length} rules in the console's order were read (not necessarily the newest): the total is a lower bound, open the console page for the rest` } : {}),
        listNote: 'rows are read again on every call and sorted here by created, newest first: a rule added or removed between calls can shift the offsets',
        timesNote: TIMES_NOTE,
        ...links,
        evidence: EVIDENCE,
      });
      return out;
    }

    const trimmed = args.indicator.trim().replace(/^["'`]+|["'`]+$/g, '').trim();
    if (!trimmed) throw new ToolError('invalid_argument', 'indicator is empty; omit it to list the rules', false);
    // Defanged forms are for addresses and hashes: a path or file name is matched as written ([.] can be part of it)
    const { value, refanged } = refang(trimmed);
    const bare = value.replace(/^\[(.*)\]$/, '$1');
    const { kind, source } = blockKind(args.kind, net.isIP(bare) ? bare : value);
    const literal = kind === 'path' || kind === 'file';
    const needle = kind === 'md5' || kind === 'sha256' || kind === 'sha1' ? value.toLowerCase() : kind === 'ip' ? bare : literal ? trimmed : value;
    // Echoed without hidden characters (matched as given)
    const base = { indicator: clip(needle, 2000),...(refanged && !literal ? { refanged: true } : {}), kind, kindSource: source };

    if (kind === 'sha1') {
      // The Blocklist takes MD5 and SHA-256 only (its hash types): nothing to read
      return {
        ...base, blocked: false,
        summary: 'not on the Blocklist: it takes MD5 and SHA-256 hashes only, never SHA-1 (check with the file\'s SHA-256 or MD5)',
        matches: [], ...links, evidence: EVIDENCE,
      };
    }

    const { port } = huntingOf(ctx);
    const scan = await readRules(port, BLOCKLIST_SCAN_PAGES);
    const found: Match[] = [];
    let open = 0;
    for (const r of sortNewestFirst(scan.rules)) {
      const m = matchRule(kind, needle, r);
      if (!m) continue;
      if (m.match === 'file_name' && fileNameHitIsOpen(kind, r)) open++;
      found.push({ ...m, rule: blocklistRow(r) });
    }
    const exact = found.filter(m => m.match !== 'file_name');
    const conditional = exact.length > 0 && exact.every(m => m.limitedTo?.length);
    // A rule found is a rule found, even in a partial scan; "not blocked" needs the whole list and no open file-name hit
    const blocked: boolean | null = exact.length ? true : scan.complete && !open ? false : null;
    const what = kind === 'ip' ? 'connection rules (local or remote IP / mask; "any" addresses do not count)' : literal ? 'path rules (and the file name of hash rules)' : `${kind.toUpperCase()} hash rules`;
    const summary = blocked === true
      ? `blocked: ${exact.length} Blocklist rule(s) match${exact.some(m => m.match === 'in_range') ? ' (some by IP range)' : ''}${conditional ? '; only for the ports / application / direction in limitedTo' : ''}`
      : blocked === false
        ? `not on the Blocklist (${scan.rules.length} rule(s) checked, the whole list)${found.length ? `; ${found.length} rule(s) block the same file name in another folder` : ''}`
        : open
          ? `unknown: ${open} rule(s) block a file with this name (${kind === 'file' ? 'a file name alone cannot tell the folder' : 'a hash rule made from a file of this name, or a path with variables such as %TEMP%: it may be this file'}); read them in matches${kind !== 'file' ? ', and check the file\'s SHA-256 for hash rules' : ''}`
          : `unknown: not found among the ${scan.rules.length} rules read${scan.problems.length ? ` (${scan.problems.join('; ')})` : `, but the Blocklist has more (${scan.consoleTotal ?? 'count unknown'})`}; check the console page`;
    const out: Record<string, unknown> = {
      ...base,
      blocked,
      summary,
      matchedOn: `${what}; hashes compared case-insensitively, paths too unless the rule is for Linux only; file_name = a rule for the same file name in another folder (not a block of this path)`,
      matches: { total: found.length, offset: 0, returned: Math.min(found.length, MAX_MATCHES), truncated: found.length > MAX_MATCHES, next_offset: null, items: found.slice(0, MAX_MATCHES).map(m => ({ match: m.match, field: m.field, ...(m.limitedTo ? { limitedTo: m.limitedTo } : {}), ...m.rule })) },
      scan: { rulesRead: scan.rules.length, consoleTotal: scan.consoleTotal, complete: scan.complete, cap: SCAN_CAP, ...(scan.problems.length ? { problems: scan.problems } : {}) },
      ...(found.length ? { timesNote: TIMES_NOTE } : {}),
      ...links,
      evidence: EVIDENCE,
    };
    return fitBudget(out, ['matches'], () => 'open the console page for every matching rule');
  },
});
