/**
 * investigate_incident: one call with what an analyst needs first about one incident, assembled from the other
 * tools' helpers (no console request beyond what get_incident / list_incidents already make, never a login):
 * - incident: get_incident's summary (one console read);
 * - hosts: per affected host the inventory facts (get_host's: online, last user, policy, tags; no console call),
 *   its other incidents of the last 30 days (list_incidents' host search) and its quarantined files of the last
 *   30 days (the quarantine list);
 * - notes: the analyst notes of the incident (console, read-only: EdrNotes / XdrNotes.readNotes), count + the newest few;
 * - rules: the custom detection rules the rules lane linked to the incident (rules.db; no console call).
 * Every part degrades on its own: a part that cannot be read is { error, message } (and a `[mcp]` line + error-log
 * record), the rest is still returned. Without a console session the incident's stored copy in rules.db (when the
 * lane has it) still names the host. The answer stays under RESULT_BUDGET_BYTES; `next` lists the exact follow-ups.
 */
import { z } from 'zod';
import type { IncidentRecord } from '../../types/index.js';
import { mcpActor } from '../../services/actor.js';
import { isServiceError } from '../../services/actor.js';
import { redactForLog } from '../../server/log-safe.js';
import { defineTool, ToolError, type ToolContext } from '../registry.js';
import { mcpWarn, recordToolError, safe } from '../log.js';
import { compact, RESULT_BUDGET_BYTES } from './util.js';
import { resolveHostRef, type HostRef } from './hostref.js';
import {
  assertConsoleReady, checkIncidentRef, consoleCall, findIncidentOrFail, hostIncidents, hostsOf, incidentSummary, newestNotesFirst, noteView, severityOf,
} from './incidents.js';
import { hostFacts } from './hosts.js';
import { quarantineForHost } from './quarantine.js';

const TOOL = 'investigate_incident';
/** Days of related incidents and quarantined files per host. */
export const RELATED_DAYS = 30;
const RELATED_ROWS = 5;
const MAX_HOSTS = 3;
/** Notes shown in the preview (newest first) and their text length. */
const NOTES_PREVIEW = 3;
const NOTE_PREVIEW_CHARS = 300;

type Part = Record<string, unknown>;

/** A part that could not be read: { error, message }, logged to the console and the error log (never fatal). */
function partError(ctx: ToolContext, part: string, e: unknown): Part {
  const t = e instanceof ToolError ? e
    : isServiceError(e) ? new ToolError(e.code, e.message, e.retryable)
      : new ToolError('internal_error', e instanceof Error ? e.message : String(e));
  const message = redactForLog(t.message);
  mcpWarn(`tool ${TOOL}: ${part} could not be read (${t.code}): ${safe(message, 300)} (user ${safe(ctx.user.username, 100)})`);
  recordToolError(TOOL, t.code === 'internal_error' ? 'error' : 'warn', t.code, `${part} could not be read: ${message}`, ctx.user.username);
  return { error: t.code, message, ...(t.retryable ? { retryable: true } : {}) };
}

/** The console part's port, or the reason it cannot be used now (no login is started from here). */
function consolePort(ctx: ToolContext): { port: NonNullable<ToolContext['deps']['incidents']>['port'] } | { error: ToolError } {
  const inc = ctx.deps.incidents;
  if (!inc) return { error: new ToolError('unavailable', 'incident tools are not wired on this server') };
  try {
    assertConsoleReady(inc.console);
    return { port: inc.port };
  } catch (e) {
    return { error: e as ToolError };
  }
}

/**
 * The host as the inventory knows it: by endpoint id first, then by name, but a name match that carries another
 * endpoint id is refused (a re-enrolled or replaced machine with the same name is not this incident's host); else
 * the host as the incident gives it.
 */
export async function hostRef(ctx: ToolContext, h: { host: string | null; endpointId: string | null }): Promise<HostRef | null> {
  // Without an inventory resolveHostRef answers any key as given: the name is the useful one then
  for (const key of ctx.deps.inventory ? [h.endpointId, h.host] : []) {
    if (!key) continue;
    try {
      const r = await resolveHostRef(ctx, key);
      if (h.endpointId && r.endpointId && r.endpointId !== h.endpointId) continue;
      return r;
    } catch { /* next key */ }
  }
  if (!h.host) return null;
  return { name: h.host, fqdn: null, ip: null, endpointId: h.endpointId, protectedEntityId: null, source: 'as_given', dashboardUrl: null, consoleUrl: null };
}

const bytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8');

/**
 * Puts every link field (a key ending in Url: consoleUrl, dashboardUrl, ...) of `cur` back to its value in `orig`
 * wherever both still hold the same object path. compact() keeps the leading items of arrays, so indices match.
 */
export function restoreLinks(orig: unknown, cur: unknown, depth = 0): void {
  if (depth > 12 || !orig || !cur || typeof orig !== 'object' || typeof cur !== 'object') return;
  if (Array.isArray(orig) && Array.isArray(cur)) {
    for (let i = 0; i < Math.min(orig.length, cur.length); i++) restoreLinks(orig[i], cur[i], depth + 1);
    return;
  }
  if (Array.isArray(orig) || Array.isArray(cur)) return;
  const o = orig as Part;
  const c = cur as Part;
  for (const k of Object.keys(c)) {
    if (/Url$/.test(k) && typeof c[k] === 'string' && typeof o[k] === 'string') c[k] = o[k];
    else restoreLinks(o[k], c[k], depth + 1);
  }
}

/** Keeps the answer under the budget: fewer rows per host, then shorter strings, then no rows, then the essentials only. */
export function capToBudget(out: Record<string, unknown>, budget = RESULT_BUDGET_BYTES): Record<string, unknown> {
  const target = budget - 512;
  if (bytesOf(out) <= target) return out;
  const rows = (o: Record<string, unknown>, fn: (p: Part) => void) => {
    for (const h of (o.hosts as Part[] | undefined) ?? []) for (const k of ['otherIncidents', 'quarantine']) { const p = h[k] as Part | undefined; if (p) fn(p); }
    const n = o.notes as Part | undefined;
    if (n && typeof n === 'object') {
      fn(n);
      // A preview cut here still says there is more
      if (typeof n.count === 'number' && n.count > (Array.isArray(n.items) ? n.items.length : 0)) n.truncated = true;
    }
  };
  const steps: Array<(o: Record<string, unknown>) => Record<string, unknown>> = [
    o => { rows(o, p => { if (Array.isArray(p.items)) p.items = p.items.slice(0, 2); }); return o; },
    o => compact(o, 8, 15, 200) as Record<string, unknown>,
    o => { rows(o, p => { delete p.items; }); return o; },
    o => compact(o, 6, 5, 80) as Record<string, unknown>,
    // Whatever the console sent: the overview, the incident's key fields and the follow-up calls always fit
    o => {
      const inc = (o.incident ?? {}) as Part;
      return compact({
        overview: o.overview,
        incident: Object.fromEntries(['number', 'id', 'consoleUrl', 'status', 'severity', 'score', 'host', 'created', 'updated', 'error', 'message'].filter(k => inc[k] !== undefined).map(k => [k, inc[k]])),
        next: o.next,
      }, 4, 10, 200) as Record<string, unknown>;
    },
  ];
  // compact() drops null values: a null count means "unknown" and must survive
  const rulesCount = (out.rules as Part | undefined)?.count;
  // Links are kept whole (a URL cut short by compact() would open the wrong page): restored from the original
  let cur = out;
  for (const step of steps) {
    cur = step(cur);
    const r = cur.rules as Part | undefined;
    if (r && rulesCount === null && r.count === undefined) r.count = null;
    restoreLinks(out, cur);
    if (bytesOf(cur) <= target) break;
  }
  cur.budget = { limitBytes: budget, reduced: true, howToGetMore: 'the calls in next return each part in full' };
  return cur;
}

/** The share of MCP_TOOL_TIMEOUT_MS the parts may use: what has arrived by then is returned, the rest says timeout. */
const PART_DEADLINE_SHARE = 0.8;

export const investigateIncident = defineTool({
  name: 'investigate_incident',
  title: 'Investigate one incident',
  description: 'Start here to investigate an incident by number: one call returns the incident summary, the affected host '
    + '(online, last user, policy, tags), its other incidents and quarantined files of the last 30 days, the custom rules that fired, and the exact follow-up calls.',
  input: z.object({
    incident: z.string().min(1).max(64).describe('Incident number (e.g. 4711) or 24-hex id.'),
  }),
  readOnly: true,
  role: 'user',
  handler: async (ctx, args) => {
    const ref = checkIncidentRef(args.incident);
    const con = consolePort(ctx);
    const deadlineAt = Date.now() + Math.floor(ctx.deps.config.toolTimeoutMs * PART_DEADLINE_SHARE);
    const timers: Array<ReturnType<typeof setTimeout>> = [];
    const timeoutMsg = `no answer within ${Math.floor(ctx.deps.config.toolTimeoutMs * PART_DEADLINE_SHARE)} ms`;
    /** A part's read, cut at the shared deadline (a slow part answers timeout, the others still return); only the outcome that wins is logged. */
    const bounded = <T>(part: string, p: Promise<T>): Promise<T | Part> => new Promise(resolve => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        resolve(partError(ctx, part, new ToolError('timeout', timeoutMsg, true)));
      }, Math.max(0, deadlineAt - Date.now()));
      timers.push(timer);
      p.then(v => { if (!settled) { settled = true; clearTimeout(timer); resolve(v); } },
        e => { if (!settled) { settled = true; clearTimeout(timer); resolve(partError(ctx, part, e)); } });
    });

    /** Per affected host: inventory facts, other incidents (console), quarantined files (local list); each bounded. */
    const hostParts = (named: Array<{ host: string | null; endpointId: string | null }>, excludeId: string | undefined): Promise<Part[]> =>
      Promise.all(named.slice(0, MAX_HOSTS).map(async h => {
        const looked = await bounded('host lookup', hostRef(ctx, h));
        if (looked && typeof looked === 'object' && 'error' in looked) return { host: h.host, endpointId: h.endpointId, facts: looked as Part };
        const hr = looked as HostRef | null;
        if (!hr) return { host: h.host, endpointId: h.endpointId, inInventory: false };
        const [facts, others, quarantine] = await Promise.all([
          bounded('host facts', hostFacts(ctx, hr)),
          'port' in con
            ? bounded('related incidents', consoleCall('related incidents failed', () => hostIncidents(con.port, hr, { days: RELATED_DAYS, status: 'any', limit: RELATED_ROWS, excludeId, link: ctx.consoleIncidentUrl }))
              .then(r => ({
                days: RELATED_DAYS, count: r.count, ...(r.countIsLowerBound ? { countIsLowerBound: true } : {}), items: r.items,
                next: `list_incidents { host: "${hr.name}", status: "any", last_days: ${RELATED_DAYS} }`,
              }) as Part))
            : Promise.resolve(partError(ctx, 'related incidents', con.error)),
          bounded('quarantine', quarantineForHost(ctx, hr.name, hr.endpointId, RELATED_DAYS, RELATED_ROWS, TOOL)),
        ]);
        // The host's identity stays whatever happened to its facts
        const identity = { host: hr.name, endpointId: hr.endpointId, dashboardUrl: hr.dashboardUrl, consoleUrl: hr.consoleUrl };
        const factsPart = facts && typeof facts === 'object' && !('error' in facts) ? facts as Part
          : facts ? { ...identity, facts: facts as Part } : { ...identity, inInventory: false };
        return { ...factsPart, otherIncidents: others as Part, quarantine: quarantine as Part };
      }));

    try {
      // 1. The incident (console) and its custom detection rules (rules.db) side by side
      const actor = mcpActor(ctx.user);
      const svc = ctx.deps.rules;
      const consoleRead = 'port' in con
        ? bounded('incident', (async () => {
          const rec = await findIncidentOrFail(con.port, ref);
          return { rec, summary: await incidentSummary(ctx, con.port, rec) };
        })().catch(e => {
          // not_found / invalid_argument are answers, not part failures: decided below together with the stored copy
          if (e instanceof ToolError && (e.code === 'not_found' || e.code === 'invalid_argument')) return { miss: e };
          throw e;
        }))
        : Promise.resolve(partError(ctx, 'incident', con.error));
      const rulesRead = svc?.forIncident ? bounded('custom detection rules', svc.forIncident(actor, ref)) : Promise.resolve(null);
      const c = await consoleRead;

      // 2. With the console's record the host parts start at once, while the rules read may still run
      let rec: IncidentRecord | null = null;
      let incident: Part = {};
      let hostsRun: Promise<Part[]> | null = null;
      let notesRun: Promise<Part> | null = null;
      if (c && typeof c === 'object' && 'rec' in c) {
        rec = c.rec as IncidentRecord;
        incident = c.summary as Part;
        hostsRun = hostParts(hostsOf(rec), rec._id);
        const r = rec;
        const n = `"${r.number ?? ref}"`;
        // Read-only: the notes list, newest first; a failure is this part's error only
        notesRun = 'port' in con
          ? bounded('notes', consoleCall('notes read failed', () => con.port.getIncidentNotes(r._id, r.type)).then(list => {
            const sorted = newestNotesFirst(list);
            return {
              count: sorted.length,
              ...(sorted.length > NOTES_PREVIEW ? { truncated: true } : {}),
              items: sorted.slice(0, NOTES_PREVIEW).map(x => noteView(x, NOTE_PREVIEW_CHARS)),
              ...(sorted.length ? { next: `get_incident { incident: ${n}, section: "notes" }` } : {}),
            } as Part;
          })) as Promise<Part>
          : null;
      }
      const f = await rulesRead;
      const found = f && typeof f === 'object' && 'rules' in f ? f as Awaited<ReturnType<NonNullable<NonNullable<typeof svc>['forIncident']>>> : null;
      if (c && typeof c === 'object' && 'miss' in c) {
        const miss = c.miss as ToolError;
        // An id is looked for among the newest incidents only: the rules scan's copy may still know it
        if (miss.code !== 'not_found') throw miss;
        if (!found && f) {
          // The stored copy could not be checked: still not_found, but worth a retry
          throw new ToolError('not_found', `${miss.message}; the stored copy could not be checked (${String((f as Part).message ?? (f as Part).error)}), try again later`, true);
        }
        if (!found?.incident) throw miss;
        incident = partError(ctx, 'incident', miss);
      } else if (!rec) incident = c as Part;

      // 3. The rules part, and the stored copy of the incident when the console did not give it
      let stored: { id: string; number: number | null; host: string | null; endpointId: string | null } | null = null;
      let rules: Part;
      if (!svc?.forIncident) {
        rules = { count: null, error: 'unavailable', message: 'custom detection rules are not available on this server' };
      } else if (found) {
        // By number the stored copy may be another incident with the same number only if the console disagrees on the id
        const same = !rec || !found.incident || found.incident.id === rec._id;
        if (found.incident && same) {
          stored = found.incident;
          if (!rec) {
            incident.stored = {
              number: found.incident.number, consoleUrl: ctx.consoleIncidentUrl(found.incident.id), status: found.incident.status, severity: severityOf(found.incident.score), score: found.incident.score,
              host: found.incident.host, created: found.incident.created, updated: found.incident.lastUpdated,
              note: 'the copy the background rules scan stored; it can be some minutes old',
            };
          }
        }
        rules = found.incident && same ? {
          count: found.total,
          ...(found.total > found.rules.length ? { truncated: true } : {}),
          items: found.rules.map(r => ({ ...r, next: `get_detection_rule { id: "${r.id}" }` })),
        } : {
          count: null,
          note: `unknown: the rules scan has not stored this incident (it covers the last ${found.windowDays} days, endpoint incidents first)`,
        };
      } else {
        rules = { count: null, ...(f as Part) };
      }

      // 4. Hosts from the stored copy when the console gave none
      const named = rec ? hostsOf(rec) : stored ? [{ host: stored.host, endpointId: stored.endpointId }] : [];
      const number = rec?.number ?? stored?.number ?? ref;
      const hosts: Part[] = await (hostsRun ?? hostParts(named, stored?.id));
      const notes: Part = notesRun ? await notesRun
        : !('port' in con) ? { count: null, ...partError(ctx, 'notes', con.error) }
          : { count: null, note: 'unknown: the console did not return the incident' };
      // 5. One line for the reader, and the exact follow-up calls
      const n = `"${number}"`;
      const next = [
        `get_incident { incident: ${n}, section: "alerts" }: the detections with timestamps`,
        `get_incident { incident: ${n}, section: "nodes" }: the process tree, files, users and network indicators`,
        `get_incident { incident: ${n}, section: "actions" }: the response actions taken`,
        ...(typeof notes.count === 'number' && notes.count > 0 ? [`get_incident { incident: ${n}, section: "notes" }: every analyst note (texts up to 2,000 characters)`] : []),
        ...hosts.filter(h => h.host).map(h => `get_host { host: "${String(h.endpointId ?? h.host)}" }: the host's full details`),
        ...(hosts.some(h => h.host) ? [`get_host_timeline { incident: ${n} }: the host's stored events 1 hour either side of the incident (raw events are kept 3 days)`] : []),
      ];
      if (!('port' in con)) next.unshift('get_status: why the console cannot be read now (then call investigate_incident again)');
      const ok = !('error' in incident);
      const lines: string[] = [];
      if (ok) lines.push(`Incident ${number} is ${String(incident.status ?? 'of unknown status')}${incident.severity ? `, severity ${String(incident.severity)}` : ''}${incident.host ? `, on ${String(incident.host)}` : ''}.`);
      else lines.push(`Incident ${number}: the console could not be read (${String(incident.error)}).`);
      for (const h of hosts) {
        const oi = h.otherIncidents as Part;
        const q = h.quarantine as Part;
        lines.push(`${String(h.host)}: ${h.online === true ? 'online' : h.online === false ? 'offline' : 'online state unknown'}`
          + `${typeof oi?.count === 'number' ? `, ${oi.countIsLowerBound ? 'at least ' : ''}${oi.count} other incident(s)` : ''}`
          + `${typeof q?.count === 'number' ? `, ${q.countIsLowerBound ? 'at least ' : q.countIsApproximate ? 'about ' : ''}${q.count} quarantined file(s)` : ''} in the last ${RELATED_DAYS} days.`);
      }
      if (!named.length) lines.push(ok ? 'The console names no single endpoint for this incident (organization incident): see section "nodes".' : 'No host is known without the console.');
      if (typeof notes.count === 'number') lines.push(notes.count ? `${notes.count} analyst note(s), the newest under notes.` : 'No analyst notes.');
      if (typeof rules.count === 'number') lines.push(rules.count ? `Linked to ${rules.count} custom detection rule(s).` : 'No custom detection rule is linked.');

      return capToBudget({ overview: lines.join(' '), incident, notes, hosts, rules, next });
    } finally {
      for (const t of timers) clearTimeout(t);
    }
  },
});
