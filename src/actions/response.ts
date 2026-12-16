/**
 * Response actions: high-impact writes on production endpoints (cut a host off the network, end a process, move a
 * file into quarantine, block a file everywhere). Administrators only to propose AND approve (role 'admin'), group
 * 'response' (MCP_RESPONSE_ACTIONS_ENABLED on top of MCP_WRITE_ACTIONS_ENABLED, its own lower limits, the flag checked
 * again at approval), exactly one host per action, and the approver types the host name.
 *
 * Evidence rule (strict): a type is enabled only when its request AND answer were captured on the wire. Live captures
 * of 2026-12-10 on a test host (console in the browser, DevTools; ids replaced in this repository):
 *
 * - process_kill: Incident graph, PROCESS node, "Kill process": EdrKillNodes.killProcess {nodeId: <the process node's
 *   id>} → result {data: {status: 2}, success: true}. The console then shows a task "Kill Process <date>" (Pending
 *   while the host is offline).
 * - endpoint_isolate: Incident graph, ENDPOINT node, "Isolate": EdrIsolateNodes.setEndpointIsolation {nodeId: <the
 *   endpoint node's id>, isIsolated: true} → result {data: {status: 3}, success: true}. Task "Isolate endpoint <date>"
 *   (task type 1281).
 * - file_quarantine: Incident graph, PROCESS node, Fix & Remediate > "Quarantine file": EdrQuarantineNodes
 *   .addToQuarantine {nodeId: <the process node's id>} → result {data: {status: 3, record: null}, success: true}; toast
 *   "Task successfully created". From a pure FILE node it is NOT captured: process nodes only.
 * - endpoint_restore: Network grid, Configure > Remove from isolation: Tasks.createTasks {settings: {specifics:
 *   {endpointIds: [<endpoint id>], isolate: false}, taskName: "Remove endpoint from isolation <YYYY-MM-DD>", targets:
 *   [{protectedEntityId, name, type: 260, path, isSva: false, company: {id, name}}], type: 1283, source: 1}} → result 2
 *   (a bare number). Every field comes from the Network grid's own row (ProtectedEntitiesEPS.readRecordsNirvana by
 *   name, captured live 2026-12-10): protectedEntityId = row._id, name, type, path, isSva = specifics.isSva, company,
 *   endpointIds[0] = specifics.endpointId (a DIFFERENT id than _id); only with specifics.isolationFeature === true.
 *   EdrIsolateNodes.setEndpointIsolation with isIsolated: false was NOT captured and is never sent; isolating through
 *   Tasks.createTasks (type 1281) was NOT captured either (only inferred from the task list) and is never sent.
 * - file_blocklist: Incidents > Blocklist, "Add hash rule", SHA256: BlockedFiles.addHashRecords {source: 3 (Manual),
 *   items: [{type: 1, specifics: {hash: <sha256>, algorithm: 1}, source: {description: <note>}}], protectedEntityIds:
 *   [<company id>]} → result {success: true}. SHA-256 only (the MD5 algorithm code is not captured). The note carries
 *   the attribution line and the reason (BLOCKLIST_NOTE_MAX is OUR cap). "Add to Blocklist" from an incident node
 *   (EdrBlocklistNodes.addToBlockList, source Incident), path and connection rules are NOT captured and never sent.
 *   Removal (BlockedFiles.removeRecords {records: [<the full row as readRecords returned it>]}) is captured and only
 *   documented: no MCP action unblocks.
 * - The node id the node actions carry is the node `_id` of EdrNodes.getNodesForIncident (the read's only node id;
 *   the same panel's status reads EdrKillNodes.getKillProcessStatus / EdrQuarantineNodes.getQuarantineStatus /
 *   EdrBlocklistNodes.getBlockListStatus {nodeId} are captured with that `_id`).
 * - The meaning of data.status (2 kill, 3 isolate, 3 quarantine) and of the bare createTasks result (2) is NOT known:
 *   they are recorded as answered, never interpreted. The console's task list says how the task ended.
 *
 * Kill / isolate / quarantine / remove isolation carry no text field: "who did it" lives in the audit trail, and, when
 * the action names an incident, an analyst note (EdrNotes.createNote, the attribution line first) is added AFTER a
 * successful send (followUpNote; its failure never changes the recorded outcome of the action). The blocklist rule's
 * own note carries the attribution line too.
 */
import { attributionLine, neutraliseBody } from './attribution.js';
import { cleanLine } from './text.js';
import { lastSyncZone, readPresenceConfig } from '../inventory/presence.js';
import { RefusedAnswerError, UnclearAnswerError, type ActionAvailability, type ActionFact, type ActionMeta, type ActionType, type Approver } from './types.js';

/** Every capture below is done on ONE designated test host the user chooses, never on a production endpoint. */
export const TEST_HOST_NOTE = 'Do this ONLY on a designated test host chosen by the user (a lab VM with the BEST/EDR agent, never a production endpoint), through the JetKVM Windows box: console in the browser, DevTools (F12) > Network, filter "model", "Preserve log" on. Save each request payload AND its response (right-click > Copy > Copy as fetch, plus the Response tab), or export the HAR; replace host names, ids and IPs before committing anything.';

/** The console's protected-entity type of a computer (captured in the remove-from-isolation request and every Network row). */
export const ENTITY_TYPE_COMPUTER = 260;
/** Tasks.createTasks values of the captured remove-from-isolation request. */
export const RESTORE_TASK_TYPE = 1283;
export const RESTORE_TASK_SOURCE = 1;
export const RESTORE_TASK_PREFIX = 'Remove endpoint from isolation';

const HEX24 = /^[0-9a-f]{24}$/;
/** A tree path of ids as the console's records carry it: "/<id>/<id>/.../". */
export const ENTITY_PATH = /^\/(?:[0-9a-f]{24}\/)+$/;

/** Parameters of a node action (kill / isolate; quarantine / blocklist when enabled), all from the console's incident graph. */
export interface ResponseParams extends Record<string, unknown> {
  incidentId: string;
  incidentNumber: number | null;
  /** 2 = endpoint (EDR) incident: picks EdrNotes for the follow-up note. */
  incidentType?: number;
  /** The node `_id` of EdrNodes.getNodesForIncident the console action is called with (24-hex). */
  nodeId: string;
  /** The ONE endpoint the action acts on (24-hex), and its name as the console shows it. */
  endpointId: string;
  hostName: string;
  hostFqdn?: string | null;
  hostIp?: string | null;
  /** Other names the console gave this host (the incident graph's endpoint name): also checked against the deny list. */
  hostAliases?: string[] | null;
  /** Process (kill) or file (quarantine / blocklist) details, when the node has them. */
  processName?: string | null;
  pid?: number | null;
  path?: string | null;
  commandLine?: string | null;
  parentName?: string | null;
  processUser?: string | null;
  sha256?: string | null;
  md5?: string | null;
  /** Blocklist (hash rule): the company the rule is added to (protectedEntityIds[0]) and its name as read. */
  companyId?: string | null;
  companyName?: string | null;
  /** Blocklist: the reason as proposed (cleaned), written into the rule note under the attribution line. */
  ruleReason?: string | null;
  /** Blocklist: the graph's signature facts, a warning when it is not known to be unsigned, the blocklist read's outcome. */
  signature?: string | null;
  signatureWarning?: string | null;
  blocklistCheck?: string | null;
}

/** Parameters of remove-from-isolation (Tasks.createTasks), all from a fresh getEntityInfo read of the host. */
export interface RestoreParams extends Record<string, unknown> {
  /** The incident the user named (its note gets the follow-up), or null. */
  incidentId: string | null;
  incidentNumber: number | null;
  incidentType?: number | null;
  /** specifics.endpointId: endpointIds[0]. */
  endpointId: string;
  /** _id of the protected entity: targets[0].protectedEntityId (another id than endpointId). */
  protectedEntityId: string;
  hostName: string;
  hostFqdn?: string | null;
  entityType: number;
  path: string;
  isSva: boolean;
  companyId: string;
  companyName: string;
  /** "Remove endpoint from isolation YYYY-MM-DD" (proposal date in the console's zone, PRESENCE_LASTSYNC_TIMEZONE), fixed at proposal. */
  taskName: string;
}

const fact = (label: string, value: unknown): ActionFact[] => (value === null || value === undefined || value === '' ? [] : [{ label, value: String(value) }]);

function hostFacts(p: ResponseParams): ActionFact[] {
  return [
    ...fact('Host', p.hostName),
    ...fact('Host FQDN', p.hostFqdn),
    ...fact('Host IP (incident graph)', p.hostIp),
    ...fact('Endpoint id', p.endpointId),
    ...fact('Incident', p.incidentNumber !== null ? `#${p.incidentNumber}` : p.incidentId),
    ...fact('Incident graph node', p.nodeId),
  ];
}

function fileFacts(p: ResponseParams): ActionFact[] {
  return [...fact('File path', p.path), ...fact('SHA-256', p.sha256), ...fact('MD5', p.md5)];
}

const ONLINE_TASK = 'The console creates a task for it that runs when the host is online: while the host is offline the task stays Pending and nothing has happened on the host yet. Check the console\'s Tasks page for the outcome.';

/**
 * The console's answer to a node action (captured: {data: {status: N}, success: true}). success true = accepted (data
 * kept as answered, its status NOT interpreted), false = refused, anything else = unknown.
 */
export function nodeActionResult(answer: unknown): Record<string, unknown> {
  const r = answer && typeof answer === 'object' ? (answer as { result?: unknown }).result : undefined;
  const ok = r && typeof r === 'object' ? (r as { success?: unknown }).success : undefined;
  if (ok === false) throw new RefusedAnswerError('the console answered success: false');
  if (ok !== true) throw new UnclearAnswerError('the console\'s answer has no success flag');
  const data = (r as { data?: unknown }).data;
  return data && typeof data === 'object' && !Array.isArray(data) ? { data: data as Record<string, unknown> } : {};
}

/**
 * The answer to Tasks.createTasks (captured: result 2, a bare number of unknown meaning). A finite number and no error
 * = accepted (the outcome is the console task's); anything else = unknown, never retried. RPC errors are refusals
 * (handled by the service).
 */
export function createTasksResult(answer: unknown): Record<string, unknown> {
  const r = answer && typeof answer === 'object' ? (answer as { result?: unknown }).result : undefined;
  if (typeof r === 'number' && Number.isFinite(r)) return { result: r, meaning: 'not known (recorded as answered); the task\'s outcome is on the console\'s Tasks page' };
  throw new UnclearAnswerError(`the console's answer to Tasks.createTasks is not the captured bare number (got ${r === undefined ? 'no result' : Array.isArray(r) ? 'an array' : typeof r})`);
}

/** The task name of the captured remove-from-isolation request for a date: "Remove endpoint from isolation YYYY-MM-DD". */
export function restoreTaskName(at: Date, zone: string | null = lastSyncZone(readPresenceConfig())): string {
  let day: string;
  try {
    // The console builds it from the browser's local date: the console's own zone (PRESENCE_LASTSYNC_TIMEZONE,
    // else PRESENCE_TIMEZONE; null = the process zone)
    day = new Intl.DateTimeFormat('en-CA', { timeZone: zone ?? undefined, year: 'numeric', month: '2-digit', day: '2-digit' }).format(at);
  } catch {
    day = at.toISOString().slice(0, 10);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) day = at.toISOString().slice(0, 10);
  return `${RESTORE_TASK_PREFIX} ${day}`;
}

/** Tasks.createTasks for exactly ONE host, as the console's Network grid sends it (every value checked). */
export function restoreRequestData(p: RestoreParams): Record<string, unknown> {
  if (!HEX24.test(String(p.endpointId)) || !HEX24.test(String(p.protectedEntityId)) || p.endpointId === p.protectedEntityId) throw new Error('remove from isolation needs one endpoint id and one (different) protected entity id');
  if (p.entityType !== ENTITY_TYPE_COMPUTER) throw new Error(`remove from isolation was captured for entity type ${ENTITY_TYPE_COMPUTER} only`);
  if (p.isSva !== false) throw new Error('remove from isolation was captured for a non-SVA host only');
  if (typeof p.path !== 'string' || !ENTITY_PATH.test(p.path)) throw new Error('the host path is not a tree path of ids');
  if (!HEX24.test(String(p.companyId)) || typeof p.companyName !== 'string' || !p.companyName) throw new Error('the host company is missing');
  if (typeof p.hostName !== 'string' || !p.hostName) throw new Error('the host name is missing');
  if (typeof p.taskName !== 'string' || !/^Remove endpoint from isolation \d{4}-\d{2}-\d{2}$/.test(p.taskName)) throw new Error('the task name is not the captured one');
  return {
    settings: {
      specifics: { endpointIds: [p.endpointId], isolate: false },
      taskName: p.taskName,
      targets: [{
        protectedEntityId: p.protectedEntityId,
        name: p.hostName,
        type: p.entityType,
        path: p.path,
        isSva: false,
        company: { id: p.companyId, name: p.companyName },
      }],
      type: RESTORE_TASK_TYPE,
      source: RESTORE_TASK_SOURCE,
    },
  };
}

// ------------------------------------------------------------------ isolate deny list (MCP_RESPONSE_ISOLATE_DENY_HOSTS)

/** One deny-list glob: letters, digits, . _ - and the wildcards * ? only. */
export const DENY_PATTERN = /^[A-Za-z0-9._*?-]{1,253}$/;

/**
 * Whole-string glob match, case-insensitive (everything but * and ? is literal). No regex: the classic two-pointer
 * wildcard match, O(pattern × text) at worst, so no pattern can make it backtrack exponentially.
 */
export function globMatch(glob: string, text: string): boolean {
  const p = glob.toLowerCase();
  const t = text.toLowerCase();
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < t.length) {
    if (i < p.length && (p[i] === '?' || p[i] === t[j])) { i++; j++; }
    else if (i < p.length && p[i] === '*') { star = i++; mark = j; }
    else if (star >= 0) { i = star + 1; j = ++mark; }
    else return false;
  }
  while (i < p.length && p[i] === '*') i++;
  return i === p.length;
}

/** The first deny-list pattern that matches the host (name, short name or FQDN), or null. */
export function deniedBy(patterns: readonly string[], names: ReadonlyArray<string | null | undefined>): string | null {
  const labels = new Set<string>();
  for (const n of names) {
    if (typeof n !== 'string' || !n.trim()) continue;
    labels.add(n.trim().toLowerCase());
    labels.add(n.trim().split('.')[0].toLowerCase());
  }
  for (const p of patterns) for (const l of labels) if (globMatch(p, l)) return p;
  return null;
}

export const disabled = (reason: string, capture: string[]): ActionAvailability => ({ enabled: false, reason, capture: [...capture, TEST_HOST_NOTE] });

export const NOT_ON_WIRE = 'its console request and answer have never been captured on the wire (method known only from the console code)';

const HIGH_IMPACT = 'HIGH IMPACT.';

export const endpointIsolate: ActionType<ResponseParams> = {
  type: 'endpoint_isolate',
  title: 'Isolate a host from the network',
  role: 'admin',
  group: 'response',
  availability: {
    enabled: true,
    evidence: 'EdrIsolateNodes.setEndpointIsolation {nodeId: <incident graph endpoint node id>, isIsolated: true} captured on the wire (2026-12-10, incident graph, endpoint node, Isolate) with {data: {status: 3}, success: true}; the console then lists a task "Isolate endpoint <date>" (type 1281); data.status not interpreted',
  },
  request: p => ({ service: 'CCORE', model: 'EdrIsolateNodes', method: 'setEndpointIsolation', data: { nodeId: p.nodeId, isIsolated: true } }),
  changes: p => [{ label: 'Network access of the host', from: 'connected', to: `isolated: ${p.hostName} is cut off from the network` }],
  effect: p => `${HIGH_IMPACT} This cuts the host ${p.hostName} off from the network until someone removes the isolation (in the console: Network > Configure > Remove from isolation, or with an approved "remove_isolation" action). Users on it lose network access, and services it provides stop answering. ${ONLINE_TASK} The task is named "Isolate endpoint <date>".`,
  facts: p => hostFacts(p),
  confirmPhrase: p => p.hostName,
  result: nodeActionResult,
  refuse: (p, s) => {
    const hit = deniedBy(s.isolateDenyHosts, [p.hostName, p.hostFqdn, ...(Array.isArray(p.hostAliases) ? p.hostAliases : [])]);
    return hit ? `the host ${p.hostName} matches "${hit}" in MCP_RESPONSE_ISOLATE_DENY_HOSTS: it is never isolated through MCP (use the console if it really has to be)` : null;
  },
  followUpNote: p => ({ incidentId: p.incidentId, incidentType: p.incidentType ?? 2, what: `isolate the host ${p.hostName} (endpoint id ${p.endpointId}) from the network (EdrIsolateNodes.setEndpointIsolation, incident graph node ${p.nodeId})` }),
};

export const endpointRestore: ActionType<RestoreParams> = {
  type: 'endpoint_restore',
  title: 'Remove a host from isolation',
  role: 'admin',
  group: 'response',
  availability: {
    enabled: true,
    evidence: 'Tasks.createTasks {settings: {specifics: {endpointIds, isolate: false}, taskName, targets: [{protectedEntityId, name, type: 260, path, isSva: false, company}], type: 1283, source: 1}} captured on the wire (2026-12-10, Network grid, Configure > Remove from isolation) with result 2 (a bare number, meaning not known); targets[] from ProtectedEntities.getEntityInfo (captured read)',
  },
  request: p => ({ service: 'CCORE', model: 'Tasks', method: 'createTasks', data: restoreRequestData(p) }),
  changes: p => [{ label: 'Network access of the host', from: 'isolated (not read: no captured isolation-state read)', to: `connected: ${p.hostName} gets its network back` }],
  effect: p => `${HIGH_IMPACT} This removes the network isolation of the host ${p.hostName}: it reconnects to the network and can reach (and be reached by) other machines again. Only do this when the host is known to be clean. ${ONLINE_TASK} The task is named "${p.taskName}" (task type ${RESTORE_TASK_TYPE}).`,
  facts: p => [
    ...fact('Host', p.hostName),
    ...fact('Host FQDN', p.hostFqdn),
    ...fact('Endpoint id (endpointIds[0])', p.endpointId),
    ...fact('Protected entity id (targets[0])', p.protectedEntityId),
    ...fact('Company', `${p.companyName} (${p.companyId})`),
    ...fact('Network path', p.path),
    ...fact('Console task', `${p.taskName} (type ${RESTORE_TASK_TYPE})`),
    ...fact('Incident', p.incidentId ? (p.incidentNumber !== null ? `#${p.incidentNumber}` : p.incidentId) : null),
    { label: 'Current isolation state', value: 'not read (no captured read tells it); the console ignores or refuses the task if the host is not isolated (not verified)' },
  ],
  confirmPhrase: p => p.hostName,
  result: createTasksResult,
  followUpNote: p => (p.incidentId ? { incidentId: p.incidentId, incidentType: p.incidentType ?? 2, what: `remove the isolation of the host ${p.hostName} (endpoint id ${p.endpointId}; console task "${p.taskName}")` } : null),
};

export const processKill: ActionType<ResponseParams> = {
  type: 'process_kill',
  title: 'Kill a process on a host',
  role: 'admin',
  group: 'response',
  availability: {
    enabled: true,
    evidence: 'EdrKillNodes.killProcess {nodeId: <incident graph process node id>} captured on the wire (2026-12-10, incident graph, process node, Kill process) with {data: {status: 2}, success: true}; the console then lists a task "Kill Process <date>" (Pending while the host is offline); data.status not interpreted',
  },
  request: p => ({ service: 'CCORE', model: 'EdrKillNodes', method: 'killProcess', data: { nodeId: p.nodeId } }),
  changes: p => [{ label: 'Process', from: 'running (as recorded in the incident graph)', to: `ended on ${p.hostName}` }],
  effect: p => `This ends the process ${p.processName || p.path || 'of this incident graph node'}${p.pid ? ` (PID ${p.pid})` : ''} on the host ${p.hostName}. Unsaved work in it is lost. The file itself stays on disk (quarantine is a separate action). ${ONLINE_TASK} The task is named "Kill Process <date>"; by the time it runs the process may already have ended.`,
  facts: p => [...hostFacts(p), ...fact('Process', p.processName), ...fact('PID', p.pid), ...fileFacts(p), ...fact('Command line', p.commandLine), ...fact('Parent process', p.parentName), ...fact('Process user', p.processUser)],
  confirmPhrase: p => p.hostName,
  result: nodeActionResult,
  followUpNote: p => ({ incidentId: p.incidentId, incidentType: p.incidentType ?? 2, what: `kill the process ${p.processName ?? p.path ?? '(unnamed)'}${p.pid ? ` (PID ${p.pid})` : ''} on the host ${p.hostName} (EdrKillNodes.killProcess, incident graph node ${p.nodeId})` }),
};

export const fileQuarantine: ActionType<ResponseParams> = {
  type: 'file_quarantine',
  title: 'Quarantine a file on a host',
  role: 'admin',
  group: 'response',
  availability: {
    enabled: true,
    evidence: 'EdrQuarantineNodes.addToQuarantine {nodeId: <incident graph PROCESS node id>} captured on the wire (2026-12-10, incident graph, process node, Fix & Remediate > Quarantine file) with {data: {status: 3, record: null}, success: true}; toast "Task successfully created"; from a FILE node not captured (process nodes only); data.status not interpreted',
  },
  request: p => ({ service: 'CCORE', model: 'EdrQuarantineNodes', method: 'addToQuarantine', data: { nodeId: p.nodeId } }),
  changes: p => [{ label: 'File', from: p.path ?? 'in place', to: `moved into the GravityZone quarantine on ${p.hostName}` }],
  effect: p => `This moves the file ${p.path ?? '(path unknown)'}${p.processName ? ` (the executable of the process ${p.processName}${p.pid ? `, PID ${p.pid}` : ''})` : ''} on the host ${p.hostName} into the GravityZone quarantine: it disappears from its folder and cannot run or be opened until someone restores it from Quarantine. ${p.signatureWarning ? `${String(p.signatureWarning)} ` : ''}${ONLINE_TASK}`,
  facts: p => [...hostFacts(p), ...fact('Process', p.processName), ...fact('PID', p.pid), ...fileFacts(p), ...fact('Digital signature (incident graph)', p.signature), ...fact('Command line', p.commandLine)],
  confirmPhrase: p => p.hostName,
  result: nodeActionResult,
  followUpNote: p => ({ incidentId: p.incidentId, incidentType: p.incidentType ?? 2, what: `quarantine the file ${p.path ?? p.processName ?? '(unnamed)'} on the host ${p.hostName} (EdrQuarantineNodes.addToQuarantine, incident graph process node ${p.nodeId})` }),
};

/** Longest rule note (source.description) bdhelper sends: OUR cap (the console's own limit is not known). */
export const BLOCKLIST_NOTE_MAX = 250;
/** BlockedFiles values of the captured "Add hash rule" request: source 3 = Manual, item type 1 = hash, algorithm 1 = SHA-256. */
export const BLOCKLIST_SOURCE_MANUAL = 3;
export const BLOCKLIST_TYPE_HASH = 1;
export const BLOCKLIST_ALGO_SHA256 = 1;

/** The rule note: the attribution line, then the reason, one line, at most BLOCKLIST_NOTE_MAX characters (reason shortened with "…"). */
export function blocklistNote(meta: ActionMeta, approver: Approver, reason: string): string {
  const head = attributionLine(meta, approver);
  const body = neutraliseBody(cleanLine(reason, 1000));
  const room = BLOCKLIST_NOTE_MAX - head.length - 1;
  if (room <= 1) return Array.from(head).slice(0, BLOCKLIST_NOTE_MAX).join('');
  const chars = Array.from(body);
  return `${head} ${chars.length <= room ? body : `${chars.slice(0, room - 1).join('')}…`}`;
}

export const fileBlocklist: ActionType<ResponseParams> = {
  type: 'file_blocklist',
  title: 'Add a file hash to the company Blocklist',
  role: 'admin',
  group: 'response',
  availability: {
    enabled: true,
    evidence: 'BlockedFiles.addHashRecords {source: 3, items: [{type: 1, specifics: {hash: <sha256>, algorithm: 1}, source: {description: <note>}}], protectedEntityIds: [<company id>]} captured on the wire (2026-12-10, Incidents > Blocklist, Add hash rule, SHA256) with {success: true}; SHA-256 only (the MD5 algorithm code is not captured)',
  },
  request: (p, approver, meta) => {
    const hash = typeof p.sha256 === 'string' ? p.sha256 : '';
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('a hash rule needs one lower-case 64-hex SHA-256 (MD5 is not captured)');
    if (typeof p.companyId !== 'string' || !HEX24.test(p.companyId)) throw new Error('a hash rule needs the 24-hex company id');
    const reason = typeof p.ruleReason === 'string' ? p.ruleReason : '';
    if (!reason) throw new Error('a hash rule needs the reason for its note');
    return {
      service: 'CCORE', model: 'BlockedFiles', method: 'addHashRecords',
      data: {
        source: BLOCKLIST_SOURCE_MANUAL,
        items: [{ type: BLOCKLIST_TYPE_HASH, specifics: { hash, algorithm: BLOCKLIST_ALGO_SHA256 }, source: { description: blocklistNote(meta, approver, reason) } }],
        protectedEntityIds: [p.companyId],
      },
    };
  },
  changes: p => [{ label: 'Company Blocklist', from: null, to: `hash rule (SHA-256) ${p.sha256 ?? '?'} for ${p.companyName ?? p.companyId ?? 'the company'}` }],
  effect: p => `COMPANY-WIDE. This adds the SHA-256 ${p.sha256 ?? '(unknown)'} (the file ${p.path ?? p.processName ?? '(path unknown)'} seen on ${p.hostName}) to the Blocklist of the company ${p.companyName ?? p.companyId ?? ''}: EVERY endpoint of the company, not only ${p.hostName} (the console adds the rule recursively for all valid companies under it), blocks this file from running until someone removes the rule in Incidents > Blocklist. ${p.signatureWarning ? `${String(p.signatureWarning)} ` : ''}A legitimate program with this hash stops working everywhere.`,
  facts: p => [
    ...hostFacts(p), ...fileFacts(p), ...fact('Process', p.processName),
    ...fact('Company (protectedEntityIds)', p.companyId ? `${p.companyName ?? '(name not read)'} (${p.companyId})` : null),
    ...fact('Digital signature (incident graph)', p.signature),
    ...fact('Blocklist check', p.blocklistCheck),
    { label: 'Rule note limit', value: `${BLOCKLIST_NOTE_MAX} characters (bdhelper's own cap; the console's limit is not known)` },
  ],
  confirmPhrase: p => p.hostName,
  result: nodeActionResult,
  followUpNote: p => ({ incidentId: p.incidentId, incidentType: p.incidentType ?? 2, what: `add the SHA-256 ${p.sha256 ?? '?'} (${p.path ?? p.processName ?? 'file'} on ${p.hostName}) to the company Blocklist (BlockedFiles.addHashRecords)` }),
};


/** The response actions, as the MCP tool names them. */
export const RESPONSE_ACTIONS = {
  isolate_host: endpointIsolate,
  remove_isolation: endpointRestore,
  kill_process: processKill,
  quarantine_file: fileQuarantine,
  blocklist_file: fileBlocklist,
} as const;

export type ResponseActionName = keyof typeof RESPONSE_ACTIONS;
export const RESPONSE_ACTION_NAMES = Object.keys(RESPONSE_ACTIONS) as ResponseActionName[];
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const RESPONSE_TYPES: readonly ActionType<any>[] = Object.values(RESPONSE_ACTIONS);
