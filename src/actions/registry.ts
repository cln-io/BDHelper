/**
 * The action types of the write-back framework (src/actions/types.ts). One entry per kind of console write.
 *
 * Evidence rule: a type is enabled only when its console request is known from the console itself, never guessed.
 * Every console-visible text a write carries starts with the attribution line (src/actions/attribution.ts): the
 * console shows bdhelper's ONE service account as the actor, so the people are named in the text itself.
 *
 * - incident_note: ENABLED. EdrNotes / XdrNotes.createNote {text, incidentId}. Source: the console's incident Notes
 *   panel code (webcomponents main.js NotesListNirvanaDataProvider.createNote builds {text, [resourceIdField]:
 *   resourceId}; edr.js / xdr.js set resourceIdField "incidentId" and route createRecord → createEdrIncidentNote /
 *   createXdrIncidentNote → callRPCPromise(model.EdrNotes|XdrNotes.createNote, that object)). The read side of the
 *   same panel (readNotes {incidentId}) is verified live (2026-12-09). The createNote request itself has NOT been
 *   seen on the wire yet: the first approved note is its live check (docs/mcp.md).
 * - incident_status: ENABLED. UnifiedIncidents.changeBulkIncidents {incidentIds: [id], fields: {status: N},
 *   changeCorrelated: false, note} captured on the wire (2026-12-10, Incidents grid, one incident ticked, bulk
 *   status menu) for 3 "Closed: Confirmed incident" and 4 "Closed: False positive", and (2026-12-10, on an open
 *   incident) 2 Investigating and 1 Open (Investigating → Open allowed), answer {success: true,
 *   totalUpdatedIncidents: 1}. All four match the read side's codes. Only a closed incident has Open / Investigating
 *   greyed out in the console. The codes below are FIXED (INCIDENT_STATUS_MAP only renames the read
 *   side). A closed incident is never proposed back to open / investigating (the console disallows it).
 * - incident_assignee: ENABLED. Same method with fields {assignedUser: "<24-hex console user id>"} (captured; the
 *   console then showed that user as assignee) or {assignedUser: ""} for Unassigned (captured). The console's own
 *   assign list UnifiedIncidents.getAvailableUsersForAssigningIncident {} → [{_id, profile: {fullName}, company}]
 *   (captured live 2026-12-10; the session's own account first with its real id) is the list names are resolved
 *   through (IncidentHelpers.getAssignableUsers), placeholder ids excluded.
 * - The `note` of a status / assignee change shows in the incident's Analyst notes panel under the acting console
 *   account (LIVE-VERIFIED 2026-12-10, also for a same-status change), so the attribution line is visible there.
 * - endpoint_isolate, endpoint_restore, process_kill: ENABLED admin-only response actions (captured live
 *   2026-12-10); file_quarantine, file_blocklist: DISABLED (src/actions/response.ts: the captures, the capture list).
 *   Their console requests carry no text field: the audit trail names the people, and when the action names an
 *   incident an analyst note with the attribution line follows a successful send (followUpNote).
 */
import { cleanLine } from './text.js';
import { RESPONSE_TYPES } from './response.js';
import { attributedText, neutraliseBody } from './attribution.js';
import { RefusedAnswerError, UnclearAnswerError, type ActionType, type AnyActionType } from './types.js';

/** Longest note text the assistant may propose (the attribution line comes on top). */
export const NOTE_MAX_CHARS = 2000;
/** Reason of a status / assignee change (it becomes the console `note`, under the attribution line). */
export const UPDATE_REASON_MIN_CHARS = 10;
export const UPDATE_REASON_MAX_CHARS = 500;

export interface IncidentNoteParams extends Record<string, unknown> {
  incidentId: string;
  /** 1 XDR (organization) / 2 EDR (endpoint): picks XdrNotes or EdrNotes. */
  incidentType: 1 | 2;
  number: number | null;
  /** The note as proposed (already cleaned and capped), without the attribution line. */
  text: string;
}

export const incidentNote: ActionType<IncidentNoteParams> = {
  type: 'incident_note',
  title: 'Add an analyst note to an incident',
  role: 'user',
  availability: {
    enabled: true,
    evidence: 'console code of the incident Notes panel (createNote {text, incidentId}); readNotes of the same panel verified live; createNote not yet seen on the wire',
  },
  request: (p, approver, meta) => ({
    service: 'CCORE',
    model: p.incidentType === 2 ? 'EdrNotes' : 'XdrNotes',
    method: 'createNote',
    data: { text: attributedText(meta, approver, p.text), incidentId: p.incidentId },
  }),
  changes: p => [{ label: 'New analyst note', from: null, to: neutraliseBody(p.text) }],
  // Not captured on the wire: only a `result` that is true or an object counts as done; false = refused; anything
  // else (no result, null, an empty or non-JSON body) = unknown
  result: answer => {
    const r = answer && typeof answer === 'object' ? (answer as { result?: unknown }).result : undefined;
    if (r === false) throw new RefusedAnswerError('the console answered createNote with false');
    if (r !== true && (r === null || typeof r !== 'object')) throw new UnclearAnswerError(`the console's answer to createNote has no recognisable result (${r === undefined ? 'none' : typeof r})`);
    const id = r && typeof r === 'object' && typeof (r as { _id?: unknown })._id === 'string' ? (r as { _id: string })._id : null;
    return id ? { noteId: id } : {};
  },
};

// ------------------------------------------------------------------ status / assignee (changeBulkIncidents)

/** The console's status codes as changeBulkIncidents sends them (fixed: see the file comment). */
export const INCIDENT_WRITE_STATUS = { open: 1, investigating: 2, closed: 3, false_positive: 4 } as const;
export type IncidentWriteStatus = keyof typeof INCIDENT_WRITE_STATUS;
/** The console's menu labels of those codes. */
export const INCIDENT_STATUS_LABEL: Readonly<Record<number, string>> = { 1: 'Open', 2: 'Investigating', 3: 'Closed: Confirmed incident', 4: 'Closed: False positive' };
/** The codes seen in a captured changeBulkIncidents request (the others only on the read side). */
export const STATUS_SEEN_ON_THE_WIRE: ReadonlySet<number> = new Set([1, 2, 3, 4]);
/** Closed codes: the console does not let a closed incident go back to Open / Investigating from its menu. */
export const CLOSED_STATUS_CODES: ReadonlySet<number> = new Set([3, 4]);

/** A status code → its console label; "unknown" when not read, "unknown (code N)" for a code without a label. */
export function statusLabel(code: number | null | undefined): string {
  if (code === null || code === undefined) return 'unknown';
  return INCIDENT_STATUS_LABEL[code] ?? `unknown (code ${code})`;
}

const HEX24 = /^[0-9a-f]{24}$/;
/** The console's placeholder user ids (000…001 Unassigned, 000…002 outside my company, 000…003 "me"): never sent. */
export const isPlaceholderUserId = (id: string): boolean => /^0{20}[0-9a-f]{4}$/.test(id);

export interface IncidentStatusParams extends Record<string, unknown> {
  incidentId: string;
  incidentType: number;
  number: number | null;
  status: IncidentWriteStatus;
  /** The incident's status code when proposed (null = not read). */
  currentCode: number | null;
  /** The analyst reason (cleaned, one line): the console note under the attribution line. */
  reason: string;
}

export interface IncidentAssigneeParams extends Record<string, unknown> {
  incidentId: string;
  incidentType: number;
  number: number | null;
  /** 24-hex console user id, or "" = Unassigned (both captured). */
  assigneeId: string;
  /** The console's display name of that user, or "Unassigned". */
  assigneeName: string;
  /** The current assignee when proposed: id ('' = unassigned, null = unknown) and name (null = unknown). */
  currentId: string | null;
  currentName: string | null;
  reason: string;
}

/** changeBulkIncidents for exactly ONE incident, as the console's grid sends it. */
function bulkChange(incidentId: string, fields: Record<string, unknown>, note: string): Record<string, unknown> {
  if (!HEX24.test(incidentId)) throw new Error('changeBulkIncidents needs exactly one 24-hex incident id');
  return { incidentIds: [incidentId], fields, changeCorrelated: false, note };
}

/** The reason of a change, one clean line; never empty. */
function changeReason(reason: unknown): string {
  const r = cleanLine(typeof reason === 'string' ? reason : '', UPDATE_REASON_MAX_CHARS);
  if (!r) throw new Error('a status / assignee change needs a reason');
  return r;
}

/**
 * The captured answer {success: true, totalUpdatedIncidents: 1} = done; success with 0 updated = failed (nothing
 * changed); anything else = unknown (never retried).
 */
export function bulkResult(answer: unknown): Record<string, unknown> {
  const r = answer && typeof answer === 'object' ? (answer as { result?: unknown }).result : undefined;
  const o = r && typeof r === 'object' && !Array.isArray(r) ? r as { success?: unknown; totalUpdatedIncidents?: unknown } : null;
  if (o && o.success === true && o.totalUpdatedIncidents === 1) return { totalUpdatedIncidents: 1 };
  if (o && o.success === true && o.totalUpdatedIncidents === 0) {
    throw new RefusedAnswerError('the console answered success but updated 0 incidents: nothing changed (e.g. a closed incident cannot be reopened, or the change is not allowed)');
  }
  const got = o ? `success ${JSON.stringify(o.success) ?? 'missing'}, totalUpdatedIncidents ${JSON.stringify(o.totalUpdatedIncidents) ?? 'missing'}` : r === undefined ? 'no result' : typeof r;
  throw new UnclearAnswerError(`the console's answer to changeBulkIncidents is not the known acknowledgement {success: true, totalUpdatedIncidents: 1} (got ${got.slice(0, 200)})`);
}

const NOT_CORRELATED = { label: 'Correlated incidents', value: 'not changed (changeCorrelated: false)' };

export const incidentStatus: ActionType<IncidentStatusParams> = {
  type: 'incident_status',
  title: 'Change the status of an incident',
  role: 'user',
  availability: {
    enabled: true,
    evidence: 'UnifiedIncidents.changeBulkIncidents {incidentIds, fields: {status}, changeCorrelated: false, note} captured on the wire for 1 (Open), 2 (Investigating), 3 (Closed: Confirmed incident) and 4 (Closed: False positive) with {success: true, totalUpdatedIncidents: 1}',
  },
  request: (p, approver, meta) => {
    const code = (INCIDENT_WRITE_STATUS as Record<string, number>)[p.status];
    if (typeof code !== 'number') throw new Error(`unknown status ${String(p.status)}`);
    return {
      service: 'CCORE',
      model: 'UnifiedIncidents',
      method: 'changeBulkIncidents',
      data: bulkChange(p.incidentId, { status: code }, attributedText(meta, approver, changeReason(p.reason))),
    };
  },
  changes: p => [{ label: 'Status', from: statusLabel(p.currentCode), to: statusLabel((INCIDENT_WRITE_STATUS as Record<string, number>)[p.status]) }],
  facts: p => {
    const code = (INCIDENT_WRITE_STATUS as Record<string, number>)[p.status];
    return [
      { label: 'Console status code sent', value: `${code}${STATUS_SEEN_ON_THE_WIRE.has(code) ? '' : ' (the read side\'s code; a change to it not yet captured on the wire)'}` },
      NOT_CORRELATED,
    ];
  },
  result: bulkResult,
};

export const incidentAssignee: ActionType<IncidentAssigneeParams> = {
  type: 'incident_assignee',
  title: 'Change the assignee of an incident',
  role: 'user',
  availability: {
    enabled: true,
    evidence: 'UnifiedIncidents.changeBulkIncidents {incidentIds, fields: {assignedUser: "<24-hex user id>" | ""}, changeCorrelated: false, note} captured on the wire (assign and Unassigned); user ids from the console\'s assign list getAvailableUsersForAssigningIncident (captured live)',
  },
  request: (p, approver, meta) => {
    const id = p.assigneeId;
    if (id !== '' && (typeof id !== 'string' || !HEX24.test(id) || isPlaceholderUserId(id))) throw new Error('the assignee must be one 24-hex console user id, or "" for Unassigned');
    return {
      service: 'CCORE',
      model: 'UnifiedIncidents',
      method: 'changeBulkIncidents',
      data: bulkChange(p.incidentId, { assignedUser: id }, attributedText(meta, approver, changeReason(p.reason))),
    };
  },
  changes: p => [{
    label: 'Assignee',
    from: p.currentName ?? (p.currentId ? `unknown user (${p.currentId})` : 'unknown'),
    to: p.assigneeId ? `${p.assigneeName} (${p.assigneeId})` : 'Unassigned',
  }],
  facts: p => [
    { label: 'Console user id sent', value: p.assigneeId === '' ? '"" (Unassigned)' : p.assigneeId },
    NOT_CORRELATED,
  ],
  result: bulkResult,
};

/** Every action type; the response actions (src/actions/response.ts, role 'admin', group 'response') kill / isolate / remove isolation enabled, quarantine / blocklist disabled. */
export const ACTION_TYPES: readonly AnyActionType[] = [incidentNote, incidentStatus, incidentAssignee, ...RESPONSE_TYPES];

export function actionType(type: string, types: readonly AnyActionType[] = ACTION_TYPES): AnyActionType | null {
  return types.find(t => t.type === type) ?? null;
}
