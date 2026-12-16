/**
 * Write-back framework: the shapes every action type shares.
 *
 * Flow (docs/mcp.md "Write actions"): an MCP tool validates its arguments and PROPOSES an action (a row in the
 * dashboard database, status `pending`, owned by the calling MCP user, expiring after MCP_WRITE_ACTIONS_TTL_MIN). A
 * person opens the dashboard confirmation page, sees exactly the console request that approval sends, and approves
 * (POST) or rejects it. Approval claims the row atomically (pending → executing), sends the request ONCE and records
 * the outcome (done / failed / unknown); nothing is retried automatically. No MCP tool can approve or execute.
 *
 * A new action type (e.g. the response actions: isolate host, kill process, quarantine) is one ActionType object
 * registered in src/actions/registry.ts plus a propose tool; role 'admin' makes both proposing and approving
 * admin-only.
 */

/** The life of a pending action. Only `pending` can be approved or rejected; every other state is final except `executing`. */
export const ACTION_STATUSES = ['pending', 'executing', 'done', 'failed', 'unknown', 'rejected', 'expired'] as const;
export type ActionStatus = typeof ACTION_STATUSES[number];

/** The one console request an approval sends: CCORE/model `<model>.<method>` with `data`, shown verbatim before approval. */
export interface ConsoleWrite {
  service: 'CCORE';
  model: string;
  method: string;
  data: Record<string, unknown>;
}

/** One line of "what changes", for the confirmation page (old → new; `from` null = nothing before / unknown). */
export interface ActionChange {
  label: string;
  from: string | null;
  to: string;
}

/** What the action acts on (shown with a console link). */
export interface ActionTarget {
  kind: 'incident' | 'endpoint';
  /** The console id (24-hex). */
  id: string;
  /** Human label, e.g. "Incident #4711 (EDR)". */
  label: string;
  /** The console page of the target, or null. */
  consoleUrl: string | null;
}

/** One labelled value of the confirmation page (host, process path, PID, hashes...), shown as text. */
export interface ActionFact {
  label: string;
  value: string;
}

/** Who approves, as the request text names them (the attribution line, src/actions/attribution.ts). */
export interface Approver {
  username: string;
  name: string;
  /** The approver's Authentik uid (X-Authentik-Uid), to say "proposed and approved by" when it is the proposer's. */
  uid?: string | null;
}

/** The stored facts of an action the request may name (src/actions/attribution.ts). */
export interface ActionMeta {
  id: string;
  createdAt: string;
  proposer: { username: string; name: string | null; uid: string };
}

/** Whether an action type may be proposed at all, and if not, what has to be captured first. */
export type ActionAvailability =
  | { enabled: true; evidence: string }
  | { enabled: false; reason: string; capture: string[] };

export interface ActionType<P extends Record<string, unknown> = Record<string, unknown>> {
  /** Stable id stored with the action, e.g. "incident_note". */
  type: string;
  title: string;
  /** 'user': the proposer (owner) or a dashboard admin approves. 'admin': proposer and approver must both be admins. */
  role: 'user' | 'admin';
  availability: ActionAvailability;
  /**
   * The exact console request for this approver (deterministic: the page shows it, approval sends the same). `meta`
   * is the stored action (id, proposal time, proposer) the attribution line is built from.
   */
  request: (params: P, approver: Approver, meta: ActionMeta) => ConsoleWrite;
  /** The change lines of the confirmation page. */
  changes: (params: P) => ActionChange[];
  /**
   * 'response': a response action on an endpoint (isolate, kill, quarantine, blocklist). Needs
   * MCP_RESPONSE_ACTIONS_ENABLED=true on top of MCP_WRITE_ACTIONS_ENABLED, has its own lower per-user limits, and the
   * flag is checked again at approval. Absent = an ordinary write (notes).
   */
  group?: 'response';
  /** The effect in plain words for the confirmation page ("This cuts the host off from the network until ..."). */
  effect?: (params: P) => string;
  /** Labelled facts for the confirmation page: host, process / file path, PID, hashes. */
  facts?: (params: P) => ActionFact[];
  /**
   * Extra friction: the text the approver must type to approve (the host name), compared case-insensitively after
   * trimming. Checked by the service before anything is claimed or sent.
   */
  confirmPhrase?: (params: P) => string;
  /**
   * The console's answer → a small result record to keep. Throw RefusedAnswerError when the answer means "not done",
   * UnclearAnswerError when it is not a recognisable acknowledgement (recorded as unknown, never retried).
   */
  result?: (answer: unknown) => Record<string, unknown>;
  /**
   * A server-side refusal checked at proposal AND at approval (e.g. the isolate deny list): a reason = refused,
   * nothing stored / sent; null = allowed.
   */
  refuse?: (params: P, settings: { isolateDenyHosts: readonly string[] }) => string | null;
  /**
   * Requests without a text field (response actions): the incident analyst note to add AFTER a successful send
   * (EdrNotes / XdrNotes.createNote with the attribution line first), or null for none. Its failure is logged and
   * shown, and never changes the recorded outcome of the action.
   */
  followUpNote?: (params: P) => { incidentId: string; incidentType: number; what: string } | null;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyActionType = ActionType<any>;

/** A stored action as the API and the tools show it. */
export interface PendingAction {
  id: string;
  type: string;
  status: ActionStatus;
  target: ActionTarget;
  params: Record<string, unknown>;
  changes: ActionChange[];
  /** Why the assistant proposes it (its own words, sanitised). */
  reason: string | null;
  proposer: { username: string; name: string | null; uid: string };
  createdAt: string;
  expiresAt: string;
  approver: { username: string; uid: string | null } | null;
  decidedAt: string | null;
  finishedAt: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
}

/** The console calls of an approval (never a login: no session = ConsoleSessionUnavailableError, nothing sent). */
export interface ActionConsole {
  call: (service: string, model: string, method: string, data: Record<string, unknown>) => Promise<{ result?: unknown }>;
}

/** The console answered, and the answer says the write was not done (recorded as failed). */
export class RefusedAnswerError extends Error {
  constructor(message: string) { super(message); this.name = 'RefusedAnswerError'; }
}

/** The console answered something that is not a recognisable acknowledgement (recorded as unknown, not retried). */
export class UnclearAnswerError extends Error {
  constructor(message: string) { super(message); this.name = 'UnclearAnswerError'; }
}
