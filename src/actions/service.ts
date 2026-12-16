/**
 * The write-back service: propose (MCP tools only), list / view / approve / reject (dashboard only).
 *
 * There is deliberately no path from MCP to approve() or execute: the MCP layer gets `ProposePort` (propose only),
 * the dashboard router gets the whole service. Every phase is written to the audit trail (type mcp_write_action,
 * subject "action:<id>") and printed as one `[actions]` console line; every refusal shown to a user is logged too.
 */
import crypto from 'crypto';
import type { DashboardUser } from '../dashboard/authentik.js';
import { isAdmin } from '../dashboard/authentik.js';
import { ConsoleSessionUnavailableError } from '../client/edr-client.js';
import { isRpcError } from '../server/route-errors.js';
import { redactForLog } from '../server/log-safe.js';
import { errorLog } from '../errorlog/recorder.js';
import type { WriteActionSettings } from '../mcp/config.js';
import { mayDecide, mayView, namedAdmin, ownerKey } from './identity.js';
import { ACTION_TYPES, NOTE_MAX_CHARS, actionType, type IncidentNoteParams } from './registry.js';
import { attributionLine } from './attribution.js';
import { staleExecutingMs, type PendingActionStore } from './store.js';
import { cleanLine, hiddenCharacters, visibleText } from './text.js';
import type { ActionConsole, ActionFact, ActionMeta, ActionStatus, ActionTarget, AnyActionType, Approver, ConsoleWrite, PendingAction } from './types.js';
import { ACTION_STATUSES, RefusedAnswerError, UnclearAnswerError } from './types.js';

export const ACTION_AUDIT_TYPE = 'mcp_write_action';
export const ACTION_AUDIT_PREFIX = 'action:';
/** Path of an action's confirmation page (a path URL: the page only shows; approving is a POST from that page). */
export const actionPagePath = (id: string): string => `/dashboard/actions/${id}`;

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** An expected refusal with its HTTP status (dashboard) and code (MCP / API body). */
export class ActionError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly retryAfterSec?: number) {
    super(message);
    this.name = 'ActionError';
  }
}

export interface ActionServiceDeps {
  store: PendingActionStore;
  settings: WriteActionSettings;
  audit: (subjectId: string, type: typeof ACTION_AUDIT_TYPE, actor: string, detail: Record<string, unknown>) => Promise<void>;
  /** The console calls of an approval (null = not wired: approvals answer console_unavailable). */
  console?: ActionConsole | null;
  /** Why the console cannot take a write right now (no session, login blocked), or null when it can. */
  consoleBlocked?: () => string | null;
  types?: readonly AnyActionType[];
  now?: () => number;
  /** An `executing` row older than this is recorded as unknown (default staleExecutingMs(): past the RPC timeout). */
  staleMs?: number;
  log?: { info: (l: string) => void; warn: (l: string) => void; error: (l: string) => void };
}

export interface ProposeInput {
  type: string;
  target: ActionTarget;
  params: Record<string, unknown>;
  reason: string | null;
  /** The verified MCP user (token claims): the owner. */
  proposer: DashboardUser;
}

/** The only part of the service the MCP tools get. */
export interface ProposePort {
  settings: WriteActionSettings;
  propose: (input: ProposeInput) => Promise<PendingAction>;
  /** The action type (or null), to refuse a disabled one before any console call. */
  type: (name: string) => AnyActionType | null;
}

/** An action as one viewer sees it: the exact request their approval would send, and whether they may decide. */
export interface ActionView extends PendingAction {
  typeTitle: string;
  /** The console request (for this viewer as approver) while pending; null afterwards or when the type is disabled. */
  request: ConsoleWrite | null;
  /**
   * The console-visible text of that request (the note text / the change's note: attribution line first), exactly as
   * sent; null when the request carries none.
   */
  consoleText: string | null;
  /** sha256 of that request (JSON): the page posts it back as `shown`, approval refuses a request that differs. */
  requestSha256: string | null;
  canDecide: boolean;
  /** Why the viewer cannot decide (null when they can, or the action is not pending). */
  decideHint: string | null;
  /** The viewer owns it (proposed it through MCP). */
  mine: boolean;
  /** 'response' for response actions (isolate, kill, quarantine, blocklist), else null. */
  group: 'response' | null;
  /** The effect in plain words (response actions), or null. */
  effect: string | null;
  /** Labelled facts (host, path, PID, hashes), hidden characters shown as <U+XXXX>. */
  facts: ActionFact[];
  /** What the approver must type to approve (the host name), or null when no typing is needed. */
  confirmPhrase: string | null;
  /**
   * Response actions naming an incident: the analyst note (createNote, attribution line first) sent AFTER a
   * successful send, exactly as it will be sent; null when there is none. Covered by requestSha256.
   */
  followUp: ConsoleWrite | null;
  followUpText: string | null;
}

/** What an approval carries besides the id (the typed confirmation of a response action, the previewed request's digest). */
export interface ApproveInput {
  confirm?: unknown;
  /** requestSha256 of the page the approver saw; required when the request carries console text. */
  shown?: unknown;
}

/**
 * The digest of a console request as the page showed it and as approval would send it; with a follow-up note, of
 * both (the note is part of what the approver checked).
 */
export function requestDigest(r: ConsoleWrite, followUp: ConsoleWrite | null = null): string {
  return crypto.createHash('sha256').update(JSON.stringify(followUp ? { request: r, followUp } : r)).digest('hex');
}

const ENDPOINT_ID = /^[0-9a-f]{24}$/;

/** The stored facts the attribution line is built from. */
const metaOf = (a: PendingAction): ActionMeta => ({ id: a.id, createdAt: a.createdAt, proposer: a.proposer });

/** A dashboard user as the approver the request names. */
const approverOf = (u: DashboardUser): Approver => ({ username: u.username, name: u.name, uid: ownerKey(u) });

/** The console-visible text of a request (createNote text, changeBulkIncidents note). */
export function consoleTextOf(r: ConsoleWrite | null): string | null {
  if (!r) return null;
  // createNote text, changeBulkIncidents note, BlockedFiles.addHashRecords items[0].source.description (the rule note)
  const items = Array.isArray(r.data.items) ? r.data.items : null;
  const ruleNote = items && items.length === 1 && items[0] && typeof items[0] === 'object' ? (items[0] as { source?: { description?: unknown } }).source?.description : undefined;
  const v = r.data.text ?? r.data.note ?? ruleNote;
  return typeof v === 'string' ? v : null;
}

// eslint-disable-next-line no-control-regex
const short = (s: string, n = 300): string => redactForLog(s).replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, n);

const defaultLog = {
  info: (l: string): void => console.log(`[actions] ${l}`),
  warn: (l: string): void => errorLog.quiet(() => console.warn(`[actions] ${l}`)),
  error: (l: string): void => errorLog.quiet(() => console.error(`[actions] ${l}`)),
};

export class ActionService implements ProposePort {
  readonly settings: WriteActionSettings;
  private readonly types: readonly AnyActionType[];
  private readonly now: () => number;
  private readonly log: NonNullable<ActionServiceDeps['log']>;
  private readonly staleMs: number;
  private lastPrune = -Infinity;

  constructor(private readonly deps: ActionServiceDeps) {
    this.settings = deps.settings;
    this.types = deps.types ?? ACTION_TYPES;
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? defaultLog;
    this.staleMs = deps.staleMs ?? staleExecutingMs();
  }

  /**
   * Retention (MCP_WRITE_ACTIONS_RETENTION_DAYS, 0 = keep): removes decided actions older than that from the table;
   * the audit events stay. Runs from the sweep at most once an hour, and from the dashboard's hourly timer. Never throws.
   */
  async prune(): Promise<number> {
    const days = this.settings.retentionDays ?? 0;
    if (!(days > 0)) return 0;
    this.lastPrune = this.now();
    try {
      const n = await this.deps.store.prune(this.iso(-days * 86_400_000));
      if (n) this.log.info(`${n} decided action(s) older than ${days} days removed (MCP_WRITE_ACTIONS_RETENTION_DAYS; the audit trail keeps them)`);
      return n;
    } catch (e) {
      this.log.error(`removing old decided actions failed: ${short(e instanceof Error ? e.message : String(e))}`);
      return 0;
    }
  }

  type(name: string): AnyActionType | null {
    return actionType(name, this.types);
  }

  /** The type's own server-side refusal (deny list), or null. A refusal check that throws refuses. */
  private refusal(t: AnyActionType, params: Record<string, unknown>): string | null {
    if (!t.refuse) return null;
    try { return t.refuse(params, { isolateDenyHosts: this.settings.isolateDenyHosts ?? [] }); } catch (e) { return `the server could not check this action (${e instanceof Error ? e.message : String(e)})`; }
  }

  /**
   * The follow-up analyst note of a response action (null = none): EdrNotes / XdrNotes.createNote through the
   * incident_note type (attribution line first), only while that type is enabled. Deterministic: the page shows it,
   * approval sends the same.
   */
  private followUpRequest(t: AnyActionType, a: PendingAction, approver: Approver): ConsoleWrite | null {
    if (!t.followUpNote) return null;
    const note = this.type('incident_note');
    if (!note || !note.availability.enabled) return null;
    const f = t.followUpNote(a.params);
    if (!f || !ENDPOINT_ID.test(f.incidentId) || (f.incidentType !== 1 && f.incidentType !== 2)) return null;
    const body = `Response action approved on the bdhelper dashboard and sent to the console: ${f.what}. Reason given: ${a.reason ?? 'none'}. `
      + 'The console runs it as a task when the host is online; its outcome is on the console\'s Tasks page.';
    const params: IncidentNoteParams = { incidentId: f.incidentId, incidentType: f.incidentType, number: null, text: cleanLine(body, NOTE_MAX_CHARS) };
    return note.request(params, approver, metaOf(a));
  }

  private iso(offsetMs = 0): string {
    return new Date(this.now() + offsetMs).toISOString();
  }

  private assertEnabled(): void {
    if (!this.settings.enabled) throw new ActionError(404, 'disabled', 'write actions are off on this server (MCP_WRITE_ACTIONS_ENABLED is not true)');
  }

  private async audit(a: PendingAction, phase: string, actor: string, extra: Record<string, unknown> = {}): Promise<void> {
    await this.deps.audit(`${ACTION_AUDIT_PREFIX}${a.id}`, ACTION_AUDIT_TYPE, actor, {
      phase, actionId: a.id, actionType: a.type, target: { kind: a.target.kind, id: a.target.id, label: a.target.label },
      proposer: a.proposer.username, ...(a.approver ? { approver: a.approver.username } : {}), ...extra,
    });
  }

  /** Audit + console line for the final states time decided (expired / unknown). Never throws. */
  private async sweep(): Promise<void> {
    try {
      const { expired, unknown } = await this.deps.store.sweep(this.iso(), this.iso(-this.staleMs));
      for (const a of expired) {
        this.log.info(`${a.type} ${a.id} (${a.target.label}) proposed by ${short(a.proposer.username, 100)} expired unapproved`);
        await this.audit(a, 'expired', a.proposer.username).catch(e => this.log.warn(`audit of expired action ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
      }
      for (const a of unknown) {
        this.log.error(`${a.type} ${a.id} (${a.target.label}): outcome UNKNOWN, the service stopped while it was being sent; not retried, check the console`);
        await this.audit(a, 'unknown', a.approver?.username ?? a.proposer.username, { error: a.error }).catch(e => this.log.warn(`audit of action ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
      }
    } catch (e) {
      this.log.error(`expiry sweep failed: ${short(e instanceof Error ? e.message : String(e))}`);
    }
    if (this.now() - this.lastPrune >= 3_600_000) await this.prune();
  }

  // ------------------------------------------------------------------ propose (MCP)

  async propose(input: ProposeInput): Promise<PendingAction> {
    this.assertEnabled();
    const t = this.type(input.type);
    if (!t) throw new ActionError(400, 'invalid_argument', `unknown action type ${input.type}`);
    if (t.group === 'response' && !this.settings.responseActions) {
      this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: response actions are off`);
      throw new ActionError(404, 'disabled', 'response actions are off on this server (MCP_RESPONSE_ACTIONS_ENABLED is not true)');
    }
    if (!t.availability.enabled) throw new ActionError(409, 'not_captured', `${t.title} is not available yet: ${t.availability.reason}`);
    if (t.role === 'admin' && !isAdmin(input.proposer)) {
      this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: administrators only`);
      throw new ActionError(403, 'forbidden', `${t.title} can be proposed by administrators only`);
    }
    const denied = this.refusal(t, input.params);
    if (denied) {
      this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: ${short(denied)}`);
      throw new ActionError(403, 'host_denied', `${denied}; nothing was proposed`);
    }
    const hidden = input.reason ? hiddenCharacters(input.reason) : null;
    if (hidden) {
      this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: the reason ${hidden}`);
      throw new ActionError(400, 'invalid_argument', `reason refused: ${hidden}; write it as plain visible text`);
    }
    if (t.group === 'response') {
      // Exactly one host per action: one endpoint target, one endpoint id in the parameters, the same one
      const ep = input.params.endpointId;
      if (input.target.kind !== 'endpoint' || typeof ep !== 'string' || !ENDPOINT_ID.test(ep) || input.target.id !== ep) {
        this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: not exactly one endpoint`);
        throw new ActionError(400, 'invalid_argument', `${t.title} acts on exactly one host: one endpoint target with its 24-hex endpoint id`);
      }
    }
    await this.sweep();
    const created = this.iso();
    const a = {
      id: crypto.randomUUID(),
      type: t.type,
      target: input.target,
      params: input.params,
      changes: t.changes(input.params),
      reason: input.reason ? cleanLine(input.reason, 500) || null : null,
      // Fail closed: no usable uid = '' = no owner can match; only an admin can approve
      proposer: { username: input.proposer.username, name: input.proposer.name || null, uid: ownerKey(input.proposer) ?? '' },
      createdAt: created,
      expiresAt: this.iso(this.settings.ttlMin * 60_000),
    };
    const group = t.group === 'response'
      ? { types: this.types.filter(x => x.group === 'response').map(x => x.type), maxPending: this.settings.responseMaxPending, maxPerWindow: this.settings.responseMaxPerHour }
      : null;
    const outcome = await this.deps.store.insertWithinLimits(a, {
      maxPending: this.settings.maxPending, maxPerWindow: this.settings.maxPerHour, sinceIso: this.iso(-3_600_000),
    }, group);
    if (outcome !== 'ok') {
      const msg = outcome === 'pending'
        ? `you already have ${this.settings.maxPending} pending proposals (MCP_WRITE_ACTIONS_MAX_PENDING): the user must approve or reject some on the dashboard first`
        : outcome === 'rate' ? `more than ${this.settings.maxPerHour} proposals in the last hour (MCP_WRITE_ACTIONS_MAX_PER_HOUR)`
          : outcome === 'group_pending' ? `you already have ${this.settings.responseMaxPending} pending response actions (MCP_RESPONSE_ACTIONS_MAX_PENDING): approve or reject them on the dashboard first`
            : `more than ${this.settings.responseMaxPerHour} response-action proposals in the last hour (MCP_RESPONSE_ACTIONS_MAX_PER_HOUR)`;
      this.log.warn(`proposal of ${t.type} by ${short(input.proposer.username, 100)} refused: ${msg}`);
      throw new ActionError(429, 'rate_limited', msg, outcome === 'rate' || outcome === 'group_rate' ? 600 : undefined);
    }
    const stored = (await this.deps.store.get(a.id))!;
    if (!a.proposer.uid) this.log.warn(`${t.type} ${a.id} proposed by ${short(a.proposer.username, 100)} without a usable token sub: only a dashboard admin can approve it`);
    this.log.info(`${t.type} ${a.id} proposed by ${short(a.proposer.username, 100)} for ${short(a.target.label, 100)}; waiting for approval until ${a.expiresAt}`);
    await this.audit(stored, 'proposed', a.proposer.username, {
      via: 'mcp', reason: a.reason, expiresAt: a.expiresAt,
      ...(typeof a.params.text === 'string' ? { textSha256: crypto.createHash('sha256').update(a.params.text).digest('hex'), textLength: a.params.text.length } : {}),
    }).catch(e => this.log.warn(`audit of proposal ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
    return stored;
  }

  // ------------------------------------------------------------------ dashboard

  private view(a: PendingAction, viewer: DashboardUser | null): ActionView {
    const t = this.type(a.type);
    const pending = a.status === 'pending';
    const role = t?.role ?? 'admin';
    const responseOff = t?.group === 'response' && !this.settings.responseActions;
    const can = pending && !!t && t.availability.enabled && !responseOff && mayDecide(viewer, a, role);
    let request: ConsoleWrite | null = null;
    let followUp: ConsoleWrite | null = null;
    if (pending && t && t.availability.enabled) {
      // The exact request this viewer's approval sends (direct access: shown with a placeholder approver)
      const who: Approver = viewer ? approverOf(viewer) : { username: '(approver)', name: '', uid: null };
      try {
        request = t.request(a.params, who, metaOf(a));
        followUp = this.followUpRequest(t, a, who);
      } catch (e) {
        request = null;
        followUp = null;
        this.log.error(`action ${a.id} (${a.type}): its request cannot be built (${short(e instanceof Error ? e.message : String(e))}); it cannot be approved`);
      }
    }
    const denied = pending && t ? this.refusal(t, a.params) : null;
    const canDecide = can && request !== null && !denied;
    let hint: string | null = null;
    if (pending && !canDecide) {
      hint = !t || !t.availability.enabled ? 'This action type is disabled on this server.'
        : denied ? `Refused by this server: ${denied}.`
        : can && request === null ? 'The request of this action cannot be built from what was stored (see the server log); it cannot be approved.'
        : responseOff ? 'Response actions are off on this server (MCP_RESPONSE_ACTIONS_ENABLED).'
        : viewer === null ? 'Approving needs a signed-in user (this request did not come through the sign-in proxy).'
          : role === 'admin' ? 'Only an administrator can approve this action.'
            : 'Only the person who proposed it (same sign-in account) or an administrator can approve this action.';
    }
    const mine = viewer !== null && ownerKey(viewer) !== null && ownerKey(viewer) === ownerKey({ uid: a.proposer.uid });
    const safely = <T>(f: (() => T) | undefined, fallback: T): T => { if (!f) return fallback; try { return f(); } catch { return fallback; } };
    const facts = safely(t?.facts ? () => t.facts!(a.params) : undefined, [] as ActionFact[]).map(f => ({ label: f.label, value: visibleText(f.value) }));
    return {
      ...a, typeTitle: t?.title ?? a.type, request, consoleText: consoleTextOf(request), requestSha256: request ? requestDigest(request, followUp) : null, canDecide, decideHint: hint, mine,
      followUp, followUpText: consoleTextOf(followUp),
      group: t?.group ?? null,
      effect: safely(t?.effect ? () => t.effect!(a.params) : undefined, null),
      facts,
      confirmPhrase: pending ? safely(t?.confirmPhrase ? () => t.confirmPhrase!(a.params) : undefined, null) : null,
    };
  }

  /** The viewer's actions (admins: everyone's), newest first. Direct access (no identity): unauthenticated. */
  async list(viewer: DashboardUser | null, f: { status?: string | null; page?: number; perPage?: number } = {}): Promise<{ actions: ActionView[]; total: number; page: number; perPage: number; all: boolean }> {
    this.assertEnabled();
    await this.sweep();
    if (viewer === null) {
      this.log.warn('actions list refused: no Authentik identity on the request (direct access); proposals are shown to signed-in users only');
      throw new ActionError(401, 'unauthenticated', 'Assistant actions need a signed-in user (this request did not come through the sign-in proxy).');
    }
    const all = namedAdmin(viewer);
    const key = ownerKey(viewer);
    const status = f.status && (ACTION_STATUSES as readonly string[]).includes(f.status) ? f.status as ActionStatus : null;
    const perPage = Math.min(Math.max(f.perPage ?? 50, 1), 100);
    const page = Math.max(f.page ?? 1, 1);
    if (!all && key === null) {
      this.log.warn(`actions list for ${short(viewer.username, 100)}: no X-Authentik-Uid on the request, no proposal can be matched to this user`);
      return { actions: [], total: 0, page, perPage, all };
    }
    const { rows, total } = await this.deps.store.list({ ownerUid: all ? null : key, status, limit: perPage, offset: (page - 1) * perPage });
    return { actions: rows.map(r => this.view(r, viewer)), total, page, perPage, all };
  }

  /** One action, or not_found (also for another user's: the same answer as an unknown id). */
  async get(viewer: DashboardUser | null, id: string): Promise<ActionView> {
    this.assertEnabled();
    await this.sweep();
    return this.view(await this.visible(viewer, id), viewer);
  }

  private async visible(viewer: DashboardUser | null, id: string): Promise<PendingAction> {
    const a = ID.test(id) ? await this.deps.store.get(id) : null;
    if (!a || !mayView(viewer, a)) {
      if (a) this.log.warn(`action ${id} refused to ${short(viewer?.username ?? 'anonymous', 100)}: not theirs (answered not_found)`);
      throw new ActionError(404, 'not_found', 'no such action');
    }
    return a;
  }

  private decidable(viewer: DashboardUser | null, a: PendingAction, what: string): AnyActionType {
    const t = this.type(a.type);
    if (!t) throw new ActionError(409, 'unknown_type', `action type ${a.type} is not known to this build`);
    if (!mayDecide(viewer, a, t.role)) {
      // The viewer may see it (owner / admin / direct access) but not decide
      const why = viewer === null ? 'a signed-in user is required (no Authentik identity on this request)'
        : t.role === 'admin' && !namedAdmin(viewer) ? 'administrators only' : 'not the proposer and not an administrator';
      this.log.warn(`${what} of action ${a.id} refused for ${short(viewer?.username ?? 'anonymous', 100)}: ${why}`);
      throw new ActionError(403, 'forbidden', `You cannot ${what} this action: ${why}.`);
    }
    if (a.status !== 'pending') {
      throw new ActionError(409, a.status === 'expired' ? 'expired' : 'already_decided', a.status === 'expired' ? 'This action expired before it was approved; ask the assistant to propose it again.' : `This action is already ${a.status}.`);
    }
    if (Date.parse(a.expiresAt) <= this.now()) throw new ActionError(409, 'expired', 'This action expired before it was approved; ask the assistant to propose it again.');
    return t;
  }

  async reject(viewer: DashboardUser | null, id: string): Promise<ActionView> {
    this.assertEnabled();
    await this.sweep();
    const a = await this.visible(viewer, id);
    this.decidable(viewer, a, 'reject');
    const approver = { username: viewer!.username, uid: ownerKey(viewer) };
    if (!(await this.deps.store.claim(a.id, 'rejected', approver, this.iso()))) return this.lost(viewer, a.id, 'reject');
    const done = (await this.deps.store.get(a.id))!;
    this.log.info(`${a.type} ${a.id} (${a.target.label}) proposed by ${short(a.proposer.username, 100)} REJECTED by ${short(approver.username, 100)}`);
    await this.audit(done, 'rejected', approver.username, { via: 'dashboard' }).catch(e => this.log.warn(`audit of rejection ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
    return this.view(done, viewer);
  }

  /** Someone else changed the row between our read and our claim. */
  private async lost(viewer: DashboardUser | null, id: string, what: string): Promise<never> {
    const now = await this.deps.store.get(id);
    const state = now?.status ?? 'gone';
    this.log.warn(`${what} of action ${id} by ${short(viewer?.username ?? 'anonymous', 100)} refused: it is already ${state}`);
    throw new ActionError(409, state === 'expired' ? 'expired' : 'already_decided', `This action is already ${state}.`);
  }

  /**
   * Approve = claim (pending → executing, atomic), audit "approved", send the ONE console request, record the outcome.
   * Outcomes: done; failed (the console refused, or nothing was sent); unknown (sent, no answer: it may have been
   * written). Never retried.
   */
  async approve(viewer: DashboardUser | null, id: string, input: ApproveInput = {}): Promise<ActionView> {
    this.assertEnabled();
    await this.sweep();
    const a = await this.visible(viewer, id);
    const t = this.decidable(viewer, a, 'approve');
    if (!t.availability.enabled) throw new ActionError(409, 'not_captured', `${t.title} is disabled: ${t.availability.reason}`);
    if (t.group === 'response' && !this.settings.responseActions) {
      this.log.warn(`approval of action ${a.id} by ${short(viewer!.username, 100)} refused: response actions are off (MCP_RESPONSE_ACTIONS_ENABLED); still pending`);
      throw new ActionError(409, 'disabled', 'Response actions are off on this server (MCP_RESPONSE_ACTIONS_ENABLED is not true); nothing was sent.');
    }
    if (t.confirmPhrase) {
      // Extra friction for response actions: the approver types the host name (case-insensitive, blanks trimmed)
      const want = t.confirmPhrase(a.params).trim().toLowerCase();
      const got = typeof input.confirm === 'string' ? input.confirm.trim().toLowerCase() : '';
      if (!want || got !== want) {
        this.log.warn(`approval of action ${a.id} by ${short(viewer!.username, 100)} refused: the typed confirmation does not match (still pending, nothing sent)`);
        throw new ActionError(400, 'confirm_mismatch', 'Type the host name exactly as shown to approve this action; nothing was sent.');
      }
    }
    const blocked = !this.deps.console ? 'the console is not wired on this server' : this.deps.consoleBlocked?.() ?? null;
    if (blocked) {
      this.log.warn(`approval of action ${a.id} by ${short(viewer!.username, 100)} postponed: ${short(blocked)} (still pending)`);
      throw new ActionError(503, 'console_unavailable', `The console cannot take the write right now (${blocked}); the action is still pending, try again later.`, 30);
    }
    const denied = this.refusal(t, a.params);
    if (denied) {
      this.log.warn(`approval of action ${a.id} by ${short(viewer!.username, 100)} refused: ${short(denied)} (still pending, nothing sent)`);
      throw new ActionError(403, 'host_denied', `${denied}; nothing was sent.`);
    }
    const approver = { username: viewer!.username, uid: ownerKey(viewer) };
    // The same function, approver and stored facts as the page: what was shown is what is sent
    let request: ConsoleWrite;
    let followUp: ConsoleWrite | null;
    try {
      request = t.request(a.params, approverOf(viewer!), metaOf(a));
      followUp = this.followUpRequest(t, a, approverOf(viewer!));
    } catch (e) {
      const msg = short(e instanceof Error ? e.message : String(e));
      this.log.error(`approval of action ${a.id} by ${short(viewer!.username, 100)} refused: its request cannot be built (${msg}); still pending, nothing sent`);
      throw new ActionError(409, 'invalid_action', `The request of this action cannot be built from what was stored (${msg}); nothing was sent.`);
    }
    // The digest is required whenever the request carries console text, belongs to a response action or has a follow-up note
    if ((consoleTextOf(request) !== null || t.group === 'response' || followUp !== null) && input.shown !== requestDigest(request, followUp)) {
      // The page showed another request (other approver identity, an old page) or none was named: nothing is sent
      this.log.warn(`approval of action ${a.id} by ${short(viewer!.username, 100)} refused: the request differs from the one the page showed (still pending, nothing sent)`);
      throw new ActionError(409, 'preview_changed', 'The request to send differs from the one this page showed (reload the page, check it again and approve); nothing was sent.');
    }
    if (!(await this.deps.store.claim(a.id, 'executing', approver, this.iso()))) return this.lost(viewer, a.id, 'approve');
    const claimed = (await this.deps.store.get(a.id))!;
    const rpc = `${request.model}.${request.method}`;
    const sentText = consoleTextOf(request);
    try {
      await this.audit(claimed, 'approved', approver.username, {
        via: 'dashboard', rpc,
        // Who did it, as the console text names them, and the full identities behind it
        attribution: attributionLine(metaOf(a), approverOf(viewer!)),
        consoleTextSha256: sentText === null ? null : crypto.createHash('sha256').update(sentText).digest('hex'),
        proposerIdentity: { username: a.proposer.username, name: a.proposer.name, uid: a.proposer.uid || null },
        approverIdentity: { username: viewer!.username, name: viewer!.name || null, email: viewer!.email || null, uid: approver.uid },
      });
    } catch (e) {
      // No audit = no write
      const msg = `not sent: the audit entry could not be written (${short(e instanceof Error ? e.message : String(e))})`;
      await this.deps.store.finish(a.id, 'failed', { error: msg }, this.iso());
      this.log.error(`${a.type} ${a.id} approved by ${short(approver.username, 100)} ${msg}`);
      return this.view((await this.deps.store.get(a.id))!, viewer);
    }
    this.log.info(`${a.type} ${a.id} (${a.target.label}) proposed by ${short(a.proposer.username, 100)} APPROVED by ${short(approver.username, 100)}: sending ${rpc}`);
    let status: 'done' | 'failed' | 'unknown';
    let result: Record<string, unknown> | null = null;
    let error: string | null = null;
    try {
      const answer = await this.deps.console!.call(request.service, request.model, request.method, request.data);
      result = t.result ? t.result(answer) : {};
      status = 'done';
    } catch (e) {
      const msg = short(e instanceof Error ? e.message : String(e), 500);
      if (e instanceof ConsoleSessionUnavailableError) { status = 'failed'; error = `not sent: no console session (${msg})`; }
      else if (isRpcError(e)) { status = 'failed'; error = `the console refused ${rpc}: ${msg}`; }
      else if (e instanceof RefusedAnswerError) { status = 'failed'; error = msg; }
      else if (e instanceof UnclearAnswerError) { status = 'unknown'; error = `${msg}: it may or may not have been written; it is NOT retried, check the console`; }
      else { status = 'unknown'; error = `no clear answer to ${rpc} (${msg}): it may or may not have been written; it is NOT retried, check the console`; }
    }
    // Record the outcome. The request has gone out: whatever happens here, it is never sent again.
    let recorded = false;
    let recordError: string | null = null;
    try {
      recorded = await this.deps.store.finish(a.id, status, { result, error }, this.iso());
    } catch (e) {
      recordError = short(e instanceof Error ? e.message : String(e));
    }
    let final: PendingAction | null = null;
    try { final = await this.deps.store.get(a.id); } catch (e) { recordError = recordError ?? short(e instanceof Error ? e.message : String(e)); }
    if (!recorded || final === null) {
      // The row was not executing any more (a stale sweep marked it unknown first) or the database failed: the real
      // outcome of the console call is logged and audited here, the row keeps what it says
      const rowState = final?.status ?? 'unreadable';
      const why = recordError ? `the database refused the update (${recordError})` : `the record was already ${rowState}`;
      const msg = `${a.type} ${a.id} (${a.target.label}): ${rpc} WAS SENT (console outcome: ${status}${error ? `, ${error}` : ''}) but its record could not be updated: ${why}. It is NOT re-sent; check the console.`;
      this.log.error(msg);
      errorLog.record({ source: 'actions', severity: 'error', kind: 'record_unclear', route: `action:${a.type}`, message: msg, stack: null, context: { actionId: a.id, approver: approver.username } });
      await this.audit(final ?? claimed, 'record_unclear', approver.username, { via: 'dashboard', rpc, consoleOutcome: status, rowStatus: rowState, ...(result ? { result } : {}), ...(error ? { error } : {}), ...(recordError ? { recordError } : {}) })
        .catch(e => this.log.error(`audit of the outcome of ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
      throw new ActionError(500, 'record_unclear', `The request was sent to the console (its answer: ${status}) but this action's record could not be updated (${why}). It will NOT be sent again; check the console.`);
    }
    if (status === 'done') this.log.info(`${a.type} ${a.id} (${a.target.label}) DONE: ${rpc} accepted by the console`);
    else this.log.error(`${a.type} ${a.id} (${a.target.label}) ${status.toUpperCase()}: ${error}`);
    if (status !== 'done') errorLog.record({ source: 'actions', severity: 'error', kind: status, route: `action:${a.type}`, message: `${a.type} ${a.id}: ${error}`, stack: null, context: { actionId: a.id, approver: approver.username } });
    await this.audit(final!, status, approver.username, { via: 'dashboard', rpc, ...(result ? { result } : {}), ...(error ? { error } : {}) })
      .catch(e => this.log.error(`audit of the outcome of ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
    if (status === 'done' && followUp) final = await this.sendFollowUp(a, final!, followUp, result ?? {}, approver.username);
    return this.view(final!, viewer);
  }

  /**
   * The follow-up analyst note of a DONE response action: sent once, never retried. Its outcome is added to the
   * action's result (followUpNote) and audited; a failure is logged and shown, the action stays done. Never throws.
   */
  private async sendFollowUp(a: PendingAction, done: PendingAction, note: ConsoleWrite, result: Record<string, unknown>, approver: string): Promise<PendingAction> {
    const rpc = `${note.model}.${note.method}`;
    const noteType = this.type('incident_note');
    let outcome: Record<string, unknown>;
    // Recorded BEFORE the send: a stop in between leaves "sending" (check the incident's notes), never a silent gap
    try {
      await this.deps.store.setDoneResult(a.id, { ...result, followUpNote: { status: 'sending', rpc, incidentId: note.data.incidentId } });
    } catch (e) {
      this.log.warn(`${a.type} ${a.id}: the follow-up note could not be marked as sending (${short(e instanceof Error ? e.message : String(e))})`);
    }
    try {
      const answer = await this.deps.console!.call(note.service, note.model, note.method, note.data);
      // An explicit refusal object is a refusal, whatever the note parser accepts
      const raw = answer && typeof answer === 'object' ? (answer as { result?: unknown }).result : undefined;
      if (raw && typeof raw === 'object' && (raw as { success?: unknown }).success === false) throw new RefusedAnswerError('the console answered createNote with success: false');
      const r = noteType?.result ? noteType.result(answer) : {};
      outcome = { status: 'done', rpc, incidentId: note.data.incidentId, ...r };
      this.log.info(`${a.type} ${a.id}: follow-up incident note added (${rpc})`);
    } catch (e) {
      const msg = short(e instanceof Error ? e.message : String(e), 300);
      const st = e instanceof RefusedAnswerError || isRpcError(e) || e instanceof ConsoleSessionUnavailableError ? 'failed' : 'unknown';
      outcome = {
        status: st, rpc, incidentId: note.data.incidentId,
        error: `the follow-up incident note was ${st === 'failed' ? 'not added' : 'maybe not added'} (${msg}); the response action itself was sent and stays recorded as done. Add the note by hand if needed; it is not retried.`,
      };
      this.log.error(`${a.type} ${a.id}: follow-up incident note ${st.toUpperCase()} (${msg}); the action stays done, the note is not retried`);
      errorLog.record({ source: 'actions', severity: 'error', kind: `follow_up_${st}`, route: `action:${a.type}`, message: `${a.type} ${a.id}: follow-up note ${st}: ${msg}`, stack: null, context: { actionId: a.id, approver } });
    }
    await this.audit(done, 'follow_up_note', approver, { via: 'dashboard', ...outcome })
      .catch(e => this.log.error(`audit of the follow-up note of ${a.id} failed: ${short(String(e instanceof Error ? e.message : e))}`));
    try {
      if (await this.deps.store.setDoneResult(a.id, { ...result, followUpNote: outcome })) {
        const row = await this.deps.store.get(a.id);
        if (row) return row;
      } else {
        this.log.error(`${a.type} ${a.id}: the follow-up note outcome could not be stored (the action is no longer done)`);
      }
    } catch (e) {
      this.log.error(`${a.type} ${a.id}: the follow-up note outcome could not be stored (${short(e instanceof Error ? e.message : String(e))})`);
    }
    return { ...done, result: { ...result, followUpNote: outcome } };
  }
}
