/**
 * The console's Tasks list (Network > Tasks, route #!/tasks), read-only: what the MCP tool list_tasks and the
 * dashboard's "Console tasks" page (/dashboard/tasks) show. Response actions started in the console (isolate
 * endpoint, kill process, ...) appear there as one task each, with a status.
 *
 * Console evidence (live capture 2026-12-10, example values only in this file):
 *  - On load the Tasks page sends Tasks.readRecords {page: 1, limit: 100, filter: [{property: "startDate[min]", value:
 *    "YYYY-MM-DDT00:00:00"}, {property: "startDate[max]", value: "YYYY-MM-DDT23:59:59"}], sort: "startDate", dir:
 *    "DESC"} (the default window: today minus 7 days to the end of today, offset-less console times; the literal
 *    "[min]" / "[max]" suffixes are part of the property strings). The same request on CloudEndpoints/model is in the
 *    earlier research HARs (retrieve_file_check_task_download_file #182); EDRClient.listTasks sends it there.
 *  - Answer: result {success: true, total, data: [row]}; row {_id, taskName ("<label> <date>"), type, status,
 *    progress, startDate (no offset), ownerId, ownerUserName, companies [{id, name}], specifics {company, isolate,
 *    ...}, targets (EMPTY in the list row), targetsCount, hasContainers, hasFailedTasks, recordSource}.
 *  - The grid showed status 0 "Pending (0/1)", 1 "In Progress (0/1)", 3 "Finished (1/1)" (status + progress
 *    done / total); a warning icon on some Finished rows, presumably hasFailedTasks: true (not confirmed). Type codes
 *    verified live: 1281 "Isolate endpoint", 1283 "Remove from isolation" (task name "Remove endpoint from isolation
 *    <date>"). The codes of "Kill process", "Update security appliance", "Suspend / Resume endpoint protection" were
 *    not read: such rows show `type <n>` (never a guessed label) plus `typeFromName`, the task name without its
 *    date, marked derived. The research HARs give 1058304 "Retrieve Quarantine Item" and 1054721 "Add file to
 *    quarantine" (src/server/routes/tasks.ts).
 *  - Also captured, NOT used here (writes): Tasks.createTasks (creates a task, e.g. Remove from isolation from the
 *    Network grid) and Tasks.removeRecords {records: [{_id, type}]} (the page's DELETE).
 *  - Per-task detail (live): the status link opens "Subtasks of <task name>", fed by Tasks.readSubTasks (see
 *    subTasksRequest): one subtask per target host with its own status and error. The list row itself has no target.
 *  - Not captured: the grid's filter formats beyond the start-date pair (filters are applied here, over the rows
 *    read), status 2. RESTART and DELETE on the page are writes: never called (this module only sends
 *    Tasks.readRecords and Tasks.readSubTasks).
 *
 * Matching with bdhelper's own approved write actions: a response action that creates a console task (isolate,
 * kill process) is shown beside the task of the same type that started within MATCH_AFTER_MS after the approval.
 * The task carries no host and no link back, so this is "matched by time", never certain.
 */
import { codePointLength, sliceCodePoints, stripHidden } from '../actions/text.js';
import { consoleTimeMs, wallTime } from '../dashboard/activity.js';
import type { PendingAction } from '../actions/types.js';
import { actionPagePath } from '../actions/service.js';
import { redactForLog } from '../server/log-safe.js';
import { ConsoleSessionUnavailableError } from '../client/edr-client.js';
import { mayView } from '../actions/identity.js';
import type { DashboardUser } from '../dashboard/authentik.js';

/** Rows per page: what the console's Tasks page sends (captured live). */
export const TASKS_PAGE_SIZE = 100;
/** Pages read at most per window (500 tasks). */
export const TASKS_MAX_PAGES = 5;
export const TASKS_DEFAULT_DAYS = 7;
export const TASKS_MAX_DAYS = 31;
/** One read serves every caller (tool, page, auto-refresh) of the same window for this long. */
export const TASKS_CACHE_MS = 20_000;
/** A task is matched with an approval when it started this long after it (and at most MATCH_BEFORE_MS before: clock slack). */
export const MATCH_AFTER_MS = 2 * 60_000;
export const MATCH_BEFORE_MS = 5_000;

const DAY_MS = 86_400_000;

/** Type codes with a known label: 1281 / 1283 seen live; the quarantine ones from the research HARs. */
export const TASK_TYPES: Record<number, { label: string; evidence: string }> = {
  1281: { label: 'Isolate endpoint', evidence: 'live capture 2026-12-10' },
  1283: { label: 'Remove from isolation', evidence: 'live capture 2026-12-10' },
  1058304: { label: 'Retrieve Quarantine Item', evidence: 'research HAR' },
  1058305: { label: 'Retrieve Quarantine Item (subtask)', evidence: 'research HAR' },
  1054721: { label: 'Add file to quarantine', evidence: 'research HAR' },
};

/** Status codes the grid showed (live): the word and the key. Other codes are `code N`. */
export const TASK_STATUSES: Record<number, { key: string; word: string }> = {
  0: { key: 'pending', word: 'Pending' },
  1: { key: 'in_progress', word: 'In Progress' },
  3: { key: 'finished', word: 'Finished' },
};
export const TASK_STATUS_KEYS = ['pending', 'in_progress', 'finished'] as const;

/**
 * bdhelper action types that create a console task: the task's type code when captured, else the label its task
 * name starts with (Kill process: code not read yet).
 */
export const ACTION_TASKS: Record<string, { code: number | null; label: string }> = {
  endpoint_isolate: { code: 1281, label: 'Isolate endpoint' },
  endpoint_restore: { code: 1283, label: 'Remove from isolation' },
  process_kill: { code: null, label: 'Kill process' },
};

export const TASK_TIMES_NOTE = 'startDate is the console\'s time as given, without a UTC offset (the console does not state its zone; do not call it UTC)';

type Rec = Record<string, unknown>;
const obj = (v: unknown): Rec => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : {});
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : null);
/** Console text: hidden characters stripped, cut (clip), null when empty. */
const clip = (v: string, max: number): string => {
  const t = stripHidden(v);
  return codePointLength(t) > max ? `${sliceCodePoints(t, max - 1)}…` : t;
};
const str = (v: unknown, max = 300): string | null => {
  if (typeof v !== 'string' && typeof v !== 'number') return null;
  const c = clip(String(v), max);
  return c === '' ? null : c;
};

/** Days of a request: 1..TASKS_MAX_DAYS, default TASKS_DEFAULT_DAYS. */
export function clampDays(v: unknown): number {
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,3}$/.test(v) ? Number(v) : NaN;
  if (!Number.isFinite(n)) return TASKS_DEFAULT_DAYS;
  return Math.min(Math.max(Math.trunc(n), 1), TASKS_MAX_DAYS);
}

/**
 * The startDate window sent, in the console's offset-less format. The console's zone is not known (bdhelper assumes
 * `zone`, the hostname index's PRESENCE_LASTSYNC_TIMEZONE / PRESENCE_TIMEZONE): the window is one day wider on each
 * side than asked (from the start of the day `days + 1` days ago to the end of tomorrow), so a wrong zone guess
 * cannot drop a task.
 */
export function tasksWindow(days: number, nowMs: number, zone: string | null): { min: string; max: string } {
  return {
    min: `${wallTime(nowMs - (days + 1) * DAY_MS, zone).slice(0, 10)}T00:00:00`,
    max: `${wallTime(nowMs + DAY_MS, zone).slice(0, 10)}T23:59:59`,
  };
}

/** Exactly the captured request body for one page. */
export function tasksRequest(page: number, w: { min: string; max: string }): Rec {
  return {
    page,
    limit: TASKS_PAGE_SIZE,
    filter: [{ property: 'startDate[min]', value: w.min }, { property: 'startDate[max]', value: w.max }],
    sort: 'startDate',
    dir: 'DESC',
  };
}

/** "Isolate endpoint 2026-12-10" → "Isolate endpoint" (a trailing date, with or without a time, removed). */
export function labelFromTaskName(name: string | null): string | null {
  if (!name) return null;
  const l = name.replace(/\s+\d{4}-\d{2}-\d{2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?\s*$/, '').trim();
  return l || null;
}

/** A likely bdhelper action. The details only when the viewer may see the action (owner or named admin). */
export interface MatchedAction {
  viaBdhelper: true;
  actionId?: string;
  type?: string;
  proposer?: string | null;
  approver?: string | null;
  approvedAt?: string | null;
  dashboardUrl?: string;
  matchedBy: 'time';
  note: string;
}

export interface TaskRow {
  id: string | null;
  name: string | null;
  /** The console's label for a captured code, else "type <n>" (never guessed). */
  type: string | null;
  typeCode: number | null;
  /** verified: a captured type code; unknown: a code not captured yet (see typeFromName). */
  typeLabelSource: 'verified' | 'unknown';
  /** Unknown codes only: the task name without its date ("Kill process"), derived, not a verified label. */
  typeFromName: string | null;
  /** pending / in_progress / finished, or "code N". */
  status: string;
  /** As the console grid shows it: "Pending (0/1)". */
  statusText: string;
  /** progress / targetsCount, "n/m" (null when either is missing). */
  progress: string | null;
  startDate: string | null;
  /** The owner's console user name; "bdhelper service account" for the account bdhelper signs in with. */
  owner: string | null;
  ownerIsServiceAccount: boolean;
  /** hasFailedTasks (presumably the grid's warning icon); null when the console left it out. */
  failed: boolean | null;
  targetsCount: number | null;
  /** Safely known specifics only (isolate: true on an isolate task). */
  specifics: Rec | null;
  /** Always null in the list: its row carries no target; the task's subtasks name the hosts (subTasks(id)). */
  targetHost: null;
  matchedAction?: MatchedAction;
}

/** One console row as every view shows it. */
export function taskRow(r: Rec, serviceAccount: string | null): TaskRow {
  const code = num(r.type);
  const name = str(r.taskName, 200);
  const known = code !== null ? TASK_TYPES[code] : undefined;
  const derived = known ? null : labelFromTaskName(name);
  const st = num(r.status);
  const s = st !== null ? TASK_STATUSES[st] : undefined;
  const status = s ? s.key : st !== null ? `code ${st}` : 'unknown';
  const p = num(r.progress);
  const n = num(r.targetsCount);
  const progress = p !== null && n !== null ? `${p}/${n}` : null;
  const word = s ? s.word : st !== null ? `code ${st}` : 'unknown';
  const ownerRaw = typeof r.ownerUserName === 'string' ? r.ownerUserName.trim() : '';
  const isService = !!serviceAccount && !!ownerRaw && ownerRaw.toLowerCase() === serviceAccount.trim().toLowerCase();
  const sp = obj(r.specifics);
  const specifics: Rec = {};
  if (typeof sp.isolate === 'boolean') specifics.isolate = sp.isolate;
  return {
    id: typeof r._id === 'string' && /^[0-9a-f]{24}$/i.test(r._id) ? r._id : null,
    name,
    type: known ? known.label : code !== null ? `type ${code}` : null,
    typeCode: code,
    typeLabelSource: known ? 'verified' : 'unknown',
    typeFromName: derived,
    status,
    statusText: progress ? `${word} (${progress})` : word,
    progress,
    startDate: str(r.startDate, 40),
    owner: isService ? 'bdhelper service account' : str(ownerRaw, 200),
    ownerIsServiceAccount: isService,
    failed: typeof r.hasFailedTasks === 'boolean' ? r.hasFailedTasks : null,
    targetsCount: n,
    specifics: Object.keys(specifics).length ? specifics : null,
    targetHost: null,
  };
}

/**
 * Pairs approved bdhelper actions (done / unknown, with an approval time) with tasks: same type, task start at most
 * MATCH_BEFORE_MS (clock rounding: the console's times have whole seconds) before and MATCH_AFTER_MS after the
 * approval (console time read in `zone`). Each action and each task is used once, the closest pair first. Rows are
 * changed in place. `mayView(action)` decides what the viewer gets: the action's details (id, proposer, approver,
 * link) only for an action they may see on /dashboard/actions (owner or named admin, src/actions/identity.ts);
 * otherwise only `viaBdhelper: true`. Fail closed: without `mayView` nobody sees details.
 */
export function matchActions(rows: TaskRow[], actions: PendingAction[], zone: string | null, mayView: (a: PendingAction) => boolean = () => false): number {
  const pairs: Array<{ row: TaskRow; a: PendingAction; d: number }> = [];
  for (const a of actions) {
    const want = Object.prototype.hasOwnProperty.call(ACTION_TASKS, a.type) ? ACTION_TASKS[a.type] : null;
    if (!want || (a.status !== 'done' && a.status !== 'unknown') || !a.decidedAt) continue;
    const at = Date.parse(a.decidedAt);
    if (!Number.isFinite(at)) continue;
    for (const row of rows) {
      // A captured code decides; without one, the (derived) name of a task whose code is not known
      const same = want.code !== null
        ? row.typeCode === want.code
        : row.typeLabelSource !== 'verified' && (row.typeFromName ?? '').toLowerCase() === want.label.toLowerCase();
      if (!same) continue;
      const t = consoleTimeMs(row.startDate, zone);
      if (t === null) continue;
      const d = t - at;
      if (d < -MATCH_BEFORE_MS || d > MATCH_AFTER_MS) continue;
      pairs.push({ row, a, d: Math.abs(d) });
    }
  }
  pairs.sort((x, y) => x.d - y.d);
  const usedA = new Set<string>();
  let n = 0;
  for (const { row, a } of pairs) {
    if (row.matchedAction || usedA.has(a.id)) continue;
    usedA.add(a.id);
    n++;
    const note = `likely, not certain: same task type, started within ${MATCH_AFTER_MS / 60_000} minutes after the approval (console time read as ${zone ?? 'the server\'s zone'}); the task names no host to confirm it`;
    let visible = false;
    try { visible = mayView(a); } catch { visible = false; }
    row.matchedAction = visible
      ? {
        viaBdhelper: true,
        actionId: a.id,
        type: a.type,
        proposer: str(a.proposer?.username, 200),
        approver: str(a.approver?.username, 200),
        approvedAt: a.decidedAt,
        dashboardUrl: actionPagePath(a.id),
        matchedBy: 'time',
        note,
      }
      : { viaBdhelper: true, matchedBy: 'time', note: `${note}; the action is another user's: its details are on /dashboard/actions for its owner and administrators only` };
  }
  return n;
}

export interface TaskScan {
  rows: Rec[];
  consoleTotal: number | null;
  complete: boolean;
  pages: number;
  problems: string[];
  window: { min: string; max: string };
  readAt: string;
}

/** The console answered something that is not a task list (or an exception). */
export class ConsoleTasksError extends Error {
  constructor(message: string) { super(message); this.name = 'ConsoleTasksError'; }
}

/**
 * A console call whose rejection (the client throws RPCException with the console's own text) becomes a
 * ConsoleTasksError with that text stripped of hidden characters, clipped and redacted; a missing session stays
 * ConsoleSessionUnavailableError (console_unavailable).
 */
async function guarded<T>(what: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ConsoleSessionUnavailableError) throw e;
    const msg = str(e instanceof Error ? e.message : String(e), 200) ?? 'no message';
    throw new ConsoleTasksError(`reading the console's tasks failed (${what}): ${redactForLog(msg)}`);
  }
}

/**
 * One task's subtasks: the console's "Subtasks of <task name>" view (the status link of a row; columns Computer name,
 * Status), live 2026-12-10: Tasks.readSubTasks {page, limit: 100, filter: [], sort: "companies.name", dir: "DESC",
 * internalId: <task _id>} → result {data: [{_id, companies, ownerId, ownerUserName, progress, recordSource, specifics
 * {errorMessage, errorCode, errorMessageParams, ...}, startDate, status, targets: [{protectedEntityId, type: 260,
 * name}], targetsCount, taskName "<parent name>(sub-task)", type (1282 under a 1283 parent)}], total}.
 */
export function subTasksRequest(taskId: string, page: number): Rec {
  return { page, limit: TASKS_PAGE_SIZE, filter: [], sort: 'companies.name', dir: 'DESC', internalId: taskId };
}

export interface SubTaskRow {
  id: string | null;
  /** The target host as the console names it (targets[0].name). */
  host: string | null;
  /** targets[0].protectedEntityId (the id of the console's host page). */
  protectedEntityId: string | null;
  /** Further targets of the same subtask (normally none). */
  moreTargets: number;
  typeCode: number | null;
  status: string;
  statusText: string;
  progress: string | null;
  startDate: string | null;
  /** specifics.errorMessage / errorCode as the console gives them (text clipped), null when none. */
  error: string | null;
  errorCode: string | null;
}

const ID24 = /^[0-9a-f]{24}$/i;

/** One subtask as every view shows it. */
export function subTaskRow(r: Rec): SubTaskRow {
  const base = taskRow(r, null);
  const targets = Array.isArray(r.targets) ? (r.targets as unknown[]).map(obj) : [];
  const t = targets[0] ?? {};
  const sp = obj(r.specifics);
  const pe = typeof t.protectedEntityId === 'string' && ID24.test(t.protectedEntityId) ? t.protectedEntityId.toLowerCase() : null;
  return {
    id: base.id,
    host: str(t.name, 200),
    protectedEntityId: pe,
    moreTargets: Math.max(targets.length - 1, 0),
    typeCode: base.typeCode,
    status: base.status,
    statusText: base.statusText,
    progress: base.progress,
    startDate: base.startDate,
    error: str(sp.errorMessage, 500),
    errorCode: sp.errorCode === null || sp.errorCode === undefined ? null : str(sp.errorCode, 60),
  };
}

export interface SubTaskList {
  taskId: string;
  rows: SubTaskRow[];
  consoleTotal: number | null;
  complete: boolean;
  problems: string[];
  readAt: string;
}

export interface ConsoleTasksDeps {
  /** One Tasks.readRecords call with this body (never a login: no session = ConsoleSessionUnavailableError). */
  call: (data: Rec) => Promise<unknown>;
  /** One Tasks.readSubTasks call with this body (never a login); absent = no per-task detail. */
  callSubTasks?: ((data: Rec) => Promise<unknown>) | null;
  /** bdhelper's approved write actions (newest first), or null when they cannot be read. */
  approvedActions?: (() => Promise<PendingAction[]>) | null;
  /** The console user bdhelper signs in with (BITDEFENDER_USERNAME), read per call. */
  serviceAccount?: () => string | null;
  /** The zone the console's offset-less times are read in (consoleZone()). */
  zone?: string | null;
  now?: () => number;
  cacheMs?: number;
  log?: { info: (l: string) => void; warn: (l: string) => void };
}

export interface TaskQuery {
  days?: number;
  /** pending / in_progress / finished, or "code N". */
  status?: string | null;
  /** Text in the type label or the task name (case-insensitive). */
  type?: string | null;
  /** Text in the owner's user name ("bdhelper" matches the service account). */
  owner?: string | null;
  /** Who looks (dashboard user, or the MCP caller): decides whether a matched action shows its details. null = flag only. */
  viewer?: DashboardUser | null;
}

export interface TaskList {
  rows: TaskRow[];
  /** Rows read for the window, before the filters. */
  read: number;
  scan: Omit<TaskScan, 'rows'> & { from: string };
  days: number;
  matched: number;
  /** Why the bdhelper actions could not be read (the list is shown without matches), or null. */
  matchingProblem: string | null;
  zone: string | null;
}

const defaultLog = {
  info: (l: string): void => console.log(`[tasks] ${l}`),
  warn: (l: string): void => console.warn(`[tasks] ${l}`),
};

/** Reads (bounded, cached briefly, one read shared by concurrent callers) and filters the console's task list. */
export class ConsoleTasksService {
  private readonly cache = new Map<number, { at: number; scan: TaskScan }>();
  private readonly inFlight = new Map<number, Promise<TaskScan>>();
  private readonly now: () => number;
  private readonly cacheMs: number;
  private readonly log: NonNullable<ConsoleTasksDeps['log']>;
  readonly zone: string | null;

  constructor(private readonly deps: ConsoleTasksDeps) {
    this.now = deps.now ?? Date.now;
    this.cacheMs = deps.cacheMs ?? TASKS_CACHE_MS;
    this.log = deps.log ?? defaultLog;
    this.zone = deps.zone ?? null;
  }

  private readonly subCache = new Map<string, { at: number; list: SubTaskList }>();
  private readonly subInFlight = new Map<string, Promise<SubTaskList>>();

  /** Whether per-task detail (Tasks.readSubTasks) is wired. */
  get hasSubTasks(): boolean { return !!this.deps.callSubTasks; }

  /** One task's subtasks (target hosts and their state): at most TASKS_MAX_PAGES pages, cached like the list. */
  async subTasks(taskId: string): Promise<SubTaskList> {
    if (!ID24.test(taskId)) throw new ConsoleTasksError('a task id is 24 hex characters');
    const id = taskId.toLowerCase();
    const call = this.deps.callSubTasks;
    if (!call) throw new ConsoleTasksError('per-task detail (Tasks.readSubTasks) is not wired on this server');
    // Bounded: ids of tasks looked at recently only
    if (this.subCache.size > 200) this.subCache.clear();
    const hit = this.subCache.get(id);
    if (hit && this.now() - hit.at < this.cacheMs) return hit.list;
    const running = this.subInFlight.get(id);
    if (running) return running;
    const p = (async (): Promise<SubTaskList> => {
      const started = this.now();
      const raw: Rec[] = [];
      const problems: string[] = [];
      let consoleTotal: number | null = null;
      let ended = false;
      const seen = new Set<string>();
      for (let page = 1; page <= TASKS_MAX_PAGES; page++) {
        const answer = await guarded(`Tasks.readSubTasks page ${page}`, () => call(subTasksRequest(id, page))) as { type?: unknown; message?: unknown; result?: unknown } | null | undefined;
        const result = answer?.result as { data?: unknown; total?: unknown } | null | undefined;
        if (answer?.type === 'exception' || !result || typeof result !== 'object' || !Array.isArray(result.data)) {
          const why = answer?.type === 'exception' ? `the console answered an exception: ${redactForLog(str(answer.message, 200) ?? 'no message')}` : 'the console answered without a subtask list';
          throw new ConsoleTasksError(`reading the task's subtasks failed (Tasks.readSubTasks page ${page}): ${why}`);
        }
        const total = num(result.total);
        if (total !== null) consoleTotal = total;
        const data = result.data as unknown[];
        let dup = 0;
        for (const x of data) {
          const r = obj(x);
          const sid = typeof r._id === 'string' ? r._id : null;
          if (sid && seen.has(sid)) { dup++; continue; }
          if (sid) seen.add(sid);
          raw.push(r);
        }
        if (dup) problems.push(`${dup} subtask(s) came twice (the list changed while it was read)`);
        if (data.length < TASKS_PAGE_SIZE || (consoleTotal !== null && raw.length >= consoleTotal)) { ended = true; break; }
      }
      if (!ended) problems.push(`only the first ${raw.length} subtasks were read`);
      else if (consoleTotal !== null && raw.length < consoleTotal) problems.push(`the console counts ${consoleTotal} subtasks but gave ${raw.length}`);
      if (problems.length) this.log.warn(`Tasks.readSubTasks ${id} incomplete: ${problems.join('; ')}`);
      this.log.info(`Tasks.readSubTasks ${raw.length} subtask(s)${consoleTotal !== null ? ` of ${consoleTotal}` : ''} in ${this.now() - started} ms`);
      const rows = raw.map(subTaskRow);
      // Host failures the page and the tool show are logged once per fresh read (not on cached reads)
      const failedRows = rows.filter(s => s.error || s.errorCode);
      for (const s of failedRows.slice(0, 10)) {
        this.log.warn(`task ${id} subtask ${s.id ?? '?'} on ${redactForLog(s.host ?? 'unknown host')}: ${redactForLog(s.error ?? '')}${s.errorCode ? ` (error code ${redactForLog(s.errorCode)})` : ''}`);
      }
      if (failedRows.length > 10) this.log.warn(`task ${id}: ${failedRows.length - 10} more subtask(s) with an error`);
      const list = { taskId: id, rows, consoleTotal, complete: ended && problems.length === 0, problems, readAt: new Date(this.now()).toISOString() };
      this.subCache.set(id, { at: this.now(), list });
      return list;
    })().finally(() => { this.subInFlight.delete(id); });
    this.subInFlight.set(id, p);
    return p;
  }

  /** The task with this id among the window's rows (with matches), or null. */
  async findTask(taskId: string, days?: number, viewer: DashboardUser | null = null): Promise<TaskRow | null> {
    const out = await this.list({ days, viewer });
    return out.rows.find(r => r.id !== null && r.id.toLowerCase() === taskId.toLowerCase()) ?? null;
  }

  /** The window's rows (cached TASKS_CACHE_MS; a failed read is not cached). */
  async read(days: number): Promise<TaskScan> {
    const hit = this.cache.get(days);
    if (hit && this.now() - hit.at < this.cacheMs) return hit.scan;
    const running = this.inFlight.get(days);
    if (running) return running;
    const p = this.readPages(days).then(scan => {
      this.cache.set(days, { at: this.now(), scan });
      return scan;
    }).finally(() => { this.inFlight.delete(days); });
    this.inFlight.set(days, p);
    return p;
  }

  private async readPages(days: number): Promise<TaskScan> {
    const started = this.now();
    const window = tasksWindow(days, started, this.zone);
    const rows: Rec[] = [];
    const seen = new Set<string>();
    const problems: string[] = [];
    let consoleTotal: number | null = null;
    let ended = false;
    let pages = 0;
    for (let page = 1; page <= TASKS_MAX_PAGES; page++) {
      const answer = await guarded(`Tasks.readRecords page ${page}`, () => this.deps.call(tasksRequest(page, window))) as { type?: unknown; message?: unknown; result?: unknown } | null | undefined;
      const result = answer?.result as { data?: unknown; total?: unknown } | null | undefined;
      if (answer?.type === 'exception' || !result || typeof result !== 'object' || !Array.isArray(result.data)) {
        const why = answer?.type === 'exception' ? `the console answered an exception: ${redactForLog(str(answer.message, 200) ?? 'no message')}` : 'the console answered without a task list';
        throw new ConsoleTasksError(`reading the console's tasks failed (Tasks.readRecords page ${page}): ${why}`);
      }
      pages = page;
      const total = num(result.total);
      if (total !== null && consoleTotal !== null && total !== consoleTotal) problems.push(`the console's task count changed from ${consoleTotal} to ${total} while the list was read`);
      if (total !== null) consoleTotal = total;
      const raw = result.data as unknown[];
      let dup = 0;
      for (const x of raw) {
        const r = obj(x);
        const id = typeof r._id === 'string' ? r._id : null;
        if (id && seen.has(id)) { dup++; continue; }
        if (id) seen.add(id);
        rows.push(r);
      }
      if (dup) problems.push(`${dup} task(s) came twice (the list changed while it was read)`);
      if (raw.length < TASKS_PAGE_SIZE) { ended = true; break; }
      if (consoleTotal !== null && rows.length >= consoleTotal) { ended = true; break; }
    }
    if (!ended) problems.push(`only the newest ${rows.length} tasks were read (${TASKS_MAX_PAGES} pages of ${TASKS_PAGE_SIZE})`);
    // A short page while the console counts more: the console gave less than it says it has
    else if (consoleTotal !== null && rows.length < consoleTotal && !problems.length) problems.push(`the console counts ${consoleTotal} tasks but gave ${rows.length}`);
    if (problems.length) this.log.warn(`Tasks.readRecords incomplete: ${problems.join('; ')}`);
    this.log.info(`Tasks.readRecords ${pages} page(s), ${rows.length} task(s)${consoleTotal !== null ? ` of ${consoleTotal}` : ''}, window ${window.min} .. ${window.max}, in ${this.now() - started} ms`);
    return { rows, consoleTotal, complete: ended && problems.length === 0, pages, problems, window, readAt: new Date(this.now()).toISOString() };
  }

  /** The window's tasks, filtered, newest first as the console sorts them, with matched bdhelper actions. */
  async list(q: TaskQuery = {}): Promise<TaskList> {
    const days = clampDays(q.days);
    const scan = await this.read(days);
    const account = this.deps.serviceAccount ? this.deps.serviceAccount() : null;
    // The console was asked for a wider window (zone unknown): the period asked is cut here, as the console's own
    // default does it (from the start of the console day `days` ago, in the assumed zone; same text format)
    // Calendar days back from today's console date (not 24-hour steps: a DST day has 23 or 25 hours)
    const today = wallTime(this.now(), this.zone).slice(0, 10);
    const cutoff = `${new Date(Date.parse(`${today}T00:00:00Z`) - days * DAY_MS).toISOString().slice(0, 10)}T00:00:00`;
    let rows = scan.rows.map(r => taskRow(r, account)).filter(r => !r.startDate || !/^\d{4}-\d{2}-\d{2}T/.test(r.startDate) || r.startDate >= cutoff);
    const read = rows.length;
    // Matched over the whole period before any filter, so a filter never moves an approval to another task
    let matchingProblem: string | null = null;
    if (this.deps.approvedActions) {
      try {
        const viewer = q.viewer ?? null;
        matchActions(rows, await this.deps.approvedActions(), this.zone, a => mayView(viewer, a));
      } catch (e) {
        for (const r of rows) delete r.matchedAction;
        matchingProblem = 'bdhelper\'s own actions could not be read: tasks are shown without matches';
        this.log.warn(`${matchingProblem}: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
      }
    }
    const status = (q.status ?? '').trim().toLowerCase();
    if (status) rows = rows.filter(r => r.status === status);
    const type = (q.type ?? '').trim().toLowerCase();
    if (type) rows = rows.filter(r => (r.type ?? '').toLowerCase().includes(type) || (r.name ?? '').toLowerCase().includes(type) || (r.typeFromName ?? '').toLowerCase().includes(type));
    const owner = (q.owner ?? '').trim().toLowerCase();
    if (owner) rows = rows.filter(r => (r.owner ?? '').toLowerCase().includes(owner));
    const matched = rows.filter(r => r.matchedAction).length;
    const { rows: _r, ...meta } = scan;
    return { rows, read, scan: { ...meta, from: cutoff }, days, matched, matchingProblem, zone: this.zone };
  }
}
