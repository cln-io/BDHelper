/**
 * list_tasks: the console's Tasks list (Network > Tasks), read-only. "Did the kill / isolate I asked for actually
 * run? What is still pending?" Every response action started in the console (isolate endpoint, kill process, ...)
 * becomes one task with a status. With `task` (its id): that task's subtasks, one per target host with its own
 * status and error (the console's "Subtasks of <task name>" view).
 *
 * The reads, the row shapes, the evidence and the matching with bdhelper's own approved actions are in
 * src/services/console-tasks.ts (shared with the dashboard's Console tasks page, one cache for both). Only
 * Tasks.readRecords and Tasks.readSubTasks are sent; RESTART / DELETE on the console page (Tasks.removeRecords) and
 * Tasks.createTasks are writes and are never called. The list row carries no target host: the subtasks name it.
 */
import { z } from 'zod';
import { ConsoleSessionUnavailableError } from '../../client/edr-client.js';
import { buildConsoleTasksUrl } from '../../services/console-links.js';
import {
  ConsoleTasksError, MATCH_AFTER_MS, TASK_STATUS_KEYS, TASK_TIMES_NOTE, TASKS_DEFAULT_DAYS, TASKS_MAX_DAYS, TASKS_MAX_PAGES, TASKS_PAGE_SIZE,
  type ConsoleTasksService, type TaskRow,
} from '../../services/console-tasks.js';
import { currentToolSignal, defineTool, ToolError, type ToolContext } from '../registry.js';
import type { ConsoleGate } from '../deps.js';
import { assertConsoleReady, CONSOLE_UNAVAILABLE_MSG } from './incidents.js';
import { fitBudget } from './util.js';
import { stripHidden } from '../../actions/text.js';
import { redactForLog } from '../../server/log-safe.js';

export type TasksPort = Pick<ConsoleTasksService, 'list' | 'subTasks' | 'findTask'>;

const EVIDENCE = 'Tasks.readRecords {page, limit: 100, filter: startDate[min] / startDate[max], sort: startDate, dir: DESC} and Tasks.readSubTasks {page, limit: 100, filter: [], sort: companies.name, dir: DESC, internalId} exactly as the console\'s Tasks page sends them (captured live 2026-12-10); type codes 1281 = Isolate endpoint and 1283 = Remove from isolation verified, other codes shown as "type <n>"; status 0 / 1 / 3 as the grid showed them';
const TARGET_NOTE = 'the list row carries no target host: call list_tasks { task: "<id>" } for the task\'s subtasks (one per target host, with its status and error)';
const STATUS_NOTE = 'status as the console grid shows it: pending (0), in_progress (1), finished (3); progress = done / targets; failed = hasFailedTasks (presumably the warning icon of a finished task, not confirmed: check the console). Other codes are "code N"';

function tasksOf(ctx: ToolContext): { service: TasksPort; console: ConsoleGate } {
  const t = ctx.deps.tasks;
  if (!t) throw new ToolError('unavailable', 'the console tasks view is not wired on this server');
  assertConsoleReady(t.console);
  return t;
}

/** Console errors as tool errors (the registry logs console_error at error level). */
async function consoleRead<T>(fn: () => Promise<T>): Promise<T> {
  if (currentToolSignal()?.aborted) throw new ToolError('timeout', 'the tool call timed out before this console read', true);
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ToolError) throw e;
    if (e instanceof ConsoleSessionUnavailableError) throw new ToolError('console_unavailable', CONSOLE_UNAVAILABLE_MSG, true, { reason: 'no_session' });
    if (e instanceof ConsoleTasksError) throw new ToolError('console_error', e.message, true);
    throw new ToolError('console_error', `reading the console's tasks failed: ${redactForLog(stripHidden(e instanceof Error ? e.message : String(e))).slice(0, 300)}`, true);
  }
}

export const listTasks = defineTool({
  name: 'list_tasks',
  title: 'List console tasks',
  description: 'Lists the console\'s Tasks (Network > Tasks), read-only: did an isolate / kill process actually run, what is still pending? '
    + 'Status with progress, start time, owner, failed flag, the likely bdhelper action. With task: its target hosts and their state.',
  input: z.object({
    task: z.string().regex(/^[0-9a-fA-F]{24}$/).optional().describe('A task id (24 hex, `id` of a row): its subtasks, one per target host with status and error.'),
    days: z.number().int().min(1).max(TASKS_MAX_DAYS).optional().describe(`Tasks started in the last N days (default ${TASKS_DEFAULT_DAYS}, max ${TASKS_MAX_DAYS}).`),
    status: z.enum(TASK_STATUS_KEYS).optional().describe('Only tasks in this state: pending, in_progress, finished.'),
    type: z.string().max(100).optional().describe('Text in the task type or name, e.g. "isolate", "kill process".'),
    owner: z.string().max(200).optional().describe('Text in the owner\'s console user name ("bdhelper" = the service account).'),
    offset: z.number().int().min(0).max(10_000).optional().describe('Rows to skip (the `next_offset` of the previous answer).'),
    limit: z.number().int().optional().describe('Rows, 1-50 (default 20).'),
  }),
  readOnly: true,
  role: 'user',
  limit: { min: 1, max: 50, default: 20 },
  handler: async (ctx, args) => {
    const { service } = tasksOf(ctx);
    const limit = args.limit as number;
    const offset = args.offset ?? 0;
    const consoleUrl = buildConsoleTasksUrl({ baseUrl: ctx.deps.config.consoleLinks.baseUrl });
    const links = consoleUrl ? { consoleUrl, consoleUrlNote: 'the console\'s Network > Tasks page (its RESTART / DELETE buttons change tasks: open it for reading only)' } : { consoleUrl: null };
    const view = (r: TaskRow): TaskRow => (r.matchedAction?.dashboardUrl ? { ...r, matchedAction: { ...r.matchedAction, dashboardUrl: ctx.dashboardUrl(r.matchedAction.dashboardUrl) ?? r.matchedAction.dashboardUrl } } : r);

    if (args.task) {
      const id = args.task.toLowerCase();
      const subs = await consoleRead(() => service.subTasks(id));
      // The parent row, when it started inside the window (one cached list read)
      const parent = await consoleRead(() => service.findTask(id, args.days ?? TASKS_DEFAULT_DAYS, ctx.user));
      const items = subs.rows.slice(offset, offset + limit).map(s => ({ ...s, hostConsoleUrl: ctx.consoleHostUrl(s.protectedEntityId) }));
      const end = offset + items.length;
      const more = subs.rows.length > end;
      const byStatus: Record<string, number> = {};
      for (const s of subs.rows) byStatus[s.status] = (byStatus[s.status] ?? 0) + 1;
      const failed = subs.rows.filter(s => s.error || s.errorCode).length;
      const answer: Record<string, unknown> = {
        summary: `${subs.rows.length} target host(s): ${Object.entries(byStatus).map(([k, n]) => `${n} ${k}`).join(', ') || 'none'}${failed ? `; ${failed} with an error` : ''}`,
        task: parent ? view(parent) : { id, note: `not among the tasks started in the last ${args.days ?? TASKS_DEFAULT_DAYS} day(s): pass days to find it` },
        targets: { total: subs.rows.length, offset, returned: items.length, truncated: more || !subs.complete, next_offset: more ? end : null, items },
        ...(more ? { next: `list_tasks { task: "${id}" } with offset ${end}` } : {}),
        ...(subs.problems.length ? { problems: subs.problems } : {}),
        targetsNote: 'one subtask per target host (the console\'s "Subtasks of <task name>"): host, its own status and progress, error / errorCode as the console gives them; hostConsoleUrl = the host\'s console page',
        statusNote: STATUS_NOTE,
        timesNote: TASK_TIMES_NOTE,
        readAt: subs.readAt,
        ...links,
        dashboardUrl: ctx.dashboardUrl(`/dashboard/tasks/${id}${args.days && args.days !== TASKS_DEFAULT_DAYS ? `?days=${args.days}` : ''}`),
        evidence: EVIDENCE,
      };
      return fitBudget(answer, ['targets'], () => `call list_tasks { task: "${id}" } with a smaller limit`);
    }

    const out = await consoleRead(() => service.list({ days: args.days ?? TASKS_DEFAULT_DAYS, status: args.status ?? null, type: args.type ?? null, owner: args.owner ?? null, viewer: ctx.user }));
    const items = out.rows.slice(offset, offset + limit);
    const end = offset + items.length;
    const more = out.rows.length > end;
    const pending = out.rows.filter(r => r.status === 'pending' || r.status === 'in_progress').length;
    const qs = new URLSearchParams();
    if (out.days !== TASKS_DEFAULT_DAYS) qs.set('days', String(out.days));
    if (args.status) qs.set('status', args.status);
    if (args.type) qs.set('type', args.type);
    if (args.owner) qs.set('owner', args.owner);
    const answer: Record<string, unknown> = {
      summary: `${out.rows.length} task(s)${out.rows.length !== out.read ? ` of ${out.read} in the window` : ''}; ${pending} pending or in progress${out.matched ? `; ${out.matched} likely started by a bdhelper action (matched by time)` : ''}`,
      filters: { days: out.days, status: args.status ?? null, type: args.type ?? null, owner: args.owner ?? null },
      tasks: { total: out.rows.length, offset, returned: items.length, truncated: more || !out.scan.complete, next_offset: more ? end : null, items: items.map(view) },
      ...(more ? { next: `list_tasks with the same arguments and offset ${end}` } : {}),
      window: { ...out.scan.window, note: `the startDate window sent to the console, one day wider on each side than the ${out.days} day(s) asked: the console's times have no offset and its zone is not known (bdhelper reads them as ${out.zone ?? 'the server\'s zone'})` },
      scan: { tasksRead: out.read, consoleTotal: out.scan.consoleTotal, complete: out.scan.complete, pages: out.scan.pages, cap: TASKS_MAX_PAGES * TASKS_PAGE_SIZE, readAt: out.scan.readAt, ...(out.scan.problems.length ? { problems: out.scan.problems } : {}) },
      targetNote: TARGET_NOTE,
      statusNote: STATUS_NOTE,
      typeNote: 'type is the console label of a captured code (verified), else "type <n>" (code not captured yet; never guessed); typeFromName = the task name without its date for such rows (derived, e.g. "Kill process"), not a verified label',
      matchNote: `matchedAction = a bdhelper action approved on the dashboard, of the same type, whose task started within ${MATCH_AFTER_MS / 60_000} minutes after the approval: likely, never certain (compare the host with list_tasks { task }); proposer / approver / actionId only for your own actions (administrators: all), otherwise just viaBdhelper: true`,
      ...(out.matchingProblem ? { matchingProblem: out.matchingProblem } : {}),
      timesNote: TASK_TIMES_NOTE,
      ...links,
      dashboardUrl: ctx.dashboardUrl(`/dashboard/tasks${qs.toString() ? `?${qs.toString()}` : ''}`),
      evidence: EVIDENCE,
    };
    return fitBudget(answer, ['tasks'], () => 'call list_tasks with a smaller limit or a status / type filter');
  },
});
