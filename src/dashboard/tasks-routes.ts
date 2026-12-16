/**
 * /dashboard/api/tasks: the Console tasks page's API (page /dashboard/tasks, navbar Console tasks). Every signed-in
 * dashboard user (the DASHBOARD_USER_GROUP gate of the Rules and Console activity pages, same-origin protection).
 *
 * A live, bounded console read (Tasks.readRecords, at most 5 pages of 100; Tasks.readSubTasks for one task's target
 * hosts on /:id; never a login) through the shared
 * ConsoleTasksService (src/services/console-tasks.ts), cached 20 s and shared with the MCP tool list_tasks: the
 * Tasks list is small and its value is being current, so it is not kept in a database by a background lane. Nothing
 * here restarts or deletes a task. Every error answered is also printed as one `[tasks]` line.
 */
import express from 'express';
import type { Request, Response } from 'express';
import { authentikMiddleware, currentUser, requireUserGroup, sendJsonQuiet } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import { ConsoleSessionUnavailableError } from '../client/edr-client.js';
import { buildConsoleTasksUrl, consoleHostUrl } from '../services/console-links.js';
import {
  clampDays, ConsoleTasksError, MATCH_AFTER_MS, TASK_STATUS_KEYS, TASK_TIMES_NOTE, TASKS_MAX_PAGES, TASKS_PAGE_SIZE, type ConsoleTasksService,
} from '../services/console-tasks.js';
import { redactForLog } from '../server/log-safe.js';
import { stripHidden } from '../actions/text.js';

export interface TasksRouteDeps {
  service: Pick<ConsoleTasksService, 'list' | 'subTasks' | 'findTask'>;
  /** Why the console cannot be read now (not configured, login blocked, no session), or null. */
  unavailableReason: () => string | null;
  /** BITDEFENDER_BASE_URL (for the console link). */
  baseUrl: () => string;
}

const q = (req: Request, k: string, max = 200): string => {
  const v = req.query[k];
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
};

export function createTasksRouter(deps: TasksRouteDeps): express.Router {
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());

  const fail = (res: Response, status: number, error: string, message: string): void => {
    console.error(`[tasks] GET /dashboard/api/tasks -> ${status} ${error}: ${redactForLog(message)}`);
    sendJsonQuiet(res, status, { error, message });
  };

  /**
   * @swagger
   * /dashboard/api/tasks:
   *   get:
   *     tags: [Dashboard]
   *     summary: "Console tasks (Network > Tasks), read live and read-only"
   *     description: "Tasks.readRecords over the held console session (never a login), at most 5 pages of 100, cached 20 s. Filters are applied over the rows read. matchedAction = a bdhelper action approved on the dashboard whose task of the same type started within 2 minutes after the approval (matched by time, not certain). The target host of a task is not in the list row."
   *     parameters:
   *       - { in: query, name: days, schema: { type: integer, minimum: 1, maximum: 31, default: 7 } }
   *       - { in: query, name: status, schema: { type: string, enum: [pending, in_progress, finished] } }
   *       - { in: query, name: type, schema: { type: string }, description: "Text in the type label or task name" }
   *       - { in: query, name: owner, schema: { type: string }, description: "Text in the owner's user name" }
   *     responses:
   *       200: { description: "tasks, scan, window, notes, consoleUrl" }
   *       503: { description: "console_unavailable: no console session (the message says why)" }
   *       502: { description: "console_error: the console's answer was not a task list" }
   */
  r.get('/', (req, res) => {
    const status = q(req, 'status', 20);
    if (status && !(TASK_STATUS_KEYS as readonly string[]).includes(status)) {
      fail(res, 400, 'invalid_argument', `status must be one of ${TASK_STATUS_KEYS.join(', ')}`);
      return;
    }
    const why = deps.unavailableReason();
    if (why) { fail(res, 503, 'console_unavailable', why); return; }
    const days = clampDays(q(req, 'days', 3) || undefined);
    deps.service.list({ days, status: status || null, type: q(req, 'type', 100) || null, owner: q(req, 'owner') || null, viewer: currentUser(res) }).then(out => {
      res.json({
        tasks: out.rows,
        total: out.rows.length,
        read: out.read,
        days: out.days,
        anyPending: out.rows.some(t => t.status === 'pending' || t.status === 'in_progress'),
        matched: out.matched,
        matchingProblem: out.matchingProblem,
        scan: { ...out.scan, cap: TASKS_MAX_PAGES * TASKS_PAGE_SIZE },
        zone: out.zone,
        notes: {
          times: TASK_TIMES_NOTE,
          target: 'Open a task to see its target hosts and their own state (the list row names no host).',
          match: `"Likely from" pairs a bdhelper action approved here with a task of the same type that started within ${MATCH_AFTER_MS / 60_000} minutes after the approval: matched by time, not certain. Proposer and approver are shown for your own actions (administrators: all); for another user's action only "via bdhelper".`,
          failed: 'The warning sign marks hasFailedTasks (presumably the console\'s warning icon on a finished task; not confirmed).',
        },
        consoleUrl: buildConsoleTasksUrl({ baseUrl: deps.baseUrl() }),
      });
    }, e => consoleFailure(res, e));
  });

  const consoleFailure = (res: Response, e: unknown): void => {
    if (e instanceof ConsoleSessionUnavailableError) { fail(res, 503, 'console_unavailable', 'there is no console session right now'); return; }
    if (e instanceof ConsoleTasksError) { fail(res, 502, 'console_error', e.message); return; }
    fail(res, 502, 'console_error', `reading the console's tasks failed: ${stripHidden(e instanceof Error ? e.message : String(e)).slice(0, 300)}`);
  };

  /**
   * @swagger
   * /dashboard/api/tasks/{id}:
   *   get:
   *     tags: [Dashboard]
   *     summary: "One console task's subtasks: its target hosts with their own status and error (read live)"
   *     description: "Tasks.readSubTasks {page, limit: 100, filter: [], sort: companies.name, dir: DESC, internalId} as the console's 'Subtasks of <task name>' view sends it (never a login), cached 20 s; the task's own row when it started in the `days` window."
   *     parameters:
   *       - { in: path, name: id, required: true, schema: { type: string, pattern: '^[0-9a-fA-F]{24}$' }, description: Task id }
   *       - { in: query, name: days, schema: { type: integer, minimum: 1, maximum: 31, default: 7 } }
   *     responses:
   *       200: { description: "task (or null), subtasks (host, protectedEntityId, hostConsoleUrl, status, statusText, progress, startDate, error, errorCode), complete" }
   *       400: { description: "invalid_argument: not a task id" }
   *       503: { description: "console_unavailable" }
   *       502: { description: "console_error" }
   */
  r.get('/:id', (req, res) => {
    const id = String(req.params.id);
    if (!/^[0-9a-fA-F]{24}$/.test(id)) { fail(res, 400, 'invalid_argument', 'a task id is 24 hex characters'); return; }
    const why = deps.unavailableReason();
    if (why) { fail(res, 503, 'console_unavailable', why); return; }
    const days = clampDays(q(req, 'days', 3) || undefined);
    Promise.all([deps.service.subTasks(id), deps.service.findTask(id, days, currentUser(res))]).then(([subs, task]) => {
      res.json({
        task,
        subtasks: subs.rows.map(s => ({ ...s, hostConsoleUrl: consoleHostUrl(s.protectedEntityId) })),
        total: subs.rows.length,
        consoleTotal: subs.consoleTotal,
        complete: subs.complete,
        problems: subs.problems,
        readAt: subs.readAt,
        consoleUrl: buildConsoleTasksUrl({ baseUrl: deps.baseUrl() }),
      });
    }, e => consoleFailure(res, e));
  });

  return r;
}
