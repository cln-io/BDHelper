/**
 * Console task routes (HAR: CloudEndpoints/model Tasks.readRecords / readSubTasks).
 */
import type { ServerContext } from '../context.js';
import type { TaskFilter, TaskRecord } from '../../types/index.js';
import { buildPaginationMeta, sendRouteError } from '../http.js';
import { QuarantineHelpers } from './quarantine.js';

export class TaskHelpers {
  constructor(private readonly ctx: ServerContext) {}

  static readonly TASK_STATUS: Record<number, string> = { 3: 'finished' };

  static readonly TASK_TYPE_RETRIEVE_QUARANTINE = 1058304;

  static readonly TASK_TYPES: Record<number, string> = {
    1058304: 'Retrieve Quarantine Item',
    1058305: 'Retrieve Quarantine Item (subtask)',
    1054721: 'Add file to quarantine'
  };

  labelTask(task: TaskRecord): TaskRecord & { statusLabel: string | null; typeLabel: string | null } {
    return {
      ...task,
      statusLabel: TaskHelpers.TASK_STATUS[task.status] ?? null,
      typeLabel: TaskHelpers.TASK_TYPES[task.type] ?? null
    };
  }
}

export function registerTaskRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new TaskHelpers(ctx);

  // =============================================================================
  // TASKS (HAR: CloudEndpoints/model Tasks.readRecords / readSubTasks)
  // =============================================================================

  /**
   * @swagger
   * components:
   *   schemas:
   *     ConsoleTaskView:
   *       type: object
   *       description: Raw Tasks.readRecords / readSubTasks row (all console fields kept) plus labels
   *       additionalProperties: true
   *       properties:
   *         _id: { type: string }
   *         status: { type: integer, description: "3 = finished (only value seen)" }
   *         progress: { type: number, description: "0-1" }
   *         type: { type: integer, description: "1058304 Retrieve Quarantine Item, 1058305 its subtask, 1054721 Add file to quarantine" }
   *         taskName: { type: string }
   *         startDate: { type: string }
   *         endDate: { type: string }
   *         ownerUserName: { type: string }
   *         specifics: { type: object }
   *         targets: { type: array, items: { type: object } }
   *         statusLabel: { type: string, nullable: true }
   *         typeLabel: { type: string, nullable: true }
   */

  /**
   * @swagger
   * /api/tasks:
   *   get:
   *     summary: List console tasks
   *     description: Tasks.readRecords sorted by startDate, optionally filtered by startDate min/max.
   *     tags:
   *       - Tasks
   *     parameters:
   *       - { name: page, in: query, schema: { type: integer, default: 1, minimum: 1 } }
   *       - { name: per_page, in: query, schema: { type: integer, default: 100, minimum: 1, maximum: 100 }, description: "Alias: limit" }
   *       - { name: startDateMin, in: query, schema: { type: string }, example: "2025-08-20T00:00:00" }
   *       - { name: startDateMax, in: query, schema: { type: string }, example: "2025-08-27T23:59:59" }
   *       - { name: dir, in: query, schema: { type: string, enum: [ASC, DESC], default: DESC } }
   *     responses:
   *       200:
   *         description: Page of tasks
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta:
   *                   type: object
   *                   description: Pagination meta (previous, next, current_page, previous_page, next_page, per_page, pages, count) plus count_exact (false = count estimated)
   *                   properties:
   *                     count_exact: { type: boolean }
   *                 filters:
   *                   type: object
   *                   properties:
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                     startDateMin: { type: string }
   *                     startDateMax: { type: string }
   *                     dir: { type: string, enum: [ASC, DESC] }
   *                 data:
   *                   type: array
   *                   items: { $ref: '#/components/schemas/ConsoleTaskView' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected console or local failure (error carries the message)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/tasks', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const page = Math.max(parseInt(req.query.page as string) || 1, 1);
      const limit = Math.min(Math.max(parseInt((req.query.per_page || req.query.limit) as string) || 100, 1), 100);
      const filters: TaskFilter = {
        page,
        limit,
        sort: 'startDate',
        dir: String(req.query.dir).toUpperCase() === 'ASC' ? 'ASC' : 'DESC'
      };
      if (req.query.startDateMin || req.query.startDateMax) {
        filters.startDate = {
          min: (req.query.startDateMin as string) || undefined,
          max: (req.query.startDateMax as string) || undefined
        };
      }
      const result = await ctx.edrClient.listTasks(filters);
      const total = result.total ?? ((page - 1) * limit + result.data.length + (result.data.length === limit ? 1 : 0));
      res.json({
        meta: { ...buildPaginationMeta(req, total, page, limit), count_exact: result.total !== undefined },
        filters: { page, per_page: limit, startDateMin: filters.startDate?.min, startDateMax: filters.startDate?.max, dir: filters.dir },
        data: result.data.map(t => h.labelTask(t))
      });
    } catch (error) {
      sendRouteError(res, error, 'Failed to fetch tasks');
    }
  });

  /**
   * @swagger
   * /api/tasks/{taskId}:
   *   get:
   *     summary: Get one task by _id
   *     description: |
   *       Pages through the startDate window (no id filter exists). For quarantine retrieval tasks (type 1058304)
   *       the first 100 subtasks are read (`subtasks`) and, when they reference quarantine records, each record's
   *       archive state is returned in `downloadInfo`.
   *     tags:
   *       - Tasks
   *     parameters:
   *       - { name: taskId, in: path, required: true, schema: { type: string } }
   *       - { name: days, in: query, schema: { type: integer, default: 30, minimum: 1, maximum: 365 } }
   *     responses:
   *       200:
   *         description: Task with labels (plus subtasks and downloadInfo for quarantine retrieval tasks)
   *         content:
   *           application/json:
   *             schema:
   *               allOf:
   *                 - $ref: '#/components/schemas/ConsoleTaskView'
   *                 - type: object
   *                   properties:
   *                     subtasks:
   *                       type: array
   *                       items: { $ref: '#/components/schemas/ConsoleTaskView' }
   *                     downloadInfo:
   *                       type: array
   *                       items:
   *                         type: object
   *                         properties:
   *                           quarantineId: { type: string }
   *                           found: { type: boolean }
   *                           actionStatus: { type: integer, nullable: true }
   *                           actionStatusLabel: { type: string, nullable: true }
   *                           archiveSpecifics: { type: object, nullable: true }
   *                           download: { type: string, nullable: true }
   *       404:
   *         description: "Task not found in the window: { error, taskId, timestamp }"
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected console or local failure (error carries the message)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/tasks/:taskId', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const taskId = req.params.taskId;
      const days = Math.min(Math.max(parseInt(req.query.days as string) || 30, 1), 365);
      const task = await ctx.edrClient.findTask(taskId, { days });
      if (!task) {
        return res.status(404).json({
          error: `Task not found in the last ${days} days`,
          taskId,
          timestamp: new Date().toISOString()
        });
      }
      const response: any = h.labelTask(task);
      if (task.type === TaskHelpers.TASK_TYPE_RETRIEVE_QUARANTINE) {
        const subtasks = await ctx.edrClient.listTaskSubTasks(task._id, { page: 1, limit: 100 });
        response.subtasks = subtasks.data.map(s => h.labelTask(s));
        const quarantineIds = new Set<string>();
        for (const s of subtasks.data) {
          if (s.specifics?.quarantineId) quarantineIds.add(s.specifics.quarantineId);
          for (const item of s.specifics?.items || []) {
            if (item?.quarantineId) quarantineIds.add(item.quarantineId);
          }
        }
        if (quarantineIds.size) {
          const records = await ctx.edrClient.findQuarantineRecords([...quarantineIds], { days });
          response.downloadInfo = [...quarantineIds].map(id => {
            const rec = records.get(id);
            const t = rec ? new QuarantineHelpers(ctx).transformQuarantineRecord(rec) : null;
            return {
              quarantineId: id,
              found: !!rec,
              actionStatus: t?.actionStatus ?? null,
              actionStatusLabel: t?.actionStatusLabel ?? null,
              archiveSpecifics: t?.archiveSpecifics ?? null,
              download: t?.download ?? null
            };
          });
        }
      }
      res.json(response);
    } catch (error) {
      sendRouteError(res, error, 'Failed to fetch task details');
    }
  });

  /**
   * @swagger
   * /api/tasks/{taskId}/subtasks:
   *   get:
   *     summary: List subtasks of a task
   *     description: Tasks.readSubTasks with internalId = task _id (sort companies.name DESC, as the console).
   *     tags:
   *       - Tasks
   *     parameters:
   *       - { name: taskId, in: path, required: true, schema: { type: string } }
   *       - { name: page, in: query, schema: { type: integer, default: 1, minimum: 1 } }
   *       - { name: per_page, in: query, schema: { type: integer, default: 100, minimum: 1, maximum: 100 }, description: "Alias: limit" }
   *     responses:
   *       200:
   *         description: Page of subtasks
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta:
   *                   type: object
   *                   description: Pagination meta (previous, next, current_page, previous_page, next_page, per_page, pages, count) plus count_exact (false = count estimated)
   *                   properties:
   *                     count_exact: { type: boolean }
   *                 filters:
   *                   type: object
   *                   properties:
   *                     taskId: { type: string }
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                 data:
   *                   type: array
   *                   items: { $ref: '#/components/schemas/ConsoleTaskView' }
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   *       500:
   *         description: Unexpected console or local failure (error carries the message)
   *         content:
   *           application/json:
   *             schema: { $ref: '#/components/schemas/Error' }
   */
  app.get('/api/tasks/:taskId/subtasks', async (req, res) => {
    try {
      await ctx.ensureAuthenticated();
      const taskId = req.params.taskId;
      const page = Math.max(parseInt(req.query.page as string) || 1, 1);
      const limit = Math.min(Math.max(parseInt((req.query.per_page || req.query.limit) as string) || 100, 1), 100);
      const result = await ctx.edrClient.listTaskSubTasks(taskId, { page, limit });
      const total = result.total ?? ((page - 1) * limit + result.data.length + (result.data.length === limit ? 1 : 0));
      res.json({
        meta: { ...buildPaginationMeta(req, total, page, limit), count_exact: result.total !== undefined },
        filters: { taskId, page, per_page: limit },
        data: result.data.map(s => h.labelTask(s))
      });
    } catch (error) {
      sendRouteError(res, error, 'Failed to fetch task subtasks');
    }
  });
}
