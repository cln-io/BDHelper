/**
 * The service layer the dashboard routes and the MCP tools share (docs/services.md). registerDashboard
 * creates one instance of each and hands it to its routers and on DashboardHandle.services, so rate limits
 * and caches are shared between both entry points.
 */
import type { FileRequestService } from './file-requests.js';
import type { QuarantineAccess } from './quarantine.js';
import type { ActivityService } from './activity.js';
import type { TagService } from './tags.js';
import type { RulesService } from './rules.js';
import type { ConsoleTasksService } from './console-tasks.js';

export interface DashboardServices {
  requests: FileRequestService;
  /** null without the Quarantine tab. */
  quarantine: QuarantineAccess | null;
  /** null while the console activity lane is off (ACTIVITY_SYNC_INTERVAL_SEC=0). */
  activity: ActivityService | null;
  /** null without the bulk tag editor. */
  tags: TagService | null;
  /** null while the rules lane is off (RULES_SYNC_INTERVAL_SEC=0) or without the Rules page. */
  rules: RulesService | null;
  /** The console's Tasks list (live, cached briefly); null without the console wiring (DashboardOptions.tasks). */
  tasks: ConsoleTasksService | null;
}

export * from './actor.js';
export type { FileRequestService } from './file-requests.js';
export type { QuarantineAccess } from './quarantine.js';
export type { ActivityService } from './activity.js';
export type { TagService } from './tags.js';
export type { RulesService } from './rules.js';
