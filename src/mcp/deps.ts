/**
 * What the MCP tools get from the server (wired in src/server/app.ts; fakes in tests). Every source is optional:
 * a tool whose source is missing answers `{error: 'unavailable'}` instead of failing.
 */
import type { StatusSources } from '../dashboard/status.js';
import type { InventoryStore } from '../inventory/store.js';
import type { PresenceLookup } from '../inventory/presence.js';
import type { IncidentHelpers } from '../server/routes/incidents.js';
import type { McpConfig } from './config.js';
import type { QuarantineAccess } from '../services/quarantine.js';
import type { RulesService } from '../services/rules.js';
import type { ActivityService } from '../services/activity.js';
import type { ProposePort } from '../actions/service.js';
import type { ConsoleTasksService } from '../services/console-tasks.js';

/** Whether console calls can be made now (never triggers a login: the boot gate / login block decide). */
export interface ConsoleGate {
  configured: () => boolean;
  isAuthenticated: () => boolean;
  loginBlock: () => { reason: string } | null;
  /** Boot login still running (true) or failed / skipped (an error text). */
  bootLogin?: () => { ok: boolean; pending?: boolean; error: string | null } | null;
}

export type IncidentPort = Pick<IncidentHelpers,
  'getIncidents' | 'findIncident' | 'getIncidentAlerts' | 'getIncidentNodes' | 'getIncidentResponseActions' | 'getIncidentNotes'
  | 'getIncidentStatusMap' | 'incidentKind' | 'parseIncidentStatuses' | 'parseIncidentTypes' | 'buildIncidentFilterArray' | 'buildIncidentFieldSearch'
  | 'readIncidents' | 'findIncidentEntities' | 'searchIncidentEntities' | 'resolveIncidentAssignee' | 'getAssigneeFilterUsers' | 'getAssignableUsers'>;

/**
 * The console calls of the hunting tools (search_events and the Live Search tools): CCORE/model over the held
 * console session (never a login; refused once the tool call timed out), and the session user's company.
 */
export interface HuntingPort {
  call: (action: string, method: string, data: Record<string, unknown>) => Promise<{ result?: unknown }>;
  /** getUserInfo result.company: the companyId every hunting request carries, and its name (Live Search targetFilters). */
  company: () => Promise<{ id: string; name: string | null }>;
}

/** Runs of run_live_query per user in a sliding window (src/mcp/tools/live-search.ts). */
export interface LiveRunGate {
  /** Counts one run for `key` when allowed: 0; over the limit: seconds until the oldest run leaves the window (nothing counted). */
  take: (key: string) => number;
  /** Gives back the last run counted for `key` (the run was definitely not sent). */
  release: (key: string) => void;
}

/** Live Search runs as kept in the audit table (DashboardStore): who owns a run, and runs per user (restarts, instances). */
export interface LiveRunStore {
  owner: (smartViewId: string) => Promise<{ username: string | null; uid: string | null } | null>;
  requestedSince: (sinceIso: string) => Promise<Array<{ username: string | null; uid: string | null }>>;
}

/** The quarantine service's read side (src/services/quarantine.ts), called with mcpActor(user). */
export type QuarantinePort = Pick<QuarantineAccess, 'list'>;

export interface McpDeps {
  config: McpConfig;
  /** Audit trail (DashboardStore.addEvent). */
  audit?: (subjectId: string, type: 'mcp_tool_call' | 'mcp_live_search', actor: string, detail: Record<string, unknown>) => Promise<void>;
  /** The Status page's sources (session probe NOT used: get_status reads the client's local state only). */
  status?: StatusSources;
  inventory?: {
    store: InventoryStore;
    presence?: PresenceLookup;
    status?: () => Promise<{ stale?: boolean; lastSyncAt?: string | null }>;
  };
  incidents?: { port: IncidentPort; console: ConsoleGate };
  /** search_events and the Live Search tools (the latter only with MCP_LIVE_SEARCH_ENABLED=true). */
  hunting?: { port: HuntingPort; console: ConsoleGate };
  /** The per-user Live Search run limit (MCP_LIVE_SEARCH_MAX_RUNS per 10 minutes); registerMcp creates it. */
  liveRuns?: LiveRunGate;
  /** Run ownership and the persisted run count (the audit table); Live Search refuses to run or read without it. */
  liveRunStore?: LiveRunStore;
  /** The Quarantine tab's service (null / absent without the tab). */
  quarantine?: QuarantinePort | null;
  /** The Rules page's service (custom detection rules from rules.db; null / absent when the rules lane is off). */
  /** The Console activity page's service (activity.db only; null / absent when the activity lane is off): list_activity, get_host's consoleActivity. */
  activity?: Pick<ActivityService, 'timeline' | 'zone'> | null;
  rules?: (Pick<RulesService, 'list' | 'get' | 'resolveName'> & Partial<Pick<RulesService, 'forIncident'>>) | null;
  /**
   * Write-back proposals (MCP_WRITE_ACTIONS_ENABLED=true): PROPOSE only. Approving and executing exist on the
   * dashboard alone (src/dashboard/actions-routes.ts); nothing reachable from /mcp can approve.
   */
  actions?: ProposePort | null;
  /**
   * list_tasks: the console's Tasks list through the dashboard's shared service (src/services/console-tasks.ts: one
   * cache with the Console tasks page; its console call never logs in). Absent = the tool answers unavailable.
   */
  tasks?: { service: Pick<ConsoleTasksService, 'list' | 'subTasks' | 'findTask'>; console: ConsoleGate } | null;
  /**
   * Fresh console read of one host for remove_isolation (propose_response_action): the Network grid's
   * ProtectedEntitiesEPS.readRecordsNirvana {page: 1, limit: 100, viewType: 10, nodeId: <company id>, additionalFilters:
   * {depth: 1}, filter: [{property: 'name', value}], paginationType: 0} (captured 2026-12-10) over the held session (no
   * login): the rows and the total as answered.
   */
  hostRows?: { byName: (name: string) => Promise<{ data: unknown[]; total: number }> } | null;
}
