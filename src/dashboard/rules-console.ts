/**
 * The rules lane's production connections: the console calls through the shared EDRClient with noLogin (no session =
 * ConsoleSessionUnavailableError, the lane waits for the shared login; it never logs in) and the Public API client for
 * RULES_SOURCE=public-api (BITDEFENDER_API_URL / BITDEFENDER_API_KEY, the hostname index's settings).
 *
 * Console calls (read-only; the rule writes createRecords / updateRecords / removeRecords / startScan are never sent):
 *  - DetectionRules.readRecords {page, limit, sort: 'created', dir: 'ASC', filter: [{property: 'status', value: [1, 0]}]}
 *    (as the console's Custom detection rules grid sends it; seen live 2026-12)
 *  - UnifiedIncidents.readRecords {page, limit, filter} with the incident routes' filter array: every status, type EDR (2)
 *  - EdrEvents.readRecordsByIncidentIds {incidentId, page, limit}
 *  - the per-rule link (RULES_INCIDENT_RULE_FILTER, default on): UnifiedIncidents.readRecords with
 *    {property: 'searchFields.values.userDetectionRulesIds', value: [<rule _id>]} added to the incident routes' filter
 *    (every status 1, 2, 4, 3; assignee null; empty alert search; no type filter) — the Incidents grid's
 *    "Detection Rule ID" filter as captured live (the console UI also sends insertDemoIncident: true; the existing
 *    incident reads do not, so neither does this)
 */
import { PublicApiClient, readPublicApiConfig } from '../inventory/public-api-client.js';
import { IncidentHelpers } from '../server/routes/incidents.js';
import type { RulesLaneConsole, RulesPage, RulesPublicApi } from './rules-sync.js';

interface NoLoginClient {
  isAuthenticated(): boolean;
  makeModelRequestNoLogin(service: string, action: string, method: string, data?: unknown): Promise<{ result?: unknown } | undefined | null>;
}

/** {result: {data, total}} → the page; an answer without a data array throws (never an empty page by mistake). */
function page(res: { result?: unknown } | undefined | null): RulesPage {
  const r = res?.result as { data?: unknown; total?: unknown } | undefined;
  if (!r || !Array.isArray(r.data)) throw new Error('the console answered without a data array');
  const total = typeof r.total === 'number' && Number.isFinite(r.total) ? r.total : null;
  return { data: r.data, total };
}

export function rulesLaneConsole(client: NoLoginClient): RulesLaneConsole {
  return {
    hasSession: () => client.isAuthenticated(),
    readDetectionRules: async (p, limit) => page(await client.makeModelRequestNoLogin('CCORE', 'DetectionRules', 'readRecords', {
      page: p, limit, sort: 'created', dir: 'ASC', filter: [{ property: 'status', value: [1, 0] }],
    })),
    readIncidents: async (p, limit) => page(await client.makeModelRequestNoLogin('CCORE', 'UnifiedIncidents', 'readRecords', {
      page: p, limit,
      filter: [
        { property: 'status', value: [...IncidentHelpers.INCIDENT_ALL_STATUSES] },
        { property: 'assignee', value: null },
        { property: 'searchFields.values.alerts', value: '' },
        { property: 'type', value: [2] },
      ],
    })),
    // The per-rule incident filter (RULES_INCIDENT_RULE_FILTER): every status and incident type, value an array of rule ids
    readIncidentsWhere: async (extra, p, limit) => page(await client.makeModelRequestNoLogin('CCORE', 'UnifiedIncidents', 'readRecords', {
      page: p, limit,
      filter: [
        { property: 'status', value: [...IncidentHelpers.INCIDENT_ALL_STATUSES] },
        { property: 'assignee', value: null },
        { property: 'searchFields.values.alerts', value: '' },
        { property: extra.property, value: extra.value },
      ],
    })),
    readIncidentAlerts: async (incidentId, p, limit) => page(await client.makeModelRequestNoLogin('CCORE', 'EdrEvents', 'readRecordsByIncidentIds', { incidentId, page: p, limit })),
  };
}

/** The Public API for RULES_SOURCE=public-api, read from the environment once (the same client for every run). */
export function rulesPublicApiFromEnv(env: NodeJS.ProcessEnv = process.env): () => RulesPublicApi {
  let client: PublicApiClient | null = null;
  return () => {
    const cfg = readPublicApiConfig(env);
    if (!cfg.configured) return { configured: false, message: cfg.message };
    if (!client) client = new PublicApiClient(cfg.config);
    const c = client;
    return { configured: true, getCustomRulesList: (p, perPage) => c.getCustomRulesList(p, perPage) };
  };
}
