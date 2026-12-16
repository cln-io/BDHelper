/**
 * Incident routes (UnifiedIncidents.* on CCORE/model, HAR-validated), type-aware detail
 * routes (XDR type 1 vs EDR type 2), device incidents and the two retired routes (410).
 */
import type { ServerContext } from '../context.js';
import type { IncidentFilter, IncidentNote, IncidentRecord, ResponseAction, XDRRisksSummary } from '../../types/index.js';
import { HttpError, isRpcError } from '../route-errors.js';
import { parsePaging, queryList, buildPaginationMeta, route } from '../http.js';
import { isMongoId } from '../device-resolver.js';

export class IncidentHelpers {
  constructor(private readonly ctx: ServerContext) {}

  /** Status order the console sends for "all" (F #145, D #159) */
  static readonly INCIDENT_ALL_STATUSES = [1, 2, 4, 3];

  /** Sentinel ids listed by getAvailableUsersForAssigneeFilter (F #127); "assigned_to_you" view uses ...003 */
  static readonly ASSIGNEE_UNASSIGNED = '000000000000000000000001';

  static readonly ASSIGNEE_ME = '000000000000000000000003';

  /** XdrResponseActions.getResponseActions payload (A15-48 #137) */
  static readonly XDR_ACTION_COLUMNS = ['groupType', 'type', 'objectName', 'targetName', 'details', 'status', 'user_inline_actions'];

  static readonly XDR_ACTION_DEFAULT_STATUSES = [1, 5, 7];

  /** incident _id → type (1 XDR / 2 EDR) and number → _id, filled from every readRecords page */
  incidentTypeCache = new Map<string, number>();

  incidentNumberCache = new Map<number, string>();

  /**
   * Status name → GravityZone status number.
   * 1=open and 2=investigating are HAR-verified (D #173 "open+investigating" sends [1,2]).
   * 3=closed / 4=false_positive are UNVERIFIED: F #149-155 counts (3→140, 4→1312) suggest
   * they may be the other way round. Override without a rebuild, e.g.
   * INCIDENT_STATUS_MAP='{"closed":4,"false_positive":3}'.
   */
  getIncidentStatusMap(): Record<string, number> {
    const map: Record<string, number> = { open: 1, investigating: 2, closed: 3, false_positive: 4 };
    const raw = process.env.INCIDENT_STATUS_MAP;
    if (raw) {
      try {
        const override = JSON.parse(raw);
        for (const [name, value] of Object.entries(override || {})) {
          if (Number.isInteger(value)) map[name.toLowerCase()] = value as number;
        }
      } catch (error) {
        console.warn('Ignoring invalid INCIDENT_STATUS_MAP (expected JSON object):', error);
      }
    }
    return map;
  }

  /** "open,closed" → [1,3]; "all" → [1,2,4,3]; unknown names → HttpError 400 */
  parseIncidentStatuses(status: string | undefined, defaultStatus: string): number[] {
    const names = (status || defaultStatus).split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    if (names.includes('all')) return [...IncidentHelpers.INCIDENT_ALL_STATUSES];
    const map = this.getIncidentStatusMap();
    const unknown = names.filter(n => map[n] === undefined);
    if (unknown.length > 0 || names.length === 0) {
      throw new HttpError(400, `Unknown incident status: ${unknown.join(', ') || '(empty)'}`, {
        allowed: [...Object.keys(map), 'all']
      });
    }
    return [...new Set(names.map(n => map[n]))];
  }

  /** xdr → [1], edr → [2], all/undefined → [1,2] (HAR type filter, L #136) */
  parseIncidentTypes(type: string | undefined): number[] {
    const value = (type || 'all').trim().toLowerCase();
    if (value === 'all') return [1, 2];
    if (value === 'xdr' || value === '1') return [1];
    if (value === 'edr' || value === '2') return [2];
    throw new HttpError(400, `Unknown incident type: ${type}`, { allowed: ['xdr', 'edr', 'all'] });
  }

  /** me | unassigned | <24-hex user id> → assignee filter value. Only `null` is HAR-observed on the wire. */
  async resolveIncidentAssignee(assignee: string | undefined): Promise<string | null> {
    if (!assignee) return null;
    const value = assignee.trim();
    const lower = value.toLowerCase();
    if (lower === 'unassigned') return IncidentHelpers.ASSIGNEE_UNASSIGNED;
    if (lower === 'me') {
      const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'getAvailableUsersForAssigneeFilter', {});
      const users: Array<{ _id: string; company?: unknown }> = Array.isArray(response?.result) ? response.result : [];
      // The current user is listed under the "me" sentinel id (with a company), as in the "assigned_to_you" view.
      const me = users.find(u => u._id === IncidentHelpers.ASSIGNEE_ME);
      return me ? me._id : IncidentHelpers.ASSIGNEE_ME;
    }
    if (isMongoId(value)) return value;
    throw new HttpError(400, `Invalid assignee "${assignee}"`, { allowed: ['me', 'unassigned', '<24-hex user id>'] });
  }

  /**
   * The console users of the Incidents grid's assignee filter: UnifiedIncidents.getAvailableUsersForAssigneeFilter {}
   * (HAR-captured: an array of {_id, name, company?}; placeholder ids 000…001 Unassigned, 000…002 "User outside my
   * company", 000…003 the session's own user, then the users with their 24-hex ids, which are the ids readRecords
   * rows carry in assignedUser.id). Rows without a string _id and name are dropped.
   */
  async getAssigneeFilterUsers(): Promise<Array<{ id: string; name: string; companyId: string | null }>> {
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'getAvailableUsersForAssigneeFilter', {});
    if (!Array.isArray(response?.result)) {
      // Not the captured shape: say so instead of answering "no such user"
      const msg = `UnifiedIncidents.getAvailableUsersForAssigneeFilter answered ${response?.result === undefined ? 'no result' : typeof response.result}, not the user list`;
      console.error(`[incidents] ${msg}`);
      throw new Error(msg);
    }
    const out: Array<{ id: string; name: string; companyId: string | null }> = [];
    for (const r of response.result as unknown[]) {
      const o = r && typeof r === 'object' ? r as { _id?: unknown; name?: unknown; company?: { id?: unknown } } : {};
      if (typeof o._id === 'string' && typeof o.name === 'string') {
        out.push({ id: o._id, name: o.name, companyId: o.company && typeof o.company.id === 'string' ? o.company.id : null });
      }
    }
    return out;
  }

  /**
   * The console's own assign list (the Assign dropdown): UnifiedIncidents.getAvailableUsersForAssigningIncident {}
   * (captured live 2026-12-10: a bare array of {_id: <24-hex>, profile: {fullName}, company: {id, name}}; the session's
   * own account first WITH its real id, service accounts included). The authoritative list for assigning. Rows without
   * a 24-hex _id and a full name are dropped.
   */
  async getAssignableUsers(): Promise<Array<{ id: string; name: string; companyId: string | null }>> {
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'getAvailableUsersForAssigningIncident', {});
    if (!Array.isArray(response?.result)) {
      const msg = `UnifiedIncidents.getAvailableUsersForAssigningIncident answered ${response?.result === undefined ? 'no result' : typeof response.result}, not the user list`;
      console.error(`[incidents] ${msg}`);
      throw new Error(msg);
    }
    const out: Array<{ id: string; name: string; companyId: string | null }> = [];
    for (const r of response.result as unknown[]) {
      const o = r && typeof r === 'object' ? r as { _id?: unknown; profile?: { fullName?: unknown }; company?: { id?: unknown } } : {};
      const name = o.profile && typeof o.profile === 'object' ? o.profile.fullName : undefined;
      if (typeof o._id === 'string' && /^[0-9a-f]{24}$/i.test(o._id) && typeof name === 'string' && name.trim()) {
        out.push({ id: o._id.toLowerCase(), name, companyId: o.company && typeof o.company.id === 'string' ? o.company.id : null });
      }
    }
    return out;
  }

  /** Host / IP → entities filter values, the way the console does it (L #146 → #147) */
  async resolveIncidentEntities(host: string): Promise<Array<{ label: string; type: number }>> {
    const matches = await this.findIncidentEntities(host, [host]);
    // No incident entity carries this label: the filter then simply matches nothing.
    return matches.length > 0 ? matches : [{ label: host.toLowerCase(), type: 1 }];
  }

  /**
   * getIncidentsEntities with `search` as searchString: the entities whose label equals one of `labels`
   * (case-insensitive; e.g. a host's name, FQDN and IP). Empty = no incident lists such an entity.
   */
  async findIncidentEntities(search: string, labels: string[]): Promise<Array<{ label: string; type: number }>> {
    const entities = await this.searchIncidentEntities(search);
    const wanted = new Set(labels.map(l => l.toLowerCase()).filter(Boolean));
    return entities.filter(e => wanted.has(e.label.toLowerCase()));
  }

  /**
   * Every incident entity the console suggests for `search` (the Entities filter's type-ahead, L #146: up to 100
   * {label, type}; type = the console's node type, e.g. 1 endpoint, 103 IP, 104 domain).
   */
  async searchIncidentEntities(search: string): Promise<Array<{ label: string; type: number }>> {
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'getIncidentsEntities', {
      page: 1,
      limit: 100,
      searchString: search,
      filters: []
    });
    const entities: Array<{ label?: unknown; type?: unknown }> = Array.isArray(response?.result) ? response.result : [];
    return entities
      .filter(e => typeof e?.label === 'string' && e.label !== '')
      .map(e => ({ label: e.label as string, type: e.type as number }));
  }

  /**
   * UnifiedIncidents.readRecords filter array, in the order the console sends it
   * (F #145): status, assignee, searchFields.values.alerts, type. With an entities
   * filter the console drops `type` (L #147); we only add it back when asked for.
   */
  buildIncidentFilterArray(opts: {
    statuses: number[];
    assignee?: string | null;
    search?: string;
    types?: number[];
    entities?: Array<{ label: string; type: number }>;
  }): Array<{ property: string; value: unknown }> {
    const filter: Array<{ property: string; value: unknown }> = [
      { property: 'status', value: opts.statuses },
      { property: 'assignee', value: opts.assignee ?? null },
      { property: 'searchFields.values.alerts', value: opts.search ?? '' }
    ];
    if (opts.entities) filter.push({ property: 'entities', value: opts.entities });
    if (opts.types) filter.push({ property: 'type', value: opts.types });
    return filter;
  }

  /**
   * The Incidents grid's "Parameter" search (drop-down set to IP, MD5, SHA256, Node name, ...) as the console sends it,
   * verified live for IP (2026-12-09): status, assignee, the chosen field with the text as a plain STRING (it replaces
   * the alert-name search: no `searchFields.values.alerts` beside it), insertDemoIncident: true; no type.
   * Without `field`: the same request with no search at all (the count the field search is compared with).
   */
  buildIncidentFieldSearch(opts: { statuses: number[]; field?: string; value?: string }): Array<{ property: string; value: unknown }> {
    return [
      { property: 'status', value: opts.statuses },
      { property: 'assignee', value: null },
      ...(opts.field ? [{ property: `searchFields.values.${opts.field}`, value: opts.value ?? '' }] : []),
      { property: 'insertDemoIncident', value: true },
    ];
  }

  rememberIncidents(records: IncidentRecord[]): void {
    if (this.incidentTypeCache.size > 10000) this.incidentTypeCache.clear();
    if (this.incidentNumberCache.size > 10000) this.incidentNumberCache.clear();
    for (const r of records) {
      if (r?._id && typeof r.type === 'number') this.incidentTypeCache.set(r._id, r.type);
      if (r?._id && typeof r.number === 'number') this.incidentNumberCache.set(r.number, r._id);
    }
  }

  /** UnifiedIncidents.readRecords {page, limit, filter[]} → {data, total} */
  async readIncidents(page: number, limit: number, filter: Array<{ property: string; value: unknown }>): Promise<{ data: IncidentRecord[]; total: number }> {
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'UnifiedIncidents', 'readRecords', { page, limit, filter });
    const result = response?.result;
    const data: IncidentRecord[] = Array.isArray(result?.data) ? result.data : [];
    this.rememberIncidents(data);
    return { data, total: Number(result?.total) || 0 };
  }

  async getIncidents(filters: IncidentFilter): Promise<{ data: IncidentRecord[]; total: number; applied: Record<string, unknown> }> {
    const statuses = this.parseIncidentStatuses(filters.status, 'open');
    const types = filters.type || !filters.host ? this.parseIncidentTypes(filters.type) : undefined;
    const assignee = await this.resolveIncidentAssignee(filters.assignee);
    const entities = filters.host ? await this.resolveIncidentEntities(filters.host) : undefined;
    const filter = this.buildIncidentFilterArray({ statuses, assignee, search: filters.search, types, entities });
    const { data, total } = await this.readIncidents(filters.page || 1, filters.limit || 30, filter);
    return { data, total, applied: { statuses, types, assignee, entities } };
  }

  /**
   * Page through all incidents (100 per page, ~1 MB per page) until `match` hits.
   * Cost: up to INCIDENT_SCAN_MAX_PAGES readRecords calls (default 20 → newest 2,000 incidents).
   * The HARs show no _id filter for readRecords, so this is the only way to fetch one by _id.
   */
  async scanIncidents(match: (r: IncidentRecord) => boolean): Promise<IncidentRecord | null> {
    const maxPages = parseInt(process.env.INCIDENT_SCAN_MAX_PAGES || '') || 20;
    const filter = this.buildIncidentFilterArray({ statuses: [...IncidentHelpers.INCIDENT_ALL_STATUSES], types: [1, 2] });
    for (let page = 1; page <= maxPages; page++) {
      const { data, total } = await this.readIncidents(page, 100, filter);
      const hit = data.find(match);
      if (hit) return hit;
      if (data.length === 0 || page * 100 >= total) break;
    }
    return null;
  }

  /**
   * Incident by _id (24 hex) or console number.
   * - number: readRecords with {property:"number", value:N} (filter shape NOT seen in any HAR;
   *   the result is checked, and a scan is used if the server ignored the filter).
   * - _id: scan (see scanIncidents for the cost).
   */
  async findIncident(ref: string): Promise<IncidentRecord | null> {
    const value = ref.trim();
    if (/^\d+$/.test(value)) {
      const number = parseInt(value, 10);
      const filter = this.buildIncidentFilterArray({ statuses: [...IncidentHelpers.INCIDENT_ALL_STATUSES], types: [1, 2] });
      filter.push({ property: 'number', value: number });
      let data: IncidentRecord[] = [];
      try {
        data = (await this.readIncidents(1, 100, filter)).data;
      } catch (error) {
        if (!isRpcError(error)) throw error; // server rejected the unverified filter: scan instead
      }
      return data.find(r => r.number === number) || (await this.scanIncidents(r => r.number === number));
    }
    if (isMongoId(value)) {
      return this.scanIncidents(r => r._id === value);
    }
    throw new HttpError(400, `Invalid incident id "${ref}" (expected a 24-hex _id or the incident number)`);
  }

  /**
   * Incident ref → {_id, type}. Uses the ?type= hint or the cache (filled by GET /api/incidents)
   * before falling back to findIncident.
   */
  async resolveIncidentRef(ref: string, typeHint?: string): Promise<{ id: string; type: number; number?: number }> {
    const value = ref.trim();
    const hinted = typeHint ? this.parseIncidentTypes(typeHint) : undefined;
    if (isMongoId(value)) {
      if (hinted && hinted.length === 1) return { id: value, type: hinted[0] };
      const cached = this.incidentTypeCache.get(value);
      if (cached) return { id: value, type: cached };
    } else if (/^\d+$/.test(value)) {
      const cachedId = this.incidentNumberCache.get(parseInt(value, 10));
      const cachedType = cachedId ? this.incidentTypeCache.get(cachedId) : undefined;
      if (cachedId && cachedType) return { id: cachedId, type: cachedType, number: parseInt(value, 10) };
    }
    const incident = await this.findIncident(value);
    if (!incident) throw new HttpError(404, `Incident ${ref} not found`);
    return { id: incident._id, type: incident.type, number: incident.number };
  }

  incidentKind(type: number): 'xdr' | 'edr' | 'unknown' {
    return type === 1 ? 'xdr' : type === 2 ? 'edr' : 'unknown';
  }

  /** type 1: XdrAlerts.getAlertsForIncident → {alerts, groups} (A15-48 #130); type 2: EdrEvents.readRecordsByIncidentIds → {total, data} (D #197/#217) */
  async getIncidentAlerts(id: string, type: number, page: number, limit: number, eventType?: number): Promise<{ data: unknown[]; total: number; extra: Record<string, unknown> }> {
    if (type === 2) {
      const data: Record<string, unknown> = { incidentId: id, page, limit };
      if (eventType !== undefined) data.filter = [{ property: 'type', value: eventType }];
      const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'EdrEvents', 'readRecordsByIncidentIds', data);
      const result = response?.result;
      return { data: Array.isArray(result?.data) ? result.data : [], total: Number(result?.total) || 0, extra: {} };
    }
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'XdrAlerts', 'getAlertsForIncident', { incidentId: id });
    const result = response?.result || {};
    const alerts = Array.isArray(result.alerts) ? result.alerts : [];
    return { data: alerts, total: alerts.length, extra: { groups: result.groups || [] } };
  }

  /** type 1: XdrNodes.getNodesForIncident → {nodes, groups, transitions} (A15-48 #131); type 2: EdrNodes.getNodesForIncident → {data} (D #179) */
  async getIncidentNodes(id: string, type: number): Promise<{ data: unknown[]; extra: Record<string, unknown> }> {
    if (type === 2) {
      const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'EdrNodes', 'getNodesForIncident', { incidentId: id });
      const result = response?.result || {};
      return { data: Array.isArray(result.data) ? result.data : [], extra: {} };
    }
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'XdrNodes', 'getNodesForIncident', { incidentId: id });
    const result = response?.result || {};
    return {
      data: Array.isArray(result.nodes) ? result.nodes : [],
      extra: { groups: result.groups || [], transitions: result.transitions || [] }
    };
  }

  /**
   * The analyst notes of an incident, read-only. type 1: XdrNotes.readNotes, type 2: EdrNotes.readNotes, both
   * {incidentId} → an array of {_id, text, incidentId, user: {_id, name, company}, created, lastUpdated}.
   * Source: the CCORE model description (describe/model/api: readNotes, len 1, param incidentId) and the console's
   * incident Notes panel (edr.js readEdrIncidentNotes / xdr.js readXdrIncidentNotes → callRPCPromise(model.*Notes.readNotes,
   * {incidentId}); webcomponents main.js NotesListBaseDataProvider.buildDataForView maps the array). Verified live
   * (2026-12-09) for XdrNotes: the organization incident's Analyst notes panel sent {incidentId: <24-hex _id>} (no
   * isGzDemo flag) and got {result: [...]} (a plain list, empty there). EdrNotes not observed; same console code path.
   * An answer that is not an array (or {data: [...]}) is an error, not "no notes".
   */
  async getIncidentNotes(id: string, type: number): Promise<IncidentNote[]> {
    if (type !== 1 && type !== 2) throw new Error(`notes are unknown for incident type ${type}`);
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', type === 2 ? 'EdrNotes' : 'XdrNotes', 'readNotes', { incidentId: id });
    const result = response?.result;
    const list = Array.isArray(result) ? result : Array.isArray(result?.data) ? result.data : null;
    if (!list) throw new Error('the console answered readNotes without a list of notes');
    return list.filter((n: unknown) => n && typeof n === 'object').map((n: Record<string, any>) => ({
      id: typeof n._id === 'string' ? n._id : null,
      text: typeof n.text === 'string' ? n.text : '',
      author: typeof n.user?.name === 'string' ? n.user.name : null,
      created: typeof n.created === 'string' ? n.created : null,
      updated: typeof n.lastUpdated === 'string' ? n.lastUpdated : null,
    }));
  }

  /** XdrRisks.getXdrRisksSummary {incidentId} → {rootCause, riskManagement, cloudSecurity} (A15-48 #136) */
  async getXDRRisksSummary(id: string): Promise<XDRRisksSummary> {
    const response = await this.ctx.edrClient.makeModelRequest('CCORE', 'XdrRisks', 'getXdrRisksSummary', { incidentId: id });
    return response?.result;
  }

  /**
   * type 1: XdrResponseActions.getResponseActions {incidentId,page,limit,columns,filters} (A15-48 #137)
   * type 2: EdrResponseActions.readRecords {page,limit,sort:null,dir:null,filter,incidentId} (D #185-#215)
   */
  async getIncidentResponseActions(id: string, type: number, page: number, limit: number, statuses?: number[]): Promise<{ data: ResponseAction[]; total: number }> {
    let response;
    if (type === 2) {
      response = await this.ctx.edrClient.makeModelRequest('CCORE', 'EdrResponseActions', 'readRecords', {
        page,
        limit,
        sort: null,
        dir: null,
        filter: statuses ? [{ property: 'status', value: statuses }] : [],
        incidentId: id
      });
    } else {
      response = await this.ctx.edrClient.makeModelRequest('CCORE', 'XdrResponseActions', 'getResponseActions', {
        incidentId: id,
        page,
        limit,
        columns: IncidentHelpers.XDR_ACTION_COLUMNS,
        filters: [{ property: 'status', value: statuses || IncidentHelpers.XDR_ACTION_DEFAULT_STATUSES }]
      });
    }
    const result = response?.result;
    return { data: Array.isArray(result?.data) ? result.data : [], total: Number(result?.total) || 0 };
  }
}

export function registerIncidentRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new IncidentHelpers(ctx);

  /**
   * @swagger
   * /api/devices/{id}/incidents:
   *   get:
   *     summary: Incidents involving a device
   *     description: |
   *       Resolves the device, looks up its incident entity label with UnifiedIncidents.getIncidentsEntities,
   *       then runs one UnifiedIncidents.readRecords with the server-side
   *       `{property:"entities", value:[{label, type}]}` filter (as the console search does).
   *       The device reference may be a unique name prefix. `meta.count` is GravityZone's total.
   *     tags:
   *       - Devices
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Hostname, endpoint ID or protected entity ID
   *       - in: query
   *         name: status
   *         schema:
   *           type: string
   *           default: all
   *         description: Same values as GET /api/incidents (default here is `all`)
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, all, '1', '2']
   *         description: No type filter is sent when omitted
   *       - in: query
   *         name: page
   *         schema:
   *           type: integer
   *           default: 1
   *       - in: query
   *         name: per_page
   *         schema:
   *           type: integer
   *           default: 30
   *           maximum: 100
   *     responses:
   *       200:
   *         description: "Paginated envelope {meta, filters: {page, per_page, status, type, entities}, device (ResolvedDevice), data}; data items are UnifiedIncidents rows"
   *       400:
   *         description: "Unknown status or type: {error, allowed}"
   *       404:
   *         description: Device not found (`candidates` when several prefix matches)
   *       409:
   *         description: More than one device with exactly this name (`candidates`)
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/devices/:id/incidents', route('Failed to fetch device incidents', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req);
    const statuses = h.parseIncidentStatuses(req.query.status as string | undefined, 'all');
    const types = req.query.type ? h.parseIncidentTypes(req.query.type as string) : undefined;
    const device = await ctx.resolveDevice(String(req.params.id));
    const entities = await h.resolveIncidentEntities(device.name);
    const filter = h.buildIncidentFilterArray({ statuses, types, entities });
    const { data, total } = await h.readIncidents(page, limit, filter);
    res.json({
      meta: buildPaginationMeta(req, total, page, limit),
      filters: { page, per_page: limit, status: req.query.status || 'all', type: req.query.type || 'all', entities },
      device,
      data
    });
  }));

  /**
   * @swagger
   * /api/incidents:
   *   get:
   *     summary: List security incidents
   *     description: |
   *       UnifiedIncidents.readRecords with the console's filter array
   *       (status, assignee, searchFields.values.alerts, type | entities).
   *       Each row carries both `_id` (backend id, used by the detail routes) and `number`
   *       (shown to analysts).
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: query
   *         name: page
   *         schema:
   *           type: integer
   *           default: 1
   *       - in: query
   *         name: per_page
   *         schema:
   *           type: integer
   *           default: 30
   *           maximum: 100
   *       - in: query
   *         name: status
   *         schema:
   *           type: string
   *           default: open
   *         description: |
   *           Comma list of `open` (1), `investigating` (2), `closed` (3), `false_positive` (4), or `all` ([1,2,4,3]).
   *           1 and 2 are HAR-verified. 3/4 are unverified and may be swapped: override with the
   *           INCIDENT_STATUS_MAP env var, e.g. `{"closed":4,"false_positive":3}`. Unknown names → 400.
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, all, '1', '2']
   *           default: all
   *         description: xdr (or 1) = type 1 (organization), edr (or 2) = type 2 (endpoint). With `host` and no `type`, no type filter is sent.
   *       - in: query
   *         name: assignee
   *         schema:
   *           type: string
   *         description: "`me`, `unassigned` or a 24-hex user id (ids from getAvailableUsersForAssigneeFilter)"
   *       - in: query
   *         name: host
   *         schema:
   *           type: string
   *         description: |
   *           Hostname or IP; resolved with getIncidentsEntities and sent as an `entities` filter.
   *           The console then drops the `type` filter (L #147); `host` + explicit `type` sends both (unverified).
   *       - in: query
   *         name: search
   *         schema:
   *           type: string
   *         description: searchFields.values.alerts (alert text)
   *     responses:
   *       200:
   *         description: "Paginated envelope {meta, filters, data}"
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/IncidentList'
   *       400:
   *         description: "Unknown status, type or assignee: {error, allowed}"
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents', route('Failed to fetch incidents', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req);
    const filters: IncidentFilter = {
      page,
      limit,
      status: (req.query.status as string) || 'open',
      type: req.query.type as string | undefined,
      assignee: req.query.assignee as string | undefined,
      host: (req.query.host as string | undefined)?.trim() || undefined,
      search: req.query.search as string | undefined
    };
    const result = await h.getIncidents(filters);
    res.json({
      meta: buildPaginationMeta(req, result.total, page, limit),
      filters: {
        page,
        per_page: limit,
        status: filters.status,
        type: filters.type || 'all',
        assignee: filters.assignee ?? null,
        host: filters.host ?? null,
        search: filters.search ?? null,
        applied: result.applied
      },
      data: result.data
    });
  }));

  /**
   * @swagger
   * /api/incidents/{id}:
   *   get:
   *     summary: Get one incident
   *     description: |
   *       Returns the full UnifiedIncidents.readRecords row (_id, number, status, priority, score, type,
   *       created, lastUpdated, assignedUser, company, alerts, entities, mitreTags, specifics).
   *       GravityZone has no get-by-id RPC and no HAR shows an `_id` filter, so:
   *       - numeric `id` → readRecords with a `number` filter (checked on our side), else a scan;
   *       - 24-hex `id` → scan of readRecords pages, 100 per page (~1 MB each), newest first,
   *         at most INCIDENT_SCAN_MAX_PAGES pages (default 20). Old incidents can take many calls.
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Incident _id or number
   *     responses:
   *       200:
   *         description: "{incident, timestamp}"
   *       400:
   *         description: Invalid id (neither a number nor a 24-hex _id)
   *       404:
   *         description: Incident not found (within the scanned pages)
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents/:id', route('Failed to fetch incident details', async (req, res) => {
    await ctx.ensureAuthenticated();
    const incident = await h.findIncident(String(req.params.id));
    if (!incident) {
      return res.status(404).json({
        error: `Incident ${req.params.id} not found`,
        timestamp: new Date().toISOString()
      });
    }
    res.json({
      incident,
      timestamp: new Date().toISOString()
    });
  }));

  /**
   * @swagger
   * /api/incidents/{id}/alerts:
   *   get:
   *     summary: Alerts / events of an incident
   *     description: |
   *       XDR (type 1): XdrAlerts.getAlertsForIncident → `data` = alerts, plus `groups`.
   *       EDR (type 2): EdrEvents.readRecordsByIncidentIds (paged; optional `eventType`, e.g. 184 / 185).
   *       The incident type comes from `?type=`, from an earlier listing, or from a lookup (see GET /api/incidents/{id}).
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Incident _id or number
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, '1', '2', all]
   *         description: Incident type hint (xdr/edr skip the lookup for a 24-hex id; all is ignored; anything else is 400)
   *       - in: query
   *         name: eventType
   *         schema:
   *           type: integer
   *         description: EDR only, EdrEvents type filter (must be an integer)
   *       - in: query
   *         name: page
   *         schema:
   *           type: integer
   *           default: 1
   *       - in: query
   *         name: per_page
   *         schema:
   *           type: integer
   *           default: 100
   *           maximum: 100
   *     responses:
   *       200:
   *         description: "{meta, filters: {page, per_page, eventType}, incident: {_id, number, type, kind: xdr | edr | unknown}, data, groups? (XDR)}. XDR returns all alerts in one page."
   *       400:
   *         description: eventType not an integer, unknown type hint or invalid id
   *       404:
   *         description: Incident not found
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents/:id/alerts', route('Failed to fetch incident alerts', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req, 100);
    const eventType = req.query.eventType !== undefined ? parseInt(req.query.eventType as string) : undefined;
    if (eventType !== undefined && Number.isNaN(eventType)) {
      return res.status(400).json({ error: 'eventType must be an integer', timestamp: new Date().toISOString() });
    }
    const incident = await h.resolveIncidentRef(String(req.params.id), req.query.type as string | undefined);
    const { data, total, extra } = await h.getIncidentAlerts(incident.id, incident.type, page, limit, eventType);
    res.json({
      meta: buildPaginationMeta(req, total, incident.type === 2 ? page : 1, incident.type === 2 ? limit : Math.max(total, 1)),
      filters: { page, per_page: limit, eventType: eventType ?? null },
      incident: { _id: incident.id, number: incident.number ?? null, type: incident.type, kind: h.incidentKind(incident.type) },
      data,
      ...extra
    });
  }));

  /**
   * @swagger
   * /api/incidents/{id}/nodes:
   *   get:
   *     summary: Graph nodes of an incident
   *     description: |
   *       XDR (type 1): XdrNodes.getNodesForIncident → `data` = nodes, plus `groups` and `transitions`.
   *       EDR (type 2): EdrNodes.getNodesForIncident → `data` = process-tree nodes.
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Incident _id or number
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, '1', '2', all]
   *         description: Incident type hint (xdr/edr skip the lookup for a 24-hex id; all is ignored; anything else is 400)
   *     responses:
   *       200:
   *         description: "{meta (one page), filters: {}, incident: {_id, number, type, kind: xdr | edr | unknown}, data, groups? and transitions? (XDR)}"
   *       400:
   *         description: Unknown type hint or invalid id
   *       404:
   *         description: Incident not found
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents/:id/nodes', route('Failed to fetch incident nodes', async (req, res) => {
    await ctx.ensureAuthenticated();
    const incident = await h.resolveIncidentRef(String(req.params.id), req.query.type as string | undefined);
    const { data, extra } = await h.getIncidentNodes(incident.id, incident.type);
    res.json({
      meta: buildPaginationMeta(req, data.length, 1, Math.max(data.length, 1)),
      filters: {},
      incident: { _id: incident.id, number: incident.number ?? null, type: incident.type, kind: h.incidentKind(incident.type) },
      data,
      ...extra
    });
  }));

  /**
   * @swagger
   * /api/incidents/{id}/risks:
   *   get:
   *     summary: XDR risk summary of an incident
   *     description: XdrRisks.getXdrRisksSummary {incidentId} → {rootCause, riskManagement, cloudSecurity}. XDR (type 1) incidents only.
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Incident _id or number
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, '1', '2', all]
   *         description: Incident type hint (xdr/edr skip the lookup for a 24-hex id; all is ignored; anything else is 400)
   *     responses:
   *       200:
   *         description: "{incident: {_id, number, type, kind: xdr | edr | unknown}, summary, timestamp}"
   *       400:
   *         description: Unknown type hint or invalid id
   *       404:
   *         description: Incident not found
   *       422:
   *         description: "Not an XDR incident (the console shows no risk summary for type 2): {error, incidentType}"
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents/:id/risks', route('Failed to fetch incident risks', async (req, res) => {
    await ctx.ensureAuthenticated();
    const incident = await h.resolveIncidentRef(String(req.params.id), req.query.type as string | undefined);
    if (incident.type !== 1) {
      throw new HttpError(422, 'Risk summary is only available for XDR (type 1) incidents', { incidentType: incident.type });
    }
    const summary = await h.getXDRRisksSummary(incident.id);
    res.json({
      incident: { _id: incident.id, number: incident.number ?? null, type: incident.type, kind: h.incidentKind(incident.type) },
      summary,
      timestamp: new Date().toISOString()
    });
  }));

  /**
   * @swagger
   * /api/incidents/{id}/actions:
   *   get:
   *     summary: Response actions of an incident
   *     description: |
   *       XDR (type 1): XdrResponseActions.getResponseActions with the console's columns and
   *       status filter (default [1,5,7]).
   *       EDR (type 2): EdrResponseActions.readRecords {sort:null, dir:null} (default: no status filter;
   *       console tabs use [3,4,5] action needed, [0,1] in progress, [2,7] completed, [6]).
   *     tags:
   *       - Incidents
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Incident _id or number
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *           enum: [xdr, edr, '1', '2', all]
   *         description: Incident type hint (xdr/edr skip the lookup for a 24-hex id; all is ignored; anything else is 400)
   *       - in: query
   *         name: status
   *         schema:
   *           type: string
   *         description: Comma list of numeric action statuses
   *       - in: query
   *         name: page
   *         schema:
   *           type: integer
   *           default: 1
   *       - in: query
   *         name: per_page
   *         schema:
   *           type: integer
   *           default: 100
   *           maximum: 100
   *     responses:
   *       200:
   *         description: "{meta, filters: {page, per_page, status}, incident: {_id, number, type, kind: xdr | edr | unknown}, data}"
   *       400:
   *         description: Status list not integers, unknown type hint or invalid id
   *       404:
   *         description: Incident not found
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/incidents/:id/actions', route('Failed to fetch incident response actions', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req, 100);
    const statusList = queryList(req.query.status);
    const statuses = statusList?.map(s => parseInt(s, 10));
    if (statuses && statuses.some(s => Number.isNaN(s))) {
      return res.status(400).json({ error: 'status must be a comma list of integers', timestamp: new Date().toISOString() });
    }
    const incident = await h.resolveIncidentRef(String(req.params.id), req.query.type as string | undefined);
    const { data, total } = await h.getIncidentResponseActions(incident.id, incident.type, page, limit, statuses);
    res.json({
      meta: buildPaginationMeta(req, total, page, limit),
      filters: { page, per_page: limit, status: statuses ?? null },
      incident: { _id: incident.id, number: incident.number ?? null, type: incident.type, kind: h.incidentKind(incident.type) },
      data
    });
  }));

  // Retired (410): the risk summary is per incident
  app.get('/api/risks/summary', (req, res) => {
    res.status(410).json({
      error: 'Gone: the risk summary is per incident',
      use: 'GET /api/incidents/{id}/risks',
      timestamp: new Date().toISOString()
    });
  });

  // Retired (410): response actions are per incident
  app.get('/api/actions', (req, res) => {
    res.status(410).json({
      error: 'Gone: response actions are per incident',
      use: 'GET /api/incidents/{id}/actions',
      timestamp: new Date().toISOString()
    });
  });
}
