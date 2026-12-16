/**
 * Device and network routes. Lookup logic lives in DeviceResolver (../device-resolver.ts):
 * ProtectedEntitiesEPS.readRecordsNirvana on CEPS, getEntityInfo, getNodeChildrenNirvana.
 */
import type { ServerContext } from '../context.js';
import { isMongoId, toDeviceSummary } from '../device-resolver.js';
import type { ResolvedDevice } from '../../types/index.js';
import { parsePaging, queryList, buildPaginationMeta, route } from '../http.js';

export class DeviceHelpers {
  constructor(private readonly ctx: ServerContext) {}

  /**
   * GET /api/devices/:id: resolver row + getProtectedEntityDetailsByEndpointId +
   * getEntityInfo (the console's device page, browse_to_the_device #131, A15-48 #183).
   * `protectedEntityId` / `endpointId` always come from GravityZone, never from the input.
   */
  async getDeviceDetails(ref: string): Promise<Record<string, unknown>> {
    const device = await this.ctx.resolveDevice(ref);
    const [endpointDetails, entityInfo] = await Promise.all([
      this.ctx.deviceResolver.getEndpointDetails(device.endpointId),
      this.ctx.deviceResolver.getEntityInfo(device.protectedEntityId)
    ]);
    const fresh = entityInfo?.protectedEntity ? toDeviceSummary(entityInfo.protectedEntity) : null;
    return {
      ...device,
      ...(fresh || {}),
      matchedBy: device.matchedBy,
      endpointDetails,
      entityInfo
    };
  }
}

export function registerDeviceRoutes(ctx: ServerContext): void {
  const app = ctx.app;
  const h = new DeviceHelpers(ctx);

  /**
   * @swagger
   * components:
   *   schemas:
   *     ResolvedDevice:
   *       allOf:
   *         - $ref: '#/components/schemas/DeviceSummary'
   *         - type: object
   *           properties:
   *             matchedBy:
   *               type: string
   *               enum: [exact, prefix, endpointId, protectedEntityId]
   *             source:
   *               type: string
   *               enum: [index, index+live, live]
   *               description: "index = local hostname index only (isOnline as of the last sweep), index+live = index hit confirmed live, live = console RPCs"
   */

  // Device Management
  /**
   * @swagger
   * /api/devices:
   *   get:
   *     summary: List devices
   *     description: |
   *       ProtectedEntitiesEPS.readRecordsNirvana (CEPS) under the company root, with the Network page's
   *       filters (computers + virtual machines, managed + unmanaged, role endpoint).
   *       `search` is a server-side, case-insensitive **prefix** match on the device name.
   *       Without `search` the request carries `filter: []` (no HAR shows an unfiltered listing).
   *       With `search`, each summary also carries `matchedBy` (`exact` on name/FQDN, else `prefix`).
   *       RPC failures return 502, never an empty list. `limit` is accepted as an alias of `per_page`.
   *     tags:
   *       - Devices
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
   *         name: search
   *         schema:
   *           type: string
   *         description: Device name prefix
   *       - in: query
   *         name: raw
   *         schema:
   *           type: boolean
   *         description: Return the raw GravityZone protected-entity rows instead of summaries (only `raw=true`)
   *     responses:
   *       200:
   *         description: "Paginated envelope: {meta, filters, data}"
   *         content:
   *           application/json:
   *             schema:
   *               $ref: '#/components/schemas/DeviceList'
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/devices', route('Failed to fetch devices', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req);
    const search = (req.query.search as string | undefined)?.trim() || undefined;
    const raw = req.query.raw === 'true';
    const { data, total } = await ctx.deviceResolver.searchProtectedEntities({ page, limit, search });
    res.json({
      meta: buildPaginationMeta(req, total, page, limit),
      filters: { page, per_page: limit, search: search ?? null },
      data: raw
        ? data
        : data.map(pe => {
          const summary = toDeviceSummary(pe);
          if (!search) return summary;
          const s = search.toLowerCase();
          const exact = pe.name?.toLowerCase() === s || pe.specifics?.fqdn?.toLowerCase() === s;
          return { ...summary, matchedBy: exact ? 'exact' : 'prefix' };
        })
    });
  }));

  /**
   * @swagger
   * /api/devices/resolve:
   *   get:
   *     summary: Resolve a hostname to device IDs
   *     description: |
   *       Hostname: live ProtectedEntitiesEPS.readRecordsNirvana name search (server-side prefix match, up to 5 pages).
   *       Exact match (case-insensitive, name or FQDN) wins; otherwise a single prefix match is
   *       accepted unless `exact=true`. 409 only when more than one device has exactly this name.
   *       A 24-hex id (endpoint id or protected entity id) goes through the resolver instead (local hostname
   *       index first, then the console), and `device.source` says which answered.
   *     tags:
   *       - Devices
   *     parameters:
   *       - in: query
   *         name: hostname
   *         required: true
   *         schema:
   *           type: string
   *         example: "HOST-0001"
   *       - in: query
   *         name: exact
   *         schema:
   *           type: boolean
   *           default: false
   *         description: Do not fall back to a unique prefix match (only `exact=true`)
   *     responses:
   *       200:
   *         description: Resolved
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 id:
   *                   type: string
   *                   description: Endpoint ID (use for exec/upload/download/queue)
   *                 hostname:
   *                   type: string
   *                 matchedBy:
   *                   type: string
   *                   enum: [exact, prefix, endpointId, protectedEntityId]
   *                 device:
   *                   $ref: '#/components/schemas/ResolvedDevice'
   *                 timestamp:
   *                   type: string
   *                   format: date-time
   *       400:
   *         description: Missing hostname parameter
   *       404:
   *         description: "Not found: {error, hostname, candidates?: [{hostname, id}]} when prefix matches exist but none is unique (or exact=true); for a 24-hex id {error, candidates?: DeviceSummary[]}"
   *       409:
   *         description: "More than one device with exactly this name: {error, hostname, matches: [{hostname, id, protectedEntityId}]} (24-hex id path: {error, candidates: DeviceSummary[]})"
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/devices/resolve', route('Failed to resolve hostname', async (req, res) => {
    await ctx.ensureAuthenticated();
    const hostname = ((req.query.hostname as string) || '').trim();
    const exact = req.query.exact === 'true';

    if (!hostname) {
      return res.status(400).json({
        error: 'hostname parameter is required',
        timestamp: new Date().toISOString()
      });
    }

    let device: ResolvedDevice;
    if (isMongoId(hostname)) {
      device = await ctx.resolveDevice(hostname, { exactOnly: exact });
    } else {
      const { exact: exactMatches, prefix } = await ctx.deviceResolver.search(hostname);
      if (exactMatches.length > 1) {
        return res.status(409).json({
          error: `Multiple devices are named "${hostname}"; use one of the IDs provided`,
          hostname,
          matches: exactMatches.map(m => ({ hostname: m.name, id: m.endpointId, protectedEntityId: m.protectedEntityId })),
          timestamp: new Date().toISOString()
        });
      }
      if (exactMatches.length === 1) {
        device = { ...exactMatches[0], matchedBy: 'exact' };
      } else if (!exact && prefix.length === 1) {
        device = { ...prefix[0], matchedBy: 'prefix' };
      } else {
        return res.status(404).json({
          error: `Device with hostname "${hostname}" not found`,
          hostname,
          ...(prefix.length > 0 ? { candidates: prefix.map(m => ({ hostname: m.name, id: m.endpointId })) } : {}),
          timestamp: new Date().toISOString()
        });
      }
    }

    return res.json({
      id: device.endpointId,
      hostname: device.name,
      matchedBy: device.matchedBy,
      device,
      timestamp: new Date().toISOString()
    });
  }));

  /**
   * @swagger
   * /api/devices/{id}:
   *   get:
   *     summary: Get device details
   *     description: |
   *       Resolves the reference (hostname, endpoint id or protected entity id; local hostname index first,
   *       unique prefix accepted), then calls ProtectedEntities.getProtectedEntityDetailsByEndpointId and
   *       ProtectedEntities.getEntityInfo like the console's device page; the summary fields are refreshed from
   *       getEntityInfo when it answers. `protectedEntityId` and `endpointId` are GravityZone's ids.
   *     tags:
   *       - Devices
   *     parameters:
   *       - in: path
   *         name: id
   *         required: true
   *         schema:
   *           type: string
   *         description: Hostname, endpoint ID or protected entity ID
   *         example: "5f0000000000000000000001"
   *     responses:
   *       200:
   *         description: Device details
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 device:
   *                   allOf:
   *                     - $ref: '#/components/schemas/ResolvedDevice'
   *                     - type: object
   *                       properties:
   *                         endpointDetails:
   *                           type: object
   *                           nullable: true
   *                           description: getProtectedEntityDetailsByEndpointId result (null when it has no _id)
   *                         entityInfo:
   *                           type: object
   *                           nullable: true
   *                           description: getEntityInfo result {protectedEntity, group, companyMAStatus, endpoint} (null without protectedEntity)
   *                 timestamp:
   *                   type: string
   *                   format: date-time
   *       404:
   *         description: "Device not found: {error, candidates?: DeviceSummary[]} (prefix matches without a unique one)"
   *       409:
   *         description: "More than one device with exactly this name: {error, candidates: DeviceSummary[]}"
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/devices/:id', route('Failed to fetch device details', async (req, res) => {
    await ctx.ensureAuthenticated();
    const device = await h.getDeviceDetails(String(req.params.id));
    res.json({
      device,
      timestamp: new Date().toISOString()
    });
  }));

  // Network Management
  /**
   * @swagger
   * /api/networks:
   *   get:
   *     summary: Browse the network tree
   *     description: |
   *       What the console's Network page does: ProtectedEntitiesEPS.getRoot (company root),
   *       ProtectedEntitiesEPS.getNodeChildrenNirvana (child groups of `nodeId`, first page) and
   *       ProtectedEntitiesEPS.readRecordsNirvana (CEPS; endpoints under `nodeId`, recursive).
   *       `groups` are the child groups (type 257 Active Directory, 258 Custom Groups, 272 Excluded, …);
   *       `data` are the endpoints (paginated).
   *     tags:
   *       - Networks
   *     parameters:
   *       - in: query
   *         name: nodeId
   *         schema:
   *           type: string
   *         description: Group / company node id (default the company root)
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
   *         name: search
   *         schema:
   *           type: string
   *         description: Endpoint name prefix
   *       - in: query
   *         name: type
   *         schema:
   *           type: string
   *         description: "Comma list of computers,virtualMachines (default both)"
   *       - in: query
   *         name: managementStatus
   *         schema:
   *           type: string
   *         description: "Comma list of managedNetworkV2,unmanagedNetworkV2 (default both)"
   *       - in: query
   *         name: roleNetworkV2
   *         schema:
   *           type: string
   *         description: "Comma list of roles (default endpoint)"
   *       - in: query
   *         name: raw
   *         schema:
   *           type: boolean
   *         description: Return raw protected-entity rows in `data` (only `raw=true`)
   *     responses:
   *       200:
   *         description: Child groups and paginated endpoints of the node
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 meta:
   *                   type: object
   *                   description: Same pagination meta as DeviceList (over the endpoints)
   *                 filters:
   *                   type: object
   *                   properties:
   *                     nodeId: { type: string }
   *                     page: { type: integer }
   *                     per_page: { type: integer }
   *                     search: { type: string, nullable: true }
   *                     type: { type: array, items: { type: string } }
   *                     managementStatus: { type: array, items: { type: string } }
   *                     roleNetworkV2: { type: array, items: { type: string } }
   *                 node:
   *                   type: object
   *                   properties:
   *                     id: { type: string }
   *                     realNode: { type: object, nullable: true }
   *                 groups:
   *                   type: array
   *                   description: getNodeChildrenNirvana rows (first page)
   *                   items: { type: object }
   *                 groupsHasMore: { type: boolean }
   *                 data:
   *                   type: array
   *                   items:
   *                     $ref: '#/components/schemas/DeviceSummary'
   *       400:
   *         description: "Unknown managementStatus value: {error, allowed}"
   *       500:
   *         description: Unexpected error
   *       502:
   *         $ref: '#/components/responses/ConsoleLoginFailed'
   *       503:
   *         $ref: '#/components/responses/ConsoleNotConfigured'
   */
  app.get('/api/networks', route('Failed to fetch networks', async (req, res) => {
    await ctx.ensureAuthenticated();
    const { page, limit } = parsePaging(req);
    const search = (req.query.search as string | undefined)?.trim() || undefined;
    const raw = req.query.raw === 'true';
    const type = queryList(req.query.type) || ['computers', 'virtualMachines'];
    const managementStatus = queryList(req.query.managementStatus) || ['managedNetworkV2', 'unmanagedNetworkV2'];
    const roleNetworkV2 = queryList(req.query.roleNetworkV2) || ['endpoint'];
    const badStatus = managementStatus.filter(s => s !== 'managedNetworkV2' && s !== 'unmanagedNetworkV2');
    if (badStatus.length > 0) {
      return res.status(400).json({
        error: `Unknown managementStatus: ${badStatus.join(', ')}`,
        allowed: ['managedNetworkV2', 'unmanagedNetworkV2'],
        timestamp: new Date().toISOString()
      });
    }

    // additionalFilters exactly as the Network page sends them (search_device_in_network #2)
    const additionalFilters: Record<string, unknown> = { depth: 1, type };
    for (const s of managementStatus) additionalFilters[s] = 1;
    additionalFilters.roleNetworkV2 = roleNetworkV2;

    const nodeId = ((req.query.nodeId as string) || '').trim() || (await ctx.deviceResolver.getRootId());
    const [children, endpoints] = await Promise.all([
      ctx.deviceResolver.getNodeChildren(nodeId, 0),
      ctx.deviceResolver.searchProtectedEntities({ nodeId, page, limit, search, additionalFilters })
    ]);

    res.json({
      meta: buildPaginationMeta(req, endpoints.total, page, limit),
      filters: { nodeId, page, per_page: limit, search: search ?? null, type, managementStatus, roleNetworkV2 },
      node: { id: nodeId, realNode: children.realNode ?? null },
      groups: children.data,
      groupsHasMore: children.hasMoreChildNodes,
      data: raw ? endpoints.data : endpoints.data.map(toDeviceSummary)
    });
  }));
}
