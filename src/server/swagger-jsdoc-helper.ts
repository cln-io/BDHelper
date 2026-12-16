/**
 * This file contains JSDoc comments for Swagger auto-generation
 * swagger-config.ts scans this file (see swaggerApis()) so swagger-jsdoc picks up the definitions
 */

/**
 * @swagger
 * components:
 *   schemas:
 *     Error:
 *       type: object
 *       properties:
 *         error:
 *           type: string
 *           description: Error message
 *         timestamp:
 *           type: string
 *           format: date-time
 *           description: ISO timestamp
 *     
 *     DeviceSummary:
 *       type: object
 *       description: From ProtectedEntitiesEPS.readRecordsNirvana / getEntityInfo `specifics`
 *       properties:
 *         protectedEntityId: { type: string, description: "Protected entity _id (console device id)" }
 *         endpointId: { type: string, description: "Endpoint id (exec, upload, download, quarantine)" }
 *         name: { type: string }
 *         fqdn: { type: string, nullable: true }
 *         ip: { type: string, nullable: true }
 *         os: { type: string, nullable: true, description: specifics.operatingSystemVersion }
 *         isOnline: { type: boolean, nullable: true }
 *         lastSync: { type: string, nullable: true }
 *         powerState: { type: integer, nullable: true }
 *         remoteAccessCapable: { type: boolean, nullable: true, description: specifics.hasRemoteAccess }
 *         matchedBy: { type: string, enum: [exact, prefix], description: "Only on GET /api/devices rows when `search` is set" }
 *
 *     DeviceList:
 *       type: object
 *       properties:
 *         meta:
 *           type: object
 *           properties:
 *             previous: { type: integer, nullable: true }
 *             next: { type: integer, nullable: true }
 *             current_page: { type: string }
 *             previous_page: { type: string, nullable: true }
 *             next_page: { type: string, nullable: true }
 *             per_page: { type: integer }
 *             pages: { type: integer, description: "0 when count is 0" }
 *             count: { type: integer }
 *         filters:
 *           type: object
 *           properties:
 *             page: { type: integer }
 *             per_page: { type: integer }
 *             search: { type: string, nullable: true }
 *         data:
 *           type: array
 *           items:
 *             $ref: '#/components/schemas/DeviceSummary'
 *
 *     CommandResult:
 *       type: object
 *       properties:
 *         output:
 *           type: string
 *           description: Command output
 *         success:
 *           type: boolean
 *         duration:
 *           type: integer
 *           description: Execution time in milliseconds
 *         timestamp:
 *           type: string
 *           format: date-time
 *     
 *     IncidentList:
 *       type: object
 *       properties:
 *         meta:
 *           type: object
 *           properties:
 *             previous: { type: integer, nullable: true }
 *             next: { type: integer, nullable: true }
 *             current_page: { type: string }
 *             previous_page: { type: string, nullable: true }
 *             next_page: { type: string, nullable: true }
 *             per_page: { type: integer }
 *             pages: { type: integer, description: "0 when count is 0" }
 *             count: { type: integer }
 *         filters:
 *           type: object
 *           properties:
 *             page: { type: integer }
 *             per_page: { type: integer }
 *             status: { type: string }
 *             type: { type: string, description: "Raw query value (xdr, edr, 1, 2), or all when omitted" }
 *             assignee: { type: string, nullable: true }
 *             host: { type: string, nullable: true }
 *             search: { type: string, nullable: true }
 *             applied: { type: object, description: Values sent to UnifiedIncidents.readRecords }
 *         data:
 *           type: array
 *           items:
 *             type: object
 *             description: UnifiedIncidents.readRecords row
 *             properties:
 *               _id: { type: string, description: Backend id (use for detail routes) }
 *               number: { type: integer, description: Incident number shown in the console }
 *               status: { type: integer }
 *               priority: { type: integer }
 *               score: { type: integer }
 *               type: { type: integer, description: "1 = XDR, 2 = EDR" }
 *               created: { type: string }
 *               lastUpdated: { type: string }
 *               assignedUser: { type: object }
 *               company: { type: object }
 *               alerts: { type: integer }
 *               entities: { type: array, items: { type: object } }
 *               mitreTags: { type: array, items: { type: object } }
 *               specifics: { type: object }
 */

export const swaggerSchemas = {}; // Just to make this a valid module
