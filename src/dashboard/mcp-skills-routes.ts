/**
 * The MCP briefing (SKILLS.md, src/mcp/skills-doc.ts) for the dashboard's Status page:
 *
 *   GET /dashboard/api/mcp/skills.md                    the document (text/markdown, inline)
 *   GET /dashboard/api/mcp/skills                       the same + counts + the download formats (JSON; the page)
 *   GET /dashboard/api/mcp/skills/download?format=<key> one of SKILLS_FORMATS as an attachment
 *
 * Read-only: nothing is stored, no console request, no tool runs (the reference lists the registry only). Same
 * gates as the rest of the dashboard API (same-origin check, Authentik identity, DASHBOARD_USER_GROUP): every MCP
 * tool is open to every dashboard user, so the briefing is too. The service itself sits behind Traefik / Authentik.
 *
 * The URLs written into the document come from configuration first (MCP_RESOURCE_URL, then MAIL_BASE_URL); only
 * when neither is set is the request's origin used, and then only a plain http(s) scheme and host[:port] are
 * accepted (requestBaseUrl): a hostile Host / X-Forwarded-* header is never echoed into a text that is pasted
 * into a chat bot. No host name is hard-coded.
 */
import express from 'express';
import type { Request, Response } from 'express';
import { authentikMiddleware, currentUser, requireUserGroup } from './authentik.js';
import { sameOriginOnly } from './routes.js';
import { readMcpConfig, type McpConfig } from '../mcp/config.js';
import { skillsContextFor, type SkillsContext } from '../mcp/skills-context.js';
import { buildMcpSkillsDoc } from '../mcp/skills-doc.js';
import { SKILLS_FORMATS, buildSkillsDownload, isSkillsFormatKey } from '../mcp/skills-formats.js';
import { redactForLog } from '../server/log-safe.js';

/** hostname / IPv4 / [IPv6] with an optional port, nothing else. */
const SAFE_HOST_RE = /^[A-Za-z0-9.\-:[\]]{1,255}$/;

function firstValue(v: string | string[] | undefined): string | null {
  const s = Array.isArray(v) ? v[0] : v;
  if (typeof s !== 'string') return null;
  const first = s.split(',')[0].trim();
  return first || null;
}

/**
 * The origin the caller reached this service on: X-Forwarded-Proto / X-Forwarded-Host (first value) behind
 * Traefik, else the request's protocol and Host. Only http / https and a plain host[:port] that parse as a URL
 * origin are accepted; anything else answers `fallback`.
 */
export function requestBaseUrl(req: Request, fallback = 'http://localhost:3000'): string {
  const protoRaw = (firstValue(req.headers['x-forwarded-proto']) ?? req.protocol ?? '').toLowerCase();
  if (protoRaw !== 'https' && protoRaw !== 'http') return fallback;
  const proto = protoRaw;
  const host = firstValue(req.headers['x-forwarded-host']) ?? firstValue(req.headers.host);
  if (!host || !SAFE_HOST_RE.test(host)) return fallback;
  try {
    // The character set rules out userinfo, paths, queries and fragments; the parser must still accept the host
    const u = new URL(`${proto}://${host}`);
    return u.username || u.password || u.pathname !== '/' ? fallback : u.origin;
  } catch {
    return fallback;
  }
}

export type { SkillsContext } from '../mcp/skills-context.js';
export { authentikEndpoints } from '../mcp/skills-context.js';

/** The dashboard's context: configured URLs first, else this request's sanitised origin (src/mcp/skills-context.ts). */
export function skillsContext(req: Request, cfg: McpConfig, opts: { fallbackOrigin?: () => string | null; port?: number } = {}): SkillsContext {
  return skillsContextFor(cfg, { fallbackOrigin: opts.fallbackOrigin, requestOrigin: () => requestBaseUrl(req, `http://localhost:${opts.port ?? 3000}`) });
}

export interface McpSkillsRouterOptions {
  /** MCP settings (default: read from the environment, like the endpoint). */
  mcpConfig?: McpConfig;
  /** A configured public base URL (MAIL_BASE_URL) used when MCP_RESOURCE_URL is not set. */
  fallbackOrigin?: () => string | null;
  port?: number;
}

export function createMcpSkillsRouter(opts: McpSkillsRouterOptions = {}): express.Router {
  const cfg = opts.mcpConfig ?? readMcpConfig();
  const r = express.Router();
  r.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  r.use(sameOriginOnly);
  r.use(authentikMiddleware);
  r.use(requireUserGroup());

  const who = (res: Response): string => currentUser(res)?.username ?? 'anonymous (direct access)';
  const fail = (res: Response, what: string, e: unknown): void => {
    console.error(`[mcp-skills] ${what} failed for ${who(res)}: ${redactForLog(e instanceof Error ? e.message : String(e))}`);
    res.status(500).json({ error: `The MCP briefing could not be generated (see the [mcp-skills] line of the service log)` });
  };
  const ctxOf = (req: Request): SkillsContext => skillsContext(req, cfg, { fallbackOrigin: opts.fallbackOrigin, port: opts.port });

  /**
   * @swagger
   * /dashboard/api/mcp/skills.md:
   *   get:
   *     summary: "MCP briefing (SKILLS.md) for chat clients, as Markdown"
   *     description: "A document to paste into a chat client's system prompt or project knowledge so the model uses the MCP endpoint well: what the service is, connecting, identifiers and reply contracts, tools by task, workflows, pitfalls, answer style, a tool chooser, then a reference GENERATED from the running server's tool, resource and prompt lists. URLs come from MCP_RESOURCE_URL (else MAIL_BASE_URL, else the sanitised request origin). Read-only; no console request."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200: { description: The document, content: { text/markdown: { schema: { type: string } } } }
   *       500: { description: The document could not be generated }
   */
  r.get('/skills.md', (req, res) => {
    const ctx = ctxOf(req);
    buildMcpSkillsDoc({ mcpUrl: ctx.mcpUrl, origin: ctx.origin, requiredScope: cfg.requiredScope }).then(doc => {
      res.status(200).type('text/markdown; charset=utf-8').set('Content-Disposition', 'inline; filename="BDHELPER-SKILLS.md"').send(doc.markdown);
    }).catch(e => fail(res, 'SKILLS.md', e));
  });

  /**
   * @swagger
   * /dashboard/api/mcp/skills:
   *   get:
   *     summary: "MCP briefing (SKILLS.md) with its counts and download formats (JSON)"
   *     description: "The same document as /dashboard/api/mcp/skills.md, with its size, the counts of the generated reference, the MCP URL and where it came from, whether the endpoint is enabled, and the download formats (the only list the Status page renders). referenceAvailable is false when the server's lists could not be read (the document then says so and the counts are 0)."
   *     tags:
   *       - Dashboard
   *     responses:
   *       200:
   *         description: The document and its counts
   *         content:
   *           application/json:
   *             schema:
   *               type: object
   *               properties:
   *                 markdown: { type: string }
   *                 bytes: { type: integer }
   *                 lines: { type: integer }
   *                 tools: { type: integer }
   *                 resources: { type: integer }
   *                 prompts: { type: integer }
   *                 mcpUrl: { type: string }
   *                 mcpUrlSource: { type: string, enum: [config, request] }
   *                 mcpEnabled: { type: boolean }
   *                 dashboardUrl: { type: string }
   *                 generatedAt: { type: string, format: date-time }
   *                 stamp: { type: string, description: "What the document says where it was generated (here generatedAt)" }
   *                 referenceAvailable: { type: boolean }
   *                 formats:
   *                   type: array
   *                   items:
   *                     type: object
   *                     properties:
   *                       key: { type: string, enum: [md, txt, skill-zip, skill, librechat-yaml] }
   *                       label: { type: string }
   *                       filename: { type: string }
   *                       contentType: { type: string }
   *                       description: { type: string }
   *                       target: { type: string }
   *       500: { description: The document could not be generated }
   */
  r.get('/skills', (req, res) => {
    const ctx = ctxOf(req);
    buildMcpSkillsDoc({ mcpUrl: ctx.mcpUrl, origin: ctx.origin, requiredScope: cfg.requiredScope }).then(doc => {
      res.json({ ...doc, mcpUrlSource: ctx.mcpUrlSource, mcpEnabled: cfg.enabled, formats: SKILLS_FORMATS });
    }).catch(e => fail(res, 'SKILLS.md (JSON)', e));
  });

  /**
   * @swagger
   * /dashboard/api/mcp/skills/download:
   *   get:
   *     summary: "MCP briefing in a chat-client format, as an attachment"
   *     description: "md (BDHELPER-SKILLS.md), txt (system prompt), skill-zip / skill (an Agent Skill: bdhelper-mcp/SKILL.md + REFERENCE.md + README.md), librechat-yaml (a librechat.yaml mcpServers block: streamable-http, OAuth through Authentik with ${BDHELPER_MCP_CLIENT_SECRET}, the document as serverInstructions). The list is formats[] of /dashboard/api/mcp/skills."
   *     tags:
   *       - Dashboard
   *     parameters:
   *       - { in: query, name: format, required: true, schema: { type: string, enum: [md, txt, skill-zip, skill, librechat-yaml] } }
   *     responses:
   *       200: { description: "The file (Content-Disposition: attachment)" }
   *       400: { description: "Unknown or missing format ({ error, formats })" }
   *       500: { description: The file could not be generated }
   */
  r.get('/skills/download', (req, res) => {
    const format = typeof req.query.format === 'string' ? req.query.format : '';
    if (!isSkillsFormatKey(format)) {
      console.warn(`[mcp-skills] download refused for ${who(res)}: unknown or missing format`);
      res.status(400).json({ error: 'unknown or missing format', formats: SKILLS_FORMATS.map(f => f.key) });
      return;
    }
    const ctx = ctxOf(req);
    buildMcpSkillsDoc({ mcpUrl: ctx.mcpUrl, origin: ctx.origin, requiredScope: cfg.requiredScope }).then(doc => {
      const file = buildSkillsDownload(format, doc, ctx.client);
      console.log(`[mcp-skills] ${format} downloaded by ${who(res)} (${file.body.length} bytes)`);
      // setHeader, not res.type(): the served type must be exactly the format's own
      res.setHeader('Content-Type', file.contentType);
      res.status(200).set('Content-Disposition', `attachment; filename="${file.filename}"`).set('Content-Length', String(file.body.length)).end(file.body);
    }).catch(e => fail(res, `download ${format}`, e));
  });

  return r;
}
