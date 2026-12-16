/**
 * The URLs the MCP briefing (SKILLS.md, src/mcp/skills-doc.ts) names, decided in ONE place for both places it is
 * served: the dashboard downloads (src/dashboard/mcp-skills-routes.ts) and the skill served over the MCP connection
 * itself (src/mcp/skills-mcp.ts).
 *
 * Configuration first: MCP_RESOURCE_URL (the MCP URL; its origin for the dashboard links), else the configured
 * fallback origin (MAIL_BASE_URL), else the caller's origin (the dashboard passes its sanitised request origin).
 * The MCP endpoint only runs with MCP_RESOURCE_URL set, so over MCP the URLs always come from configuration.
 */
import { STANDARD_SCOPES, type McpConfig } from './config.js';

/** What the LibreChat block needs besides the document (from the MCP_* settings; placeholders when unset). */
export interface SkillsClientConfig {
  /** client_id of the Authentik provider = MCP_RESOURCE_URL (docs/mcp.md). */
  clientId: string;
  authorizationUrl: string;
  tokenUrl: string;
  /** The scope LibreChat requests (standard scopes + MCP_REQUIRED_SCOPE). */
  scope: string;
}

export interface SkillsContext {
  mcpUrl: string;
  origin: string;
  /** Where the MCP URL came from: MCP_RESOURCE_URL, or the request (with a configured or sanitised origin). */
  mcpUrlSource: 'config' | 'request';
  client: SkillsClientConfig;
}

/** An absolute http(s) URL's origin, or null. */
export function originOf(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null;
  } catch {
    return null;
  }
}

/** Authentik's global authorize / token endpoints from a per-provider issuer (…/application/o/<slug>/), else placeholders. */
export function authentikEndpoints(issuer: string): { authorizationUrl: string; tokenUrl: string } {
  try {
    const u = new URL(issuer);
    if ((u.protocol === 'https:' || u.protocol === 'http:') && /^\/application\/o\/[^/]+\/?$/.test(u.pathname)) {
      return { authorizationUrl: `${u.origin}/application/o/authorize/`, tokenUrl: `${u.origin}/application/o/token/` };
    }
  } catch { /* not set or not a URL: placeholders */ }
  return { authorizationUrl: 'https://<authentik-host>/application/o/authorize/', tokenUrl: 'https://<authentik-host>/application/o/token/' };
}

export interface SkillsContextSources {
  /** A configured public base URL (MAIL_BASE_URL), used when MCP_RESOURCE_URL is not set. */
  fallbackOrigin?: () => string | null;
  /** The caller's origin, already sanitised; asked only when neither configured URL is set. */
  requestOrigin: () => string;
}

export function skillsContextFor(cfg: McpConfig, src: SkillsContextSources): SkillsContext {
  const configured = originOf(cfg.resourceUrl) ?? originOf(src.fallbackOrigin?.() ?? null);
  const origin = configured ?? src.requestOrigin();
  const mcpUrl = cfg.resourceUrl || `${origin}/mcp`;
  return {
    mcpUrl,
    origin,
    mcpUrlSource: cfg.resourceUrl ? 'config' : 'request',
    client: {
      clientId: cfg.resourceUrl || mcpUrl,
      ...authentikEndpoints(cfg.issuer),
      scope: [...STANDARD_SCOPES, ...(cfg.requiredScope ? [cfg.requiredScope] : [])].join(' '),
    },
  };
}
