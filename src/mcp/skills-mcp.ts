/**
 * The MCP briefing served over the MCP connection itself, as an Agent Skill through the MCP Skills extension
 * (SEP-2640, extension id `io.modelcontextprotocol/skills`), with the SDK's own implementation
 * (`@modelcontextprotocol/server/ext/skills`: SkillsExtension over a SkillSource, entries built by skillEntry).
 * A client that supports the extension finds it with `skills/list` and reads its files with `resources/read`;
 * a client that does not still sees SKILL.md in `resources/list` and the pointer in the server's `instructions`.
 *
 *   skill://bdhelper-mcp/SKILL.md      frontmatter + narrative (+ the pointer to REFERENCE.md)
 *   skill://bdhelper-mcp/REFERENCE.md  the generated tool / resource / prompt reference (absent while it cannot be built)
 *
 * The files are those of the `skill-zip` download (buildSkillFiles of src/mcp/skills-formats.ts over the document
 * of src/mcp/skills-doc.ts: no second generator), without its README.md (install steps for the manual download).
 * The URLs inside come from src/mcp/skills-context.ts, the same derivation as the download; the endpoint only runs
 * with MCP_RESOURCE_URL set, so here they always come from configuration.
 *
 * Byte-stable: the document is built with a release `stamp` instead of a time, so skills/list in one HTTP request
 * and resources/read in the next see the same bytes (digest and size are computed from exactly those bytes), and a
 * client that pinned the skill is asked to approve it again only when its content really changes (an upgrade, a
 * changed URL or feature flag). Built on demand per call; nothing is stored. Access is the endpoint's: these
 * methods sit behind the same token, scope, group and rate gates as every tool (src/mcp/index.ts).
 */
import { SkillsExtension, skillEntry, type Skill, type SkillReadResult, type SkillSource } from '@modelcontextprotocol/server/ext/skills';
import type { Resource } from '@modelcontextprotocol/server';
import { buildInfo } from '../server/build-info.js';
import type { McpConfig } from './config.js';
import { mcpWarn, safe } from './log.js';
import { skillsContextFor } from './skills-context.js';
import { buildMcpSkillsDoc } from './skills-doc.js';
import { buildSkillFiles } from './skills-formats.js';
import { SKILL_BASE_URI, SKILL_MD_URI, SKILL_NAME, SKILL_REFERENCE_FILE } from './skills-uris.js';

/** One skill file as served: its path under the skill folder, text and MIME type. */
export interface McpSkillFile {
  path: string;
  text: string;
  mimeType: string;
}

/** Written where the document would name a time: the release, so one release serves one set of bytes. */
export function skillStamp(): string {
  return `for release ${buildInfo().version}`;
}

/** The skill's files for this configuration (the skill-zip layout minus its install README). */
export async function buildMcpSkillFiles(cfg: McpConfig): Promise<McpSkillFile[]> {
  // The endpoint requires MCP_RESOURCE_URL; the fallback only matters to an in-process server without one
  const ctx = skillsContextFor(cfg, { requestOrigin: () => 'http://localhost' });
  const doc = await buildMcpSkillsDoc({ mcpUrl: ctx.mcpUrl, origin: ctx.origin, requiredScope: cfg.requiredScope, stamp: skillStamp() });
  const files = buildSkillFiles(doc);
  return [
    { path: 'SKILL.md', text: files.skillMd, mimeType: 'text/markdown' },
    ...(files.reference !== null ? [{ path: SKILL_REFERENCE_FILE, text: files.reference, mimeType: 'text/markdown' }] : []),
  ];
}

const uriOf = (path: string): string => `${SKILL_BASE_URI}${SKILL_NAME}/${path}`;

/** The skills/list entry (uri, frontmatter verbatim, every file with its sha256 digest and size) of these files. */
export function skillEntryOf(files: readonly McpSkillFile[]): Promise<Skill> {
  return skillEntry(SKILL_NAME, Object.fromEntries(files.map(f => [f.path, f.text])), { baseUri: SKILL_BASE_URI });
}

/** The SkillSource of one MCP server (one per request: the server is per request too). */
export function createSkillSource(cfg: McpConfig): SkillSource {
  return {
    async list(): Promise<{ skills: Skill[] }> {
      return { skills: [await skillEntryOf(await buildMcpSkillFiles(cfg))] };
    },
    async get(uri): Promise<Skill | undefined> {
      return uri === SKILL_MD_URI ? skillEntryOf(await buildMcpSkillFiles(cfg)) : undefined;
    },
    async read(uri): Promise<SkillReadResult | undefined> {
      const file = (await buildMcpSkillFiles(cfg)).find(f => uriOf(f.path) === uri);
      return file ? { text: file.text, mimeType: file.mimeType } : undefined;
    },
    // Static (no document build): also what the in-process listing of src/mcp/skills-doc.ts asks for
    async listResources(): Promise<Resource[]> {
      return [{
        uri: SKILL_MD_URI,
        name: SKILL_NAME,
        title: 'Agent Skill: how to use these tools (SKILLS.md)',
        description: `How to use this server's tools well (ground rules, identifiers, workflows, pitfalls, a tool chooser); the parameter tables are in ${uriOf(SKILL_REFERENCE_FILE)}. Clients with the MCP Skills extension load it through skills/list.`,
        mimeType: 'text/markdown',
      }];
    },
  };
}

/** Serves the briefing skill on `server` (before it connects): the skill resources, skills/list, skills/get, the capability. */
export function attachSkills(server: Parameters<SkillsExtension['attach']>[0], cfg: McpConfig): void {
  new SkillsExtension({
    source: createSkillSource(cfg),
    baseUri: SKILL_BASE_URI,
    onWarning: (w): void => mcpWarn(`skills: ${safe(w.path, 120)}: ${safe(w.message, 300)}`),
  }).attach(server);
}
