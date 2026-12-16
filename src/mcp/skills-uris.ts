/**
 * Names of the Agent Skill the MCP briefing is packaged as (src/mcp/skills-formats.ts builds its files, the
 * `skill-zip` download and the skill served over MCP by src/mcp/skills-mcp.ts carry the same layout). A leaf module:
 * skills-doc.ts names these URIs in its narrative without importing the packaging code.
 */
export { SKILLS_EXTENSION_ID } from '@modelcontextprotocol/server/ext/skills';

/** The Agent Skill's name (= its folder, = the frontmatter `name`, = the URI segment before SKILL.md). */
export const SKILL_NAME = 'bdhelper-mcp';
export const SKILL_REFERENCE_FILE = 'REFERENCE.md';
/** Root of every skill URI this server serves (the SDK's default base). */
export const SKILL_BASE_URI = 'skill://';
export const SKILL_MD_URI = `${SKILL_BASE_URI}${SKILL_NAME}/SKILL.md`;
export const SKILL_REFERENCE_URI = `${SKILL_BASE_URI}${SKILL_NAME}/${SKILL_REFERENCE_FILE}`;
