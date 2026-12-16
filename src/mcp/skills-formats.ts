/**
 * SKILLS.md download formats (GET /dashboard/api/mcp/skills/download?format=<key>).
 *
 * The briefing of src/mcp/skills-doc.ts packaged for where an operator puts it. SKILLS_FORMATS is the ONLY list:
 * GET /dashboard/api/mcp/skills serves it as `formats[]` and the Status page's menu renders from it. Every builder
 * is pure over the already generated document, so a download is exactly the text the page shows.
 *
 * Shapes checked against (2026-12):
 *  - Agent Skills (claude.ai Customize > Skills, Claude Code .claude/skills/<name>/, LibreChat Skills): a folder
 *    `<name>/SKILL.md` with YAML frontmatter `name` (≤ 64, [a-z0-9-], no reserved words) and `description`
 *    (≤ 1024, third person, what + when; LibreChat shows the model about 250 chars); body under 500 lines, detail
 *    one level deep in sibling files. LibreChat takes .zip and .skill (the same archive).
 *  - LibreChat librechat.yaml `mcpServers.<name>`: type streamable-http, url, title, description, startup,
 *    requiresOAuth, headers (`${ENV}` resolved server-side), oauth { authorization_url, token_url, client_id,
 *    client_secret, scope, redirect_uri, token_exchange_method }, timeout, initTimeout, serverInstructions (a string
 *    overrides the server's own instructions). The oauth block mirrors docs/mcp.md (LibreChat directly / through
 *    LiteLLM).
 *
 * No Claude Desktop format: claude_desktop_config.json starts stdio servers only, so an OAuth-protected Streamable
 * HTTP endpoint needs a bridge (mcp-remote) doing its own OAuth flow with a redirect URI on the user's machine. The
 * Authentik provider here accepts one strict redirect URI (LibreChat's callback) and no dynamic client
 * registration, so such an entry would fail at sign-in. docs/mcp-skills.md says so.
 */
import zlib from 'zlib';
import { Document, isMap, isScalar, Scalar, stringify as stringifyYaml } from 'yaml';
import { BRAND_NAME } from '../brand.js';
import { splitSkillsMarkdown, type McpSkillsDoc } from './skills-doc.js';
import type { SkillsClientConfig } from './skills-context.js';
import { SKILL_NAME, SKILL_REFERENCE_FILE } from './skills-uris.js';

export type SkillsFormatKey = 'md' | 'txt' | 'skill-zip' | 'skill' | 'librechat-yaml';

export interface SkillsFormat {
  key: SkillsFormatKey;
  label: string;
  filename: string;
  contentType: string;
  description: string;
  /** Where the file goes. */
  target: string;
}

const SKILL_TARGET = 'Agent Skill: claude.ai, Claude Code, LibreChat Skills';

export const SKILLS_FORMATS: readonly SkillsFormat[] = Object.freeze([
  {
    key: 'md', label: 'Markdown (SKILLS.md)', filename: 'BDHELPER-SKILLS.md', contentType: 'text/markdown; charset=utf-8',
    description: 'The document as is: paste it into a project knowledge base or a system prompt.',
    target: 'Any chat client: project knowledge or system prompt',
  },
  {
    key: 'txt', label: 'System prompt (.txt)', filename: 'bdhelper-mcp-system-prompt.txt', contentType: 'text/plain; charset=utf-8',
    description: 'The same text as a .txt file, for fields and uploads that only take plain text.',
    target: 'Custom instructions / system prompt fields',
  },
  {
    key: 'skill-zip', label: 'Agent Skill (.zip)', filename: 'bdhelper-mcp-skill.zip', contentType: 'application/zip',
    description: 'An Agent Skill: bdhelper-mcp/SKILL.md (the guidance), REFERENCE.md (the generated tool reference) and an install README.',
    target: SKILL_TARGET,
  },
  {
    key: 'skill', label: 'Agent Skill (.skill)', filename: 'bdhelper-mcp.skill', contentType: 'application/zip',
    description: 'The same archive with the .skill extension, for uploaders that ask for one.',
    target: SKILL_TARGET,
  },
  {
    key: 'librechat-yaml', label: 'LibreChat MCP server (.yaml)', filename: 'librechat-mcp.yaml', contentType: 'application/yaml',
    description: 'A librechat.yaml mcpServers block (Streamable HTTP, OAuth through Authentik) with this document as serverInstructions.',
    target: 'LibreChat librechat.yaml',
  },
]);

export function isSkillsFormatKey(v: unknown): v is SkillsFormatKey {
  return typeof v === 'string' && SKILLS_FORMATS.some(f => f.key === v);
}

export function getSkillsFormat(key: SkillsFormatKey): SkillsFormat {
  const f = SKILLS_FORMATS.find(x => x.key === key);
  if (!f) throw new Error(`unknown skills format: ${key}`);
  return f;
}

export type { SkillsClientConfig };

export { SKILL_NAME, SKILL_REFERENCE_FILE };
const SKILL_DESCRIPTION_MAX = 1024;

/** Third person, what + when, short enough for LibreChat's ~250-char view with an ordinary URL. */
export function skillDescription(mcpUrl: string): string {
  const d = `Investigates Bitdefender GravityZone incidents, hosts, quarantine and custom rules through the bdhelper MCP server at ${mcpUrl}. `
    + 'Use when the user asks about an incident number, an endpoint, a quarantined file or a detection rule.';
  return d.length <= SKILL_DESCRIPTION_MAX ? d : d.slice(0, SKILL_DESCRIPTION_MAX);
}

/** `---\nname: …\ndescription: …\n---\n`, serialised by the yaml package. */
export function buildSkillFrontmatter(mcpUrl: string): string {
  return `---\n${stringifyYaml({ name: SKILL_NAME, description: skillDescription(mcpUrl) }, { lineWidth: 0 })}---\n`;
}

const withNewline = (t: string): string => (t.endsWith('\n') ? t : `${t}\n`);

/** SKILL.md = frontmatter + narrative + a pointer; REFERENCE.md = the generated reference (null when absent). */
export function buildSkillFiles(doc: McpSkillsDoc): { skillMd: string; reference: string | null } {
  const front = buildSkillFrontmatter(doc.mcpUrl);
  const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
  if (reference === null) return { skillMd: `${front}\n${withNewline(doc.markdown)}`, reference: null };
  const pointer = '## 10. Reference\n\n'
    + `The per-tool parameter tables, resources and prompts ("section 10" above) are in \`${SKILL_REFERENCE_FILE}\` next to this file. `
    + 'Read it when a call\'s parameters, defaults or allowed values are unclear.\n';
  return {
    skillMd: `${front}\n${withNewline(narrative.trimEnd())}\n${pointer}`,
    reference: `# ${BRAND_NAME} MCP: tool reference\n\n> Generated ${doc.stamp}. MCP endpoint: \`${doc.mcpUrl}\`.\n\n${withNewline(reference)}`,
  };
}

function buildSkillReadme(doc: McpSkillsDoc): string {
  return `# ${SKILL_NAME}: Agent Skill for the bdhelper MCP server

Generated ${doc.generatedAt} for the MCP server at ${doc.mcpUrl}.

\`SKILL.md\` teaches the assistant how to use the bdhelper tools; \`${SKILL_REFERENCE_FILE}\` holds the generated
parameter tables it reads on demand. The skill carries instructions only: the MCP server itself must also be
connected in the same client (it signs each user in through Authentik, OAuth).

## Install

- **LibreChat**: Skills > Upload a skill, with this zip or the \`.skill\` download; switch it on for the agent.
  The MCP server is configured with the \`librechat-mcp.yaml\` download.
- **claude.ai**: Customize > Skills > Upload skill, with this zip (per user).
- **Claude Code**: unzip so the folder lands at \`.claude/skills/${SKILL_NAME}/SKILL.md\` (project) or
  \`~/.claude/skills/${SKILL_NAME}/SKILL.md\` (personal).

Download it again after an upgrade: \`${SKILL_REFERENCE_FILE}\` is generated from the running server.
`;
}

// ---------------------------------------------------------------------------- zip (store/deflate, no dependency)

function dosDateTime(d: Date): { time: number; date: number } {
  const y = Math.max(1980, d.getUTCFullYear());
  return {
    time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2),
    date: ((y - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate(),
  };
}

/** A plain ZIP archive (deflate, UTF-8 names, no zip64: the files here are a few tens of KB). */
export function buildZipArchive(files: Array<{ name: string; content: string | Buffer }>, at: Date): Buffer {
  const { time, date } = dosDateTime(at);
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8');
    const data = typeof f.content === 'string' ? Buffer.from(f.content, 'utf8') : f.content;
    const packed = zlib.deflateRawSync(data, { level: 9 });
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, packed);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(0x0314, 4); // made by: Unix, 2.0
    c.writeUInt16LE(20, 6);
    c.writeUInt16LE(0x0800, 8);
    c.writeUInt16LE(8, 10);
    c.writeUInt16LE(time, 12);
    c.writeUInt16LE(date, 14);
    c.writeUInt32LE(crc, 16);
    c.writeUInt32LE(packed.length, 20);
    c.writeUInt32LE(data.length, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt32LE(((0o100644) << 16) >>> 0, 38); // -rw-r--r--
    c.writeUInt32LE(offset, 42);
    central.push(c, name);
    offset += local.length + name.length + packed.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

function buildSkillZip(doc: McpSkillsDoc): Buffer {
  const files = buildSkillFiles(doc);
  const parsed = new Date(doc.generatedAt);
  const at = Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  return buildZipArchive([
    { name: `${SKILL_NAME}/SKILL.md`, content: files.skillMd },
    ...(files.reference !== null ? [{ name: `${SKILL_NAME}/${SKILL_REFERENCE_FILE}`, content: files.reference }] : []),
    { name: `${SKILL_NAME}/README.md`, content: buildSkillReadme(doc) },
  ], at);
}

// ---------------------------------------------------------------------------- LibreChat

/** The LibreChat server name: also the segment of the redirect URI registered in Authentik (docs/mcp.md). */
export const LIBRECHAT_SERVER_NAME = 'bdhelper';
export const LIBRECHAT_SECRET_ENV = 'BDHELPER_MCP_CLIENT_SECRET';
export const LITELLM_KEY_ENV = 'LITELLM_MCP_KEY';
const env = (name: string): string => '$' + `{${name}}`;

export function buildLibreChatObject(doc: McpSkillsDoc, client: SkillsClientConfig): { mcpServers: Record<string, Record<string, unknown>> } {
  return {
    mcpServers: {
      [LIBRECHAT_SERVER_NAME]: {
        type: 'streamable-http',
        url: doc.mcpUrl,
        title: BRAND_NAME,
        description: 'Bitdefender GravityZone incidents, hosts, quarantine and custom detection rules (read-only, as the signed-in user).',
        startup: false,
        requiresOAuth: true,
        oauth: {
          authorization_url: client.authorizationUrl,
          token_url: client.tokenUrl,
          client_id: client.clientId,
          client_secret: env(LIBRECHAT_SECRET_ENV),
          scope: client.scope,
          redirect_uri: `https://<librechat-host>/api/mcp/${LIBRECHAT_SERVER_NAME}/oauth/callback`,
          token_exchange_method: 'default_post',
        },
        timeout: 60000,
        initTimeout: 30000,
        serverInstructions: doc.markdown,
      },
    },
  };
}

const LIBRECHAT_KEY_COMMENTS: Record<string, string> = {
  url: ' The MCP endpoint. Through LiteLLM: LiteLLM\'s URL for this server instead (e.g. https://<litellm-host>/bdhelper/mcp;\n'
    + ' the path differs between LiteLLM versions), and uncomment the headers block below.',
  startup: ' false: no connection before the user has signed in.',
  requiresOAuth: ' Each user signs in to Authentik once (a pop-up); LibreChat keeps and refreshes their tokens.\n'
    + ' Through LiteLLM only, LiteLLM\'s own key travels in x-litellm-api-key so Authorization stays the user\'s token:\n'
    + ' headers:\n'
    + `   x-litellm-api-key: "${env(LITELLM_KEY_ENV)}"`,
  oauth: ' authorization_url / token_url: Authentik\'s GLOBAL endpoints (not under the application slug).\n'
    + ' client_id: the provider\'s client id (= MCP_RESOURCE_URL). client_secret: from LibreChat\'s environment.\n'
    + ` redirect_uri: must equal the provider's one strict redirect URI; "${LIBRECHAT_SERVER_NAME}" is this entry's name.\n`
    + ' default_post sends the client id and secret in the token request body (the id is a URL).',
  timeout: ' ms; above bdhelper\'s MCP_TOOL_TIMEOUT_MS (45 s by default).',
  serverInstructions: ' A string replaces the server\'s own short instructions: this is the SKILLS.md briefing.',
};

export function buildLibreChatYaml(doc: McpSkillsDoc, client: SkillsClientConfig): string {
  const ydoc = new Document(buildLibreChatObject(doc, client));
  ydoc.commentBefore = ` ${BRAND_NAME} MCP server for LibreChat: merge "mcpServers.${LIBRECHAT_SERVER_NAME}" into librechat.yaml.\n`
    + ` Generated ${doc.generatedAt}. Replace every <...> placeholder; set ${LIBRECHAT_SECRET_ENV} in LibreChat's environment.\n`
    + ' Setup and troubleshooting: docs/mcp.md of bdhelper.\n'
    + ' Schema: https://www.librechat.ai/docs/configuration/librechat_yaml/object_structure/mcp_servers';
  const servers = ydoc.get('mcpServers', true);
  const entry = isMap(servers) ? servers.get(LIBRECHAT_SERVER_NAME, true) : null;
  if (!isMap(entry)) throw new Error(`librechat yaml: mcpServers.${LIBRECHAT_SERVER_NAME} node missing`);
  for (const pair of entry.items) {
    if (!isScalar(pair.key)) continue;
    const k = String(pair.key.value);
    const c = LIBRECHAT_KEY_COMMENTS[k];
    if (c) pair.key.commentBefore = c;
    if (k === 'serverInstructions' && isScalar(pair.value)) pair.value.type = Scalar.BLOCK_LITERAL;
  }
  return ydoc.toString({ lineWidth: 0 });
}

// ---------------------------------------------------------------------------- one download

export interface SkillsDownload { filename: string; contentType: string; body: Buffer }

export function buildSkillsDownload(key: SkillsFormatKey, doc: McpSkillsDoc, client: SkillsClientConfig): SkillsDownload {
  const fmt = getSkillsFormat(key);
  const out = (body: Buffer | string): SkillsDownload => ({ filename: fmt.filename, contentType: fmt.contentType, body: typeof body === 'string' ? Buffer.from(body, 'utf8') : body });
  switch (key) {
    case 'md':
    case 'txt':
      // Verbatim: the document already says what it is and when it was generated
      return out(doc.markdown);
    case 'skill-zip':
    case 'skill':
      return out(buildSkillZip(doc));
    case 'librechat-yaml':
      return out(buildLibreChatYaml(doc, client));
  }
}
