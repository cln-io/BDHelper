/** SKILLS.md download formats (src/mcp/skills-formats.ts): every format builds, the zip layout, the Agent Skill limits, LibreChat YAML parses. */
import zlib from 'zlib';
import { parse as parseYaml, parseDocument } from 'yaml';
import { buildMcpSkillsDoc, splitSkillsMarkdown, type McpSkillsDoc } from '../../src/mcp/skills-doc';
import {
  SKILLS_FORMATS, SKILL_NAME, SKILL_REFERENCE_FILE, buildLibreChatObject, buildLibreChatYaml, buildSkillFiles, buildSkillsDownload,
  buildZipArchive, isSkillsFormatKey, skillDescription, type SkillsClientConfig,
} from '../../src/mcp/skills-formats';

const ORIGIN = 'https://bdhelper.example.test';
const CLIENT: SkillsClientConfig = {
  clientId: `${ORIGIN}/mcp`,
  authorizationUrl: 'https://auth.example.test/application/o/authorize/',
  tokenUrl: 'https://auth.example.test/application/o/token/',
  scope: 'openid email profile offline_access bdhelper-mcp',
};

/** Entries of a ZIP (central directory → local headers), inflated, with their CRC checked. */
function readZip(buf: Buffer): Array<{ name: string; text: string }> {
  const eocd = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  expect(eocd).toBeGreaterThan(0);
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const out: Array<{ name: string; text: string }> = [];
  for (let i = 0; i < count; i++) {
    expect(buf.readUInt32LE(p)).toBe(0x02014b50);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const csize = buf.readUInt32LE(p + 20);
    const usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28);
    const elen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    const local = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nlen).toString('utf8');
    expect(buf.readUInt32LE(local)).toBe(0x04034b50);
    const lnlen = buf.readUInt16LE(local + 26);
    const lelen = buf.readUInt16LE(local + 28);
    const data = buf.subarray(local + 30 + lnlen + lelen, local + 30 + lnlen + lelen + csize);
    const raw = method === 8 ? zlib.inflateRawSync(data) : data;
    expect(raw.length).toBe(usize);
    expect(zlib.crc32(raw)).toBe(crc);
    out.push({ name, text: raw.toString('utf8') });
    p += 46 + nlen + elen + clen;
  }
  return out;
}

function frontmatter(md: string): Record<string, unknown> {
  const m = /^---\n([\s\S]*?)\n---\n/.exec(md);
  expect(m).not.toBeNull();
  return parseYaml(m![1]);
}

describe('SKILLS.md formats', () => {
  let doc: McpSkillsDoc;
  beforeAll(async () => { doc = await buildMcpSkillsDoc({ mcpUrl: `${ORIGIN}/mcp`, origin: ORIGIN }); });

  test('the list: unique keys, every one builds with its filename and content type', async () => {
    const keys = SKILLS_FORMATS.map(f => f.key);
    expect(new Set(keys).size).toBe(keys.length);
    expect(keys).toEqual(['md', 'txt', 'skill-zip', 'skill', 'librechat-yaml']);
    for (const f of SKILLS_FORMATS) {
      expect(isSkillsFormatKey(f.key)).toBe(true);
      const d = buildSkillsDownload(f.key, doc, CLIENT);
      expect(d.filename).toBe(f.filename);
      expect(d.contentType).toBe(f.contentType);
      expect(d.body.length).toBeGreaterThan(1000);
    }
    expect(isSkillsFormatKey('claude-desktop')).toBe(false);
    expect(isSkillsFormatKey(undefined)).toBe(false);
  });

  test('md and txt are the document verbatim', () => {
    expect(buildSkillsDownload('md', doc, CLIENT).body.toString('utf8')).toBe(doc.markdown);
    expect(buildSkillsDownload('txt', doc, CLIENT).body.toString('utf8')).toBe(doc.markdown);
  });

  test('Agent Skill zip: <name>/SKILL.md + REFERENCE.md + README.md; .skill is the same archive', () => {
    const zip = buildSkillsDownload('skill-zip', doc, CLIENT).body;
    expect(buildSkillsDownload('skill', doc, CLIENT).body.equals(zip)).toBe(true);
    const entries = readZip(zip);
    expect(entries.map(e => e.name)).toEqual([`${SKILL_NAME}/SKILL.md`, `${SKILL_NAME}/${SKILL_REFERENCE_FILE}`, `${SKILL_NAME}/README.md`]);
    const files = buildSkillFiles(doc);
    expect(entries[0].text).toBe(files.skillMd);
    expect(entries[1].text).toBe(files.reference);
    // The narrative is in SKILL.md, the generated reference in REFERENCE.md
    const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
    expect(entries[0].text).toContain(narrative.trim().split('\n')[0]);
    expect(entries[0].text).toContain(SKILL_REFERENCE_FILE);
    expect(entries[0].text).not.toContain('#### `list_incidents`');
    expect(entries[1].text).toContain(reference!.split('\n')[0]);
    expect(entries[1].text).toContain('#### `list_incidents`');
    expect(entries[2].text).toContain('.claude/skills/bdhelper-mcp/SKILL.md');
  });

  test('SKILL.md: frontmatter name / description within the Agent Skills limits, body under 500 lines', () => {
    const { skillMd } = buildSkillFiles(doc);
    const fm = frontmatter(skillMd);
    expect(Object.keys(fm).sort()).toEqual(['description', 'name']);
    expect(fm.name).toBe(SKILL_NAME);
    expect(String(fm.name)).toMatch(/^[a-z0-9-]{1,64}$/);
    expect(String(fm.name)).not.toMatch(/anthropic|claude/);
    const d = String(fm.description);
    expect(d).toBe(skillDescription(doc.mcpUrl));
    expect(d.length).toBeLessThanOrEqual(1024);
    expect(d.length).toBeLessThanOrEqual(260); // LibreChat shows the model about 250 characters
    expect(d).not.toMatch(/[<>]/);
    expect(d).toMatch(/^Investigates .* Use when /);
    const body = skillMd.replace(/^---\n[\s\S]*?\n---\n/, '');
    expect(body.split('\n').length).toBeLessThan(500);
    expect(skillMd.split('\n').length).toBeLessThan(500);
  });

  test('a document without a reference stays whole in SKILL.md', () => {
    const whole = { ...doc, markdown: '# bdhelper MCP\n\nno reference here\n' };
    expect(buildSkillFiles(whole)).toEqual({ skillMd: expect.stringContaining('no reference here'), reference: null });
    expect(readZip(buildSkillsDownload('skill-zip', whole, CLIENT).body).map(e => e.name)).toEqual([`${SKILL_NAME}/SKILL.md`, `${SKILL_NAME}/README.md`]);
  });

  test('LibreChat YAML parses back to the object: streamable-http, OAuth with placeholders, the document as serverInstructions', () => {
    const text = buildSkillsDownload('librechat-yaml', doc, CLIENT).body.toString('utf8');
    expect(text).toBe(buildLibreChatYaml(doc, CLIENT));
    const yd = parseDocument(text);
    expect(yd.errors).toEqual([]);
    const parsed = yd.toJS();
    expect(parsed).toEqual(buildLibreChatObject(doc, CLIENT));
    const s = parsed.mcpServers.bdhelper;
    expect(s).toMatchObject({ type: 'streamable-http', url: `${ORIGIN}/mcp`, requiresOAuth: true, startup: false, serverInstructions: doc.markdown });
    expect(s.oauth).toEqual({
      authorization_url: CLIENT.authorizationUrl, token_url: CLIENT.tokenUrl, client_id: CLIENT.clientId,
      client_secret: '${BDHELPER_MCP_CLIENT_SECRET}', scope: CLIENT.scope,
      redirect_uri: 'https://<librechat-host>/api/mcp/bdhelper/oauth/callback', token_exchange_method: 'default_post',
    });
    // The LiteLLM header option is there, commented out (not a key)
    expect(s.headers).toBeUndefined();
    expect(text).toMatch(/^\s*#\s+x-litellm-api-key: "\$\{LITELLM_MCP_KEY\}"$/m);
    // serverInstructions as a block literal, not one escaped line
    expect(text).toMatch(/serverInstructions: \|/);
  });

  test('buildZipArchive: names, sizes and CRCs a reader accepts', () => {
    const z = buildZipArchive([{ name: 'a/x.txt', content: 'hello' }, { name: 'a/ü.md', content: Buffer.from('x'.repeat(5000)) }], new Date('2026-12-01T10:20:30Z'));
    expect(readZip(z)).toEqual([{ name: 'a/x.txt', text: 'hello' }, { name: 'a/ü.md', text: 'x'.repeat(5000) }]);
  });
});
