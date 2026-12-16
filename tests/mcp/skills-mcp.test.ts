/**
 * The briefing served over MCP as an Agent Skill (src/mcp/skills-mcp.ts, MCP Skills extension through the SDK's
 * ext/skills): the capability is declared, skills/list matches the bytes resources/read serves (digest, size,
 * frontmatter name = URI segment), the files are the skill-zip download's, the instructions point at the skill,
 * and nobody reaches it without passing the endpoint's gates.
 */
import crypto from 'crypto';
import { startJwks, baseEnv, makeApp, mint, accessClaims, post, rpcBody, modern, legacyInit, LEGACY_VERSION, type Keys } from './helpers';
import { readMcpConfig } from '../../src/mcp/config';
import { buildMcpSkillsDoc, resetMcpReferenceCacheForTests } from '../../src/mcp/skills-doc';
import { buildSkillFiles } from '../../src/mcp/skills-formats';
import { buildMcpSkillFiles, skillStamp } from '../../src/mcp/skills-mcp';
import { SKILLS_EXTENSION_ID, SKILL_MD_URI, SKILL_REFERENCE_URI, SKILL_NAME } from '../../src/mcp/skills-uris';
import { INSTRUCTIONS } from '../../src/mcp/server';

let keys: Keys;
let lines: string[];
const spies: jest.SpyInstance[] = [];

beforeAll(async () => { keys = await startJwks(); });
afterAll(() => { keys.server.close(); });
beforeEach(() => {
  resetMcpReferenceCacheForTests();
  lines = [];
  for (const m of ['log', 'warn', 'error'] as const) {
    spies.push(jest.spyOn(console, m).mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); }));
  }
});
afterEach(() => { while (spies.length) spies.pop()!.mockRestore(); });

async function rpc(app: import('express').Application, token: string | null, method: string, params: Record<string, unknown> = {}) {
  const m = modern(method, params);
  const res = await post(app, m.body, token, m.headers);
  return { res, msg: rpcBody(res) };
}

const sha = (text: string): string => `sha256:${crypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex')}`;

describe('the skill over MCP', () => {
  test('the capability is declared (2026-07-28 discover and the 2025 initialize) with resources', async () => {
    const { app } = makeApp(baseEnv(keys));
    const token = await mint(keys.rsa);
    const { msg } = await rpc(app, token, 'server/discover');
    expect(msg.result.capabilities.extensions?.[SKILLS_EXTENSION_ID]).toEqual({});
    expect(msg.result.capabilities.resources).toBeDefined();
    expect(msg.result.instructions).toContain(SKILL_MD_URI);
    const legacy = rpcBody(await post(app, legacyInit(), token, { 'MCP-Protocol-Version': LEGACY_VERSION }));
    expect(legacy.result.capabilities.extensions?.[SKILLS_EXTENSION_ID]).toEqual({});
    expect(INSTRUCTIONS).toContain(SKILL_MD_URI);
  });

  test('skills/list: one entry whose digests and sizes are those of the bytes resources/read serves', async () => {
    const { app } = makeApp(baseEnv(keys));
    const token = await mint(keys.rsa);
    const { msg } = await rpc(app, token, 'skills/list');
    expect(msg.error).toBeUndefined();
    expect(msg.result.skills).toHaveLength(1);
    const skill = msg.result.skills[0];
    expect(skill.uri).toBe(SKILL_MD_URI);
    // frontmatter verbatim; its name is the URI segment before SKILL.md
    expect(skill.frontmatter.name).toBe(SKILL_NAME);
    expect(SKILL_MD_URI.split('/').slice(-2, -1)[0]).toBe(skill.frontmatter.name);
    expect(skill.frontmatter.description).toContain('https://bdhelper.example.test/mcp');
    expect(skill.resources.map((r: { uri: string }) => r.uri).sort()).toEqual([SKILL_REFERENCE_URI, SKILL_MD_URI].sort());
    for (const entry of skill.resources as Array<{ uri: string; digest: string; size: number }>) {
      const read = await rpc(app, token, 'resources/read', { uri: entry.uri });
      expect(read.msg.error).toBeUndefined();
      const content = read.msg.result.contents[0];
      expect(content.uri).toBe(entry.uri);
      expect(content.mimeType).toBe('text/markdown');
      expect(Buffer.byteLength(content.text, 'utf8')).toBe(entry.size);
      expect(sha(content.text)).toBe(entry.digest);
    }
    // skills/get answers the same entry
    const got = await rpc(app, token, 'skills/get', { uri: SKILL_MD_URI });
    expect(got.msg.result.skill).toEqual(skill);
    const missing = await rpc(app, token, 'skills/get', { uri: 'skill://other/SKILL.md' });
    expect(missing.msg.error).toBeDefined();
  });

  test('byte-stable: two requests see the same digests (no time in the served text)', async () => {
    const { app } = makeApp(baseEnv(keys));
    const token = await mint(keys.rsa);
    const a = (await rpc(app, token, 'skills/list')).msg.result.skills[0];
    await new Promise(r => setTimeout(r, 1100));
    resetMcpReferenceCacheForTests(); // a new process would rebuild the reference
    const b = (await rpc(app, token, 'skills/list')).msg.result.skills[0];
    expect(b.resources).toEqual(a.resources);
    const read = await rpc(app, token, 'resources/read', { uri: SKILL_MD_URI });
    expect(read.msg.result.contents[0].text).toContain(`Generated ${skillStamp()}`);
    expect(read.msg.result.contents[0].text).not.toMatch(/\d{4}-\d\d-\d\dT\d\d:\d\d/);
  });

  test('the files are the skill-zip download\'s SKILL.md and REFERENCE.md (one generator)', async () => {
    const cfg = readMcpConfig(baseEnv(keys));
    const served = await buildMcpSkillFiles(cfg);
    const doc = await buildMcpSkillsDoc({ mcpUrl: cfg.resourceUrl, origin: new URL(cfg.resourceUrl).origin, requiredScope: cfg.requiredScope, stamp: skillStamp() });
    const zip = buildSkillFiles(doc);
    expect(served.map(f => f.path)).toEqual(['SKILL.md', 'REFERENCE.md']);
    expect(served[0].text).toBe(zip.skillMd);
    expect(served[1].text).toBe(zip.reference);
    expect(served[0].text.startsWith(`---\nname: ${SKILL_NAME}\n`)).toBe(true);
  });

  test('resources/list names SKILL.md; an unknown skill:// file is not found', async () => {
    const { app } = makeApp(baseEnv(keys));
    const token = await mint(keys.rsa);
    const { msg } = await rpc(app, token, 'resources/list');
    expect(msg.result.resources.map((r: { uri: string }) => r.uri)).toContain(SKILL_MD_URI);
    const nope = await rpc(app, token, 'resources/read', { uri: 'skill://bdhelper-mcp/README.md' });
    expect(nope.msg.error).toBeDefined();
  });

  test('access: no token 401, a token without the scope 403, outside the group 403; nothing of the skill is returned', async () => {
    const { app } = makeApp(baseEnv(keys, { MCP_USER_GROUP: 'edr-analysts' }));
    for (const method of ['skills/list', 'resources/read']) {
      const params = method === 'resources/read' ? { uri: SKILL_MD_URI } : {};
      const none = await rpc(app, null, method, params);
      expect(none.res.status).toBe(401);
      const noScope = await rpc(app, await mint(keys.rsa, accessClaims({ scope: 'openid email profile' })), method, params);
      expect(noScope.res.status).toBe(403);
      const outside = await rpc(app, await mint(keys.rsa, accessClaims({ groups: ['someone-else'] })), method, params);
      expect(outside.res.status).toBe(403);
      for (const r of [none.res, noScope.res, outside.res]) expect(r.text).not.toContain('SKILLS.md');
    }
  });

  test('the access line names the method and the resource read', async () => {
    const { app } = makeApp(baseEnv(keys));
    const token = await mint(keys.rsa);
    await rpc(app, token, 'resources/read', { uri: SKILL_MD_URI });
    expect(lines.some(l => l.includes(`resources/read ${SKILL_MD_URI} -> 200`) && l.includes('user alice'))).toBe(true);
    await rpc(app, token, 'skills/list');
    expect(lines.some(l => l.includes('skills/list -> 200') && l.includes('user alice'))).toBe(true);
  });
});

test('the access line never echoes a URI that is not one of ours', async () => {
  const { app } = makeApp(baseEnv(keys));
  const token = await mint(keys.rsa);
  await rpc(app, token, 'resources/read', { uri: 'file:///home/someone/secret?x=1' });
  expect(lines.some(l => l.includes('resources/read (other uri) ->'))).toBe(true);
  expect(lines.join('\n')).not.toContain('someone');
});
