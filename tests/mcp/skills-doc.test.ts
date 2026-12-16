/** SKILLS.md (src/mcp/skills-doc.ts): built from the live registry, every tool / prompt / resource present and guided, example values only. */
import {
  buildMcpSkillsDoc, getMcpReference, MCP_REFERENCE_HEADING, resetMcpReferenceCacheForTests, splitSkillsMarkdown, toolsWithoutNarrative,
} from '../../src/mcp/skills-doc';
import { TOOLS, toolsFor } from '../../src/mcp/server';
import { DOC_TOPICS } from '../../src/mcp/docs';

const ORIGIN = 'https://bdhelper.example.test';
const MCP_URL = `${ORIGIN}/mcp`;

describe('SKILLS.md', () => {
  afterEach(() => resetMcpReferenceCacheForTests());

  test('the reference comes from the server\'s own lists: every registered tool, prompt and resource', async () => {
    const ref = await getMcpReference();
    // The live tools/list answer agrees with the registry (order included), with descriptions and schemas; Live Search
    // is off by default, so its tools are not listed
    expect(ref.tools.map(t => t.name)).toEqual(toolsFor(TOOLS, false).map(t => t.name));
    expect(ref.tools.map(t => t.name)).not.toContain('run_live_query');
    for (const t of ref.tools) {
      const def = TOOLS.find(d => d.name === t.name)!;
      expect(t.description).toBe(def.description);
      expect(t.readOnly).toBe(def.readOnly);
      expect(t.params.map(p => p.name).sort()).toEqual(Object.keys(def.input.shape).sort());
    }
    // The docs topics, then the briefing itself as an Agent Skill (src/mcp/skills-mcp.ts) and its resource template
    expect(ref.resources.map(r => r.uri)).toEqual([...DOC_TOPICS.map(t => `bdhelper://docs/${t}`), 'skill://bdhelper-mcp/SKILL.md']);
    expect(ref.resourceTemplates.map(r => r.uri)).toEqual(['skill://{+path}']);
    expect(ref.prompts.map(p => p.name)).toEqual(['investigate_incident', 'triage_incident', 'hunt_indicator', 'daily_review']);
    expect(ref.prompts[0].args).toEqual([expect.objectContaining({ name: 'incident', required: true })]);

    const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
    expect(doc.referenceAvailable).toBe(true);
    expect([doc.tools, doc.resources, doc.prompts]).toEqual([ref.tools.length, ref.resources.length + ref.resourceTemplates.length, ref.prompts.length]);
    for (const t of ref.tools) expect(doc.markdown).toContain(`#### \`${t.name}\``);
    for (const p of ref.prompts) expect(doc.markdown).toContain(`#### \`${p.name}\``);
    for (const r of ref.resources) expect(doc.markdown).toContain(`\`${r.uri}\``);
    // Required parameters are marked; enums are spelled out
    expect(doc.markdown).toMatch(/\| `incident` \| `string` \| \*\*yes\*\* \|/);
    expect(doc.markdown).toContain('`alerts` / `nodes` / `actions`');
    expect(doc.bytes).toBe(Buffer.byteLength(doc.markdown));
    expect(doc.lines).toBe(doc.markdown.split('\n').length);
  });

  test('every registered tool is named in the hand-written narrative (no "without guidance" line)', async () => {
    const ref = await getMcpReference();
    const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
    const { narrative, reference } = splitSkillsMarkdown(doc.markdown);
    expect(reference).not.toBeNull();
    expect(toolsWithoutNarrative(ref, narrative)).toEqual([]);
    expect(doc.markdown).not.toContain('Tools without narrative guidance');
    // The prompt and the docs topics are named too
    expect(narrative).toContain('The prompt `investigate_incident`');
    for (const t of DOC_TOPICS) expect(narrative).toContain(`\`${t}\``);
  });

  test('with MCP_LIVE_SEARCH_ENABLED=true the Live Search tools are listed and guided, and the document says it is on', async () => {
    const before = process.env.MCP_LIVE_SEARCH_ENABLED;
    process.env.MCP_LIVE_SEARCH_ENABLED = 'true';
    try {
      resetMcpReferenceCacheForTests();
      const ref = await getMcpReference();
      expect(ref.tools.map(t => t.name)).toEqual(toolsFor(TOOLS, true).map(t => t.name));
      expect(ref.tools.find(t => t.name === 'run_live_query')!.readOnly).toBe(false);
      const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
      const { narrative } = splitSkillsMarkdown(doc.markdown);
      expect(toolsWithoutNarrative(ref, narrative)).toEqual([]);
      expect(narrative).toContain('on this instance it is **ON**');
    } finally {
      if (before === undefined) delete process.env.MCP_LIVE_SEARCH_ENABLED; else process.env.MCP_LIVE_SEARCH_ENABLED = before;
      resetMcpReferenceCacheForTests();
    }
  });

  test('with MCP_WRITE_ACTIONS_ENABLED=true the propose tools are listed and guided (nothing is written without approval)', async () => {
    const before = process.env.MCP_WRITE_ACTIONS_ENABLED;
    process.env.MCP_WRITE_ACTIONS_ENABLED = 'true';
    try {
      resetMcpReferenceCacheForTests();
      const ref = await getMcpReference();
      expect(ref.tools.map(t => t.name)).toEqual(toolsFor(TOOLS, false, true).map(t => t.name));
      expect(ref.tools.map(t => t.name)).toContain('propose_incident_note');
      const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
      const { narrative } = splitSkillsMarkdown(doc.markdown);
      expect(toolsWithoutNarrative(ref, narrative)).toEqual([]);
      expect(narrative).toContain('**it writes nothing**');
    } finally {
      if (before === undefined) delete process.env.MCP_WRITE_ACTIONS_ENABLED; else process.env.MCP_WRITE_ACTIONS_ENABLED = before;
      resetMcpReferenceCacheForTests();
    }
  });

  test('the narrative reuses the documentation topics (error codes, investigation procedure) instead of copies', async () => {
    const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
    expect(doc.markdown).toContain('### Error codes');
    expect(doc.markdown).toContain('`console_unavailable`: no console session right now');
    expect(doc.markdown).toContain('1. **The bundle**: `investigate_incident { incident }`');
    for (const h of ['## 0. ', '## 1. ', '## 2. ', '## 3. ', '## 4. ', '## 5. ', '## 6. ', '## 7. ', '## 8. ', '## 9. ', MCP_REFERENCE_HEADING]) expect(doc.markdown).toContain(h);
  });

  test('the briefing tells the model to cite incidents as console links and the rest with dashboardUrl', async () => {
    const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
    expect(doc.markdown).toContain('[#<number>](<consoleUrl>)');
    expect(doc.markdown).toContain('[name](<dashboardUrl>)');
    expect(doc.markdown).toContain('never from an incident number');
    expect(doc.markdown).toContain('[name](<dashboardUrl>) ([console](<consoleUrl>))');
    expect(doc.markdown).toContain('cite the dashboard link first');
  });

  test('URLs are the given ones; only example values otherwise', async () => {
    const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
    expect(doc.markdown).toContain(`MCP endpoint: \`${MCP_URL}\``);
    expect(doc.markdown).toContain(`${ORIGIN}/dashboard`);
    expect(doc.dashboardUrl).toBe(`${ORIGIN}/dashboard`);
    const hosts = new Set([...doc.markdown.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map(m => m[1].toLowerCase()));
    for (const h of hosts) expect(h).toMatch(/(^|\.)example\.(test|com)$/);
    const dotted = [...doc.markdown.matchAll(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|eu|be|io|local|lan)\b/gi)].map(m => m[0].toLowerCase());
    for (const d of dotted) expect(d).toMatch(/example\./);
  });

  test('a registry that cannot be read renders a marked section, is not cached, and is retried', async () => {
    let calls = 0;
    resetMcpReferenceCacheForTests(async () => { calls++; throw new Error('lists unreadable'); });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const doc = await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
      expect(doc.referenceAvailable).toBe(false);
      expect([doc.tools, doc.resources, doc.prompts]).toEqual([0, 0, 0]);
      expect(doc.markdown).toContain('REFERENCE UNAVAILABLE');
      expect(doc.markdown).toContain('lists unreadable');
      expect(doc.markdown).toContain('counts unavailable');
      await buildMcpSkillsDoc({ mcpUrl: MCP_URL, origin: ORIGIN });
      expect(calls).toBe(2);
      const logged = [...warn.mock.calls, ...err.mock.calls].map(a => a.join(' ')).join('\n');
      expect(logged).toContain('SKILLS.md: the tool reference could not be built: lists unreadable');
    } finally {
      warn.mockRestore();
      err.mockRestore();
    }
  });

  test('splitSkillsMarkdown cuts at the reference heading only', () => {
    expect(splitSkillsMarkdown('# t\n\nbody\n')).toEqual({ narrative: '# t\n\nbody\n', reference: null });
    const s = splitSkillsMarkdown(`# t\n\nbody\n${MCP_REFERENCE_HEADING}\n\nref text\n`);
    expect(s).toEqual({ narrative: '# t\n\nbody\n', reference: 'ref text\n' });
  });
});
