/** Guard: the MCP documentation (src/mcp/docs.ts) cannot drift from the registered tools, and uses example values only. */
import { DOC_TOPICS, documentation } from '../../src/mcp/docs';
import { TOOLS, INSTRUCTIONS } from '../../src/mcp/server';

describe('MCP documentation', () => {
  test('every registered tool has a section in the tools topic, and every section is a registered tool', () => {
    const text = documentation('tools', 'https://bdhelper.example.com');
    const sections = [...text.matchAll(/^### ([a-z_]+)$/gm)].map(m => m[1]);
    expect(sections.sort()).toEqual(TOOLS.map(t => t.name).sort());
  });

  test('tool descriptions and the server instructions only name tools that exist', () => {
    const names = new Set(TOOLS.map(t => t.name));
    const mentioned = (s: string) => [...s.matchAll(/\b((?:search|list|get|investigate|summarize|find)_[a-z_]+)\b/g)].map(m => m[1]);
    for (const n of mentioned(INSTRUCTIONS)) expect(names).toContain(n);
    for (const t of TOOLS) for (const n of mentioned(t.description)) expect(names).toContain(n);
    // The documentation topics too: no renamed or removed tool survives in them
    for (const topic of DOC_TOPICS) for (const n of mentioned(documentation(topic, ''))) expect(names).toContain(n);
  });

  test('descriptions stay short: first sentence names what the tool does, at most about 300 characters each', () => {
    for (const t of TOOLS) {
      expect(t.description.length).toBeLessThanOrEqual(300);
      expect(t.description).not.toMatch(/\n/);
    }
    // Incident tools first
    expect(TOOLS.slice(0, 3).map(t => t.name)).toEqual(['list_incidents', 'investigate_incident', 'get_incident']);
    // Every argument is described
    for (const t of TOOLS) for (const [k, v] of Object.entries(t.input.shape)) expect([t.name, k, (v as { description?: string }).description]).toEqual([t.name, k, expect.any(String)]);
  });

  test('every topic resolves, dashboard links use the configured origin', () => {
    for (const t of DOC_TOPICS) {
      const text = documentation(t, 'https://bdhelper.example.com');
      expect(text.length).toBeGreaterThan(100);
      expect(text).not.toContain('{dashboard}');
    }
    expect(documentation('quarantine', 'https://bdhelper.example.com')).toContain('https://bdhelper.example.com/dashboard/quarantine');
  });

  test('incidents are cited as [#<number>](<consoleUrl>), hosts / rules / quarantine with dashboardUrl, a host consoleUrl after it', () => {
    for (const text of [INSTRUCTIONS, documentation(undefined, '')]) {
      expect(text).toContain('[#<number>](<consoleUrl>)');
      expect(text).toContain('dashboardUrl');
    }
    expect(documentation('investigation', '')).toContain('[#<number>](<consoleUrl>)');
    const tools = documentation('tools', '');
    for (const section of ['list_incidents', 'summarize_incidents', 'get_incident', 'get_host', 'get_detection_rule', 'investigate_incident']) {
      const body = tools.split(`### ${section}\n`)[1].split('\n### ')[0];
      expect([section, body.includes('consoleUrl')]).toEqual([section, true]);
    }
    for (const section of ['list_hosts', 'get_host', 'investigate_incident']) {
      const body = tools.split(`### ${section}\n`)[1].split('\n### ')[0];
      expect([section, /consoleUrl[^,]*console page/.test(body) || body.includes('list_hosts fields')]).toEqual([section, true]);
    }
    expect(documentation(undefined, '')).toContain('never instead of it');
    expect(INSTRUCTIONS).toContain("a host's consoleUrl after it");
    // The model never builds a console link: the host route is not spelled out for it
    const all = [documentation(undefined, ''), ...DOC_TOPICS.map(t => documentation(t, ''))].join('\n');
    expect(all).not.toMatch(/#!\/(?:endpoints?|hosts?|computers?|network)\b/i);
  });

  test('example values only: no real domains, addresses or organisation names; no mention of the assistant vendor', () => {
    const all = [documentation(undefined, ''), ...DOC_TOPICS.map(t => documentation(t, '')), INSTRUCTIONS, ...TOOLS.map(t => t.description)].join('\n');
    const domains = [...all.matchAll(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|be|eu|io|nl|de|fr|local|lan|corp|internal)\b/gi)].map(m => m[0]);
    for (const d of domains) expect(d).toMatch(/(^|\.)example\.(com|net|org)$/i);
    expect(all).not.toMatch(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    expect(all).not.toMatch(/@[a-z0-9-]+\.[a-z]/i);
    expect(all).not.toMatch(/\b(claude|anthropic|openai|chatgpt)\b/i);
  });
});
