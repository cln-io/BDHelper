/**
 * evals/mcp/cases.yaml (docs/mcp-evals.md) against the current tool list: every tool and argument name a case uses
 * exists, so a rename breaks CI instead of silently breaking the tool-choice evals. Flag-gated cases are checked
 * against the list with their flag on; optional cases / alternatives are skipped while their tool is not listed.
 * Also the scorer itself. No model, no network, no console: the list comes from listMcpServerInProcess.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { listMcpServerInProcess } from '../../src/mcp/skills-doc';
import {
  flagEnv, flagSets, openAiTools, parseEvalSuite, planCase, scoreFirstTurn, toolIndex, type EvalSuite, type ToolIndex,
} from '../../src/mcp/evals';

const CASES = readFileSync(join(__dirname, '../../evals/mcp/cases.yaml'), 'utf8');

describe('MCP tool-choice eval cases', () => {
  let suite: EvalSuite;
  const indexes = new Map<string | null, ToolIndex>();
  const raws = new Map<string | null, Array<Record<string, unknown>>>();

  beforeAll(async () => {
    suite = parseEvalSuite(CASES);
    for (const flag of flagSets(suite)) {
      const lists = await listMcpServerInProcess(flagEnv(flag));
      indexes.set(flag, toolIndex(lists.tools));
      raws.set(flag, lists.tools);
    }
  });

  test('the case file parses and has a useful size', () => {
    expect(suite.cases.length).toBeGreaterThanOrEqual(20);
    expect(suite.threshold).toBeGreaterThan(0);
  });

  test('every tool and argument name exists in the current tool list (flag-gated cases with their flag on)', () => {
    const errors: string[] = [];
    let planned = 0;
    const known = new Set([...indexes.values()].flatMap(i => [...i.keys()]));
    for (const c of suite.cases) {
      const plan = planCase(c, indexes.get(c.requires)!, known);
      errors.push(...plan.errors);
      if (!plan.skip) planned++;
    }
    expect(errors).toEqual([]);
    // Only optional cases may be skipped
    expect(planned).toBeGreaterThanOrEqual(suite.cases.filter(c => !c.optional).length);
  });

  test('tools without an eval case are reported (a warning, so a new tool never breaks CI by itself)', () => {
    const covered = new Set(suite.cases.flatMap(c => c.expect.map(a => a.tool)));
    const listed = new Set([...indexes.values()].flatMap(i => [...i.keys()]));
    const uncovered = [...listed].filter(t => !covered.has(t));
    if (uncovered.length) console.warn(`evals/mcp/cases.yaml: no case expects ${uncovered.join(', ')}; add one (docs/mcp-evals.md)`);
    // The original tool set is covered
    for (const t of ['list_incidents', 'investigate_incident', 'get_incident', 'get_host_timeline', 'find_incidents_by_indicator', 'summarize_incidents', 'search_events',
      'list_hosts', 'get_host', 'list_tags', 'list_activity', 'list_quarantine', 'list_detection_rules', 'get_detection_rule', 'get_status',
      'get_documentation', 'list_live_queries', 'run_live_query', 'get_live_query_results']) expect(covered).toContain(t);
  });

  test('no real-looking identifiers: IPs are documentation ranges, domains are *.example', () => {
    for (const ip of CASES.match(/\b\d{1,3}(\.\d{1,3}){3}\b/g) ?? []) expect(ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
    for (const d of CASES.match(/\b[a-z0-9-]+(\[\.\]|\.)(com|net|org|io|eu|be|de|nl|fr)\b/gi) ?? []) expect(d).toBe('not allowed');
  });

  test('tools are sent in the OpenAI function format with their JSON Schema', () => {
    const tools = openAiTools(raws.get(null)!);
    expect(tools.length).toBe(indexes.get(null)!.size);
    const inc = tools.find(t => (t.function as { name: string }).name === 'investigate_incident')!.function as { parameters: { properties: object; required: string[] } };
    expect(Object.keys(inc.parameters.properties)).toContain('incident');
    expect(inc.parameters.required).toEqual(['incident']);
  });
});

describe('planCase / scoreFirstTurn', () => {
  const index = toolIndex([
    { name: 'list_incidents', inputSchema: { type: 'object', properties: { severity: { type: 'string', enum: ['low', 'high'] }, host: { type: 'string' }, last_days: { type: 'integer' } } } },
    { name: 'search_events', inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] } },
  ]);
  const suiteOf = (yaml: string) => parseEvalSuite(`cases:\n${yaml}`);

  test('unknown tools, arguments and enum values are errors; optional ones are skipped', () => {
    const s = suiteOf(`
  - id: a
    question: q
    expect:
      - tool: list_incidents
        required_args: [sevrity]
        arg_values: { severity: [critical] }
      - tool: get_nothing
    forbidden_tools: [run_nothing, { tool: later_tool, optional: true }]
  - id: b
    optional: true
    question: q
    expect: [{ tool: get_host_timeline }]
  - id: c
    question: q
    expect:
      - { tool: get_host_timeline, optional: true }
      - { tool: search_events }
`);
    const [a, b, c] = s.cases.map(x => planCase(x, index));
    expect(a.errors).toEqual([
      'a: unknown tool get_nothing',
      'a: list_incidents has no argument sevrity',
      'a: list_incidents.severity has no value critical',
      'a: unknown forbidden tool run_nothing',
    ]);
    expect(b).toMatchObject({ skip: 'not listed: get_host_timeline', errors: [] });
    expect(c).toMatchObject({ skip: null, errors: [] });
    expect(c.expect.map(x => x.tool)).toEqual(['search_events']);
  });

  test('structural errors are reported together', () => {
    expect(() => suiteOf(`
  - id: Bad_Id
    question: q
    requires: LIVE
    expect: [{ tool: x, extra: 1 }]
    forbidden_tools: [x]
`)).toThrow(/id must be kebab-case[\s\S]*requires must be[\s\S]*unknown key extra[\s\S]*both expected and forbidden/);
  });

  test('requires takes one flag or a list (all on): one canonical key, its environment', () => {
    const s = suiteOf(`
  - id: a
    question: q
    requires: [MCP_WRITE_ACTIONS_ENABLED, MCP_RESPONSE_ACTIONS_ENABLED]
    expect: [{ tool: none }]
  - id: b
    question: q
    requires: [MCP_RESPONSE_ACTIONS_ENABLED, MCP_WRITE_ACTIONS_ENABLED]
    expect: [{ tool: none }]
`);
    expect(s.cases.map(c => c.requires)).toEqual(['MCP_RESPONSE_ACTIONS_ENABLED+MCP_WRITE_ACTIONS_ENABLED', 'MCP_RESPONSE_ACTIONS_ENABLED+MCP_WRITE_ACTIONS_ENABLED']);
    expect(flagSets(s)).toEqual([null, 'MCP_RESPONSE_ACTIONS_ENABLED+MCP_WRITE_ACTIONS_ENABLED']);
    expect(flagEnv(s.cases[0].requires)).toEqual({ MCP_RESPONSE_ACTIONS_ENABLED: 'true', MCP_WRITE_ACTIONS_ENABLED: 'true' });
    expect(flagEnv(null)).toEqual({});
    expect(() => suiteOf(`
  - id: c
    question: q
    requires: [MCP_WRITE_ACTIONS_ENABLED, nope]
    expect: [{ tool: none }]
`)).toThrow(/requires must be/);
  });

  test('scores only the first calls: tool, required / any-of / forbidden args, values, regex, forbidden and unlisted tools, none', () => {
    const s = suiteOf(`
  - id: a
    question: q
    expect:
      - tool: list_incidents
        required_args: [severity]
        required_any: [last_days, host]
        arg_values: { severity: [high] }
        arg_matches: { host: '^ws-' }
    forbidden_tools: [search_events]
  - id: b
    question: q
    expect: [{ tool: none }]
`);
    const [a, b] = s.cases.map(x => planCase(x, index));
    const call = (name: string, args: object) => ({ name, arguments: JSON.stringify(args) });
    expect(scoreFirstTurn(a, [call('list_incidents', { severity: 'HIGH', last_days: 1 })], index).pass).toBe(true);
    expect(scoreFirstTurn(a, [call('list_incidents', { severity: 'low', last_days: 1 })], index).reasons).toEqual(['list_incidents: severity=low, want high']);
    expect(scoreFirstTurn(a, [call('list_incidents', { severity: 'high' })], index).reasons).toEqual(['list_incidents: needs one of last_days / host']);
    expect(scoreFirstTurn(a, [call('list_incidents', { severity: 'high', host: 'db-1' })], index).reasons[0]).toMatch(/does not match/);
    expect(scoreFirstTurn(a, [call('list_incidents', { severity: 'high', host: 'ws-1' }), call('search_events', { query: 'x' })], index).reasons)
      .toEqual(['called forbidden tool search_events']);
    expect(scoreFirstTurn(a, [call('made_up', {})], index).reasons).toEqual(['called unlisted tool made_up', 'called made_up; want list_incidents']);
    expect(scoreFirstTurn(a, [{ name: 'list_incidents', arguments: '{oops' }], index).pass).toBe(false);
    expect(scoreFirstTurn(a, [], index).reasons).toEqual(['no tool call; want list_incidents']);
    expect(scoreFirstTurn(b, [], index).pass).toBe(true);
    expect(scoreFirstTurn(b, [call('search_events', { query: 'x' })], index).pass).toBe(false);
  });

  test('a call the server would refuse never passes: schema (required, type, enum, closed objects), missing arguments, forbidden arg sent as null', () => {
    const closed = toolIndex([
      { name: 'get_status', inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
      { name: 'list_incidents', inputSchema: { type: 'object', properties: { severity: { type: 'string', enum: ['low', 'high'] }, last_days: { type: 'integer' }, host: { type: 'string' } } } },
      { name: 'search_events', inputSchema: { type: 'object', properties: { query: { type: 'string' }, host: { type: 'string' } }, required: ['query'] } },
    ]);
    const s = parseEvalSuite(`cases:
  - { id: a, question: q, expect: [{ tool: get_status }] }
  - { id: b, question: q, expect: [{ tool: search_events, required_any: [host, query] }] }
  - { id: c, question: q, expect: [{ tool: list_incidents, forbidden_args: [host] }] }
`);
    const [a, b, c] = s.cases.map(x => planCase(x, closed));
    expect(scoreFirstTurn(a, [{ name: 'get_status', arguments: '{}' }], closed).pass).toBe(true);
    expect(scoreFirstTurn(a, [{ name: 'get_status', arguments: null }], closed).reasons).toEqual(['get_status: arguments are not a JSON object']);
    expect(scoreFirstTurn(a, [{ name: 'get_status', arguments: '' }], closed).pass).toBe(false);
    expect(scoreFirstTurn(a, [{ name: 'get_status', arguments: '{"verbose":true}' }], closed).reasons).toEqual(['get_status: has no argument verbose']);
    expect(scoreFirstTurn(b, [{ name: 'search_events', arguments: '{"host":"ws-1"}' }], closed).reasons).toEqual(['search_events: missing required query']);
    expect(scoreFirstTurn(c, [{ name: 'list_incidents', arguments: '{"last_days":"7"}' }], closed).reasons).toEqual(['list_incidents: last_days is not an integer']);
    expect(scoreFirstTurn(c, [{ name: 'list_incidents', arguments: '{"severity":"High"}' }], closed).pass).toBe(true);
    expect(scoreFirstTurn(c, [{ name: 'list_incidents', arguments: '{"severity":"urgent"}' }], closed).reasons[0]).toMatch(/severity=urgent is not one of low \| high/);
    // Open schema: an extra argument is ignored by the server, not an error; a forbidden one sent as null still counts
    expect(scoreFirstTurn(c, [{ name: 'list_incidents', arguments: '{"extra":1}' }], closed).pass).toBe(true);
    expect(scoreFirstTurn(c, [{ name: 'list_incidents', arguments: '{"host":null}' }], closed).reasons).toEqual(['list_incidents: must not send host']);
  });
});
