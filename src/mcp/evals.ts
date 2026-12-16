/**
 * Tool-choice evals for the MCP endpoint (docs/mcp-evals.md): the case file (evals/mcp/cases.yaml), its validation
 * against the tool list a server built by createMcpServer advertises, and the scoring of a model's first tool calls.
 *
 * Pure: no network, no console, no tool is ever executed. The runner (scripts/eval-mcp.ts) does the model calls;
 * tests/mcp/evals-cases.test.ts validates the case file against the current tools so a rename breaks CI.
 */
import { parse as parseYaml } from 'yaml';

export const NO_TOOL = 'none';

export interface EvalAlternative {
  tool: string;
  optional?: boolean;
  required_args?: string[];
  required_any?: string[];
  forbidden_args?: string[];
  arg_values?: Record<string, Array<string | number | boolean>>;
  arg_matches?: Record<string, string>;
}

export interface EvalForbidden { tool: string; optional: boolean }

export interface EvalCase {
  id: string;
  question: string;
  requires: string | null;
  optional: boolean;
  expect: EvalAlternative[];
  forbidden_tools: EvalForbidden[];
}

export interface EvalSuite { threshold: number; cases: EvalCase[] }

/** One listed tool: its argument names and the enum values of those that have one. */
export interface ToolShape {
  args: Set<string>;
  /** Enum values, lower case (for the case file's case-insensitive checks). */
  enums: Map<string, string[]>;
  /** Enum values as advertised (for the schema check of a model's call). */
  exactEnums: Map<string, unknown[]>;
  /** JSON Schema `type` of the arguments that have a single one. */
  types: Map<string, string>;
  required: string[];
  /** The schema says additionalProperties: false (an argument the tool does not have is an error). */
  closed: boolean;
}

/**
 * Why a call's arguments would not pass the advertised inputSchema ([] = they would): a required argument missing,
 * an argument the tool does not have, a wrong JSON type, a value outside the enum. A call the server would refuse
 * does not count as a right tool choice.
 */
export function schemaMismatch(tool: string, shape: ToolShape, args: Json): string[] {
  const out: string[] = [];
  for (const k of shape.required) if (args[k] === undefined || args[k] === null) out.push(`${tool}: missing required ${k}`);
  for (const [k, v] of Object.entries(args)) {
    if (!shape.args.has(k)) {
      if (shape.closed) out.push(`${tool}: has no argument ${k}`);
      continue;
    }
    if (v === null || v === undefined) continue;
    const type = shape.types.get(k);
    const ok = type === 'string' ? typeof v === 'string'
      : type === 'integer' ? Number.isInteger(v)
        : type === 'number' ? typeof v === 'number'
          : type === 'boolean' ? typeof v === 'boolean'
            : type === 'array' ? Array.isArray(v)
              : type === 'object' ? isObj(v) : true;
    if (!ok) { out.push(`${tool}: ${k} is not ${type === 'integer' ? 'an' : 'a'} ${type}`); continue; }
    // Case-insensitive: the server lower-cases its enum words (severity, sort) before checking them
    const allowed = shape.enums.get(k);
    if (allowed && !(Array.isArray(v) ? v : [v]).every(x => allowed.includes(String(x).toLowerCase()))) {
      out.push(`${tool}: ${k}=${valueText(v)} is not one of ${shape.exactEnums.get(k)!.join(' | ')}`);
    }
  }
  return out;
}
export type ToolIndex = Map<string, ToolShape>;

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v);
const FLAG_RE = /^MCP_[A-Z0-9_]+_ENABLED$/;
const ID_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const ALT_KEYS = new Set(['tool', 'optional', 'required_args', 'required_any', 'forbidden_args', 'arg_values', 'arg_matches']);
const CASE_KEYS = new Set(['id', 'question', 'requires', 'optional', 'expect', 'forbidden_tools']);

function strList(v: unknown, where: string, errors: string[]): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.some(x => typeof x !== 'string' || !x)) { errors.push(`${where}: must be a list of names`); return undefined; }
  return v as string[];
}

/** Parse and structurally check the case file (names are checked against the tools by validateSuite). Throws on errors. */
export function parseEvalSuite(text: string): EvalSuite {
  const errors: string[] = [];
  const doc: unknown = parseYaml(text);
  if (!isObj(doc) || !Array.isArray(doc.cases)) throw new Error('cases file: top level must have `cases:` (a list)');
  const defaults = isObj(doc.defaults) ? doc.defaults : {};
  const threshold = defaults.threshold === undefined ? 0.8 : Number(defaults.threshold);
  if (!(threshold >= 0 && threshold <= 1)) errors.push('defaults.threshold must be between 0 and 1');
  const ids = new Set<string>();
  const cases: EvalCase[] = [];
  doc.cases.forEach((raw: unknown, i: number) => {
    const where = `cases[${i}]`;
    if (!isObj(raw)) { errors.push(`${where}: not a mapping`); return; }
    for (const k of Object.keys(raw)) if (!CASE_KEYS.has(k)) errors.push(`${where}: unknown key ${k}`);
    const id = typeof raw.id === 'string' ? raw.id : '';
    if (!ID_RE.test(id)) errors.push(`${where}: id must be kebab-case`);
    else if (ids.has(id)) errors.push(`${where}: duplicate id ${id}`);
    ids.add(id);
    const at = id || where;
    if (typeof raw.question !== 'string' || !raw.question.trim()) errors.push(`${at}: question is missing`);
    // One flag, or a list of flags that must all be on (kept as one key: the names sorted, joined with "+")
    const reqList = raw.requires === undefined ? null : Array.isArray(raw.requires) ? raw.requires.map(String) : [String(raw.requires)];
    if (reqList !== null && (reqList.length === 0 || reqList.some(f => !FLAG_RE.test(f)))) errors.push(`${at}: requires must be an MCP_*_ENABLED flag or a list of them`);
    const requires = reqList === null ? null : [...new Set(reqList)].sort().join('+');
    if (raw.optional !== undefined && typeof raw.optional !== 'boolean') errors.push(`${at}: optional must be true/false`);
    if (!Array.isArray(raw.expect) || raw.expect.length === 0) { errors.push(`${at}: expect must list at least one alternative`); return; }
    const expect: EvalAlternative[] = [];
    raw.expect.forEach((a: unknown, j: number) => {
      const w = `${at}.expect[${j}]`;
      if (!isObj(a) || typeof a.tool !== 'string' || !a.tool) { errors.push(`${w}: tool is missing`); return; }
      for (const k of Object.keys(a)) if (!ALT_KEYS.has(k)) errors.push(`${w}: unknown key ${k}`);
      const alt: EvalAlternative = { tool: a.tool };
      if (a.optional !== undefined) {
        if (typeof a.optional !== 'boolean') errors.push(`${w}: optional must be true/false`);
        alt.optional = a.optional === true;
      }
      alt.required_args = strList(a.required_args, `${w}.required_args`, errors);
      alt.required_any = strList(a.required_any, `${w}.required_any`, errors);
      alt.forbidden_args = strList(a.forbidden_args, `${w}.forbidden_args`, errors);
      if (a.arg_values !== undefined) {
        if (!isObj(a.arg_values) || Object.values(a.arg_values).some(v => !Array.isArray(v) || v.length === 0 || v.some(x => !['string', 'number', 'boolean'].includes(typeof x)))) {
          errors.push(`${w}.arg_values: must map argument names to non-empty lists of values`);
        } else alt.arg_values = a.arg_values as Record<string, Array<string | number | boolean>>;
      }
      if (a.arg_matches !== undefined) {
        if (!isObj(a.arg_matches) || Object.values(a.arg_matches).some(v => typeof v !== 'string')) errors.push(`${w}.arg_matches: must map argument names to regexes`);
        else {
          for (const [k, re] of Object.entries(a.arg_matches)) {
            try { new RegExp(re as string, 'i'); } catch { errors.push(`${w}.arg_matches.${k}: invalid regex`); }
          }
          alt.arg_matches = a.arg_matches as Record<string, string>;
        }
      }
      if (alt.tool === NO_TOOL && Object.keys(a).some(k => k !== 'tool')) errors.push(`${w}: tool none takes no other keys`);
      expect.push(alt);
    });
    const forbidden: EvalForbidden[] = [];
    if (raw.forbidden_tools !== undefined) {
      if (!Array.isArray(raw.forbidden_tools)) errors.push(`${at}.forbidden_tools: must be a list`);
      else for (const f of raw.forbidden_tools) {
        if (typeof f === 'string' && f) forbidden.push({ tool: f, optional: false });
        else if (isObj(f) && typeof f.tool === 'string' && f.tool) forbidden.push({ tool: f.tool, optional: f.optional === true });
        else errors.push(`${at}.forbidden_tools: entries are names or { tool, optional }`);
      }
    }
    const clash = forbidden.find(f => expect.some(a => a.tool === f.tool));
    if (clash) errors.push(`${at}: ${clash.tool} is both expected and forbidden`);
    cases.push({ id, question: String(raw.question ?? ''), requires, optional: raw.optional === true, expect, forbidden_tools: forbidden });
  });
  if (errors.length) throw new Error(`cases file:\n  ${errors.join('\n  ')}`);
  return { threshold, cases };
}

/** tools/list entries (raw, as listMcpServerInProcess returns them) → names, argument names and enums. */
export function toolIndex(tools: Json[]): ToolIndex {
  const index: ToolIndex = new Map();
  for (const t of tools) {
    if (typeof t.name !== 'string') continue;
    const schema = isObj(t.inputSchema) ? t.inputSchema : {};
    const props = isObj(schema.properties) ? schema.properties : {};
    const enums = new Map<string, string[]>();
    const exactEnums = new Map<string, unknown[]>();
    const types = new Map<string, string>();
    for (const [k, node] of Object.entries(props)) {
      if (!isObj(node)) continue;
      const e = Array.isArray(node.enum) ? node.enum : isObj(node.items) && Array.isArray(node.items.enum) ? node.items.enum : null;
      if (e) { enums.set(k, e.map(v => String(v).toLowerCase())); exactEnums.set(k, e); }
      if (typeof node.type === 'string') types.set(k, node.type);
    }
    const required = Array.isArray(schema.required) ? schema.required.map(String) : [];
    index.set(t.name, { args: new Set(Object.keys(props)), enums, exactEnums, types, required, closed: schema.additionalProperties === false });
  }
  return index;
}

/** A case resolved against one tool list: what the runner sends and scores, or why it is skipped. */
export interface CasePlan {
  case: EvalCase;
  skip: string | null;
  expect: EvalAlternative[];
  forbidden: string[];
  errors: string[];
}

/**
 * Resolve one case against the tool list it runs with (the base list, or the list with its `requires` flag on).
 * Errors: an unknown tool (unless optional), an unknown argument name, an arg_values entry outside the tool's enum.
 * `known`: every tool name of every flag set (a forbidden tool listed only under another flag is not an error).
 */
export function planCase(c: EvalCase, index: ToolIndex, known?: ReadonlySet<string>): CasePlan {
  const errors: string[] = [];
  const listed = (tool: string): boolean => tool === NO_TOOL || index.has(tool);
  const missing = c.expect.filter(a => !a.optional && !listed(a.tool)).map(a => a.tool);
  if (missing.length && c.optional) {
    return { case: c, skip: `not listed: ${missing.join(', ')}`, expect: [], forbidden: [], errors };
  }
  for (const m of missing) errors.push(`${c.id}: unknown tool ${m}${c.requires ? ` (with ${c.requires}=true)` : ''}`);
  const expect = c.expect.filter(a => listed(a.tool));
  for (const a of expect) {
    if (a.tool === NO_TOOL) continue;
    const shape = index.get(a.tool)!;
    const names = [...(a.required_args ?? []), ...(a.required_any ?? []), ...(a.forbidden_args ?? []), ...Object.keys(a.arg_values ?? {}), ...Object.keys(a.arg_matches ?? {})];
    for (const n of new Set(names)) if (!shape.args.has(n)) errors.push(`${c.id}: ${a.tool} has no argument ${n}`);
    for (const [k, vals] of Object.entries(a.arg_values ?? {})) {
      const allowed = shape.enums.get(k);
      if (!allowed) continue;
      for (const v of vals) if (!allowed.includes(String(v).toLowerCase())) errors.push(`${c.id}: ${a.tool}.${k} has no value ${String(v)}`);
    }
  }
  const forbidden: string[] = [];
  for (const f of c.forbidden_tools) {
    if (index.has(f.tool)) forbidden.push(f.tool);
    // Not listed here but under another flag (e.g. run_live_query with Live Search off): cannot be called, fine
    else if (!f.optional && !known?.has(f.tool)) errors.push(`${c.id}: unknown forbidden tool ${f.tool}`);
  }
  const skip = expect.length === 0 ? 'no expected tool is listed' : null;
  return { case: c, skip, expect, forbidden, errors };
}

/** One tool call of the model's first turn, as the OpenAI-compatible API returns it (arguments: a JSON string). */
export interface ModelToolCall { name: string; arguments: string | null }

export interface CaseScore {
  pass: boolean;
  /** What failed (empty on pass). */
  reasons: string[];
  /** The first-turn calls, arguments parsed (or the raw text under _unparsed). */
  calls: Array<{ name: string; args: Json }>;
}

const valueText = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));

/** Why one call does not satisfy one alternative ([] = it does). */
export function altMismatch(alt: EvalAlternative, call: { name: string; args: Json }): string[] {
  if (call.name !== alt.tool) return [`called ${call.name}, not ${alt.tool}`];
  const out: string[] = [];
  const has = (k: string): boolean => call.args[k] !== undefined && call.args[k] !== null && call.args[k] !== '';
  for (const k of alt.required_args ?? []) if (!has(k)) out.push(`${alt.tool}: missing ${k}`);
  if (alt.required_any?.length && !alt.required_any.some(has)) out.push(`${alt.tool}: needs one of ${alt.required_any.join(' / ')}`);
  // Forbidden means absent: an explicit null or "" counts as sent
  for (const k of alt.forbidden_args ?? []) if (Object.hasOwn(call.args, k)) out.push(`${alt.tool}: must not send ${k}`);
  for (const [k, vals] of Object.entries(alt.arg_values ?? {})) {
    if (!has(k)) continue;
    const got = valueText(call.args[k]).toLowerCase();
    if (!vals.some(v => String(v).toLowerCase() === got)) out.push(`${alt.tool}: ${k}=${valueText(call.args[k])}, want ${vals.join(' | ')}`);
  }
  for (const [k, re] of Object.entries(alt.arg_matches ?? {})) {
    if (!has(k)) continue;
    if (!new RegExp(re, 'i').test(valueText(call.args[k]))) out.push(`${alt.tool}: ${k}=${valueText(call.args[k])} does not match /${re}/`);
  }
  return out;
}

/**
 * Score the model's first-turn tool calls (never executed) against a planned case. A call must name a listed tool,
 * carry a JSON object as arguments (missing or empty arguments are not `{}`) and pass the tool's advertised schema,
 * so a call the server would refuse never counts as a right choice.
 */
export function scoreFirstTurn(plan: CasePlan, rawCalls: ModelToolCall[], listed: ToolIndex): CaseScore {
  const calls = rawCalls.map(c => {
    let args: Json;
    try {
      const parsed: unknown = typeof c.arguments === 'string' && c.arguments.trim() ? JSON.parse(c.arguments) : null;
      args = isObj(parsed) ? parsed : { _unparsed: c.arguments ?? null };
    } catch { args = { _unparsed: c.arguments }; }
    return { name: c.name, args };
  });
  const reasons: string[] = [];
  for (const c of calls) {
    const shape = listed.get(c.name);
    if (!shape) reasons.push(`called unlisted tool ${c.name}`);
    if (plan.forbidden.includes(c.name)) reasons.push(`called forbidden tool ${c.name}`);
    if (Object.hasOwn(c.args, '_unparsed')) reasons.push(`${c.name}: arguments are not a JSON object`);
    else if (shape) reasons.push(...schemaMismatch(c.name, shape, c.args));
  }
  let matched = false;
  if (calls.length === 0) {
    matched = plan.expect.some(a => a.tool === NO_TOOL);
    if (!matched) reasons.push(`no tool call; want ${plan.expect.map(a => a.tool).join(' | ')}`);
  } else {
    const tools = plan.expect.filter(a => a.tool !== NO_TOOL);
    matched = calls.some(c => tools.some(a => altMismatch(a, c).length === 0));
    if (!matched) {
      // Explain with the alternatives of the tools that were called, else the tool names wanted
      const near = calls.flatMap(c => tools.filter(a => a.tool === c.name).flatMap(a => altMismatch(a, c)));
      reasons.push(...(near.length ? near : [`called ${calls.map(c => c.name).join(', ')}; want ${plan.expect.map(a => a.tool).join(' | ')}`]));
    }
  }
  return { pass: matched && reasons.length === 0, reasons: [...new Set(reasons)], calls };
}

/** The environment of a flag set: every flag of a `requires` key ("A+B") = "true"; null = none. */
export function flagEnv(requires: string | null): Record<string, string> {
  return requires ? Object.fromEntries(requires.split('+').map(f => [f, 'true'])) : {};
}

/** The flag sets the suite needs: the base list (no flag) and one per distinct `requires`. */
export function flagSets(suite: EvalSuite): Array<string | null> {
  return [null, ...new Set(suite.cases.map(c => c.requires).filter((f): f is string => f !== null))];
}

/** OpenAI-compatible `tools` entries for a raw tools/list (function name, description, JSON Schema parameters). */
export function openAiTools(tools: Json[]): Json[] {
  return tools.filter(t => typeof t.name === 'string').map(t => ({
    type: 'function',
    function: {
      name: t.name,
      description: typeof t.description === 'string' ? t.description : '',
      parameters: isObj(t.inputSchema) ? t.inputSchema : { type: 'object', properties: {} },
    },
  }));
}
