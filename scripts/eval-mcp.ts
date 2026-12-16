/**
 * Tool-choice evals for the MCP endpoint (docs/mcp-evals.md).
 *
 *   EVAL_OPENAI_BASE_URL=https://llm.example/v1 EVAL_OPENAI_API_KEY=... EVAL_MODEL=qwen-example npm run eval:mcp
 *
 * Loads the real tools/list in process (listMcpServerInProcess: a server built by createMcpServer, asked through the
 * SDK's request handler; no HTTP server, no console session, no deps but the feature flags), sends each question of
 * evals/mcp/cases.yaml with those tools to an OpenAI-compatible /chat/completions endpoint (LiteLLM, vLLM, ...) and
 * scores the model's FIRST tool call(s) only. Tools are never executed: there is no tools/call, no tool result is
 * sent back, and outgoing fetch is limited to the eval endpoint's origin.
 *
 * Prints a table, writes a JSON report (EVAL_REPORT, default evals/mcp/reports/<timestamp>.json) and exits 1 when the
 * pass rate is below the threshold (EVAL_THRESHOLD, else defaults.threshold of the case file), 2 on a setup error.
 *
 * Optional: EVAL_CASES (comma list of ids), EVAL_REPEATS (default 1), EVAL_CONCURRENCY (default 2),
 * EVAL_TIMEOUT_MS (default 120000), EVAL_TEMPERATURE (default 0), EVAL_SYSTEM_PROMPT_FILE (used instead of the
 * server instructions, e.g. a saved SKILLS.md), EVAL_CASES_FILE (default evals/mcp/cases.yaml).
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { listMcpServerInProcess, type McpRawLists } from '../src/mcp/skills-doc.js';
import {
  flagEnv, flagSets, openAiTools, parseEvalSuite, planCase, scoreFirstTurn, toolIndex, type CasePlan, type CaseScore, type ModelToolCall, type ToolIndex,
} from '../src/mcp/evals.js';

function fail(msg: string): never {
  process.stderr.write(`eval:mcp: ${msg}\n`);
  process.exit(2);
}

const env = process.env;
const baseUrl = (env.EVAL_OPENAI_BASE_URL ?? '').trim().replace(/\/+$/, '');
const apiKey = (env.EVAL_OPENAI_API_KEY ?? '').trim();
const model = (env.EVAL_MODEL ?? '').trim();
if (!baseUrl || !model) fail('set EVAL_OPENAI_BASE_URL (e.g. https://llm.example/v1) and EVAL_MODEL (EVAL_OPENAI_API_KEY if the endpoint needs one)');
let endpoint: URL;
try { endpoint = new URL(`${baseUrl}/chat/completions`); } catch { fail(`EVAL_OPENAI_BASE_URL is not a URL: ${baseUrl}`); }
const int = (name: string, dflt: number, min: number, max: number): number => {
  const raw = env[name];
  if (raw === undefined || raw === '') return dflt;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) fail(`${name} must be an integer ${min}..${max}`);
  return n;
};
const repeats = int('EVAL_REPEATS', 1, 1, 20);
const concurrency = int('EVAL_CONCURRENCY', 2, 1, 16);
const timeoutMs = int('EVAL_TIMEOUT_MS', 120_000, 1_000, 600_000);
const temperature = env.EVAL_TEMPERATURE ? Number(env.EVAL_TEMPERATURE) : 0;
if (!Number.isFinite(temperature)) fail('EVAL_TEMPERATURE must be a number');

// Nothing but the eval endpoint may be reached from this process (the tool modules are imported, never called)
const realFetch = globalThis.fetch;
globalThis.fetch = ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
  if (url.origin !== endpoint.origin) return Promise.reject(new Error(`eval:mcp: blocked fetch to ${url.origin} (only the eval endpoint is allowed)`));
  // A redirect could lead elsewhere (fetch follows it internally): refused
  return realFetch(input, { ...init, redirect: 'error' });
}) as typeof fetch;

const casesFile = resolve(env.EVAL_CASES_FILE ?? 'evals/mcp/cases.yaml');
const suite = (() => { try { return parseEvalSuite(readFileSync(casesFile, 'utf8')); } catch (e) { return fail((e as Error).message); } })();
const threshold = env.EVAL_THRESHOLD ? Number(env.EVAL_THRESHOLD) : suite.threshold;
if (!(threshold >= 0 && threshold <= 1)) fail('EVAL_THRESHOLD must be between 0 and 1');
const only = (env.EVAL_CASES ?? '').split(',').map(s => s.trim()).filter(Boolean);
const unknownIds = only.filter(id => !suite.cases.some(c => c.id === id));
if (unknownIds.length) fail(`EVAL_CASES: unknown case ids ${unknownIds.join(', ')}`);

// The tool lists: the base one, and one per flag a case requires (that flag on)
const lists = new Map<string | null, { raw: McpRawLists; index: ToolIndex }>();
for (const flag of flagSets(suite)) {
  const raw = await listMcpServerInProcess(flagEnv(flag));
  lists.set(flag, { raw, index: toolIndex(raw.tools) });
}
const systemOverride = env.EVAL_SYSTEM_PROMPT_FILE ? readFileSync(resolve(env.EVAL_SYSTEM_PROMPT_FILE), 'utf8') : null;

const known = new Set([...lists.values()].flatMap(l => [...l.index.keys()]));
const plans: CasePlan[] = suite.cases.filter(c => !only.length || only.includes(c.id)).map(c => planCase(c, lists.get(c.requires)!.index, known));
const planErrors = plans.flatMap(p => p.errors);
if (planErrors.length) fail(`the case file does not match the current tools:\n  ${planErrors.join('\n  ')}`);

interface RunResult { id: string; run: number; score: CaseScore | null; error: string | null; content: string | null; ms: number }

async function ask(plan: CasePlan): Promise<{ calls: ModelToolCall[]; content: string | null }> {
  const { raw } = lists.get(plan.case.requires)!;
  const system = systemOverride ?? raw.instructions;
  const body = {
    model,
    temperature,
    messages: [
      { role: 'system', content: `${system}\n\nToday is ${new Date().toISOString().slice(0, 10)}.` },
      { role: 'user', content: plan.case.question },
    ],
    tools: openAiTools(raw.tools),
    tool_choice: 'auto',
  };
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}) },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${text.slice(0, 300)}`);
  let msg: { choices?: Array<{ message?: { content?: unknown; tool_calls?: Array<{ function?: { name?: unknown; arguments?: unknown } }> } }> };
  try { msg = JSON.parse(text); } catch { throw new Error(`not JSON: ${text.slice(0, 200)}`); }
  const m = msg.choices?.[0]?.message;
  if (!m) throw new Error('answer without choices[0].message');
  const calls = (m.tool_calls ?? []).map(tc => ({
    name: String(tc.function?.name ?? ''),
    // Some servers send an object instead of the JSON text; missing arguments stay missing (scored as malformed)
    arguments: typeof tc.function?.arguments === 'string' ? tc.function.arguments
      : tc.function?.arguments && typeof tc.function.arguments === 'object' ? JSON.stringify(tc.function.arguments) : null,
  }));
  return { calls, content: typeof m.content === 'string' && m.content.trim() ? m.content.trim().slice(0, 500) : null };
}

const jobs: Array<{ plan: CasePlan; run: number }> = [];
for (const plan of plans) if (!plan.skip) for (let r = 1; r <= repeats; r++) jobs.push({ plan, run: r });
const results: RunResult[] = [];
let next = 0;
await Promise.all(Array.from({ length: Math.min(concurrency, jobs.length) }, async () => {
  while (next < jobs.length) {
    const { plan, run } = jobs[next++];
    const t0 = Date.now();
    try {
      const { calls, content } = await ask(plan);
      const score = scoreFirstTurn(plan, calls, lists.get(plan.case.requires)!.index);
      results.push({ id: plan.case.id, run, score, error: null, content: calls.length ? null : content, ms: Date.now() - t0 });
    } catch (e) {
      results.push({ id: plan.case.id, run, score: null, error: (e as Error).message, content: null, ms: Date.now() - t0 });
    }
    process.stderr.write('.');
  }
}));
process.stderr.write('\n');

// Report
const order = new Map(plans.map((p, i) => [p.case.id, i]));
results.sort((a, b) => order.get(a.id)! - order.get(b.id)! || a.run - b.run);
const passed = results.filter(r => r.score?.pass).length;
const errored = results.filter(r => r.error).length;
const rate = results.length ? passed / results.length : 0;
const callText = (s: CaseScore | null): string => (s ? (s.calls.length ? s.calls.map(c => `${c.name}(${JSON.stringify(c.args)})`).join(' + ') : '(no tool)') : '-');
const clip = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const rows = [['case', 'run', 'result', 'first call(s)', 'why'], ...results.map(r => [
  r.id, String(r.run), r.error ? 'ERROR' : r.score!.pass ? 'pass' : 'FAIL', clip(callText(r.score), 70), clip(r.error ?? r.score!.reasons.join('; '), 90),
])];
const widths = rows[0].map((_, i) => Math.max(...rows.map(r => r[i].length)));
for (const [i, r] of rows.entries()) {
  process.stdout.write(r.map((c, j) => c.padEnd(widths[j])).join('  ').trimEnd() + '\n');
  if (i === 0) process.stdout.write(widths.map(w => '-'.repeat(w)).join('  ') + '\n');
}
for (const p of plans.filter(p => p.skip)) process.stdout.write(`skipped ${p.case.id}: ${p.skip}\n`);
process.stdout.write(`\n${model}: ${passed}/${results.length} passed (${(rate * 100).toFixed(1)}%), ${errored} errors, threshold ${(threshold * 100).toFixed(0)}%\n`);

const reportPath = resolve(env.EVAL_REPORT ?? `evals/mcp/reports/${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
mkdirSync(dirname(reportPath), { recursive: true });
writeFileSync(reportPath, JSON.stringify({
  model, endpoint: endpoint.origin, casesFile, generatedAt: new Date().toISOString(), repeats, temperature, threshold,
  passed, total: results.length, errors: errored, passRate: rate, pass: rate >= threshold,
  skipped: plans.filter(p => p.skip).map(p => ({ id: p.case.id, reason: p.skip })),
  tools: Object.fromEntries([...lists].map(([flag, l]) => [flag ?? 'base', l.raw.tools.map(t => t.name)])),
  results: results.map(r => ({ ...r, question: plans.find(p => p.case.id === r.id)!.case.question })),
}, null, 2) + '\n');
process.stdout.write(`report: ${reportPath}\n`);
process.exit(rate >= threshold ? 0 : 1);
