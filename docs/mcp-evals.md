# MCP tool-choice evals

A small prompt test set that catches regressions in **which tool the model calls first** (and with which arguments) after a change to tool names, descriptions, schemas, the server instructions or the briefing. It answers "does the model still pick `find_incidents_by_indicator` for *has hash X been seen anywhere*?", not "is the final answer right".

| Piece | File |
|---|---|
| Cases: ~30 typical SOC questions with the expected first tool(s) and argument checks | `evals/mcp/cases.yaml` |
| Runner (`npm run eval:mcp`): asks a model, scores, prints a table, writes a JSON report | `scripts/eval-mcp.ts` |
| Case parsing, validation against the tool list, scoring (pure, unit-tested) | `src/mcp/evals.ts` |
| Static check in CI: every tool / argument name of the cases exists in the current tool list | `tests/mcp/evals-cases.test.ts` |

## Safety

- The tool list comes **in process** from `listMcpServerInProcess` (`src/mcp/skills-doc.ts`, the same path as the SKILLS.md reference): a server built by `createMcpServer`, asked for `tools/list` through the SDK's request handler. No HTTP server is started, the real server entry is never loaded, and the server gets no dependencies but the feature flags (no console client, no inventory, no audit store). There is no console session to use, so no login and no account lockout.
- **No tool is ever executed.** The runner sends the question plus the tools to the model and reads only the first assistant turn's `tool_calls`; there is no `tools/call` and no tool result goes back to the model.
- Outgoing `fetch` in the runner process is limited to the eval endpoint's origin, and redirects are refused.
- Cases use example values only (incident 4711, host `WS-EXAMPLE-01`, IPs from 203.0.113.0/24, `*.example` domains). The static test rejects other IP ranges and real-looking TLDs in the case file.

## Running

Any OpenAI-compatible `/chat/completions` endpoint with tool calling works: LiteLLM, vLLM, an OpenAI-compatible gateway.

```sh
EVAL_OPENAI_BASE_URL=https://llm.example.test/v1 \
EVAL_OPENAI_API_KEY=sk-example \
EVAL_MODEL=qwen-example \
npm run eval:mcp
```

| Variable | Default | Meaning |
|---|---|---|
| `EVAL_OPENAI_BASE_URL` | *(required)* | Base URL; the runner posts to `<base>/chat/completions` |
| `EVAL_MODEL` | *(required)* | Model name as the endpoint knows it (the LiteLLM model alias) |
| `EVAL_OPENAI_API_KEY` | *(none)* | Sent as `Authorization: Bearer …` when set |
| `EVAL_CASES` | all | Comma list of case ids to run |
| `EVAL_REPEATS` | `1` | Runs per case (1-20); each run counts in the pass rate, useful for a model that is not deterministic at temperature 0 |
| `EVAL_CONCURRENCY` | `2` | Parallel requests (1-16) |
| `EVAL_TEMPERATURE` | `0` | Sampling temperature |
| `EVAL_TIMEOUT_MS` | `120000` | Per request |
| `EVAL_THRESHOLD` | `defaults.threshold` of the case file (0.8) | Pass rate below this: exit code 1 |
| `EVAL_SYSTEM_PROMPT_FILE` | *(server instructions)* | System prompt to use instead of the server's `instructions`, e.g. a SKILLS.md downloaded from the Status page, to test the briefing as LibreChat gets it |
| `EVAL_REPORT` | `evals/mcp/reports/<timestamp>.json` | JSON report path (the reports folder is git-ignored) |
| `EVAL_CASES_FILE` | `evals/mcp/cases.yaml` | Another case file |

The system prompt is the server's `instructions` (what `server/discover` answers) plus today's date. Cases with `requires: MCP_LIVE_SEARCH_ENABLED` run against the tool list with that flag on (a list, e.g. `requires: [MCP_WRITE_ACTIONS_ENABLED, MCP_RESPONSE_ACTIONS_ENABLED]`, turns all of them on); the others against the default list, so the Live Search tools are absent there exactly as in production with the flag off.

Output: one table row per run (`pass` / `FAIL` / `ERROR`, the first call(s) with their arguments, why it failed), the skipped cases, then `<model>: N/M passed (x%)`. Exit codes: `0` at or above the threshold, `1` below, `2` setup error (missing variables, a case file that does not match the current tools). An `ERROR` (HTTP error, timeout) counts as a failure.

The JSON report has the model, endpoint origin, threshold, totals, the skipped cases, the tool names per flag set and, per run, the question, the parsed calls, the reasons and (when the model answered without a tool) the first 500 characters of its text. A model behind a gateway that does not parse tool calls (the call shows up as text in `content`) scores as "no tool call"; the text in the report shows it.

## Case format

```yaml
- id: hosts-by-tag                 # kebab-case, unique
  question: Which hosts are tagged Kiosk?
  requires: MCP_LIVE_SEARCH_ENABLED  # optional: run with this flag (or a [list] of flags) on (and validated against that list)
  optional: true                   # optional: skip while a (non-optional) expected tool is not listed
  expect:                          # passes when ANY first-turn call matches ONE alternative
    - tool: list_hosts
      required_args: [tag]         # must be present
      required_any: [a, b]         # at least one present
      forbidden_args: [query]      # must be absent
      arg_values: { state: [offline] }      # if present: one of these (case-insensitive)
      arg_matches: { tag: '^kiosk$' }       # if present: regex (case-insensitive; JSON text for non-strings)
    - tool: list_tags
    - tool: get_host_timeline
      optional: true               # dropped while the tool is not listed
    - tool: none                   # answering without a tool is acceptable
  forbidden_tools: [search_events, { tool: check_blocklist, optional: true }]
```

Scoring of one run: every first-turn call is parsed; it fails on a call to a tool that is not listed, a call to a forbidden tool, arguments that are missing or not a JSON object, arguments the server would refuse by the advertised schema (a required argument missing, a wrong JSON type, a value outside the enum compared case-insensitively, an unknown argument when the schema is closed), or when no call matches an alternative (`tool: none` matches only when there is no call at all). Parallel calls are allowed as long as one matches and none is forbidden.

## Static check (CI)

`tests/mcp/evals-cases.test.ts` (part of `npx jest`, no model, no network) parses the case file and plans every case against the current tool list (with the case's `requires` flag on):

- an expected tool that is not listed fails, unless the alternative or the case is `optional`;
- every argument name a case checks must exist in the tool's schema, and every `arg_values` entry must be in the argument's enum when it has one;
- a forbidden tool must exist under some flag (or be marked `optional`);
- a listed tool that no case expects prints a warning (a new tool alone never breaks CI; add a case for it).

So a rename of a tool or argument breaks CI instead of silently turning eval cases into failures. Tools that are still landing (behind a flag, or in another branch) go in as `optional`, so the order in which they land does not matter.

## Adding a case

1. Pick a question an analyst would really type; use example values only.
2. List every acceptable first tool as an alternative (a model that reasonably starts with `get_host` for "what happened on host X" should pass), and forbid the look-alike tool that would be wrong.
3. Keep argument checks to what matters for the question (the host, the indicator, the severity), not every optional argument.
4. `npx jest tests/mcp/evals-cases.test.ts`, then run the evals against the model.
