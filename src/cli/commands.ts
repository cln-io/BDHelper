/**
 * The operator CLI (docs/cli.md): command table, help text and the dispatcher. Each command runs against either
 *   - LOCAL: the environment (Docker secrets loaded through the server's loader, on a copy) and the database files,
 *     opened READ-ONLY, so it is safe next to the running server (`docker exec <ctr> node dist/cli/index.js store`); or
 *   - SERVER: the running server's existing endpoints over loopback (http://127.0.0.1:$PORT, or --url <base>).
 * The CLI never logs into the GravityZone console and never writes a database. Every line it prints passes the
 * redactor (secret values from the environment and Docker secrets, cookie / csrf / token patterns) and loses its
 * control characters; errors go to stderr (and as {"error"} to stdout with --json) with a non-zero exit code.
 */
import { CliError, loadCtx, parseArgs, UnreachableError, UsageError, type Args, type CliIo, type Handler } from './common.js';
import { newOut, paint, plain, terminalSafe } from './output.js';
import { config, doctor, token, version } from './health.js';
import { actions, errors, hosts, quarantine, queue, store } from './store.js';
import { consoleCmd, diagnose, mail } from './live.js';
import { mcp } from './mcp.js';
import { report } from './report.js';

export { parseArgs, type CliIo } from './common.js';

export type Source = 'local' | 'server' | 'local + server' | 'in process';

/** The documented command table: help is rendered from it and docs/cli.md must list every row (tests/cli). */
export const COMMAND_TABLE: ReadonlyArray<{ area: string; usage: string; what: string; source: Source }> = [
  { area: 'health', usage: 'doctor [--quick] [--verbose]', what: 'every check with its fix; exit 1 on an error finding (--quick: no JWKS fetch, no quick_check, no diagnose state)', source: 'local + server' },
  { area: 'health', usage: 'config [--all]', what: 'configuration in effect: names, sources, states; secrets only as set and length', source: 'local' },
  { area: 'health', usage: 'version', what: 'version, git sha, build date, image tag, Node, SQLite, schema version per database', source: 'local' },
  { area: 'health', usage: 'token explain -', what: 'why /mcp accepts or refuses an access token read from stdin (never echoed)', source: 'local' },
  { area: 'store', usage: 'store [--check]', what: 'every database: path, sizes, journal mode, rows per table, free disk, quota (--check: quick_check)', source: 'local' },
  { area: 'store', usage: 'queue list [--status s], queue show <id>', what: 'file-retrieval requests and their queue jobs (file content never read)', source: 'local' },
  { area: 'store', usage: 'hosts [--search text]', what: 'the hostname index and its sync lanes', source: 'local' },
  { area: 'store', usage: 'quarantine', what: 'the stored quarantine list and its lane', source: 'local' },
  { area: 'store', usage: 'actions [--status s]', what: 'write-back / response-action proposals and their decisions (audit trail)', source: 'local' },
  { area: 'store', usage: 'errors [--state s] [--follow]', what: 'error-log groups, most recent first (--follow: new ones as they come)', source: 'local' },
  { area: 'store', usage: 'mcp usage [--days n]', what: 'MCP tool calls per tool and per user (n = 1, 7 or 31; default 7)', source: 'local' },
  { area: 'activity', usage: 'report [--quick]', what: 'one paste-safe report of all of the above (for chats and tickets)', source: 'local + server' },
  { area: 'console', usage: 'console status', what: 'server health, console session, dashboard health, diagnose state and recent errors', source: 'server' },
  { area: 'console', usage: 'console ping', what: 'one live getUserInfo with the server\'s session (no login)', source: 'server' },
  { area: 'console', usage: 'diagnose [--stage a,b] [--host h] [--incident id] [--login] [--ws-auth]', what: 'the /api/diagnose stages (login=false unless --login; --incident takes a 24-hex id or auto; never a shell)', source: 'server' },
  { area: 'console', usage: 'console rpc <Action.method> [json] [--service s] [--kind k]', what: 'one console RPC on the read-only allowlist via /api/diagnose/rpc', source: 'server' },
  { area: 'mcp', usage: 'mcp list', what: 'the tools, resources and prompts a client of this instance sees', source: 'in process' },
  { area: 'mcp', usage: 'mcp call <tool> [json] --token-file <file>', what: 'one read-only tool through /mcp as the token\'s user (--token-file - reads stdin); write tools refused', source: 'server' },
  { area: 'mail', usage: 'mail test --to <address>', what: 'the Status page\'s test mail through the relay', source: 'server' },
];

export const USAGE = ((): string => {
  const head = 'bdhelper CLI: operator tools for a running bdhelper (read-only)\n\nusage: node dist/cli/index.js <command> [options]     (or: npm run cli -- <command>, bdhelper <command>)\n';
  const areas = [...new Set(COMMAND_TABLE.map(c => c.area))];
  const body = areas.map(area => `${area}\n${COMMAND_TABLE.filter(c => c.area === area).map(c => `  ${c.usage}\n      ${c.what}  [${c.source}]`).join('\n')}`).join('\n');
  const opts = `options
  --json             machine-readable output on stdout (every command)
  --url <base>       the running server to use (default http://127.0.0.1:$PORT); local-file commands refuse it
  --limit <n>        rows of a listing (default 30)
  --no-color         plain text (also NO_COLOR, and whenever stdout is not a terminal)

exit codes: 0 ok · 1 error finding or failed read · 2 usage · 3 server not reachable
`;
  return `${head}\n${body}\n\n${opts}`;
})();

const COMMANDS: Record<string, Handler> = { doctor, config, version, token, store, queue, hosts, quarantine, actions, errors, report, console: consoleCmd, diagnose, mcp, mail };

/** The command names (tests: every one is documented). */
export const COMMAND_NAMES = Object.keys(COMMANDS);

/** Edit distance (insert / delete / substitute). */
function distance(x: string, y: string): number {
  const d: number[][] = Array.from({ length: x.length + 1 }, (_, i) => Array.from({ length: y.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= x.length; i++) for (let j = 1; j <= y.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
  return d[x.length][y.length];
}

function nearest(word: string): string | null {
  let best: string | null = null; let bestD = Infinity;
  for (const c of COMMAND_NAMES) { const dd = c.startsWith(word) && word.length >= 3 ? 0.5 : distance(word, c); if (dd < bestD) { best = c; bestD = dd; } }
  return best !== null && bestD <= 2 ? best : null;
}

/** Runs one command; returns the exit code (0 ok, 1 error finding / failure, 2 usage, 3 server unreachable). */
export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const ctx = loadCtx(io.env);
  let a: Args;
  try { a = parseArgs(argv); } catch (e) {
    io.err(`${(e as Error).message}\n\n${USAGE}`);
    return 2;
  }
  const json = a.flags.has('json');
  const o = newOut(!json && io.color && !a.flags.has('no-color'), ctx.scrub);
  // Every byte on both streams: secrets out (values and patterns), then no control character reaches the terminal
  const rawOut = io.out; const rawErr = io.err;
  io = { ...io, out: (t): void => rawOut(terminalSafe(ctx.scrub(t), o.color)), err: (t): void => rawErr(terminalSafe(ctx.scrub(t), false)) };
  const name = a.cmd[0];
  if (!name || name === 'help' || a.flags.has('help')) {
    io.out(json ? `${JSON.stringify({ usage: USAGE, commands: COMMAND_TABLE }, null, 2)}\n` : USAGE);
    return name ? 0 : 2;
  }
  const h = COMMANDS[name];
  if (!h) {
    const near = nearest(name);
    io.err(`unknown command: ${plain(name)}\n${near ? `did you mean: ${near}\n` : ''}\`help\` lists every command\n`);
    return 2;
  }
  const fail = (code: number, msg: string): number => {
    io.err(`${paint(o, 'red', 'error:')} ${msg}\n`);
    if (json) io.out(`${JSON.stringify({ error: ctx.scrub(msg) })}\n`);
    return code;
  };
  try {
    return await h(a, io, o, json, ctx);
  } catch (e) {
    if (e instanceof UsageError) return fail(2, e.message);
    if (e instanceof UnreachableError) return fail(3, e.message);
    if (e instanceof CliError) return fail(1, e.message);
    const err = e as { code?: string; message?: string; name?: string };
    return fail(1, `${err.name ?? 'Error'}${err.code ? ` (${err.code})` : ''}: ${err.message ?? String(e)}`);
  }
}
