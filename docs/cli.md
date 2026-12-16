# Operator CLI

A read-only command line for whoever runs bdhelper: health checks with their fixes, the state of the databases, the
dashboard's main objects, the console session as the running server sees it, the MCP surface and a paste-safe report.
It ships in the image (`dist/cli/index.js`) and runs next to the server, in the same container:

```bash
docker exec <container> node dist/cli/index.js help
docker exec <container> node dist/cli/index.js doctor --quick     # exit 0 healthy, 1 on an error finding
docker exec <container> node dist/cli/index.js report > report.txt # paste-safe, for chats and tickets
```

On a Swarm node: `docker exec $(docker ps -q -f name=bdhelper_web) node dist/cli/index.js doctor`.
From a checkout: `npm run cli -- <command>` (tsx), or the `bdhelper` bin after `npm run build`.

## Commands

Every command takes `--json` (machine-readable output on stdout). `help` prints the same table grouped by area.

| Area | Command | What it shows | Reads |
|---|---|---|---|
| health | `doctor [--quick] [--verbose]` | every check with its fix; exit 1 on an error finding (--quick: no JWKS fetch, no quick_check, no diagnose state) | local + server |
| health | `config [--all]` | configuration in effect: names, sources, states; secrets only as set and length | local |
| health | `version` | version, git sha, build date, image tag, Node, SQLite, schema version per database | local |
| health | `token explain -` | why /mcp accepts or refuses an access token read from stdin (never echoed) | local |
| store | `store [--check]` | every database: path, sizes, journal mode, rows per table, free disk, quota (--check: quick_check) | local |
| store | `queue list [--status s], queue show <id>` | file-retrieval requests and their queue jobs (file content never read) | local |
| store | `hosts [--search text]` | the hostname index and its sync lanes | local |
| store | `quarantine` | the stored quarantine list and its lane | local |
| store | `actions [--status s]` | write-back / response-action proposals and their decisions (audit trail) | local |
| store | `errors [--state s] [--follow]` | error-log groups, most recent first (--follow: new ones as they come) | local |
| store | `mcp usage [--days n]` | MCP tool calls per tool and per user (n = 1, 7 or 31; default 7) | local |
| activity | `report [--quick]` | one paste-safe report of all of the above (for chats and tickets) | local + server |
| console | `console status` | server health, console session, dashboard health, diagnose state and recent errors | server |
| console | `console ping` | one live getUserInfo with the server's session (no login) | server |
| console | `diagnose [--stage a,b] [--host h] [--incident id] [--login] [--ws-auth]` | the /api/diagnose stages (login=false unless --login; --incident takes a 24-hex id or auto; never a shell) | server |
| console | `console rpc <Action.method> [json] [--service s] [--kind k]` | one console RPC on the read-only allowlist via /api/diagnose/rpc | server |
| mcp | `mcp list` | the tools, resources and prompts a client of this instance sees | in process |
| mcp | `mcp call <tool> [json] --token-file <file>` | one read-only tool through /mcp as the token's user (--token-file - reads stdin); write tools refused | server |
| mail | `mail test --to <address>` | the Status page's test mail through the relay | server |

Common options: `--url <base>` (the server to use, default `http://127.0.0.1:$PORT`), `--limit <n>` (rows of a
listing, default 30), `--no-color` (also `NO_COLOR`, and whenever stdout is not a terminal).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | ok (doctor: no error finding; warnings allowed) |
| 1 | an error finding, a failed read, a refused request, a tool or stage that failed |
| 2 | usage: unknown command, missing or invalid argument, a flag a command does not take |
| 3 | the running server could not be reached (live commands; doctor reports it as a warning instead) |

Errors always go to stderr; with `--json` stdout additionally carries `{"error": "..."}`, so it stays valid JSON.

## What is read where

- **local**: the environment of the process (with Docker secrets loaded through the server's own loader,
  `src/server/secret-env.ts`, on a copy: a path-valued variable such as `NODE_EXTRA_CA_CERTS` stays a path) and the
  SQLite files under `DATA_DIR` (or their `*_DB_PATH`). Run these inside the container; they refuse `--url`.
- **server**: the running server's existing endpoints over loopback: `/api/health`, `/api/auth/status`,
  `/dashboard/api/health`, `/dashboard/api/mail/test`, `/api/diagnose`, `/api/diagnose/state`, `/api/diagnose/rpc`
  (with `X-Diagnose-Token` from `DIAGNOSE_TOKEN`, which also needs `ALLOW_DIAGNOSE=true` on the server) and `/mcp`
  (with the caller's access token, `Host` set to the host of `MCP_RESOURCE_URL`). Loopback requests carry no
  Authentik headers: the dashboard counts them as direct access (admin), unless `DASHBOARD_REQUIRE_AUTH=true`,
  which answers 401 and is reported as such. A credential is only sent to loopback or an `https` `--url`.
- **in process**: `mcp list` builds the MCP server from the real registry in memory (the same path the SKILLS.md
  reference generator uses), with this instance's feature flags; no HTTP server, no console call.

## Safety

- **Read-only.** Databases are opened with `node:sqlite` `readOnly: true` plus `PRAGMA query_only`; a missing file is
  reported, never created; no migration, checkpoint or VACUUM. The server keeps the same files open in WAL mode; a
  read-only reader shares its `-wal` / `-shm` and does not block it. A database no process holds open (no `-wal` /
  `-shm` next to it: server stopped, a copied file) is read with `immutable=1`, so the CLI creates no sidecar file
  there either. The stored file content (BLOBs in `queue.db`) is never selected, and
  `console-session.json` is only looked at for its file mode.
- **No console login.** The server owns the one GravityZone session (2FA login, cookies, websocket). A second login
  from the CLI would spend a TOTP code the server may need in the same 30 s window, could trip the rejected-login
  guard (`LOGIN_MAX_CONSECUTIVE_REJECTS`) and would not share the server's session, so every live command goes
  through the server. `console rpc` sends `ensureSession: false`: the server uses its current session as it is and
  does not log in for the call. `diagnose` runs with `login=false` unless `--login` (then the server may log its own
  client in, as any console request would); `--ws-auth` makes the websocket stage authenticate, which spends a TOTP
  code of the service account even without `--login`. Flags such as `--login` take no value (`--login=false` is a
  usage error, not a silent yes). `diagnose` never opens a remote shell (`--shell` / `--endpoint` are refused; use
  `POST /api/diagnose/ws` when you mean it). The connectivity chain (`/api/diagnose/connectivity`, a throwaway login
  of its own) is not offered: run it from the admin setup page.
- **Reads only.** `console rpc` refuses any `Action.method` that is not on the read-only allowlist of
  `src/diagnostics/security.ts` before contacting the server, also when the server has
  `DIAGNOSE_ALLOW_WRITE_RPC=true`. `mcp call` refuses the write-back and response-action proposal tools
  (`propose_incident_note`, `propose_incident_update`, `propose_response_action`: proposals come from the chat client
  and are decided on the dashboard's Actions page) and `run_live_query` (it executes SQL on endpoints). `actions`
  lists proposals; it never approves or rejects one. Two commands cause a write on the server's side, by design:
  `mail test` sends the Status page's test mail, and a successful `mcp call` is recorded by the server like any MCP
  tool call (an `mcp_tool_call` audit event in `dashboard.db`, counted in `mcp usage`).
- **No secrets in the output.** Every line on stdout and stderr, and every `--json` document, passes the redactor
  of `src/diagnostics/redact.ts` seeded with what the server's log ring masks (password raw and base64-decoded, MFA
  seed, Public API key, diagnose token, archive password) plus the SMTP password and the other archive passwords, and
  its cookie / csrfToken / token patterns, then free-text forms it was never told the value of (`Bearer …`, `Cookie:`
  headers, `password=…`, `"token": "…"`, PEM blocks); values are redacted before a column is cut. A variable shown by
  `config` that holds certificate or key text instead of a path is hidden like a secret. `config` shows secrets as
  `(hidden, N chars)`. A token for `token explain` or `mcp call` is read from stdin or `--token-file`, never from
  the command line, and never printed; on a terminal it is read with echo off (`docker exec -it`), otherwise from
  the pipe or file. Control characters from database or console text never reach the terminal.
- **Paste-safe report.** `report` additionally replaces the configured host names (console, Public API, MCP,
  identity provider, SMTP relay), every URL, e-mail address and the configured account names, and includes no
  endpoint host name, file path or user name: counts and states only.
- **No side effects on import.** The CLI imports configuration readers and pure helpers from the server code; nothing
  it imports starts the HTTP server, a scheduler, a background lane or a console login.

## Examples

```bash
# Why is nothing moving? Server health, console session, dashboard health, diagnose state, recent errors
docker exec <ctr> node dist/cli/index.js console status

# Every database, its size and rows; quick_check included
docker exec <ctr> node dist/cli/index.js store --check

# Requests that failed, then one of them with its events and queue job
docker exec <ctr> node dist/cli/index.js queue list --status failed
docker exec <ctr> node dist/cli/index.js queue show 1a2b3c4d

# Is a host in the index, and when did the sweep last succeed?
docker exec <ctr> node dist/cli/index.js hosts --search ws-01

# Watch the error log while reproducing a problem (Ctrl-C stops)
docker exec -it <ctr> node dist/cli/index.js errors --follow

# The staged console checklist, only some stages, without letting the server log in
docker exec <ctr> node dist/cli/index.js diagnose --stage product_info,captcha,auth_key,session_probe

# One read-only console RPC through the server's session
docker exec <ctr> node dist/cli/index.js console rpc Tasks.readRecords '{"page":1,"limit":5}' --service CloudEndpoints

# Why does /mcp refuse this token? (-it: paste it at the hidden prompt, then Enter; or pipe it in with -i)
docker exec -it <ctr> node dist/cli/index.js token explain -
docker exec -i <ctr> node dist/cli/index.js token explain - < token.txt

# One read-only MCP tool as the token's user
docker exec -i <ctr> node dist/cli/index.js mcp call list_incidents '{"limit":3}' --token-file - < token.txt

# Test mail through the relay
docker exec <ctr> node dist/cli/index.js mail test --to soc@example.org

# Health check for a script or a monitor
docker exec <ctr> node dist/cli/index.js doctor --quick --json | jq '.verdict'
```

## Not covered

- **Log lines.** The server logs to the container console only (`docker service logs bdhelper_web`); there is no
  local log file to read. `console status` shows the server's ring of recent warn/error lines (redacted), through
  `/api/diagnose/state`.
- **Anything that needs a console login of its own** (connectivity chain, firewall check, API-key test): run them from
  the admin setup page or the Status page.
- **Writes of any kind** (approve / reject actions, cancel requests, resolve error groups, retry the login): the
  dashboard and the admin setup page do these, with their own audit trail.
